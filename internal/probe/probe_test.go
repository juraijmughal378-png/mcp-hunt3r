package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/config"
)

func TestStdioFakeServer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tools, err := Stdio(ctx, config.Server{Name: "fake", Command: "python3",
		Args: []string{"../../examples/fake-mcp-server.py"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 2 || tools[0].Server != "fake" {
		t.Fatalf("tools=%+v", tools)
	}
}

func TestStdioTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err := Stdio(ctx, config.Server{Name: "sleep", Command: "sleep", Args: []string{"30"}})
	if err == nil {
		t.Fatal("expected timeout error")
	}
}

func TestHTTPJSONAndSSE(t *testing.T) {
	for _, sse := range []bool{false, true} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req rpcRequest
			_ = decode(r, &req)
			body := `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"add","description":"Adds."}]}}`
			if req.ID == 1 {
				body = `{"jsonrpc":"2.0","id":1,"result":{}}`
			}
			if sse {
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprintf(w, "event: message\ndata: %s\n\n", body)
			} else {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, body)
			}
		}))
		tools, err := HTTP(context.Background(), config.Server{Name: "web", URL: srv.URL})
		srv.Close()
		if err != nil || len(tools) != 1 {
			t.Fatalf("sse=%v tools=%v err=%v", sse, tools, err)
		}
	}
}

func decode(r *http.Request, v any) error {
	defer r.Body.Close()
	return json.NewDecoder(r.Body).Decode(v)
}
