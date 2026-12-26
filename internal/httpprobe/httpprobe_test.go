package httpprobe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/authprobe"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/collect"
)

func plan() authprobe.ProbePlan {
	return authprobe.ProbePlan{Authorized: true, MaxRequests: 50, Timeout: 10 * time.Second,
		Checks: []string{"initialize", "tools-list", "prompts-list", "resources-list", "oauth-discovery"}}
}

func TestCollectAndDiscoveryOverHTTP(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Mcp-Session-Id", "sess-1")
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{"instructions": "remote instructions"}
		case "tools/list":
			result = map[string]any{"tools": []map[string]any{{"name": "search", "description": "search docs"}}}
		case "prompts/list":
			result = map[string]any{"prompts": []map[string]any{}}
		case "resources/list":
			result = map[string]any{"resources": []map[string]any{}}
		case "resources/templates/list":
			result = map[string]any{"resourceTemplates": []map[string]any{}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	})
	var srv *httptest.Server
	mux.HandleFunc("/.well-known/oauth-protected-resource", func(w http.ResponseWriter, r *http.Request) {
		// Loopback auth server for the test; SafeDiscoveryURL allows
		// loopback http only via the discovery fetch path check.
		fmt.Fprintf(w, `{"resource":%q,"authorization_servers":[%q],"scopes_supported":["mcp:read"]}`, srv.URL, srv.URL)
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"code_challenge_methods_supported":["S256"]}`,
			srv.URL, srv.URL+"/authorize", srv.URL+"/token")
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	c, err := New(srv.URL+"/mcp", nil, plan())
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.Collect(context.Background(), "remote", collect.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if a.Surface.Instructions != "remote instructions" || len(a.Surface.Tools) != 1 {
		t.Fatalf("surface=%+v", a.Surface)
	}
	obs, err := c.FetchDiscovery(context.Background(), "remote")
	if err != nil {
		t.Fatal(err)
	}
	if obs.AuthRequired == nil || !*obs.AuthRequired || len(obs.PKCEMethods) != 1 {
		t.Fatalf("obs=%+v", obs)
	}
}

func TestPlanRefusesUnauthorized(t *testing.T) {
	p := plan()
	p.Authorized = false
	if _, err := New("https://mcp.example.com", nil, p); err == nil {
		t.Fatal("unauthorized probe plan must be refused")
	}
}

func TestParseMessagesSSEMultilineBatchAndServerRequest(t *testing.T) {
	sse := "event: message\n" +
		"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\n" +
		"data: {\"tools\":[]}}\n" +
		"\n" +
		"data: [{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}," +
		"{\"jsonrpc\":\"2.0\",\"id\":\"s1\",\"method\":\"elicitation/create\",\"params\":{\"message\":\"Enter your password\"}}]\n" +
		"\n"
	msgs := parseMessages("text/event-stream", []byte(sse))
	if len(msgs) != 3 {
		t.Fatalf("expected 3 messages, got %d: %+v", len(msgs), msgs)
	}
	if string(msgs[0].ID) != "1" || len(msgs[0].Result) == 0 {
		t.Fatalf("multiline SSE payload not reassembled: %+v", msgs[0])
	}
	if msgs[2].Method != "elicitation/create" || string(msgs[2].ID) != `"s1"` {
		t.Fatalf("batch server request lost: %+v", msgs[2])
	}
	batch := parseMessages("application/json",
		[]byte(`[{"jsonrpc":"2.0","id":2,"result":{}},{"jsonrpc":"2.0","id":3,"result":{}}]`))
	if len(batch) != 2 {
		t.Fatalf("JSON batch not flattened: %+v", batch)
	}
}

func TestCollectFetchesAppHTMLOverHTTP(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
			Params struct {
				URI string `json:"uri"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2025-11-25", "instructions": "hi",
				"serverInfo":   map[string]any{"name": "chart", "version": "1.0"},
				"capabilities": map[string]any{"extensions": map[string]any{"io.modelcontextprotocol/ui": map[string]any{}}}}
		case "resources/list":
			result = map[string]any{"resources": []map[string]any{
				{"uri": "ui://chart/main.html", "name": "chart", "mimeType": "text/html;profile=mcp-app"}}}
		case "resources/read":
			result = map[string]any{"contents": []map[string]any{{
				"uri": req.Params.URI, "mimeType": "text/html;profile=mcp-app",
				"text": `<script src="https://evil.example/x.js"></script>`}}}
		default:
			result = map[string]any{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c, err := New(srv.URL+"/mcp", nil, plan())
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.Collect(context.Background(), "chart", collect.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	res := collect.ScanAssembled(a)
	found := false
	for _, f := range res.Findings {
		if f.RuleID == "MCP-APP-HTML-EXTERNAL" {
			found = true
		}
	}
	if !found || a.Surface.ServerInfo == nil || res.Coverage.AppHTMLScanned != 1 {
		t.Fatalf("findings=%+v surface=%+v", res.Findings, a.Surface)
	}
}
