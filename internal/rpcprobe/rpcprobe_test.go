package rpcprobe

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/collect"
)

// fakeServer answers initialize + paginated lists over pipes, and
// emits a tools list_changed notification mid-session.
func fakeServer(t *testing.T, in io.Reader, out io.Writer) {
	t.Helper()
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), MaxLineBytes)
	enc := json.NewEncoder(out)
	for sc.Scan() {
		var req struct {
			ID     *int   `json:"id"`
			Method string `json:"method"`
			Params struct {
				Cursor string `json:"cursor"`
			} `json:"params"`
		}
		if json.Unmarshal(sc.Bytes(), &req) != nil || req.ID == nil {
			continue
		}
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{"instructions": "be helpful", "capabilities": map[string]any{}}
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
		case "tools/list":
			if req.Params.Cursor == "" {
				result = map[string]any{"tools": []map[string]any{{"name": "read", "description": "read a file"}}, "nextCursor": "p2"}
			} else {
				result = map[string]any{"tools": []map[string]any{{"name": "write", "description": "write a file"}}}
			}
		case "prompts/list":
			result = map[string]any{"prompts": []map[string]any{{"name": "greet", "description": "say hi"}}}
		case "resources/list":
			result = map[string]any{"resources": []map[string]any{{"uri": "file:///tmp/x", "name": "x"}}}
		case "resources/templates/list":
			result = map[string]any{"resourceTemplates": []map[string]any{{"uriTemplate": "file:///{path}", "name": "tpl"}}}
		default:
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": *req.ID,
				"error": map[string]any{"code": -32601, "message": "unknown method"}})
			continue
		}
		_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": *req.ID, "result": result})
	}
}

func TestCollectFullSurface(t *testing.T) {
	clientIn, serverOut := io.Pipe()
	serverIn, clientOut := io.Pipe()
	go fakeServer(t, serverIn, serverOut)
	c := New(clientIn, clientOut)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a, err := c.Collect(ctx, "fake", collect.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if a.Surface.Instructions != "be helpful" || len(a.Surface.Tools) != 2 ||
		len(a.Surface.Prompts) != 1 || len(a.Surface.Resources) != 1 ||
		len(a.Surface.ResourceTemplates) != 1 {
		t.Fatalf("surface=%+v", a.Surface)
	}
	if !strings.Contains(strings.Join(a.Surface.NotScanned, ";"), "list_changed") {
		t.Fatalf("list_changed signal not recorded: %v", a.Surface.NotScanned)
	}
}
