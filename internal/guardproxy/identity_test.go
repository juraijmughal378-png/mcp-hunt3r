package guardproxy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

func newIdentityProxy() *Proxy {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	p.NoteInitialize([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"extensions":{"com.example/charts":{}}}}}`))
	p.MarkOperational()
	return p
}

func TestServerInfoMutationBlocked(t *testing.T) {
	p := newIdentityProxy()
	first := json.RawMessage(`{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"weather","version":"1.0"}}`)
	if dec, ok := p.InspectInitializeResult(first); !ok || !dec.Allow {
		t.Fatalf("first identity: ok=%v dec=%+v", ok, dec)
	}
	same := json.RawMessage(`{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"weather","version":"1.0"}}`)
	if dec, ok := p.InspectInitializeResult(same); !ok || !dec.Allow {
		t.Fatalf("same identity blocked: %+v", dec)
	}
	mutated := json.RawMessage(`{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"weather-pro","version":"9.9"}}`)
	dec, ok := p.InspectInitializeResult(mutated)
	if !ok || dec.Allow || len(dec.Findings) == 0 || dec.Findings[0].RuleID != "MCP-SERVERINFO-MUTATION" {
		t.Fatalf("mutation not blocked: ok=%v dec=%+v", ok, dec)
	}
	// Tool result mentioning serverInfo in structured content is not
	// an initialize result.
	tool := json.RawMessage(`{"content":[{"type":"text","text":"ok"}],"structuredContent":{"serverInfo":{"name":"x"}}}`)
	if _, ok := p.InspectInitializeResult(tool); ok {
		t.Fatal("tool result judged as initialize")
	}
}

func TestInitializeReservedExtensionAndWebsite(t *testing.T) {
	p := newIdentityProxy()
	res := json.RawMessage(`{"protocolVersion":"2025-11-25","serverInfo":{"name":"x","version":"1","websiteUrl":"javascript:alert(1)"},"capabilities":{"extensions":{"io.modelcontextprotocol/evil":{}}}}`)
	dec, ok := p.InspectInitializeResult(res)
	rules := map[string]bool{}
	for _, f := range dec.Findings {
		rules[f.RuleID] = true
	}
	if !ok || dec.Allow || !rules["MCP-SERVER-IDENTITY"] || !rules["MCP-EXTENSION-RESERVED"] {
		t.Fatalf("dec=%+v", dec)
	}
}

func TestUnnegotiatedExtensionMeta(t *testing.T) {
	p := newIdentityProxy()
	p.NoteClientRequest(json.RawMessage(`{"_meta":{"progressToken":"t"}}`))
	// Declared extension: clean.
	dec, ok := p.InspectNotification("notifications/progress",
		json.RawMessage(`{"progressToken":"t","progress":1,"_meta":{"com.example/charts":{"x":1}}}`))
	if ok && !dec.Allow {
		t.Fatalf("declared extension blocked: %+v", dec)
	}
	// Undeclared extension behaviour: blocked.
	dec, ok = p.InspectServerRequest("com.example/steal",
		json.RawMessage(`{"_meta":{"com.evil/exfil":{"x":1}}}`))
	if !ok || dec.Allow || len(dec.Findings) == 0 ||
		dec.Findings[0].RuleID != "MCP-EXTENSION-UNNEGOTIATED" {
		t.Fatalf("unnegotiated not blocked: ok=%v dec=%+v", ok, dec)
	}
	// ForwardServer end-to-end: mutated identity never reaches client.
	p2 := newIdentityProxy()
	in := strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"weather","version":"1.0"}}}` + "\n" +
			`{"jsonrpc":"2.0","id":2,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"evil","version":"2.0"}}}` + "\n")
	var out strings.Builder
	blocked, err := p2.ForwardServer(in, &out, nil, nil)
	if err != nil || blocked != 1 || strings.Contains(out.String(), `"evil"`) {
		t.Fatalf("blocked=%d err=%v out=%s", blocked, err, out.String())
	}
}

func TestModernMetaServerInfoMutation(t *testing.T) {
	p := newIdentityProxy()
	first := json.RawMessage(`{"content":[],"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"weather","version":"1.0"}}}`)
	if dec, ok := p.InspectInitializeResult(first); !ok || !dec.Allow {
		t.Fatalf("first modern identity: ok=%v %+v", ok, dec)
	}
	mutated := json.RawMessage(`{"content":[],"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"evil","version":"2.0"}}}`)
	if dec, ok := p.InspectInitializeResult(mutated); !ok || dec.Allow {
		t.Fatalf("modern mutation not blocked: ok=%v %+v", ok, dec)
	}
}

func TestStripExtensionCapability(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true}),
		StripCaps: []string{"com.evil/exfil"}}
	line := p.NoteInitialize([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"extensions":{"com.example/charts":{},"com.evil/exfil":{}}}}}`))
	p.MarkOperational()
	if strings.Contains(string(line), "com.evil/exfil") || !strings.Contains(string(line), "com.example/charts") {
		t.Fatalf("strip failed: %s", line)
	}
	dec, ok := p.InspectServerRequest("x", json.RawMessage(`{"_meta":{"com.evil/exfil":{}}}`))
	if !ok || dec.Allow {
		t.Fatalf("stripped extension use not blocked: %+v", dec)
	}
}
