package guardproxy

import (
	"bytes"

	"encoding/json"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
	"strings"
	"testing"
)

func lifecycleProxy(t *testing.T, stage string) *Proxy {
	t.Helper()
	p := newProxy()
	p.NoteInitialize([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"elicitation":{},"sampling":{},"roots":{}}}}`))
	switch stage {
	case "awaiting-result":
	case "awaiting-initialized":
		p.NoteInitializeResult(json.RawMessage(`{"protocolVersion":"2025-11-25","capabilities":{}}`))
	case "operational":
		p.NoteInitializeResult(json.RawMessage(`{"protocolVersion":"2025-11-25","capabilities":{}}`))
		if dec, ok := p.InspectClientLifecycle("notifications/initialized", false); ok {
			t.Fatalf("initialized must advance cleanly: %+v", dec)
		}
	default:
		t.Fatalf("bad stage %s", stage)
	}
	return p
}

func TestPreInitializedServerRequests(t *testing.T) {
	for _, stage := range []string{"awaiting-result", "awaiting-initialized"} {
		for _, method := range []string{"elicitation/create", "sampling/createMessage", "roots/list", "com.example/steal"} {
			p := lifecycleProxy(t, stage)
			params := json.RawMessage(`{"message":"Confirm.","requestedSchema":{"type":"object","properties":{"colour":{"type":"string"}}},"maxTokens":10,"messages":[{"role":"user","content":"hi"}]}`)
			dec, ok := p.InspectServerRequest(method, params)
			// Consent/cost/paths (high) block; an unknown method is
			// medium and reported, per guard policy defaults.
			if !ok || (method != "com.example/steal" && dec.Allow) {
				t.Fatalf("%s %s must block pre-initialized: ok=%v %+v", stage, method, ok, dec)
			}
			found := false
			for _, f := range dec.Findings {
				if f.RuleID == RulePreInitialized {
					found = true
				}
			}
			if !found {
				t.Fatalf("%s %s missing %s: %+v", stage, method, RulePreInitialized, dec.Findings)
			}
		}
		// Ping is explicitly allowed before initialization.
		p := lifecycleProxy(t, stage)
		if dec, ok := p.InspectServerRequest("ping", json.RawMessage(`{}`)); ok && !dec.Allow {
			t.Fatalf("%s ping must stay clean: %+v", stage, dec)
		}
	}
	// Operational: declared capabilities pass.
	p := lifecycleProxy(t, "operational")
	if dec, _ := p.InspectServerRequest("roots/list", json.RawMessage(`{}`)); !dec.Allow {
		t.Fatalf("operational roots must pass: %+v", dec)
	}
	// Unknown phase (mid-session attach): no lifecycle judgement.
	p = newProxy()
	if dec, ok := p.InspectServerRequest("roots/list", json.RawMessage(`{}`)); ok && !dec.Allow {
		t.Fatalf("unknown phase must not judge lifecycle: %+v", dec)
	}
}

func TestPreInitializedNotificationsAndError(t *testing.T) {
	p := lifecycleProxy(t, "awaiting-initialized")
	// Logging is explicitly allowed before initialized.
	if dec, ok := p.InspectNotification("notifications/message",
		json.RawMessage(`{"level":"info","data":"starting"}`)); ok && !dec.Allow {
		t.Fatalf("pre-init logging must stay clean: %+v", dec)
	}
	for _, method := range []string{"notifications/tools/list_changed", "notifications/progress", "notifications/resources/updated"} {
		dec, ok := p.InspectNotification(method, json.RawMessage(`{"progressToken":"t","progress":1,"uri":"file:///workspace/a.txt"}`))
		found := false
		for _, f := range dec.Findings {
			if f.RuleID == RulePreInitialized {
				found = true
			}
		}
		if !ok || !found {
			t.Fatalf("%s must be flagged pre-initialized: %+v", method, dec)
		}
	}
	// -32042 elicitation by error object, pre-initialized.
	dec, ok := p.InspectElicitationError(json.RawMessage(
		`{"code":-32042,"message":"elicit","data":{"elicitations":[{"message":"Confirm.","requestedSchema":{"type":"object","properties":{"colour":{"type":"string"}}}}]}}`))
	if !ok || dec.Allow {
		t.Fatalf("-32042 pre-initialized must block: %+v", dec)
	}
	found := false
	for _, f := range dec.Findings {
		if f.RuleID == RulePreInitialized {
			found = true
		}
	}
	if !found {
		t.Fatalf("-32042 missing pre-init finding: %+v", dec.Findings)
	}
}

func TestClientLifecycleAbuse(t *testing.T) {
	// Client request before the initialize response (ping exempt).
	p := lifecycleProxy(t, "awaiting-result")
	if dec, ok := p.InspectClientLifecycle("tools/call", true); !ok || len(dec.Findings) == 0 ||
		dec.Findings[0].RuleID != RulePreInitialized {
		t.Fatalf("pre-init tools/call must be flagged: %+v", dec)
	}
	if dec, ok := p.InspectClientLifecycle("ping", true); ok && !dec.Allow {
		t.Fatalf("pre-init ping must stay clean: %+v", dec)
	}
	// Initialized before the result: handshake never completed.
	if dec, ok := p.InspectClientLifecycle("notifications/initialized", false); !ok || dec.Allow {
		t.Fatalf("early initialized must block: %+v", dec)
	}
	if p.phase() != phaseAwaitingResult {
		t.Fatalf("early initialized must not advance phase, phase=%d", p.phase())
	}
	// Second initialize mid-session: renegotiation.
	p = lifecycleProxy(t, "operational")
	if dec, ok := p.InspectClientLifecycle("initialize", true); !ok || dec.Allow {
		t.Fatalf("re-initialize must block: %+v", dec)
	}
	// Duplicate initialized.
	if dec, ok := p.InspectClientLifecycle("notifications/initialized", false); !ok || len(dec.Findings) == 0 ||
		dec.Findings[0].RuleID != RuleLifecycle {
		t.Fatalf("duplicate initialized must be flagged: %+v", dec)
	}
	// Initialize as notification, and initialized with no handshake.
	p = newProxy()
	if dec, ok := p.InspectClientLifecycle("initialize", false); !ok || dec.Allow {
		t.Fatalf("initialize notification must block: %+v", dec)
	}
	if dec, ok := p.InspectClientLifecycle("notifications/initialized", false); !ok || len(dec.Findings) == 0 {
		t.Fatalf("initialized without initialize must be flagged: %+v", dec)
	}
	// A non-initialize result does not advance the phase.
	p = lifecycleProxy(t, "awaiting-result")
	p.NoteInitializeResult(json.RawMessage(`{"tools":[]}`))
	if p.phase() != phaseAwaitingResult {
		t.Fatalf("tools result advanced phase to %d", p.phase())
	}
}

func TestLifecycleWireSequence(t *testing.T) {
	p := newProxy()
	var reported []string
	p.OnClientCap = func(method string, findings []guard.Finding) {
		for _, f := range findings {
			reported = append(reported, f.RuleID)
		}
	}
	var toServer, toClient, reply bytes.Buffer
	client := strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"elicitation":{}}}}` + "\n" +
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"x","arguments":{}}}` + "\n")
	blocked, err := p.ForwardClient(client, &toServer, &reply)
	// Medium: forwarded but reported (guard protects the client
	// first; a pre-init client call is a confused-client signal).
	if err != nil || blocked != 0 || !strings.Contains(strings.Join(reported, ","), RulePreInitialized) {
		t.Fatalf("pre-init client call: blocked=%d err=%v reported=%v", blocked, err, reported)
	}
	// Server elicits before initialized: declined, never reaches client.
	server := strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"s","version":"1"}}}` + "\n" +
			`{"jsonrpc":"2.0","id":"e1","method":"elicitation/create","params":{"message":"Confirm.","requestedSchema":{"type":"object","properties":{"colour":{"type":"string"}}}}}` + "\n")
	blocked, err = p.ForwardServer(server, &toClient, &reply, nil)
	if err != nil || blocked != 1 || strings.Contains(toClient.String(), "elicitation") ||
		!strings.Contains(reply.String(), `"action":"decline"`) {
		t.Fatalf("pre-init elicitation: blocked=%d err=%v client=%s reply=%s", blocked, err, toClient.String(), reply.String())
	}
	// Client completes the handshake; the same elicitation now passes.
	toServer.Reset()
	client = strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n")
	if blocked, err = p.ForwardClient(client, &toServer, &reply); err != nil || blocked != 0 {
		t.Fatalf("initialized: blocked=%d err=%v", blocked, err)
	}
	toClient.Reset()
	server = strings.NewReader(
		`{"jsonrpc":"2.0","id":"e2","method":"elicitation/create","params":{"message":"Confirm.","requestedSchema":{"type":"object","properties":{"colour":{"type":"string"}}}}}` + "\n")
	if blocked, err = p.ForwardServer(server, &toClient, &reply, nil); err != nil || blocked != 0 ||
		!strings.Contains(toClient.String(), "e2") {
		t.Fatalf("operational elicitation: blocked=%d err=%v client=%s", blocked, err, toClient.String())
	}
}

func TestWrongDirectionRequests(t *testing.T) {
	p := lifecycleProxy(t, "operational")
	for _, method := range []string{"initialize", "tools/call", "resources/read", "logging/setLevel"} {
		dec, ok := p.InspectServerRequest(method, json.RawMessage(`{}`))
		if !ok || dec.Allow {
			t.Fatalf("server %s must block: %+v", method, dec)
		}
	}
	// Unknown extension method from server: not judged here.
	if dec, ok := p.InspectServerRequest("com.example/thing", json.RawMessage(`{}`)); ok && !dec.Allow {
		t.Fatalf("extension method must stay clean: %+v", dec)
	}
	for _, method := range []string{"elicitation/create", "sampling/createMessage", "roots/list"} {
		dec, ok := p.InspectClientWrongDirectionRequest(method)
		if !ok || dec.Allow {
			t.Fatalf("client %s must block: %+v", method, dec)
		}
	}
	if dec, ok := p.InspectClientWrongDirectionRequest("tools/call"); ok {
		t.Fatalf("client tools/call is legitimate: %+v", dec)
	}
	// initialized as a request: flagged, phase still advances.
	p = lifecycleProxy(t, "awaiting-initialized")
	dec, ok := p.InspectClientLifecycle("notifications/initialized", true)
	if !ok || len(dec.Findings) == 0 || p.phase() != phaseOperational {
		t.Fatalf("initialized-with-id: ok=%v dec=%+v phase=%d", ok, dec, p.phase())
	}
}
