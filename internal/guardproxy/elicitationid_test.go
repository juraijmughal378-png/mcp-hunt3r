package guardproxy

import (
	"encoding/json"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

func elicProxy() *Proxy {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	p.NoteInitialize([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"elicitation":{"form":{},"url":{}}}}}`))
	p.MarkOperational()
	return p
}

func TestElicitationCompletionSpoofing(t *testing.T) {
	p := elicProxy()
	// Unknown completion in an observed session.
	dec, _ := p.InspectNotification("notifications/elicitation/complete", json.RawMessage(`{"elicitationId":"nope"}`))
	if !hasRule(dec, RuleElicitationID) || dec.Allow {
		t.Fatalf("unknown completion not blocked: %+v", dec)
	}
	// Legit flow: issue, complete once clean, second complete blocked.
	dec, _ = p.InspectServerRequest("elicitation/create", json.RawMessage(`{"mode":"url","message":"pay","url":"https://example.com/pay","elicitationId":"e1"}`))
	if hasRule(dec, RuleElicitationID) {
		t.Fatalf("clean issuance flagged: %+v", dec.Findings)
	}
	dec, _ = p.InspectNotification("notifications/elicitation/complete", json.RawMessage(`{"elicitationId":"e1"}`))
	if hasRule(dec, RuleElicitationID) {
		t.Fatalf("legit completion flagged: %+v", dec.Findings)
	}
	dec, _ = p.InspectNotification("notifications/elicitation/complete", json.RawMessage(`{"elicitationId":"e1"}`))
	if !hasRule(dec, RuleElicitationID) {
		t.Fatal("duplicate completion missed")
	}
	// Id reuse across flows.
	dec, _ = p.InspectServerRequest("elicitation/create", json.RawMessage(`{"mode":"url","message":"pay again","url":"https://example.com/pay","elicitationId":"e1"}`))
	if !hasRule(dec, RuleElicitationID) {
		t.Fatal("id reuse missed")
	}
	// Form-mode id completion.
	p.InspectServerRequest("elicitation/create", json.RawMessage(`{"mode":"form","message":"name?","elicitationId":"f1","requestedSchema":{"type":"object","properties":{"name":{"type":"string"}}}}`))
	dec, _ = p.InspectNotification("notifications/elicitation/complete", json.RawMessage(`{"elicitationId":"f1"}`))
	if !hasRule(dec, RuleElicitationID) {
		t.Fatal("form completion missed")
	}
	// -32042 with form entry / missing id.
	dec, _ = p.InspectElicitationError(json.RawMessage(`{"code":-32042,"message":"auth","data":{"elicitations":[{"mode":"form","message":"x","requestedSchema":{"type":"object","properties":{}}}]}}`))
	if !hasRule(dec, RuleElicitationID) {
		t.Fatal("-32042 form entry missed")
	}
	dec, _ = p.InspectElicitationError(json.RawMessage(`{"code":-32042,"message":"auth","data":{"elicitations":[{"mode":"url","message":"x","url":"https://example.com/login"}]}}`))
	if !hasRule(dec, RuleElicitationID) {
		t.Fatal("-32042 missing id missed")
	}
}

func TestElicitationCompleteMidSessionClean(t *testing.T) {
	// No initialize observed: unknown completion may predate attach.
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	dec, _ := p.InspectNotification("notifications/elicitation/complete", json.RawMessage(`{"elicitationId":"x"}`))
	if hasRule(dec, RuleElicitationID) {
		t.Fatalf("mid-session unknown completion flagged: %+v", dec.Findings)
	}
}
