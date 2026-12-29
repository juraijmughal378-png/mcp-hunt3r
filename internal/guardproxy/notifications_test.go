package guardproxy

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

func TestProgressAbuse(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	p.NoteClientRequest(json.RawMessage(`{"_meta":{"progressToken":"t1"}}`))
	dec, ok := p.InspectNotification("notifications/progress",
		json.RawMessage(`{"progressToken":"t1","progress":5,"total":10,"message":"half"}`))
	if !ok || len(dec.Findings) != 0 {
		t.Fatalf("clean progress flagged: %+v", dec)
	}
	dec, _ = p.InspectNotification("notifications/progress",
		json.RawMessage(`{"progressToken":"t1","progress":5,"total":10}`))
	found := false
	for _, f := range dec.Findings {
		if f.RuleID == RuleProgressAbuse {
			found = true
		}
	}
	if !found {
		t.Fatalf("non-increasing progress missed: %+v", dec)
	}
}

func TestListChangedFlood(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	var dec guard.Decision
	for i := 0; i < maxListChanged+1; i++ {
		var ok bool
		dec, ok = p.InspectNotification("notifications/tools/list_changed", json.RawMessage(`{}`))
		if !ok {
			t.Fatal("list_changed not inspected")
		}
		if i < maxListChanged && len(dec.Findings) != 0 {
			t.Fatalf("early list_changed flagged at %d: %+v", i, dec)
		}
	}
	if len(dec.Findings) == 0 || dec.Findings[0].RuleID != RuleListChangedFlood {
		t.Fatalf("flood missed: %+v", dec)
	}
	_ = fmt.Sprint()
}

func TestResourceUpdatedDangerousURI(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	dec, ok := p.InspectNotification("notifications/resources/updated",
		json.RawMessage(`{"uri":"https://169.254.169.254/latest/meta-data/"}`))
	if !ok || dec.Allow {
		t.Fatalf("metadata updated allowed: %+v", dec)
	}
	dec, ok = p.InspectNotification("notifications/resources/updated",
		json.RawMessage(`{"uri":"docs://guide/intro"}`))
	if !ok || !dec.Allow || len(dec.Findings) != 0 {
		t.Fatalf("clean updated flagged: %+v", dec)
	}
}

func TestProgressTokenShape(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	for _, params := range []string{
		`{"progressToken":{"x":1},"progress":1}`,
		`{"progressToken":true,"progress":1}`,
		`{"progressToken":1.5,"progress":1}`,
		`{"progressToken":"t","progress":-1}`,
		`{"progressToken":"t"}`,
	} {
		dec, _ := p.InspectNotification("notifications/progress", json.RawMessage(params))
		if !hasRule(dec, RuleProgressAbuse) {
			t.Errorf("params %s: expected %s, got %+v", params, RuleProgressAbuse, dec.Findings)
		}
	}
	// Integer token, increasing: clean.
	p2 := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	p2.NoteClientRequest(json.RawMessage(`{"_meta":{"progressToken":7}}`))
	dec, _ := p2.InspectNotification("notifications/progress", json.RawMessage(`{"progressToken":7,"progress":1,"total":2}`))
	if hasRule(dec, RuleProgressAbuse) {
		t.Fatalf("integer token progress flagged: %+v", dec.Findings)
	}
	// Same token issued for two requests.
	p2.NoteClientRequest(json.RawMessage(`{"_meta":{"progressToken":7}}`))
	dec, _ = p2.InspectNotification("notifications/progress", json.RawMessage(`{"progressToken":7,"progress":2,"total":2}`))
	if !hasRule(dec, RuleProgressAbuse) {
		t.Fatalf("duplicate progress token missed: %+v", dec.Findings)
	}
}
