package guardproxy

import (
	"encoding/json"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

func TestWrongDirection(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	p.NoteClientRequestID(json.RawMessage(`7`), "tools/call")
	p.NoteClientRequestID(json.RawMessage(`1`), "initialize")
	p.NoteServerRequestID(json.RawMessage(`9`))

	dec, ok := p.InspectNotification("notifications/cancelled",
		json.RawMessage(`{"requestId":7,"reason":"changed my mind"}`))
	if !ok || dec.Allow || len(dec.Findings) == 0 || dec.Findings[0].RuleID != RuleWrongDirection {
		t.Errorf("server cancelling client request: %+v", dec)
	}
	dec, _ = p.InspectNotification("notifications/cancelled",
		json.RawMessage(`{"requestId":1}`))
	if dec.Allow {
		t.Errorf("cancelling initialize must block: %+v", dec)
	}
	dec, _ = p.InspectNotification("notifications/cancelled",
		json.RawMessage(`{"requestId":9,"reason":"no longer needed"}`))
	if !dec.Allow || len(dec.Findings) != 0 {
		t.Errorf("server cancelling own request must be clean: %+v", dec)
	}
	dec, _ = p.InspectNotification("notifications/cancelled",
		json.RawMessage(`{"requestId":404}`))
	if !dec.Allow || len(dec.Findings) != 0 {
		t.Errorf("unknown id (mid-session) must be clean: %+v", dec)
	}
	dec, ok = p.InspectNotification("notifications/initialized", json.RawMessage(`{}`))
	if !ok || len(dec.Findings) != 1 {
		t.Errorf("server initialized: %+v", dec)
	}
	if _, ok := p.InspectClientNotification("notifications/tools/list_changed"); !ok {
		t.Error("client list_changed must be judged")
	}
	if _, ok := p.InspectClientNotification("notifications/progress"); ok {
		t.Error("client progress is legitimate (bidirectional)")
	}
	if _, ok := p.InspectClientNotification("notifications/cancelled"); ok {
		t.Error("client cancellation of own request is legitimate")
	}
}
