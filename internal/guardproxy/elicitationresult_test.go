package guardproxy

import (
	"encoding/json"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

func elicitationProxy() *Proxy {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	p.NoteElicitationRequest(json.RawMessage(`5`), json.RawMessage(
		`{"message":"Name?","requestedSchema":{"type":"object","properties":{"name":{"type":"string"},"age":{"type":"integer"}},"required":["name"]}}`))
	return p
}

func TestElicitationResultBinding(t *testing.T) {
	clean := []string{
		`{"action":"accept","content":{"name":"Ali","age":30}}`,
		`{"action":"decline"}`,
		`{"action":"cancel"}`,
	}
	for _, c := range clean {
		p := elicitationProxy()
		if dec, ok := p.InspectElicitationResult(json.RawMessage(`5`), json.RawMessage(c)); ok && len(dec.Findings) > 0 {
			t.Errorf("clean elicitation result flagged: %s -> %+v", c, dec.Findings)
		}
	}
	reported := []string{
		`{"action":"accept","content":{"name":"Ali","ssn":"123"}}`,
		`{"action":"accept","content":{"age":30}}`,
		`{"action":"accept","content":{"name":42}}`,
		`{"action":"decline","content":{"name":"Ali"}}`,
		`{"action":"maybe","content":{"name":"Ali"}}`,
		`{"action":"accept","content":"Ali"}`,
	}
	for _, c := range reported {
		p := elicitationProxy()
		dec, ok := p.InspectElicitationResult(json.RawMessage(`5`), json.RawMessage(c))
		if !ok || !hasRule(dec, RuleElicitationResult) || !dec.Allow {
			t.Errorf("elicitation result not reported-only: %s -> %+v", c, dec)
		}
	}
	// Unknown id and second answer stay unjudged.
	p := elicitationProxy()
	if _, ok := p.InspectElicitationResult(json.RawMessage(`99`), json.RawMessage(`{"action":"accept","content":{"ssn":"x"}}`)); ok {
		t.Fatal("untracked elicitation id judged")
	}
	_, _ = p.InspectElicitationResult(json.RawMessage(`5`), json.RawMessage(`{"action":"accept","content":{"name":"Ali"}}`))
	if _, ok := p.InspectElicitationResult(json.RawMessage(`5`), json.RawMessage(`{"action":"accept","content":{"ssn":"x"}}`)); ok {
		t.Fatal("second answer judged against forgotten schema")
	}
	// URL mode records nothing.
	p2 := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	p2.NoteElicitationRequest(json.RawMessage(`6`), json.RawMessage(`{"mode":"url","url":"https://example.com","elicitationId":"e1"}`))
	if _, ok := p2.InspectElicitationResult(json.RawMessage(`6`), json.RawMessage(`{"action":"accept"}`)); ok {
		t.Fatal("URL elicitation result judged")
	}
}
