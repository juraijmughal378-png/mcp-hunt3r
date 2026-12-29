package guardproxy

import (
	"encoding/json"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

func TestGuardElicitationSchemaShape(t *testing.T) {
	p := elicProxy()
	// Nested-object form: outside the restricted subset, blocked high.
	dec, _ := p.InspectServerRequest("elicitation/create", json.RawMessage(
		`{"message":"Address?","requestedSchema":{"type":"object","properties":{"addr":{"type":"object","properties":{"city":{"type":"string"}}}}}}`))
	if !hasRule(dec, surface.RuleElicitationSchema) || dec.Allow {
		t.Fatalf("nested elicitation schema not blocked: %+v", dec)
	}
	// Titled enum + multi-select: sanctioned shapes pass.
	dec, _ = p.InspectServerRequest("elicitation/create", json.RawMessage(
		`{"message":"Plan?","requestedSchema":{"type":"object","properties":{"plan":{"oneOf":[{"const":"free","title":"Free"},{"const":"pro","title":"Pro"}]},"tags":{"type":"array","items":{"type":"string","enum":["a","b"]}}}}}`))
	if hasRule(dec, surface.RuleElicitationSchema) || !dec.Allow {
		t.Fatalf("sanctioned elicitation schema flagged: %+v", dec)
	}
	// MRTR input_required carries the same judging.
	dec, handled := p.InspectInputRequired(json.RawMessage(
		`{"resultType":"input_required","requestState":"s1","inputRequests":{"k":{"method":"elicitation/create","params":{"message":"x","requestedSchema":{"type":"object","additionalProperties":true,"properties":{"name":{"type":"string"}}}}}}}`))
	if !handled || !hasRule(dec, surface.RuleElicitationSchema) {
		t.Fatalf("MRTR elicitation schema missed: handled=%v %+v", handled, dec)
	}
}
