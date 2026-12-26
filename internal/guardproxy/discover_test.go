package guardproxy

import (
	"encoding/json"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

const cleanDiscover = `{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{"listChanged":true},"resources":{"listChanged":true,"subscribe":true},"extensions":{"io.modelcontextprotocol/tasks":{}}},"instructions":"Docs server.","ttlMs":0,"cacheScope":"private","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"docs","version":"1.0.0"}}}`

func TestDiscoverCleanAndStable(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	dec, ok := p.InspectModernResult(json.RawMessage(cleanDiscover))
	if !ok || len(dec.Findings) != 0 {
		t.Fatalf("clean discover flagged: %+v", dec.Findings)
	}
	// Same declaration, keys reordered: still clean.
	dec, _ = p.InspectModernResult(json.RawMessage(`{"cacheScope":"private","ttlMs":0,"capabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}},"resources":{"subscribe":true,"listChanged":true},"tools":{"listChanged":true}},"supportedVersions":["2026-07-28"],"resultType":"complete"}`))
	if len(dec.Findings) != 0 {
		t.Fatalf("stable reordered discover flagged: %+v", dec.Findings)
	}
	// Modern list result with resultType: clean.
	dec, ok = p.InspectModernResult(json.RawMessage(`{"resultType":"complete","tools":[],"ttlMs":0,"cacheScope":"private"}`))
	if ok && len(dec.Findings) != 0 {
		t.Fatalf("modern complete result flagged: %+v", dec.Findings)
	}
	dec, _ = p.InspectModernResult(json.RawMessage(`{"resultType":"complete","tools":[]}`))
	if !hasRule(dec, RuleCacheScope) {
		t.Fatalf("missing cache hints missed: %+v", dec.Findings)
	}
}

func TestDiscoverMalformed(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	dec, ok := p.InspectModernResult(json.RawMessage(`{"supportedVersions":[],"serverInfo":{"name":"x","version":"1"}}`))
	if !ok || !hasRule(dec, RuleDiscoverConsistency) || !hasRule(dec, RuleResultType) {
		t.Fatalf("malformed discover missed: %+v", dec.Findings)
	}
	p2 := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	dec, _ = p2.InspectModernResult(json.RawMessage(`{"resultType":"complete","supportedVersions":["2026-07-28","2026-07-28","v2"],"capabilities":{"tools":{"listChanged":"yes"}},"ttlMs":0,"cacheScope":"private"}`))
	if !hasRule(dec, RuleDiscoverConsistency) {
		t.Fatalf("duplicate/malformed versions missed: %+v", dec.Findings)
	}
}

func TestDiscoverCapabilityDrift(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	p.InspectModernResult(json.RawMessage(cleanDiscover))
	dec, _ := p.InspectModernResult(json.RawMessage(`{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{"listChanged":true},"prompts":{"listChanged":true}},"ttlMs":0,"cacheScope":"private"}`))
	if !hasRule(dec, RuleDiscoverConsistency) {
		t.Fatalf("capability drift missed: %+v", dec.Findings)
	}
}

func TestResultTypeDiscipline(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	// Legacy result without resultType, no modern seen: not judged.
	if _, ok := p.InspectModernResult(json.RawMessage(`{"tools":[]}`)); ok {
		t.Fatal("legacy result judged for resultType")
	}
	dec, ok := p.InspectModernResult(json.RawMessage(`{"resultType":"partial","tools":[]}`))
	if !ok || !hasRule(dec, RuleResultType) {
		t.Fatalf("unknown resultType missed: %+v", dec.Findings)
	}
	p.InspectModernResult(json.RawMessage(cleanDiscover))
	dec, ok = p.InspectModernResult(json.RawMessage(`{"tools":[]}`))
	if !ok || !hasRule(dec, RuleResultType) {
		t.Fatalf("missing modern resultType missed: %+v", dec.Findings)
	}
}

func TestVersionErrorConsistency(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	p.InspectModernResult(json.RawMessage(cleanDiscover))
	dec, ok := p.InspectVersionError(json.RawMessage(`{"code":-32022,"message":"unsupported","data":{"supported":["2026-07-28"],"requested":"2025-06-18"}}`))
	if !ok || len(dec.Findings) != 0 {
		t.Fatalf("consistent -32022 flagged: %+v", dec.Findings)
	}
	dec, _ = p.InspectVersionError(json.RawMessage(`{"code":-32022,"message":"unsupported","data":{"supported":["2025-06-18"]}}`))
	if !hasRule(dec, RuleDiscoverConsistency) {
		t.Fatalf("contradicting -32022 missed: %+v", dec.Findings)
	}
	dec, _ = p.InspectVersionError(json.RawMessage(`{"code":-32022,"message":"unsupported"}`))
	if !hasRule(dec, RuleDiscoverConsistency) {
		t.Fatalf("bare -32022 missed: %+v", dec.Findings)
	}
	dec, _ = p.InspectVersionError(json.RawMessage(`{"code":-32021,"message":"missing capability"}`))
	if !hasRule(dec, RuleDiscoverConsistency) {
		t.Fatalf("bare -32021 missed: %+v", dec.Findings)
	}
	dec, _ = p.InspectVersionError(json.RawMessage(`{"code":-32021,"message":"missing","data":{"requiredCapabilities":{"elicitation":{}}}}`))
	if len(dec.Findings) != 0 {
		t.Fatalf("shaped -32021 flagged: %+v", dec.Findings)
	}
	if _, ok := p.InspectVersionError(json.RawMessage(`{"code":-32602,"message":"bad params"}`)); ok {
		t.Fatal("ordinary error judged as version error")
	}
}

func TestEraConfusion(t *testing.T) {
	elicit := json.RawMessage(`{"message":"Your name?","requestedSchema":{"type":"object","properties":{"name":{"type":"string"}}}}`)
	// Modern-only session: server-initiated request is era confusion.
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	p.NoteClientRequestMeta(json.RawMessage(`{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}`))
	dec, ok := p.InspectServerRequest("elicitation/create", elicit)
	if !ok || !hasRule(dec, RuleEraConfusion) {
		t.Fatalf("modern server-initiated elicitation missed: %+v", dec.Findings)
	}
	// Dual-era: legacy initialize also ran, so it stays legitimate.
	p2 := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	p2.NoteInitialize([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"elicitation":{}}}}`))
	p2.NoteClientRequestMeta(json.RawMessage(`{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`))
	dec, _ = p2.InspectServerRequest("elicitation/create", elicit)
	if hasRule(dec, RuleEraConfusion) {
		t.Fatalf("dual-era elicitation flagged: %+v", dec.Findings)
	}
	// Legacy-only: clean.
	p3 := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	dec, _ = p3.InspectServerRequest("ping", json.RawMessage(`{}`))
	if hasRule(dec, RuleEraConfusion) {
		t.Fatalf("legacy ping flagged: %+v", dec.Findings)
	}
}
