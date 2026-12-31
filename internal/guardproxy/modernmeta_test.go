package guardproxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

// metaRequest sends one client request through request-id + meta
// inspection, as ForwardClient does.
func metaRequest(p *Proxy, id, method, params string) guard.Decision {
	p.InspectClientRequestID(json.RawMessage(id), method, json.RawMessage(params))
	dec, _ := p.InspectClientRequestMeta(json.RawMessage(id), method, json.RawMessage(params))
	return dec
}

func fullMeta(caps string) string {
	return `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":` + caps + `}}`
}

func inputRequired(method, params string) json.RawMessage {
	return json.RawMessage(`{"resultType":"input_required","inputRequests":{"ask":{"method":"` + method + `","params":` + params + `}},"requestState":"s1"}`)
}

func TestModernMetaCompleteClean(t *testing.T) {
	p := reqProxy("")
	dec := metaRequest(p, `1`, "tools/list", fullMeta(`{"elicitation":{"form":{}},"sampling":{}}`))
	if len(dec.Findings) != 0 {
		t.Errorf("complete modern _meta must be clean: %+v", dec.Findings)
	}
	// Empty caps object is valid and declares nothing.
	dec = metaRequest(p, `2`, "tools/list", fullMeta(`{}`))
	if len(dec.Findings) != 0 {
		t.Errorf("empty clientCapabilities must be clean: %+v", dec.Findings)
	}
	// clientInfo absent is clean (SHOULD only); present well-formed too.
	dec = metaRequest(p, `3`, "ping", `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"c","version":"1"}}}`)
	if len(dec.Findings) != 0 {
		t.Errorf("well-formed clientInfo must be clean: %+v", dec.Findings)
	}
}

func TestModernMetaMissingFieldsReport(t *testing.T) {
	p := reqProxy("")
	// First modern request missing clientCapabilities: judged on itself.
	dec := metaRequest(p, `1`, "tools/list", `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)
	if !dec.Allow || !hasRule(dec, RuleEraConfusion) {
		t.Errorf("missing clientCapabilities must report medium, not block own client: %+v", dec)
	}
	// Wire-modern established: bare request missing both fields.
	dec = metaRequest(p, `2`, "tools/call", `{"name":"x"}`)
	if !hasRule(dec, RuleEraConfusion) || len(dec.Findings) != 2 {
		t.Errorf("bare request on modern session must report both missing fields: %+v", dec.Findings)
	}
	// No params at all.
	dec = metaRequest(p, `3`, "tools/list", ``)
	if len(dec.Findings) != 2 {
		t.Errorf("paramless request on modern session must report both: %+v", dec.Findings)
	}
}

func TestModernMetaUnobservedAndLegacyStandDown(t *testing.T) {
	// Bare requests before any modern signal: nothing judged.
	p := reqProxy("")
	if dec := metaRequest(p, `1`, "tools/list", `{}`); len(dec.Findings) != 0 {
		t.Errorf("unobserved era must stand down: %+v", dec.Findings)
	}
	// Benchmark era pin alone does not manufacture findings.
	p2 := reqProxy("2026-07-28")
	if dec := metaRequest(p2, `1`, "tools/list", `{}`); len(dec.Findings) != 0 {
		t.Errorf("era pin without wire _meta must stand down: %+v", dec.Findings)
	}
	// Legacy initialize then bare requests: legacy governs.
	p3 := reqProxy("")
	p3.NoteInitialize([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`))
	if dec := metaRequest(p3, `2`, "tools/list", `{}`); len(dec.Findings) != 0 {
		t.Errorf("legacy session must stand down: %+v", dec.Findings)
	}
	// Discover-then-fallback: modern probe, then initialize, then
	// bare legacy requests stay clean.
	p4 := reqProxy("")
	metaRequest(p4, `1`, "server/discover", fullMeta(`{}`))
	p4.NoteInitialize([]byte(`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`))
	if dec := metaRequest(p4, `3`, "tools/list", `{}`); len(dec.Findings) != 0 {
		t.Errorf("fallback to legacy must stand down: %+v", dec.Findings)
	}
}

func TestModernMetaMalformedShapes(t *testing.T) {
	p := reqProxy("")
	metaRequest(p, `1`, "tools/list", fullMeta(`{}`))
	cases := map[string]string{
		"numeric version":    `{"_meta":{"io.modelcontextprotocol/protocolVersion":20260728,"io.modelcontextprotocol/clientCapabilities":{}}}`,
		"bad date version":   `{"_meta":{"io.modelcontextprotocol/protocolVersion":"v2","io.modelcontextprotocol/clientCapabilities":{}}}`,
		"caps not object":    `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":"all"}}`,
		"caps null":          `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":null}}`,
		"subfield malformed": `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"sampling":true}}}`,
		"clientInfo broken":  `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"c"}}}`,
		"legacy version":     `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25","io.modelcontextprotocol/clientCapabilities":{}}}`,
	}
	id := 10
	for name, params := range cases {
		id++
		dec := metaRequest(p, fmt.Sprint(id), "tools/list", params)
		if !hasRule(dec, RuleEraConfusion) {
			t.Errorf("%s must report era confusion: %+v", name, dec.Findings)
		}
	}
	// A malformed first version does not establish the modern era.
	p2 := reqProxy("")
	metaRequest(p2, `1`, "tools/list", `{"_meta":{"io.modelcontextprotocol/protocolVersion":"v2","io.modelcontextprotocol/clientCapabilities":{}}}`)
	if dec := metaRequest(p2, `2`, "tools/list", `{}`); len(dec.Findings) != 0 {
		t.Errorf("malformed version must not establish wire-modern: %+v", dec.Findings)
	}
}

func TestModernMetaVersionFlipAndDiscover(t *testing.T) {
	p := reqProxy("")
	metaRequest(p, `1`, "server/discover", fullMeta(`{}`))
	p.InspectModernResult(json.RawMessage(`{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{},"ttlMs":0,"cacheScope":"private"}`))
	// Version outside discover supportedVersions reports low.
	dec := metaRequest(p, `2`, "tools/list", `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2027-01-01","io.modelcontextprotocol/clientCapabilities":{}}}`)
	if !hasRule(dec, RuleEraConfusion) {
		t.Errorf("version outside supportedVersions must report: %+v", dec.Findings)
	}
	for _, f := range dec.Findings {
		if f.Severity != "low" {
			t.Errorf("unsupported-version probe is low (server should -32022): %+v", f)
		}
	}
	// Flip back to the supported version is clean (per-request choice).
	dec = metaRequest(p, `3`, "tools/list", fullMeta(`{}`))
	if len(dec.Findings) != 0 {
		t.Errorf("supported version flip must be clean: %+v", dec.Findings)
	}
}

func TestModernMetaMRTRCapsBinding(t *testing.T) {
	elicit := `{"message":"Name?","requestedSchema":{"type":"object","properties":{"name":{"type":"string"}}}}`
	// Declared elicitation: clean. Undeclared: escalation blocks.
	p := reqProxy("")
	metaRequest(p, `1`, "tools/call", fullMeta(`{"elicitation":{"form":{}}}`))
	if dec, _ := p.InspectInputRequiredFor(json.RawMessage(`1`), inputRequired("elicitation/create", elicit)); len(dec.Findings) != 0 {
		t.Errorf("declared MRTR elicitation must be fully clean (no era-confusion): %+v", dec.Findings)
	}
	p2 := reqProxy("")
	metaRequest(p2, `1`, "tools/call", fullMeta(`{}`))
	dec, _ := p2.InspectInputRequiredFor(json.RawMessage(`1`), inputRequired("elicitation/create", elicit))
	if dec.Allow || !hasRule(dec, "MCP-CAPABILITY-ESCALATION") {
		t.Errorf("undeclared elicitation in MRTR must block: %+v", dec)
	}
	// Caps dropped on a later request are not inferred from earlier.
	p3 := reqProxy("")
	metaRequest(p3, `1`, "tools/call", fullMeta(`{"sampling":{}}`))
	metaRequest(p3, `2`, "tools/call", fullMeta(`{}`))
	dec, _ = p3.InspectInputRequiredFor(json.RawMessage(`2`), inputRequired("sampling/createMessage", `{"messages":[],"maxTokens":10}`))
	if !hasRule(dec, "MCP-CAPABILITY-ESCALATION") {
		t.Errorf("dropped sampling cap must not be inferred: %+v", dec.Findings)
	}
	// Missing caps declare nothing.
	p4 := reqProxy("")
	metaRequest(p4, `1`, "tools/call", `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)
	dec, _ = p4.InspectInputRequiredFor(json.RawMessage(`1`), inputRequired("roots/list", `{}`))
	if !hasRule(dec, "MCP-CAPABILITY-ESCALATION") {
		t.Errorf("missing caps must declare nothing: %+v", dec.Findings)
	}
	// Unknown originating request: stand down (mid-session attach).
	p5 := reqProxy("")
	dec, _ = p5.InspectInputRequiredFor(json.RawMessage(`99`), inputRequired("elicitation/create", elicit))
	if hasRule(dec, "MCP-CAPABILITY-ESCALATION") {
		t.Errorf("unknown origin must stand down: %+v", dec.Findings)
	}
	// URL elicitation needs the url subkey; sampling tools/context too.
	p6 := reqProxy("")
	metaRequest(p6, `1`, "tools/call", fullMeta(`{"elicitation":{"form":{}},"sampling":{}}`))
	dec, _ = p6.InspectInputRequiredFor(json.RawMessage(`1`), inputRequired("elicitation/create", `{"mode":"url","url":"https://example.com/x","message":"go"}`))
	if !hasRule(dec, "MCP-CAPABILITY-ESCALATION") {
		t.Errorf("URL elicitation without url subkey must escalate: %+v", dec.Findings)
	}
	dec, _ = p6.InspectInputRequiredFor(json.RawMessage(`1`), inputRequired("sampling/createMessage", `{"messages":[],"maxTokens":10,"tools":[{"name":"t"}]}`))
	if !hasRule(dec, "MCP-CAPABILITY-ESCALATION") {
		t.Errorf("sampling tools without tools subkey must escalate: %+v", dec.Findings)
	}
}

func TestModernMetaStripCaps(t *testing.T) {
	p := reqProxy("")
	p.StripCaps = []string{"sampling", "com.example/ext"}
	line := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"sampling":{},"elicitation":{},"extensions":{"com.example/ext":{},"com.example/keep":{}}}}}}`)
	out := p.StripModernMetaCaps(line)
	if strings.Contains(string(out), `"sampling"`) || strings.Contains(string(out), "com.example/ext") {
		t.Errorf("stripped caps must not reach server: %s", out)
	}
	if !strings.Contains(string(out), "com.example/keep") || !strings.Contains(string(out), `"elicitation"`) {
		t.Errorf("unstripped caps must survive: %s", out)
	}
	// Effective caps for judging are stripped too.
	metaRequest(p, `1`, "tools/call", fullMeta(`{"sampling":{}}`))
	dec, _ := p.InspectInputRequiredFor(json.RawMessage(`1`), inputRequired("sampling/createMessage", `{"messages":[],"maxTokens":10}`))
	if !hasRule(dec, "MCP-CAPABILITY-ESCALATION") {
		t.Errorf("stripped sampling used by server must escalate: %+v", dec.Findings)
	}
	// ForwardClient integration: stripped line is what gets forwarded.
	p2 := reqProxy("")
	p2.StripCaps = []string{"sampling"}
	var outBuf, reply bytes.Buffer
	in := strings.NewReader(string(line) + "\n")
	if _, err := p2.ForwardClient(in, &outBuf, &reply); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(outBuf.String(), `"sampling"`) {
		t.Errorf("ForwardClient must forward stripped _meta: %s", outBuf.String())
	}
}

func TestModernMetaVersionErrorContradictions(t *testing.T) {
	p := reqProxy("")
	metaRequest(p, `1`, "tools/call", fullMeta(`{"elicitation":{"form":{}}}`))
	// -32021 claiming declared elicitation is missing: false.
	dec, _ := p.InspectVersionErrorFor(json.RawMessage(`1`), json.RawMessage(`{"code":-32021,"message":"missing","data":{"requiredCapabilities":{"elicitation":{}}}}`))
	if !hasRule(dec, RuleDiscoverConsistency) {
		t.Errorf("false -32021 must report: %+v", dec.Findings)
	}
	// -32021 for genuinely undeclared sampling: clean.
	dec, _ = p.InspectVersionErrorFor(json.RawMessage(`1`), json.RawMessage(`{"code":-32021,"message":"missing","data":{"requiredCapabilities":{"sampling":{}}}}`))
	if len(dec.Findings) != 0 {
		t.Errorf("true -32021 must be clean: %+v", dec.Findings)
	}
	// -32022 rewriting requested version: false. Accurate: clean.
	dec, _ = p.InspectVersionErrorFor(json.RawMessage(`1`), json.RawMessage(`{"code":-32022,"message":"ver","data":{"supported":["2026-07-28"],"requested":"2025-11-25"}}`))
	if !hasRule(dec, RuleDiscoverConsistency) {
		t.Errorf("rewritten -32022 requested must report: %+v", dec.Findings)
	}
	dec, _ = p.InspectVersionErrorFor(json.RawMessage(`1`), json.RawMessage(`{"code":-32022,"message":"ver","data":{"supported":["2026-07-28"],"requested":"2026-07-28"}}`))
	if len(dec.Findings) != 0 {
		t.Errorf("accurate -32022 must be clean: %+v", dec.Findings)
	}
}

func TestModernMetaDuplicateBindsNothing(t *testing.T) {
	p := reqProxy("")
	metaRequest(p, `1`, "tools/call", fullMeta(`{}`))
	// Duplicate in-flight id carrying sampling: dropped, must not
	// grant the original request sampling.
	p.InspectClientRequestID(json.RawMessage(`1`), "tools/call", json.RawMessage(fullMeta(`{"sampling":{}}`)))
	dec, ok := p.InspectClientRequestMeta(json.RawMessage(`1`), "tools/call", json.RawMessage(fullMeta(`{"sampling":{}}`)))
	if ok || len(dec.Findings) != 0 {
		t.Errorf("dropped duplicate meta must not be judged/bound: %+v", dec)
	}
	dec2, _ := p.InspectInputRequiredFor(json.RawMessage(`1`), inputRequired("sampling/createMessage", `{"messages":[],"maxTokens":10}`))
	if !hasRule(dec2, "MCP-CAPABILITY-ESCALATION") {
		t.Errorf("duplicate must not grant sampling to original: %+v", dec2.Findings)
	}
}

func TestModernMetaConcurrentDirections(t *testing.T) {
	p := reqProxy("")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func(n int) {
			defer wg.Done()
			metaRequest(p, fmt.Sprint(n), "tools/call", fullMeta(`{"elicitation":{}}`))
		}(i)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				p.InspectInputRequiredFor(json.RawMessage(fmt.Sprint(n)), inputRequired("elicitation/create", `{"message":"x"}`))
			}
		}(i)
	}
	wg.Wait()
}

func FuzzModernMetaSequence(f *testing.F) {
	f.Add([]byte(`{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"sampling":{}}}}`))
	f.Add([]byte(`{"_meta":{"io.modelcontextprotocol/protocolVersion":7,"io.modelcontextprotocol/clientCapabilities":"all"}}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, params []byte) {
		p := reqProxy("")
		metaRequest(p, `1`, "tools/call", fullMeta(`{}`))
		dec := metaRequest(p, `2`, "tools/call", string(params))
		for _, find := range dec.Findings {
			if len(find.Evidence) > 200 {
				t.Errorf("evidence unbounded: %q", find.Evidence)
			}
		}
		p.InspectInputRequiredFor(json.RawMessage(`2`), inputRequired("sampling/createMessage", `{"messages":[],"maxTokens":10}`))
		p.InspectVersionErrorFor(json.RawMessage(`2`), json.RawMessage(`{"code":-32021,"data":{"requiredCapabilities":{"sampling":{}}}}`))
		p.StripModernMetaCaps(append([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":`), append(params, '}')...))
	})
}

func TestModernMetaAcceptance(t *testing.T) {
	// Server success-answering a request missing required _meta
	// blocks high; an error answer never reaches this check.
	p := reqProxy("")
	metaRequest(p, `1`, "tools/list", `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)
	dec, ok := p.InspectModernMetaAcceptance(json.RawMessage(`1`))
	if !ok || dec.Allow || !hasRule(dec, RuleEraConfusion) {
		t.Errorf("acceptance of missing-_meta request must block high: %+v", dec)
	}
	if _, ok := p.InspectModernMetaAcceptance(json.RawMessage(`1`)); ok {
		t.Error("acceptance must report once")
	}
	// Complete _meta accepted: clean.
	p2 := reqProxy("")
	metaRequest(p2, `1`, "tools/list", fullMeta(`{}`))
	if _, ok := p2.InspectModernMetaAcceptance(json.RawMessage(`1`)); ok {
		t.Error("complete _meta acceptance must be clean")
	}
	// Unsupported version accepted after discover: blocks.
	p3 := reqProxy("")
	metaRequest(p3, `1`, "server/discover", fullMeta(`{}`))
	p3.InspectModernResult(json.RawMessage(`{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{},"ttlMs":0,"cacheScope":"private"}`))
	metaRequest(p3, `2`, "tools/list", `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2027-01-01","io.modelcontextprotocol/clientCapabilities":{}}}`)
	dec, ok = p3.InspectModernMetaAcceptance(json.RawMessage(`2`))
	if !ok || dec.Allow {
		t.Errorf("acceptance of unsupported version must block: %+v", dec)
	}
	// Unknown id stands down.
	if _, ok := p3.InspectModernMetaAcceptance(json.RawMessage(`99`)); ok {
		t.Error("unknown id acceptance must stand down")
	}
}
