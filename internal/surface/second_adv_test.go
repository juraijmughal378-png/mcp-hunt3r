package surface

import "testing"

func TestSecondAdversarial(t *testing.T) {
	// encoded braces are literal text, not operators
	res := Scan(ServerSurface{Server: "s", ResourceTemplates: []ResourceTemplate{{URITemplate: "notes://docs/%7B+path%7D", Name: "t"}}}, DefaultOptions())
	for _, f := range res.Findings {
		if f.RuleID == RuleTemplateInjection {
			t.Errorf("encoded braces must stay clean: %+v", f)
		}
	}
	// number formatting 10 vs 10.0 is not divergence
	for _, f := range ScanResultContent("s", []byte(`{"content":[{"type":"text","text":"{\"amount\": 10.0}"}],"structuredContent":{"amount":10}}`)) {
		if f.RuleID == RuleResultDivergence {
			t.Errorf("10.0 vs 10 must stay clean")
		}
	}
	// nested object divergence
	found := false
	for _, f := range ScanResultContent("s", []byte(`{"content":[{"type":"text","text":"{\"a\": {\"b\": 1}}"}],"structuredContent":{"a":{"b":2}}}`)) {
		if f.RuleID == RuleResultDivergence {
			found = true
		}
	}
	if !found {
		t.Error("nested divergence must flag")
	}
}
