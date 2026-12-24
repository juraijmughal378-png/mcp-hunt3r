package integrate

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/ci"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/toxicflow"
)

func TestConvertDedupeAndExitCodes(t *testing.T) {
	sf := FromSurface([]surface.Finding{{RuleID: "MCP-X", Severity: "high", Server: "s", Path: "tools/a", Message: "m", Fingerprint: "fp1"}})
	tf := FromToxicFlow([]toxicflow.Finding{{RuleID: "MCP-TOXIC-FLOW", Severity: "critical", Server: "s", Message: "trifecta", Tools: []string{"a/read", "b/send"}, Fingerprint: "fp2"}})
	all := Dedupe(append(append(sf, tf...), sf...))
	if len(all) != 2 {
		t.Fatalf("dedupe: got %d findings", len(all))
	}
	if !strings.Contains(all[1].Evidence, "a/read -> b/send") {
		t.Fatalf("tool chain lost: %q", all[1].Evidence)
	}
	r := New([]string{"c.json"}, all, nil, []string{"tools scanned: 3"}, []string{"oauth discovery"}, ci.Policy{})
	if r.ExitCode() != 2 {
		t.Fatalf("critical/high must exit 2, got %d", r.ExitCode())
	}
	if r.Findings[0].Severity != "critical" {
		t.Fatalf("critical must sort first: %+v", r.Findings[0])
	}
	low := New(nil, []ci.Finding{{RuleID: "MCP-Y", Severity: "low", Fingerprint: "fp3"}}, nil, nil, nil, ci.Policy{})
	if low.ExitCode() != 1 {
		t.Fatalf("low-only must exit 1, got %d", low.ExitCode())
	}
	clean := New(nil, nil, nil, nil, nil, ci.Policy{})
	if clean.ExitCode() != 0 {
		t.Fatalf("clean must exit 0, got %d", clean.ExitCode())
	}
}

func TestRenderersEscapeAndShowCoverage(t *testing.T) {
	r := New([]string{"c.json"}, []ci.Finding{{
		RuleID: "MCP-X", Severity: "high", Server: "<script>", Path: "tools/a",
		Message: "bad <b>tool</b>", Evidence: "ev", Fix: "fix it", Fingerprint: "fp1", Confidence: 0.9,
	}}, []ci.Finding{{RuleID: "MCP-Z", Fingerprint: "fp9"}},
		[]string{"prompts scanned: 1"}, []string{"resources/read not fetched"}, ci.Policy{})
	text := r.Text()
	for _, want := range []string{"coverage:", "prompts scanned: 1", "not checked:", "resources/read", "suppressed by baseline", "fingerprint=fp1"} {
		if !strings.Contains(text, want) {
			t.Fatalf("text missing %q:\n%s", want, text)
		}
	}
	page := r.HTML()
	if strings.Contains(page, "<script>") || strings.Contains(page, "<b>tool</b>") {
		t.Fatalf("HTML not escaped:\n%s", page)
	}
	data, err := r.JSON()
	if err != nil || !strings.Contains(string(data), `"fingerprint": "fp1"`) {
		t.Fatalf("JSON: %v %s", err, data)
	}
}
