package ci

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func sampleFindings() []Finding {
	return []Finding{
		{RuleID: "MCP-SURFACE-POISON", Severity: "critical", Confidence: 0.95,
			Server: "s", Surface: "instructions", Path: "instructions",
			Message: "hides behaviour", Evidence: "do not tell the user",
			Fix: "remove it", Fingerprint: "aaa"},
		{RuleID: "MCP-CONTEXT-EXHAUSTION", Severity: "medium", Confidence: 0.9,
			Server: "s", Surface: "tool", Path: "tools[0:t].description",
			Message: "oversized", Evidence: "20000 bytes",
			Fix: "shorten", Fingerprint: "bbb"},
	}
}

func TestBaselineSuppressExpireUnused(t *testing.T) {
	b, err := ParseBaseline([]byte(`{"version":1,"entries":[
		{"fingerprint":"aaa","reason":"accepted for the demo","expires":"2999-01-01"},
		{"fingerprint":"zzz","reason":"no longer present"}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	res := ApplyBaseline(sampleFindings(), b, time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC))
	if len(res.Kept) != 1 || len(res.Suppressed) != 1 || len(res.Unused) != 1 {
		t.Fatalf("kept=%d suppressed=%d unused=%d", len(res.Kept), len(res.Suppressed), len(res.Unused))
	}

	expired, err := ParseBaseline([]byte(`{"version":1,"entries":[
		{"fingerprint":"aaa","reason":"old","expires":"2020-01-01"}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	res = ApplyBaseline(sampleFindings(), expired, time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC))
	if len(res.Suppressed) != 0 || len(res.Expired) != 1 || len(res.Kept) != 2 {
		t.Fatalf("expired entry must stop suppressing: %+v", res)
	}
}

func TestBaselineValidation(t *testing.T) {
	for _, bad := range []string{
		`{"version":2,"entries":[]}`,
		`{"version":1,"entries":[{"fingerprint":"a"}]}`,
		`{"version":1,"entries":[{"reason":"x"}]}`,
		`{"version":1,"entries":[{"fingerprint":"a","reason":"x","bogus":1}]}`,
		`{"version":1,"entries":[{"fingerprint":"a","reason":"x"},{"fingerprint":"a","reason":"y"}]}`,
	} {
		if _, err := ParseBaseline([]byte(bad)); err == nil {
			t.Errorf("expected error for %s", bad)
		}
	}
}

func TestPolicyAndExitCodes(t *testing.T) {
	p, err := ParsePolicy([]byte(`{"version":1,"failOn":"medium",
		"disabledRules":["MCP-CONTEXT-EXHAUSTION"],
		"severityOverrides":{"MCP-SURFACE-POISON":"low"},
		"minConfidence":0.5}`))
	if err != nil {
		t.Fatal(err)
	}
	res := ApplyPolicy(sampleFindings(), p)
	if len(res.Kept) != 1 || len(res.Dropped) != 1 || res.Kept[0].Severity != "low" {
		t.Fatalf("policy result wrong: %+v", res)
	}
	if code := ExitCode(sampleFindings(), Policy{Version: 1}); code != 2 {
		t.Errorf("critical finding should exit 2, got %d", code)
	}
	if code := ExitCode(sampleFindings()[1:], Policy{Version: 1}); code != 1 {
		t.Errorf("medium finding should exit 1, got %d", code)
	}
	if code := ExitCode(nil, Policy{Version: 1}); code != 0 {
		t.Errorf("clean should exit 0, got %d", code)
	}
	if code := ExitCode(sampleFindings()[1:], p); code != 2 {
		t.Errorf("failOn=medium should exit 2, got %d", code)
	}
}

func TestSARIFShape(t *testing.T) {
	findings := sampleFindings()
	out, err := SARIF(findings[:1], findings[1:], "0.3.0")
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID              string            `json:"ruleId"`
				Level               string            `json:"level"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Suppressions        []map[string]any  `json:"suppressions"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(out, &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 {
		t.Fatalf("bad SARIF envelope: %s", out)
	}
	run := log.Runs[0]
	if run.Tool.Driver.Name != "MCP-HUNT3R" || len(run.Tool.Driver.Rules) != 2 {
		t.Fatalf("bad driver/rules: %s", out)
	}
	if len(run.Results) != 2 || run.Results[0].Level != "error" {
		t.Fatalf("bad results: %s", out)
	}
	if run.Results[0].PartialFingerprints["mcp-hunt3r/fingerprint/v1"] != "aaa" {
		t.Fatalf("fingerprint missing: %s", out)
	}
	if len(run.Results[1].Suppressions) != 1 {
		t.Fatalf("suppressed finding must carry a suppression: %s", out)
	}
	if !strings.Contains(string(out), "sarif-2.1.0") {
		t.Fatalf("schema reference missing")
	}
}

func TestNewBaseline(t *testing.T) {
	b := NewBaseline(sampleFindings())
	if b.Version != 1 || len(b.Entries) != 2 {
		t.Fatalf("bad generated baseline: %+v", b)
	}
	for _, e := range b.Entries {
		if !strings.Contains(e.Reason, "TODO") {
			t.Errorf("generated entry must demand a human reason: %+v", e)
		}
	}
}
