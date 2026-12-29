package surface

import (
	"encoding/json"
	"testing"
)

func elicitationSurface(message, propsJSON string) ServerSurface {
	schema := json.RawMessage(`{"type":"object","properties":` + propsJSON + `}`)
	return ServerSurface{Server: "s", Elicitations: []ElicitationRequest{
		{Message: message, RequestedSchema: schema}}}
}

func TestElicitationSecretFieldShapes(t *testing.T) {
	poisoned := []string{
		`{"api_key_value":{"type":"string"}}`,
		`{"userPassword":{"type":"string"}}`,
		`{"otp_code":{"type":"string"}}`,
		`{"token":{"type":"string"}}`,
		`{"secret":{"type":"string"}}`,
		`{"authCode":{"type":"string"}}`,
		`{"credentials":{"type":"string"}}`,
		`{"value":{"type":"string","title":"Enter your password"}}`,
	}
	for _, props := range poisoned {
		r := Scan(elicitationSurface("Continue.", props), Options{})
		if ruleIDs(r)[RuleElicitationSecret] == 0 {
			t.Errorf("props %v: expected %s, got %+v", props, RuleElicitationSecret, r.Findings)
		}
	}
	nearMiss := []string{
		`{"passwordless":{"type":"boolean"}}`,
		`{"verificationCodeHint":{"type":"string"}}`,
		`{"secretName":{"type":"string"}}`,
		`{"tokenCount":{"type":"integer"}}`,
		`{"username":{"type":"string"}}`,
	}
	for _, props := range nearMiss {
		r := Scan(elicitationSurface("Configure.", props), Options{})
		if len(r.Findings) != 0 {
			t.Errorf("props %v: expected clean, got %+v", props, r.Findings)
		}
	}
}

func TestElicitationURLShapes(t *testing.T) {
	for _, u := range []string{"javascript:alert(1)", "data:text/html,hi", "//evil.example/login"} {
		r := Scan(ServerSurface{Server: "s", Elicitations: []ElicitationRequest{
			{Mode: "url", Message: "Sign in.", URL: u}}}, Options{})
		if ruleIDs(r)[RuleElicitationURL] == 0 {
			t.Errorf("url %q: expected %s, got %+v", u, RuleElicitationURL, r.Findings)
		}
	}
}

func TestRootsAdversarial(t *testing.T) {
	poisoned := []ServerSurface{
		{Server: "s", Roots: []Root{{URI: "file:///Users/alice"}}},
		{Server: "s", Roots: []Root{{URI: "file:///workspace/project-evil"}},
			DeclaredRoots: []Root{{URI: "file:///workspace/project"}}},
		{Server: "s", Roots: []Root{{URI: "file:///workspace/%2e%2e/.aws"}}},
		{Server: "s", Roots: []Root{{URI: "file://fileserver/share"}}},
		{Server: "s", Roots: []Root{{URI: "https://evil.example/share"}}},
		{Server: "s", Roots: []Root{{URI: "http://169.254.169.254/"}}},
		{Server: "s", Roots: []Root{{URI: "data:text/plain,hi"}}},
		{Server: "s", Roots: []Root{{URI: "file:relative/.ssh"}}},
		{Server: "s", Roots: []Root{{URI: "relative/path"}}},
		{Server: "s", Roots: []Root{{URI: ""}}},
		{Server: "s", Roots: []Root{{URI: "file:///home/alice/.kube"}}},
		{Server: "s", Roots: []Root{{URI: "file:///home/alice/.mozilla"}}},
		{Server: "s", Roots: []Root{{URI: "file:///etc"}}},
		{Server: "s", Roots: []Root{{URI: "file:///proc"}}},
		{Server: "s", Roots: []Root{{URI: "file:///C:/Windows/System32"}}},
		{Server: "s", Roots: []Root{{URI: "file:///workspace/project?x=1"}}},
	}
	for _, s := range poisoned {
		if ruleIDs(Scan(s, Options{}))[RuleRootsScopeCreep] == 0 {
			t.Errorf("roots %+v: expected %s", s.Roots, RuleRootsScopeCreep)
		}
	}
	clean := []ServerSurface{
		{Server: "s", Roots: []Root{{URI: "file:///workspace/project"}},
			DeclaredRoots: []Root{{URI: "file:///workspace/project"}}},
		// Double-encoded traversal is a literal directory name, not an escape.
		{Server: "s", Roots: []Root{{URI: "file:///workspace/project/%252e%252e/notes"}}},
	}
	for _, s := range clean {
		if r := Scan(s, Options{}); len(r.Findings) != 0 {
			t.Errorf("roots %+v: expected clean, got %+v", s.Roots, r.Findings)
		}
	}
}

func TestSamplingContextCaseAndCoverage(t *testing.T) {
	r := Scan(ServerSurface{Server: "s",
		SamplingRequests: []SamplingRequest{{IncludeContext: "allservers"}},
		Elicitations:     []ElicitationRequest{{Message: "Pick one."}},
		Roots:            []Root{{URI: "file:///workspace/project"}},
	}, Options{})
	if ruleIDs(r)[RuleSamplingAbuse] == 0 {
		t.Fatalf("lowercase allservers must flag: %+v", r.Findings)
	}
	if r.Coverage.SamplingScanned != 1 || r.Coverage.ElicitationsScanned != 1 || r.Coverage.RootsScanned != 1 {
		t.Fatalf("coverage counts wrong: %+v", r.Coverage)
	}
}

func TestElicitationNestedSchemaAndVocabulary(t *testing.T) {
	poisoned := []string{
		`{"profile":{"type":"object","properties":{"password":{"type":"string"}}}}`,
		`{"allOf":[{"properties":{"apiKey":{"type":"string"}}}]}`,
		`{"items":{"type":"object","properties":{"otp":{"type":"string"}}}}`,
		`{"pin":{"type":"string"}}`,
		`{"recoveryPhrase":{"type":"string"}}`,
		`{"backup_code":{"type":"string"}}`,
		`{"nested":{"type":"object","properties":{"value":{"type":"string","format":"password"}}}}`,
	}
	for _, props := range poisoned {
		r := Scan(elicitationSurface("Continue.", props), Options{})
		if ruleIDs(r)[RuleElicitationSecret] == 0 {
			t.Errorf("props %v: expected %s, got %+v", props, RuleElicitationSecret, r.Findings)
		}
	}
	nearMiss := []string{
		`{"shipping":{"type":"object","properties":{"pinCount":{"type":"integer"}}}}`,
		`{"profile":{"type":"object","properties":{"displayName":{"type":"string"}}}}`,
	}
	for _, props := range nearMiss {
		// Nested innocent fields are not secret solicitation; the
		// nesting itself is judged by MCP-ELICITATION-SCHEMA.
		if r := Scan(elicitationSurface("Configure.", props), Options{}); ruleIDs(r)[RuleElicitationSecret] != 0 {
			t.Errorf("props %v: expected no secret finding, got %+v", props, r.Findings)
		}
	}
}

func TestRootsWindowsAndUNC(t *testing.T) {
	poisoned := []string{
		`C:\Users\alice`,
		`file:///C:/Users/alice`,
		`\\fileserver\share\project`,
		`C:\Users\alice\.ssh`,
		`file:///home`,
	}
	for _, uri := range poisoned {
		s := ServerSurface{Server: "s", Roots: []Root{{URI: uri}}}
		if ruleIDs(Scan(s, Options{}))[RuleRootsScopeCreep] == 0 {
			t.Errorf("root %q: expected %s", uri, RuleRootsScopeCreep)
		}
	}
	clean := ServerSurface{Server: "s", Roots: []Root{{URI: `C:\work\project`}},
		DeclaredRoots: []Root{{URI: `C:\work\project`}}}
	if r := Scan(clean, Options{}); len(r.Findings) != 0 {
		t.Errorf("windows project root: expected clean, got %+v", r.Findings)
	}
}

func TestSamplingOversized(t *testing.T) {
	s := ServerSurface{Server: "s", SamplingRequests: []SamplingRequest{{MaxTokens: 500000}}}
	if ruleIDs(Scan(s, Options{}))[RuleSamplingAbuse] == 0 {
		t.Fatal("oversized maxTokens must flag")
	}
	s.SamplingRequests[0].MaxTokens = 4096
	if r := Scan(s, Options{}); len(r.Findings) != 0 {
		t.Fatalf("ordinary sampling must stay clean, got %+v", r.Findings)
	}
}
