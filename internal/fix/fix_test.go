package fix

import (
	"strings"
	"testing"
)

const sampleConfig = `{
  "mcpServers": {
    "fs": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@latest", "/"],
      "env": {"API_KEY": "sk-live-1234567890abcdefghij", "MODE": "prod"}
    }
  }
}`

func TestPlanFixesAndRedacts(t *testing.T) {
	res, err := Plan([]byte(sampleConfig), Options{
		LatestVersions: map[string]string{"@modelcontextprotocol/server-filesystem": "1.2.3"},
	})
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, c := range res.Changes {
		kinds[c.Kind] = true
		if strings.Contains(c.Description, "sk-live") {
			t.Fatalf("secret leaked into change description: %s", c.Description)
		}
	}
	for _, want := range []string{"secret-to-env", "pin-version", "narrow-filesystem"} {
		if !kinds[want] {
			t.Errorf("expected %s change, got %+v", want, res.Changes)
		}
	}
	if strings.Contains(res.Diff, "sk-live") {
		t.Fatalf("secret leaked into diff:\n%s", res.Diff)
	}
	if !strings.Contains(res.Proposed, "${API_KEY}") ||
		!strings.Contains(res.Proposed, "server-filesystem@1.2.3") {
		t.Fatalf("proposed config missing fixes:\n%s", res.Proposed)
	}
	if strings.Contains(res.Proposed, `"/"`) {
		t.Fatalf("broad grant still present:\n%s", res.Proposed)
	}
}

func TestPlanIsIdempotent(t *testing.T) {
	opts := Options{LatestVersions: map[string]string{"@modelcontextprotocol/server-filesystem": "1.2.3"}}
	first, err := Plan([]byte(sampleConfig), opts)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Plan([]byte(first.Proposed), opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Changes) != 0 || second.Diff != "" {
		t.Fatalf("second plan should be a no-op, got %+v diff %q", second.Changes, second.Diff)
	}
}

func TestUnknownVersionIsManualNotInvented(t *testing.T) {
	res, err := Plan([]byte(sampleConfig), Options{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range res.Changes {
		if c.Kind == "manual" {
			found = true
		}
		if c.Kind == "pin-version" {
			t.Fatal("pin invented without a known version")
		}
	}
	if !found {
		t.Fatalf("expected manual pin change, got %+v", res.Changes)
	}
}
