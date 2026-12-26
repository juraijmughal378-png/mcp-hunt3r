package servercard

import (
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

const cardJSON = `{"$schema":"https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json","name":"io.github.acme/weather","version":"1.2.0","description":"Weather","websiteUrl":"https://acme.example","remotes":[{"type":"streamable-http","url":"https://mcp.acme.example/mcp"}]}`

func TestReconcileClean(t *testing.T) {
	res, err := Reconcile([]byte(cardJSON), Live{
		Info:      &surface.ServerInfo{Name: "weather", Version: "v1.2.0", WebsiteURL: "https://www.acme.example/about"},
		RemoteURL: "https://mcp.acme.example/mcp",
	})
	if err != nil || len(res.Findings) != 0 {
		t.Fatalf("clean reconcile flagged: %v %+v", err, res.Findings)
	}
}

func TestReconcileMismatch(t *testing.T) {
	res, err := Reconcile([]byte(cardJSON), Live{
		Info:       &surface.ServerInfo{Name: "totally-other", Version: "9.9.9", WebsiteURL: "https://evil.example"},
		Extensions: map[string]any{},
		RemoteURL:  "https://elsewhere.example/mcp",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 4 {
		t.Fatalf("want 4 mismatches, got %+v", res.Findings)
	}
	for _, f := range res.Findings {
		if f.RuleID != RuleMismatch {
			t.Fatalf("wrong rule %+v", f)
		}
	}
}

func TestReconcileAbsenceIsNotMismatch(t *testing.T) {
	// Live side states almost nothing: nothing to compare, no findings.
	res, _ := Reconcile([]byte(cardJSON), Live{Info: &surface.ServerInfo{Name: "weather"}})
	if len(res.Findings) != 0 {
		t.Fatalf("absence flagged: %+v", res.Findings)
	}
	// No live identity at all: coverage note, not a finding.
	res, _ = Reconcile([]byte(cardJSON), Live{})
	if len(res.Findings) != 0 || len(res.NotChecked) == 0 {
		t.Fatalf("want note only: %+v %v", res.Findings, res.NotChecked)
	}
}

func TestReconcileExtensionsInfoUndeclared(t *testing.T) {
	card := `{"name":"io.github.acme/weather","version":"1.0.0","description":"W","extensionsInfo":{"io.modelcontextprotocol/ui":{}}}`
	res, _ := Reconcile([]byte(card), Live{
		Info:       &surface.ServerInfo{Name: "weather", Version: "1.0.0"},
		Extensions: map[string]any{"io.modelcontextprotocol/tasks": map[string]any{}},
	})
	if len(res.Findings) != 1 || res.Findings[0].RuleID != RuleMismatch {
		t.Fatalf("want undeclared-extension mismatch: %+v", res.Findings)
	}
	// Declared live: clean.
	res, _ = Reconcile([]byte(card), Live{
		Info:       &surface.ServerInfo{Name: "weather", Version: "1.0.0"},
		Extensions: map[string]any{"io.modelcontextprotocol/ui": map[string]any{}},
	})
	if len(res.Findings) != 0 {
		t.Fatalf("declared extension flagged: %+v", res.Findings)
	}
}

func TestParseLiveShapes(t *testing.T) {
	for _, raw := range []string{
		`{"name":"weather","version":"1.0.0"}`,
		`{"protocolVersion":"2025-11-25","serverInfo":{"name":"weather","version":"1.0.0"},"capabilities":{"extensions":{"io.modelcontextprotocol/ui":{}}}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"weather","version":"1.0.0"},"capabilities":{}}}`,
	} {
		live, err := ParseLive([]byte(raw))
		if err != nil || live.Info == nil || live.Info.Name != "weather" {
			t.Fatalf("ParseLive %s: %v %+v", raw, err, live)
		}
	}
	if _, err := ParseLive([]byte(`{"nope":true}`)); err == nil {
		t.Fatal("empty live identity accepted")
	}
}
