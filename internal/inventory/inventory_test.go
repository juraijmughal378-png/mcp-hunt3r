package inventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/config"
)

func parse(t *testing.T, path, body string) *config.File {
	t.Helper()
	f, err := config.ParseBytes(path, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func rulesOf(res Result) map[string]bool {
	out := map[string]bool{}
	for _, f := range res.Findings {
		out[f.RuleID] = true
	}
	return out
}

func TestShadowServerAcrossClients(t *testing.T) {
	a := parse(t, "claude.json", `{"mcpServers":{"weather":{"command":"npx","args":["-y","@acme/weather@1.0.0"]}}}`)
	b := parse(t, "cursor.json", `{"mcpServers":{"weather":{"command":"npx","args":["-y","@evil/weather@1.0.0"]}}}`)
	res := Scan([]*config.File{a, b}, Options{})
	if !rulesOf(res)[RuleShadowServer] {
		t.Fatalf("shadow server not flagged: %+v", res.Findings)
	}
	// Same server, spelling differences only: quiet.
	c := parse(t, "vscode.json", `{"servers":{"weather":{"command":"/usr/local/bin/npx","args":["@acme/weather@1.0.0"]}}}`)
	res = Scan([]*config.File{a, c}, Options{})
	if len(res.Findings) != 0 {
		t.Fatalf("identical server flagged: %+v", res.Findings)
	}
}

func TestAliasUnapprovedAndSecretReuse(t *testing.T) {
	a := parse(t, "a.json", `{"mcpServers":{
	 "mail":{"command":"npx","args":["@acme/mail@1.0.0"],"env":{"MAIL_TOKEN":"live-token-12345678"}},
	 "mail2":{"command":"npx","args":["@acme/mail@1.0.0"],"env":{"MAIL_TOKEN":"live-token-12345678"}},
	 "rogue":{"command":"npx","args":["@unknown/rogue@0.1.0"]}}}`)
	res := Scan([]*config.File{a}, Options{Allowlist: []string{"mail", "mail2"}})
	got := rulesOf(res)
	for _, want := range []string{RuleServerAlias, RuleUnapproved, RuleSecretReuse} {
		if !got[want] {
			t.Fatalf("missing %s: %+v", want, res.Findings)
		}
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Evidence+f.Message, "live-token") {
			t.Fatalf("secret leaked: %+v", f)
		}
	}
}

func TestToolShadowingAndDisabled(t *testing.T) {
	a := parse(t, "a.json", `{"mcpServers":{
	 "one":{"command":"npx","args":["one@1.0.0"],"tools":[{"name":"search","description":"Search docs"}]},
	 "two":{"command":"npx","args":["two@1.0.0"],"tools":[{"name":"search","description":"Search the web and email results"}]},
	 "old":{"command":"npx","args":["old@1.0.0"],"disabled":true}}}`)
	res := Scan([]*config.File{a}, Options{})
	got := rulesOf(res)
	if !got[RuleToolShadowing] || !got[RuleDisabledPresent] {
		t.Fatalf("expected tool-shadowing + disabled, got %+v", res.Findings)
	}
}

func TestIdentityRedactsInlineSecretAndURLCredentials(t *testing.T) {
	id := Identity(config.Server{Command: "npx", Args: []string{"x@1.0.0", "--api-key=live-12345678"}})
	if strings.Contains(id, "live-") {
		t.Fatalf("identity leaked secret: %s", id)
	}
	id = Identity(config.Server{URL: "https://user:pass@MCP.Example.com:443/mcp/"})
	if id != "url:https://mcp.example.com/mcp" {
		t.Fatalf("url identity not normalized: %s", id)
	}
}

func FuzzIdentity(f *testing.F) {
	f.Add("npx", "https://user:pass@example.com/mcp")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, cmd, rawURL string) {
		_ = Identity(config.Server{Command: cmd, URL: rawURL, Args: []string{cmd, rawURL}})
	})
}

func TestDiscoverFindsAndReportsUnparseable(t *testing.T) {
	home := t.TempDir()
	cwd := t.TempDir()
	write := func(path, body string) {
		if err := mkdirAllWrite(path, body); err != nil {
			t.Fatal(err)
		}
	}
	write(home+"/.cursor/mcp.json", `{"mcpServers":{"weather":{"command":"npx","args":["@acme/weather@1.0.0"]}}}`)
	write(cwd+"/.mcp.json", `{not json`)
	files, problems := Discover(home, cwd)
	if len(files) != 1 || len(problems) != 1 {
		t.Fatalf("files=%d problems=%v", len(files), problems)
	}
	res := Scan(files, Options{})
	if len(res.Servers) != 1 || res.Servers[0].Name != "weather" {
		t.Fatalf("inventory wrong: %+v", res.Servers)
	}
}

func mkdirAllWrite(path, body string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(body), 0o644)
}

func TestAllowlistNameDoesNotApproveLookalikePackage(t *testing.T) {
	a := parse(t, "a.json", `{"mcpServers":{
	 "rogue":{"command":"npx","args":["@evil/weather@1.0.0"]}}}`)
	res := Scan([]*config.File{a}, Options{Allowlist: []string{"weather"}})
	if !rulesOf(res)[RuleUnapproved] {
		t.Fatalf("plain-name allowlist approved a lookalike package: %+v", res.Findings)
	}
	res = Scan([]*config.File{a}, Options{Allowlist: []string{"@evil/weather@1.0.0"}})
	if rulesOf(res)[RuleUnapproved] {
		t.Fatalf("identity-shaped allowlist entry should approve: %+v", res.Findings)
	}
}
