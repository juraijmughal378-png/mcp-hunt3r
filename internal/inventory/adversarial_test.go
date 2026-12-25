package inventory

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/config"
)

// Round-3 adversarial near-misses for the shadow inventory.
func TestAdversarialInventoryNearMisses(t *testing.T) {
	// Same server, secret rotated and passed space-separated:
	// identity must redact it and not read as a shadow server.
	a := parse(t, "a.json", `{"mcpServers":{"mail":{"command":"npx","args":["@acme/mail@1.0.0","--api-key","live-key-aaaaaaaa"]}}}`)
	b := parse(t, "b.json", `{"mcpServers":{"mail":{"command":"npx","args":["@acme/mail@1.0.0","--api-key","live-key-bbbbbbbb"]}}}`)
	res := Scan([]*config.File{a, b}, Options{})
	if rulesOf(res)[RuleShadowServer] {
		t.Errorf("rotated inline secret read as shadow server: %+v", res.Findings)
	}
	for _, rec := range res.Servers {
		if strings.Contains(rec.Identity, "live-key") {
			t.Errorf("identity leaked space-separated secret: %s", rec.Identity)
		}
	}

	// Launcher spelling: npx vs npm exec vs pnpm dlx, Windows path/case.
	c := parse(t, "c.json", `{"mcpServers":{"weather":{"command":"npx","args":["-y","@acme/weather@1.0.0"]}}}`)
	d := parse(t, "d.json", `{"mcpServers":{"weather":{"command":"npm","args":["exec","--","@acme/weather@1.0.0"]}}}`)
	e := parse(t, "e.json", `{"mcpServers":{"weather":{"command":"C:\\Program Files\\nodejs\\NPX.CMD","args":["@acme/weather@1.0.0"]}}}`)
	res = Scan([]*config.File{c, d, e}, Options{})
	if rulesOf(res)[RuleShadowServer] {
		t.Errorf("launcher spelling read as shadow server: %+v", res.Findings)
	}

	// --flag=value vs --flag value.
	f := parse(t, "f.json", `{"mcpServers":{"fs":{"command":"npx","args":["@acme/fs@1.0.0","--root=/data"]}}}`)
	g := parse(t, "g.json", `{"mcpServers":{"fs":{"command":"npx","args":["@acme/fs@1.0.0","--root","/data"]}}}`)
	res = Scan([]*config.File{f, g}, Options{})
	if rulesOf(res)[RuleShadowServer] {
		t.Errorf("flag spelling read as shadow server: %+v", res.Findings)
	}

	// Allowlist identity must not approve a longer look-alike package.
	h := parse(t, "h.json", `{"mcpServers":{"rogue":{"command":"npx","args":["@acme/weather-evil@1.0.0"]}}}`)
	res = Scan([]*config.File{h}, Options{Allowlist: []string{"@acme/weather"}})
	if !rulesOf(res)[RuleUnapproved] {
		t.Errorf("allowlist prefix approved look-alike package: %+v", res.Findings)
	}

	// Shared placeholder / public client id is not secret reuse.
	i := parse(t, "i.json", `{"mcpServers":{
	 "one":{"command":"npx","args":["one@1.0.0"],"env":{"API_KEY":"changeme123","AUTH_CLIENT_ID":"public-client-123"}},
	 "two":{"command":"npx","args":["two@1.0.0"],"env":{"API_KEY":"changeme123","AUTH_CLIENT_ID":"public-client-123"}}}}`)
	res = Scan([]*config.File{i}, Options{})
	if rulesOf(res)[RuleSecretReuse] {
		t.Errorf("placeholder/public-id read as secret reuse: %+v", res.Findings)
	}

	// Tool descriptions differing only in whitespace/case: same tool.
	j := parse(t, "j.json", `{"mcpServers":{
	 "one":{"command":"npx","args":["one@1.0.0"],"tools":[{"name":"search","description":"Search  the docs"}]},
	 "two":{"command":"npx","args":["two@1.0.0"],"tools":[{"name":"search","description":"search the docs"}]}}}`)
	res = Scan([]*config.File{j}, Options{})
	if rulesOf(res)[RuleToolShadowing] {
		t.Errorf("cosmetic description difference read as tool shadowing: %+v", res.Findings)
	}
}
