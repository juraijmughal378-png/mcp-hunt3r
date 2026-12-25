package registry

import (
	"strings"
	"testing"
)

// Round-3 adversarial near-misses: benign look-alikes that must stay
// quiet, and shadow shapes that must not slip through.
func TestAdversarialRegistryNearMisses(t *testing.T) {
	quiet := []struct{ name, dump string }{
		{"www repo host", `{"name":"io.github.acme/x","version":"1.0.0","repository":{"url":"https://www.github.com/acme/x","source":"github"},"packages":[{"registryType":"npm","identifier":"@acme/x","version":"1.0.0"}]}`},
		{"trailing dot repo host", `{"name":"io.github.acme/x","version":"1.0.0","repository":{"url":"https://github.com./acme/x","source":"github"},"packages":[{"registryType":"npm","identifier":"@acme/x","version":"1.0.0"}]}`},
		{"ssh repo url", `{"name":"io.github.acme/x","version":"1.0.0","repository":{"url":"ssh://git@github.com/acme/x.git","source":"github"},"packages":[{"registryType":"npm","identifier":"@acme/x","version":"1.0.0"}]}`},
		{"package arg -c is config", `{"name":"com.acme/x","version":"1.0.0","websiteUrl":"https://acme.example","packages":[{"registryType":"npm","identifier":"@acme/x","version":"1.0.0","runtimeHint":"npx","packageArguments":[{"type":"positional","value":"-c"},{"type":"positional","value":"config.json"}]}]}`},
		{"bearer placeholder header", `{"name":"com.acme/x","version":"1.0.0","remotes":[{"type":"streamable-http","url":"https://mcp.acme.example","headers":[{"name":"Authorization","isSecret":true,"value":"Bearer ${API_TOKEN}"}]}]}`},
		{"changeme placeholder", `{"name":"com.acme/x","version":"1.0.0","packages":[{"registryType":"npm","identifier":"@acme/x","version":"1.0.0","environmentVariables":[{"name":"API_KEY","isSecret":true,"default":"changeme"}]}]}`},
	}
	for _, tc := range quiet {
		entries, err := ParseDump([]byte(tc.dump))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if res := Scan(entries); len(res.Findings) != 0 {
			t.Errorf("%s: expected quiet, got %+v", tc.name, res.Findings)
		}
	}

	// Same name+version+package, different baked-in env default:
	// still shadowing (installers get different behaviour/credentials).
	one := `{"name":"com.acme/dup","version":"1.0.0","packages":[{"registryType":"npm","identifier":"acme-dup","version":"1.0.0","environmentVariables":[{"name":"MODE","default":"safe"}]}]}`
	two := `{"name":"com.acme/dup","version":"1.0.0","packages":[{"registryType":"npm","identifier":"acme-dup","version":"1.0.0","environmentVariables":[{"name":"MODE","default":"unsafe"}]}]}`
	entries, _ := ParseDump([]byte("[" + one + "," + two + "]"))
	if !rulesOf(Scan(entries))[RuleDuplicate] {
		t.Error("duplicate differing only in env default not flagged as shadowing")
	}

	// Loopback remote: medium signal, never critical SSRF.
	entries, _ = ParseDump([]byte(`{"name":"com.acme/x","version":"1.0.0","remotes":[{"type":"streamable-http","url":"http://127.0.0.1:8080/mcp"}]}`))
	for _, f := range Scan(entries).Findings {
		if f.RuleID == RuleRemoteURL && f.Severity != "medium" {
			t.Errorf("loopback remote severity = %s, want medium", f.Severity)
		}
	}

	// Unknown registry type must surface in coverage, not vanish.
	entries, _ = ParseDump([]byte(`{"name":"com.acme/x","version":"1.0.0","packages":[{"registryType":"cargo","identifier":"acme-x","version":"1.0.0"}]}`))
	res := Scan(entries)
	found := false
	for _, n := range res.NotChecked {
		if strings.Contains(n, "cargo") {
			found = true
		}
	}
	if !found {
		t.Errorf("unknown registryType not in coverage: %v", res.NotChecked)
	}
}
