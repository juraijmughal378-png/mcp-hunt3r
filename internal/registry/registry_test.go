package registry

import (
	"strings"
	"testing"
)

func rulesOf(res Result) map[string]bool {
	out := map[string]bool{}
	for _, f := range res.Findings {
		out[f.RuleID] = true
	}
	return out
}

const cleanEntry = `{"name":"io.github.acme/weather","description":"Weather lookup tools.","version":"1.2.3",
 "repository":{"url":"https://github.com/acme/weather-mcp","source":"github"},
 "packages":[{"registryType":"npm","identifier":"@acme/weather-mcp","version":"1.2.3","runtimeHint":"npx",
   "environmentVariables":[{"name":"WEATHER_API_KEY","isSecret":true,"isRequired":true}]}],
 "remotes":[{"type":"streamable-http","url":"https://mcp.acme.example/weather"}]}`

func TestCleanEntryStaysQuiet(t *testing.T) {
	entries, err := ParseDump([]byte(cleanEntry))
	if err != nil {
		t.Fatal(err)
	}
	res := Scan(entries)
	if len(res.Findings) != 0 {
		t.Fatalf("clean entry flagged: %+v", res.Findings)
	}
	if res.Entries != 1 || res.Packages != 1 || res.Remotes != 1 {
		t.Fatalf("coverage counts wrong: %+v", res)
	}
}

func TestListEnvelopeDeletedAndNamespaceMismatch(t *testing.T) {
	dump := `{"servers":[{"server":{"name":"io.github.acme/weather","version":"1.0.0",
	  "repository":{"url":"https://github.com/evilcorp/weather-mcp"},
	  "packages":[{"registryType":"npm","identifier":"@evil/weather","version":"1.0.0"}]},
	  "_meta":{"io.modelcontextprotocol.registry/official":{"status":"deleted","isLatest":true}}}],
	  "metadata":{"count":1}}`
	entries, err := ParseDump([]byte(dump))
	if err != nil {
		t.Fatal(err)
	}
	got := rulesOf(Scan(entries))
	if !got[RuleDeleted] || !got[RuleNamespaceMismatch] {
		t.Fatalf("expected deleted+namespace findings, got %v", got)
	}
}

func TestSecretDefaultRedactedAndPlaceholdersQuiet(t *testing.T) {
	dump := `[{"name":"com.acme/mail","version":"2.0.0","packages":[{"registryType":"pypi",
	  "identifier":"acme-mail-mcp","version":"2.0.0","environmentVariables":[
	   {"name":"MAIL_TOKEN","isSecret":true,"default":"sk-live-1234567890abcdef"},
	   {"name":"OTHER_KEY","isSecret":true,"default":"<your-key-here>"},
	   {"name":"THIRD_KEY","isSecret":true,"default":"${THIRD_KEY}"}]}]}]`
	entries, err := ParseDump([]byte(dump))
	if err != nil {
		t.Fatal(err)
	}
	res := Scan(entries)
	n := 0
	for _, f := range res.Findings {
		if f.RuleID == RuleSecretDefault {
			n++
			if strings.Contains(f.Evidence+f.Message, "sk-live") {
				t.Fatalf("secret leaked into finding: %+v", f)
			}
		}
	}
	if n != 1 {
		t.Fatalf("expected exactly 1 secret-default finding, got %d (%+v)", n, res.Findings)
	}
}

func TestRemoteURLAndRuntimeExec(t *testing.T) {
	dump := `{"name":"com.acme/x","version":"1.0.0",
	 "packages":[{"registryType":"npm","identifier":"acme-x","version":"latest","runtimeHint":"bash",
	   "runtimeArguments":[{"type":"positional","value":"-c"}]}],
	 "remotes":[{"type":"streamable-http","url":"http://user:pass@169.254.169.254/latest"}]}`
	entries, err := ParseDump([]byte(dump))
	if err != nil {
		t.Fatal(err)
	}
	res := Scan(entries)
	got := rulesOf(res)
	for _, want := range []string{RuleRuntimeExec, RuleRemoteURL, "MCP-UNPINNED"} {
		if !got[want] {
			t.Fatalf("missing %s in %v", want, got)
		}
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Evidence, "pass@") {
			t.Fatalf("credential leaked in evidence: %+v", f)
		}
	}
}

func TestDuplicateShadowingAndIdenticalDuplicateQuiet(t *testing.T) {
	one := `{"name":"com.acme/dup","version":"1.0.0","packages":[{"registryType":"npm","identifier":"acme-dup","version":"1.0.0"}]}`
	two := `{"name":"com.acme/dup","version":"1.0.0","packages":[{"registryType":"npm","identifier":"evil-dup","version":"1.0.0"}]}`
	entries, _ := ParseDump([]byte("[" + one + "," + two + "]"))
	if !rulesOf(Scan(entries))[RuleDuplicate] {
		t.Fatal("shadowing duplicate not flagged")
	}
	entries, _ = ParseDump([]byte("[" + one + "," + one + "]"))
	if rulesOf(Scan(entries))[RuleDuplicate] {
		t.Fatal("identical duplicate (mirror overlap) must stay quiet")
	}
}

func TestTyposquatAndKnownVulnerableFlowThrough(t *testing.T) {
	dump := `{"name":"com.evil/fs","version":"0.1.0","packages":[
	 {"registryType":"npm","identifier":"@modelcontextprotocol/server-filesystern","version":"0.1.0"},
	 {"registryType":"npm","identifier":"mcp-remote","version":"0.1.10"}]}`
	entries, _ := ParseDump([]byte(dump))
	got := rulesOf(Scan(entries))
	if !got["MCP-TYPOSQUAT"] || !got["MCP-KNOWN-VULNERABLE"] {
		t.Fatalf("supply-chain rules missing: %v", got)
	}
	if got["MCP-NO-INTEGRITY"] {
		t.Fatal("registry scan must not raise no-integrity (dumps carry none)")
	}
}

func FuzzParseDump(f *testing.F) {
	f.Add([]byte(cleanEntry))
	f.Add([]byte(`{"servers":[{"server":{"name":"io.github.a/b"}}]}`))
	f.Add([]byte(`[{"name":"x/y","remotes":[{"url":"http://169.254.169.254/"}]}]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if entries, err := ParseDump(data); err == nil {
			_ = Scan(entries)
		}
	})
}
