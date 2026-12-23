package config

import "testing"

func TestParseCodexTOML(t *testing.T) {
	f, err := Parse("../../examples/codex-config.toml")
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Servers) != 2 {
		t.Fatalf("servers=%+v", f.Servers)
	}
	byName := map[string]Server{}
	for _, s := range f.Servers {
		byName[s.Name] = s
	}
	if byName["files"].Command != "npx" || len(byName["files"].Args) != 3 {
		t.Fatalf("files=%+v", byName["files"])
	}
	if byName["remote"].URL == "" || byName["remote"].Headers["Authorization"] == "" {
		t.Fatalf("remote=%+v", byName["remote"])
	}
}

func FuzzParseTOMLAndJSON(f *testing.F) {
	f.Add([]byte(`{"mcpServers":{"a":{"command":"npx","args":["-y","x@1.0.0"]}}}`))
	f.Add([]byte(`{"tools":[{"name":"add","description":"Adds."}]}`))
	f.Add([]byte(`not json`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseBytes("fuzz.json", data)
		_, _ = parseTOML("fuzz.toml", data)
	})
}
