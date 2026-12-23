package config

import "testing"

func TestDialects(t *testing.T) {
	f, err := ParseBytes("x", []byte(`{"mcpServers":{"a":{"httpUrl":"https://e/mcp"},"b":{"serverUrl":"https://e2/mcp"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Servers) != 2 || f.Servers[0].URL == "" || f.Servers[1].URL == "" {
		t.Fatalf("remote dialects not parsed: %+v", f.Servers)
	}
}

func TestToolsListDump(t *testing.T) {
	f, err := ParseBytes("x", []byte(`{"result":{"tools":[{"name":"add","description":"Adds"}]}}`))
	if err != nil || len(f.Tools) != 1 {
		t.Fatalf("tools/list dump: %v %+v", err, f)
	}
}

func TestInvalid(t *testing.T) {
	if _, err := ParseBytes("x", []byte(`{nope`)); err == nil {
		t.Fatal("invalid JSON accepted")
	}
	if _, err := ParseBytes("x", []byte(`{"other":1}`)); err == nil {
		t.Fatal("empty config accepted")
	}
}

func FuzzParseBytes(f *testing.F) {
	f.Add([]byte(`{"mcpServers":{"a":{"command":"npx"}}}`))
	f.Add([]byte(`{"tools":[{"name":"t"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseBytes("fuzz", data) // must never panic
	})
}
