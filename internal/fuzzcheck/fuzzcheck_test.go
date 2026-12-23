package fuzzcheck

import (
	"strings"
	"testing"
)

func TestParseValidMessages(t *testing.T) {
	method, _, err := ParseJSONRPC([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
	if err != nil || method != "tools/list" {
		t.Fatalf("method=%q err=%v", method, err)
	}
	names, err := ParseToolsList([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"search","description":"Search.","inputSchema":{"type":"object"}}]}}`))
	if err != nil || len(names) != 1 || names[0] != "search" {
		t.Fatalf("names=%v err=%v", names, err)
	}
}

func TestCapsRejectHostileInput(t *testing.T) {
	if _, _, err := ParseJSONRPC([]byte(strings.Repeat(" ", MaxInputBytes+1))); err == nil {
		t.Fatal("oversized input accepted")
	}
	deep := strings.Repeat(`{"a":`, MaxDepth+5) + "1" + strings.Repeat("}", MaxDepth+5)
	if _, _, err := ParseJSONRPC([]byte(deep)); err == nil {
		t.Fatal("deeply nested input accepted")
	}
	if _, err := ParseToolsList([]byte(`{"tools":[{"name":"x","inputSchema":{bad}}]}`)); err == nil {
		t.Fatal("invalid schema accepted")
	}
}

// FuzzParseJSONRPC and FuzzParseToolsList run under `go test -fuzz`.
// Seed corpus covers valid, malformed and hostile shapes. The property
// under test is robustness: capped parsers must never panic or hang on
// untrusted protocol input.
func FuzzParseJSONRPC(f *testing.F) {
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":"x","result":{"tools":[]}}`))
	f.Add([]byte(`not json`))
	f.Add([]byte(strings.Repeat(`{"a":`, 100)))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = ParseJSONRPC(data)
	})
}

func FuzzParseToolsList(f *testing.F) {
	f.Add([]byte(`{"tools":[{"name":"search","inputSchema":{"type":"object"}}]}`))
	f.Add([]byte(`{"result":{"tools":[],"nextCursor":"abc"}}`))
	f.Add([]byte(`{"tools":[{"name":123}]}`))
	f.Add([]byte(strings.Repeat("[", 500)))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseToolsList(data)
	})
}
