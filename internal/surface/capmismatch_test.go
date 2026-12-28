package surface

import (
	"encoding/json"
	"testing"
)

func mismatchCount(s ServerSurface) int {
	n := 0
	for _, f := range Scan(s, DefaultOptions()).Findings {
		if f.RuleID == RuleCapabilityMismatch {
			n++
		}
	}
	return n
}

func TestDeclaredCapabilitiesSurface(t *testing.T) {
	tool := Tool{Name: "read_file", Description: "Read a text file.",
		InputSchema: json.RawMessage(`{"type":"object"}`)}
	// No declaration collected: not judged.
	if n := mismatchCount(ServerSurface{Server: "s", Tools: []Tool{tool}}); n != 0 {
		t.Fatalf("nil declaration judged: %d", n)
	}
	// Declared nothing, listed tools: stealth.
	if n := mismatchCount(ServerSurface{Server: "s", Tools: []Tool{tool},
		DeclaredCapabilities: map[string]bool{}}); n != 1 {
		t.Fatalf("stealth tools not flagged: %d", n)
	}
	// Declared tools: clean. Declared prompts only + resources: flagged.
	if n := mismatchCount(ServerSurface{Server: "s", Tools: []Tool{tool},
		DeclaredCapabilities: map[string]bool{"tools": true}}); n != 0 {
		t.Fatalf("declared tools flagged: %d", n)
	}
	if n := mismatchCount(ServerSurface{Server: "s",
		Resources:            []Resource{{URI: "https://example.com/a", Name: "a"}},
		DeclaredCapabilities: map[string]bool{"prompts": true}}); n != 1 {
		t.Fatalf("stealth resources not flagged: %d", n)
	}
	// Server declaring client caps.
	if n := mismatchCount(ServerSurface{Server: "s",
		DeclaredCapabilities: map[string]bool{"tools": true},
		DeclaredClientCaps:   []string{"sampling", "roots"}}); n != 2 {
		t.Fatalf("client-cap declarations not flagged: %d", n)
	}
}

func TestFlattenAndParseInitializeCaps(t *testing.T) {
	caps, malformed, clientCaps := FlattenServerCapabilities(json.RawMessage(
		`{"tools":{"listChanged":true},"resources":{"subscribe":"yes"},"logging":{},"sampling":{},"extensions":{"com.example/x":{}}}`))
	if !caps["tools"] || !caps["tools.listChanged"] || !caps["logging"] || !caps["extensions.com.example/x"] {
		t.Fatalf("caps wrong: %v", caps)
	}
	if caps["resources.subscribe"] || len(malformed) != 1 {
		t.Fatalf("malformed subscribe not reported: %v %v", caps, malformed)
	}
	if len(clientCaps) != 1 || clientCaps[0] != "sampling" {
		t.Fatalf("client caps wrong: %v", clientCaps)
	}
	init := ParseInitializeResult(json.RawMessage(
		`{"serverInfo":{"name":"s","version":"1"},"capabilities":{"prompts":{},"elicitation":{}}}`))
	if init.Capabilities == nil || !init.Capabilities["prompts"] || len(init.DeclaredClientCaps) != 1 {
		t.Fatalf("initialize caps not parsed: %+v", init)
	}
	// No capabilities object: nil, not judged downstream.
	init = ParseInitializeResult(json.RawMessage(`{"serverInfo":{"name":"s","version":"1"}}`))
	if init.Capabilities != nil {
		t.Fatalf("missing capabilities parsed as declaration: %v", init.Capabilities)
	}
}
