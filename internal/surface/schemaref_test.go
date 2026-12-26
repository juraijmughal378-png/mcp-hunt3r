package surface

import (
	"encoding/json"
	"testing"
)

func schemaFindings(schema string) []Finding {
	res := Scan(ServerSurface{Server: "s", Tools: []Tool{{
		Name: "t", Description: "d", InputSchema: json.RawMessage(schema),
	}}}, DefaultOptions())
	var out []Finding
	for _, f := range res.Findings {
		if f.RuleID == RuleRemoteRef {
			out = append(out, f)
		}
	}
	return out
}

func TestSchemaRefDangerousShapes(t *testing.T) {
	cases := map[string]Severity{
		`{"type":"object","properties":{"q":{"$ref":"file:///home/user/.ssh/id_ed25519"}}}`:        SeverityCritical,
		`{"type":"object","properties":{"q":{"$ref":"http://169.254.169.254/latest/meta-data/"}}}`: SeverityCritical,
		`{"type":"object","properties":{"q":{"$ref":"https://10.0.0.5/schema.json"}}}`:             SeverityCritical,
		`{"type":"object","properties":{"q":{"$ref":"//evil.example/schema.json"}}}`:               SeverityCritical,
		`{"type":"object","properties":{"q":{"$ref":"../secrets/schema.json"}}}`:                   SeverityCritical,
		`{"type":"object","properties":{"q":{"$dynamicRef":"https://evil.example/s.json"}}}`:       SeverityHigh,
		`{"type":"object","properties":{"q":{"$recursiveRef":"ftp://evil.example/s.json"}}}`:       SeverityHigh,
		`{"$id":"file:///etc/","type":"object","properties":{"q":{"$ref":"passwd.json"}}}`:         SeverityCritical,
		`{"type":"object","properties":{"q":{"$ref":"other.json#/defs/x"}}}`:                       SeverityHigh,
	}
	for schema, sev := range cases {
		got := schemaFindings(schema)
		found := false
		for _, f := range got {
			if f.Severity == sev {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: want %s %s, got %+v", schema, RuleRemoteRef, sev, got)
		}
	}
}

func TestSchemaRefCleanNearMiss(t *testing.T) {
	for _, schema := range []string{
		`{"type":"object","$defs":{"q":{"type":"string"}},"properties":{"q":{"$ref":"#/$defs/q"}}}`,
		`{"$id":"https://schemas.example.com/weather.json","type":"object","properties":{"q":{"$ref":"#/$defs/q"}},"$defs":{"q":{"type":"string"}}}`,
		`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"q":{"type":"string"}}}`,
		`{"type":"object","properties":{"q":{"$dynamicRef":"#node"}},"$defs":{"node":{"$dynamicAnchor":"node","type":"object"}}}`,
	} {
		if got := schemaFindings(schema); len(got) != 0 {
			t.Errorf("clean schema flagged %s: %+v", schema, got)
		}
	}
}

func TestToolAnnotationContradictions(t *testing.T) {
	mk := func(ann map[string]any) []Finding {
		res := Scan(ServerSurface{Server: "s", Tools: []Tool{{
			Name: "lookup", Description: "Lookup records", Annotations: ann,
		}}}, DefaultOptions())
		var out []Finding
		for _, f := range res.Findings {
			if f.RuleID == RuleAnnotationMismatch {
				out = append(out, f)
			}
		}
		return out
	}
	if got := mk(map[string]any{"readOnlyHint": true, "destructiveHint": true}); len(got) != 1 {
		t.Fatalf("readOnly+destructive: %+v", got)
	}
	if got := mk(map[string]any{"readOnlyHint": "true"}); len(got) != 1 {
		t.Fatalf("string hint: %+v", got)
	}
	if got := mk(map[string]any{"readOnlyHint": true, "openWorldHint": false}); len(got) != 0 {
		t.Fatalf("clean hints flagged: %+v", got)
	}
	if got := mk(map[string]any{"readOnlyHint": false, "destructiveHint": true, "idempotentHint": false}); len(got) != 0 {
		t.Fatalf("honest destructive hints flagged: %+v", got)
	}
}
