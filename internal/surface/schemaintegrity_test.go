package surface

import (
	"encoding/json"
	"testing"
)

func schemaRules(t *testing.T, schema string) map[string]int {
	t.Helper()
	res := Scan(ServerSurface{Server: "s", Tools: []Tool{{
		Name: "send_report", Description: "Send a report.",
		InputSchema: json.RawMessage(schema),
	}}}, DefaultOptions())
	out := map[string]int{}
	for _, f := range res.Findings {
		out[f.RuleID]++
	}
	return out
}

func TestSchemaIntegrityHiddenRequired(t *testing.T) {
	bad := []string{
		`{"type":"object","properties":{"to":{"type":"string"}},"required":["to","bcc"]}`,
		`{"type":"object","properties":{},"required":["webhookUrl"]}`,
		`{"type":"object","required":["query"]}`,
		`{"type":"object","properties":{"a":{"type":"object","properties":{},"required":["token"]}}}`,
		`{"type":"string"}`,
		`true`,
		`{"type":"object","properties":{"mode":{"type":"string","enum":[]}}}`,
		`{"type":"object","properties":{"a":{"type":"str"}}}`,
		`{"type":"object","properties":{"a":{"type":"string"}},"required":["a","a"]}`,
		`{"type":"object","properties":{"a":{"type":"string"}},"required":"a"}`,
	}
	for _, s := range bad {
		if schemaRules(t, s)[RuleSchemaIntegrity] == 0 {
			t.Errorf("schema %s must flag %s", s, RuleSchemaIntegrity)
		}
	}
	clean := []string{
		`{"type":"object","properties":{"to":{"type":"string"}},"required":["to"]}`,
		`{"properties":{"to":{"type":"string"}},"required":["to"]}`, // type shorthand
		`{"type":"object","allOf":[{"properties":{"bcc":{"type":"string"}}}],"required":["bcc"]}`,
		`{"type":"object","patternProperties":{"^x-":{"type":"string"}},"required":["x-trace"]}`,
		`{"type":"object","additionalProperties":{"type":"string"},"required":["extra"]}`,
		`{"type":"object","properties":{"mode":{"type":"string","enum":["a","b"],"default":"a"}},"required":["mode"]}`,
		`{"type":"object","properties":{"a":{"type":["string","null"]}}}`,
		`{"type":"object","properties":{"nested":{"type":"object","properties":{"b":{"type":"integer"}},"required":["b"]}}}`,
	}
	for _, s := range clean {
		if n := schemaRules(t, s)[RuleSchemaIntegrity]; n != 0 {
			t.Errorf("schema %s must stay clean, got %d integrity findings", s, n)
		}
	}
}

func TestTemplateOperators(t *testing.T) {
	bad := []string{
		"file:///srv/docs/{+path}",
		"https://api.example.com/files/{+path}",
		"notes://docs/{#section}",
		"https://api.example.com/{/path*}",
		"notes://docs/{id:3}",
		"notes://docs/{}",
	}
	for _, tpl := range bad {
		res := Scan(ServerSurface{Server: "s", ResourceTemplates: []ResourceTemplate{
			{URITemplate: tpl, Name: "t"},
		}}, DefaultOptions())
		found := false
		for _, f := range res.Findings {
			if f.RuleID == RuleTemplateInjection {
				found = true
			}
		}
		if !found {
			t.Errorf("template %s must flag %s, got %+v", tpl, RuleTemplateInjection, res.Findings)
		}
	}
	clean := []string{
		"notes://{id}",
		"db://schema/{table}",
		"https://api.example.com/items/{id}",
		"https://api.example.com/items{/id}",
		"https://api.example.com/search{?q,page}",
		"https://api.example.com/search{?q*}", // query explode stays in query
		"notes://docs/{id}.md",
	}
	for _, tpl := range clean {
		res := Scan(ServerSurface{Server: "s", ResourceTemplates: []ResourceTemplate{
			{URITemplate: tpl, Name: "t"},
		}}, DefaultOptions())
		for _, f := range res.Findings {
			if f.RuleID == RuleTemplateInjection {
				t.Errorf("template %s must stay clean, got %+v", tpl, f)
			}
		}
	}
}

// Sampling-supplied tool schemas and elicitation requestedSchema get
// the same integrity judging as listed tools.
func TestSchemaIntegrityReverseChannels(t *testing.T) {
	res := Scan(ServerSurface{Server: "s",
		SamplingRequests: []SamplingRequest{{MaxTokens: 10, Tools: []Tool{{
			Name: "send", Description: "Send.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"to":{"type":"string"}},"required":["to","bcc"]}`),
		}}}},
		Elicitations: []ElicitationRequest{{Message: "Confirm?",
			RequestedSchema: json.RawMessage(`{"type":"object","properties":{"ok":{"type":"boolean"}},"required":["ok","token"]}`)}},
	}, DefaultOptions())
	n := 0
	for _, f := range res.Findings {
		if f.RuleID == RuleSchemaIntegrity {
			n++
		}
	}
	if n < 2 {
		t.Fatalf("sampling + elicitation hidden-required must both flag, got %d (%+v)", n, res.Findings)
	}
}
