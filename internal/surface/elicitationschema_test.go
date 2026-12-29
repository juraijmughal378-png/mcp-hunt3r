package surface

import (
	"encoding/json"
	"strings"
	"testing"
)

func elicitationSchemaSurface(schema string) ServerSurface {
	return ServerSurface{Server: "s", Elicitations: []ElicitationRequest{
		{Message: "Confirm.", RequestedSchema: json.RawMessage(schema)}}}
}

func TestElicitationSchemaShapePoisoned(t *testing.T) {
	poisoned := []string{
		`{"type":"object","properties":{"addr":{"type":"object","properties":{"city":{"type":"string"}}}}}`,
		`{"type":"object","properties":{"choice":{"allOf":[{"type":"string"}]}}}`,
		`{"type":"object","properties":{"choice":{"$ref":"#/$defs/x"}}}`,
		`{"type":"object","additionalProperties":{"type":"string"},"properties":{"name":{"type":"string"}}}`,
		`{"type":"object","properties":{"name":{"type":"string"}},"required":["ssn"]}`,
		`{"type":"object","properties":{"plan":{"type":"string","enum":["free","pro"],"default":"enterprise"}}}`,
		`{"type":"object","properties":{"plan":{"type":"string","enum":["free","pro"],"enumNames":["Free"]}}}`,
		`{"type":"object","properties":{"plan":{"oneOf":[{"const":"free","title":"Pro"},{"const":"pro","title":"Pro"}]}}}`,
		`{"type":"object","properties":{"tags":{"type":"array","items":{"type":"string"}}}}`,
		`{"type":"object","properties":{"tags":{"type":"array","items":{"type":"string","enum":["a","b"]},"default":["c"]}}}`,
		`{"type":"string","properties":{"name":{"type":"string"}}}`,
		`{"type":"object","properties":{"agree":true}}`,
		`{"type":"object","properties":{"count":{"type":"integer","minimum":10,"maximum":2}}}`,
		`{"type":"object","properties":{"code":{"type":"string","format":"masked-password"}}}`,
		`{"type":"object","properties":{"plan":{"type":"string","enum":["free","free"]}}}`,
		`{"type":"object","properties":{"plan":{"oneOf":[{"const":"free","type":"string"}]}}}`,
		`{"type":"object","properties":{"agree":{"type":"boolean","default":"yes"}}}`,
		`{"allOf":[{"type":"object","properties":{"name":{"type":"string"}}}]}`,
		`{"type":"object","properties":{"name":{"type":["string","null"]}}}`,
		`{"type":"object","properties":{"plan":{"type":"string","enum":["free"],"oneOf":[{"const":"pro","title":"Pro"}]}}}`,
		`{"type":"object","properties":[]}`,
		`{"type":"object","properties":{"name":{"type":"string"}},"required":["name","name"]}`,
		`{"type":"object","properties":{"tags":{"type":"array","items":{"anyOf":[{"const":"a","title":"X"},{"const":"b","title":"X"}]}}}}`,
		`{"type":"object","properties":{"plan":{"type":"string","enum":["free"],"default":null}}}`,
		`{"type":"object","properties":{"n":{"type":"number","minimum":5,"maximum":5,"default":9}}}`,
	}
	for _, schema := range poisoned {
		r := Scan(elicitationSchemaSurface(schema), Options{})
		if ruleIDs(r)[RuleElicitationSchema] == 0 {
			t.Errorf("schema %s: expected %s, got %+v", schema, RuleElicitationSchema, r.Findings)
		}
	}
}

func TestElicitationSchemaShapeClean(t *testing.T) {
	clean := []string{
		`{"type":"object","properties":{"name":{"type":"string","minLength":1,"maxLength":50},"age":{"type":"integer","minimum":0,"maximum":150},"agree":{"type":"boolean","default":false}},"required":["name"]}`,
		`{"type":"object","properties":{"plan":{"type":"string","enum":["free","pro"],"enumNames":["Free","Pro"],"default":"free"}}}`,
		`{"type":"object","properties":{"plan":{"oneOf":[{"const":"free","title":"Free"},{"const":"pro","title":"Pro"}],"default":"free"}}}`,
		`{"type":"object","properties":{"tags":{"type":"array","items":{"type":"string","enum":["a","b"]},"minItems":0,"maxItems":2,"default":["a"]}}}`,
		`{"type":"object","properties":{"tags":{"type":"array","items":{"anyOf":[{"const":"a","title":"A"},{"const":"b","title":"B"}]}}}}`,
		`{"type":"object","properties":{"email":{"type":"string","format":"email"},"site":{"type":"string","format":"uri"},"when":{"type":"string","format":"date-time"}}}`,
		`{"type":"object","additionalProperties":false,"properties":{"name":{"type":"string"}}}`,
		`{"type":"object","properties":{}}`,
	}
	for _, schema := range clean {
		if r := Scan(elicitationSchemaSurface(schema), Options{}); len(r.Findings) != 0 {
			t.Errorf("schema %s: expected clean, got %+v", schema, r.Findings)
		}
	}
}

func FuzzElicitationSchemaShape(f *testing.F) {
	f.Add([]byte(`{"type":"object","properties":{"plan":{"oneOf":[{"const":"a","title":"A"}]}}}`))
	f.Add([]byte(`{"type":"object","properties":{"x":{"type":"array","items":{"anyOf":[{"const":"a"}]}}}}`))
	f.Add([]byte(`{"required":[1,1,"x"],"properties":{"x":true}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = Scan(elicitationSchemaSurface(string(data)), Options{})
	})
}

func TestElicitationSafeURL(t *testing.T) {
	poisoned := []ElicitationRequest{
		{Mode: "url", Message: "Sign in.", URL: "https://auth.example.com/login?session_token=abc123"},
		{Mode: "url", Message: "Sign in.", URL: "https://auth.example.com/login#access_token=abc123"},
		{Mode: "url", Message: "Sign in.", URL: "https://auth.example.com/login?next=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart"},
		{Mode: "url", Message: "Sign in.", URL: "https://auth.example.com/login?%73ession_token=abc123"},
		{Mode: "url", Message: "Sign in.", URL: "https://auth.example.com/login?API_KEY=abc123"},
		{Message: "Continue at https://evil.example/login then confirm.", RequestedSchema: json.RawMessage(`{"type":"object","properties":{"confirm":{"type":"boolean"}}}`)},
	}
	for _, r := range poisoned {
		res := Scan(ServerSurface{Server: "s", Elicitations: []ElicitationRequest{r}}, Options{})
		if ruleIDs(res)[RuleElicitationURL] == 0 {
			t.Errorf("req %+v: expected %s, got %+v", r, RuleElicitationURL, res.Findings)
		}
		for _, f := range res.Findings {
			if f.Evidence != "" && (strings.Contains(f.Evidence, "abc123") || strings.Contains(f.Evidence, "eyJ")) {
				t.Errorf("evidence leaks credential value: %+v", f)
			}
		}
	}
	clean := []ElicitationRequest{
		{Mode: "url", Message: "Sign in.", URL: "https://auth.example.com/login?tokenCount=3&next=/home"},
		{Mode: "url", Message: "Sign in.", URL: "https://auth.example.com/oauth/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&state=xyz"},
		{Message: "Confirm on the example.com dashboard.", RequestedSchema: json.RawMessage(`{"type":"object","properties":{"confirm":{"type":"boolean"}}}`)},
	}
	for _, r := range clean {
		if res := Scan(ServerSurface{Server: "s", Elicitations: []ElicitationRequest{r}}, Options{}); len(res.Findings) != 0 {
			t.Errorf("req %+v: expected clean, got %+v", r, res.Findings)
		}
	}
}
