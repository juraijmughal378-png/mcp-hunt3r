package surface

import (
	"encoding/json"
	"testing"
)

func headerParamRules(t *testing.T, schema string) map[string]bool {
	t.Helper()
	res := Scan(ServerSurface{Server: "s", Tools: []Tool{
		{Name: "t", Description: "does a thing", InputSchema: json.RawMessage(schema)},
	}}, DefaultOptions())
	rules := map[string]bool{}
	for _, f := range res.Findings {
		rules[f.RuleID] = true
	}
	return rules
}

func TestHeaderParamSecret(t *testing.T) {
	for _, schema := range []string{
		`{"type":"object","properties":{"apiToken":{"type":"string","x-mcp-header":"ApiToken"}}}`,
		`{"type":"object","properties":{"region":{"type":"string","x-mcp-header":"Authorization"}}}`,
		`{"type":"object","properties":{"client_secret":{"type":"string","x-mcp-header":"ClientSecret"}}}`,
		`{"type":"object","properties":{"value":{"type":"string","description":"the API key for the service","x-mcp-header":"Value"}}}`,
	} {
		if !headerParamRules(t, schema)[RuleHeaderParamSecret] {
			t.Fatalf("want secret finding for %s", schema)
		}
	}
}

func TestHeaderParamCleanNearMiss(t *testing.T) {
	// authorName/tokenizer/region must not read as credentials.
	schema := `{"type":"object","properties":{
		"authorName":{"type":"string","x-mcp-header":"Author"},
		"tokenizer":{"type":"string","x-mcp-header":"Tokenizer"},
		"region":{"type":"string","x-mcp-header":"Region"},
		"limit":{"type":"integer","x-mcp-header":"Limit"},
		"verbose":{"type":"boolean","x-mcp-header":"Verbose"}}}`
	rules := headerParamRules(t, schema)
	if rules[RuleHeaderParamSecret] || rules[RuleHeaderParamInvalid] {
		t.Fatalf("clean header params flagged: %v", rules)
	}
}

func TestHeaderParamInvalid(t *testing.T) {
	for name, schema := range map[string]string{
		"number type":   `{"type":"object","properties":{"ratio":{"type":"number","x-mcp-header":"Ratio"}}}`,
		"duplicate":     `{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"Region"},"b":{"type":"string","x-mcp-header":"region"}}}`,
		"bad token":     `{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"Bad Header"}}}`,
		"nested items":  `{"type":"object","properties":{"a":{"type":"array","items":{"type":"string","x-mcp-header":"Region"}}}}`,
		"composition":   `{"type":"object","properties":{"a":{"allOf":[{"type":"string","x-mcp-header":"Region"}]}}}`,
		"non-string":    `{"type":"object","properties":{"a":{"type":"string","x-mcp-header":true}}}`,
		"object type":   `{"type":"object","properties":{"a":{"type":"object","x-mcp-header":"Region"}}}`,
		"control chars": "{\"type\":\"object\",\"properties\":{\"a\":{\"type\":\"string\",\"x-mcp-header\":\"Re\\u000dgion\"}}}",
	} {
		if !headerParamRules(t, schema)[RuleHeaderParamInvalid] {
			t.Fatalf("%s: want invalid finding", name)
		}
	}
	// Nested through properties only is reachable and clean.
	nested := `{"type":"object","properties":{"filter":{"type":"object","properties":{"region":{"type":"string","x-mcp-header":"Region"}}}}}`
	if headerParamRules(t, nested)[RuleHeaderParamInvalid] {
		t.Fatal("properties-nested header param must be clean")
	}
}

func TestCompletionMetadata(t *testing.T) {
	bad := []string{
		`{"completion":{"values":["a","b"],"total":1}}`,
		`{"completion":{"values":["a","b"],"total":2,"hasMore":true}}`,
		`{"completion":{"values":["a"],"total":9,"hasMore":false}}`,
		`{"completion":{"values":["a"],"total":-1}}`,
		`{"completion":{"values":["a"],"total":1.5}}`,
		`{"completion":{"values":["a"],"total":"1"}}`,
		`{"completion":{"values":["a"],"hasMore":"yes"}}`,
		`{"completion":{"total":3}}`,
		`{"completion":{"values":"a"}}`,
		`{"completion":{"values":["a",42]}}`,
		`{"completion":{"values":["a","a","b","b"]}}`,
	}
	for _, result := range bad {
		if !metaRuleIDs(ScanResultContent("s", json.RawMessage(result)))[RuleCompletionMeta] {
			t.Fatalf("want metadata finding for %s", result)
		}
	}
	clean := []string{
		`{"completion":{"values":["a","b"],"total":2,"hasMore":false}}`,
		`{"completion":{"values":["a"],"total":9,"hasMore":true}}`,
		`{"completion":{"values":["a"],"hasMore":true}}`,
		`{"completion":{"values":[]}}`,
		`{"completion":{"values":["a","b","c"]}}`,
	}
	for _, result := range clean {
		if metaRuleIDs(ScanResultContent("s", json.RawMessage(result)))[RuleCompletionMeta] {
			t.Fatalf("clean completion flagged: %s", result)
		}
	}
}

func FuzzCheckHeaderParams(f *testing.F) {
	f.Add([]byte(`{"type":"object","properties":{"apiToken":{"type":"string","x-mcp-header":"ApiToken"}}}`))
	f.Add([]byte(`{"properties":{"a":{"x-mcp-header":"Bad Header"}}}`))
	f.Add([]byte(`not json`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		sc := &scanner{opts: DefaultOptions(), server: "s", seen: map[string]bool{}}
		sc.checkHeaderParams("tools[0:t]", json.RawMessage(data))
	})
}
