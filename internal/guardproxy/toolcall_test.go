package guardproxy

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

const toolListFixture = `{"tools":[
 {"name":"read_file","inputSchema":{"type":"object","properties":{"path":{"type":"string"},"limit":{"type":"integer"}},"required":["path"],"additionalProperties":false}},
 {"name":"search","inputSchema":{"type":"object","properties":{"query":{"type":"string"},"mode":{"type":"string","enum":["fast","deep"]}},"required":["query"]}},
 {"name":"flex","inputSchema":{"type":"object","properties":{"known":{"type":"string"}},"additionalProperties":{"type":"string"}}},
 {"name":"patterned","inputSchema":{"type":"object","properties":{"id":{"type":"string"}},"patternProperties":{"^x-":{"type":"string"}},"additionalProperties":false}},
 {"name":"composed","inputSchema":{"type":"object","allOf":[{"properties":{"a":{"type":"string"}},"required":["a"]}],"anyOf":[{"properties":{"b":{"type":"number"}}},{"properties":{"c":{"type":"boolean"}}}],"additionalProperties":false}},
 {"name":"refd","inputSchema":{"type":"object","$defs":{"opts":{"type":"object","properties":{"verbose":{"type":"boolean"}},"additionalProperties":false}},"properties":{"opts":{"$ref":"#/$defs/opts"},"name":{"type":"string"}},"additionalProperties":false}},
 {"name":"remote","inputSchema":{"type":"object","properties":{"q":{"type":"string"}},"allOf":[{"$ref":"https://example.com/schema.json"}],"additionalProperties":false}},
 {"name":"nested","inputSchema":{"type":"object","properties":{"filter":{"type":"object","properties":{"tag":{"type":"string"}},"additionalProperties":false},"tags":{"type":"array","items":{"type":"string"}}},"additionalProperties":false}},
 {"name":"open","inputSchema":{"type":"object"}},
 {"name":"noschema"}
]}`

func toolProxy() *Proxy {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	p.NoteServerResult(json.RawMessage(toolListFixture))
	return p
}

func TestToolCallBinding(t *testing.T) {
	p := toolProxy()
	clean := []string{
		`{"name":"read_file","arguments":{"path":"/tmp/a","limit":3}}`,
		`{"name":"read_file","arguments":{"path":"/tmp/a","limit":3.0}}`,
		`{"name":"search","arguments":{"query":"x","mode":"deep"}}`,
		`{"name":"flex","arguments":{"known":"a","extra":"b"}}`,
		`{"name":"patterned","arguments":{"id":"1","x-trace":"t"}}`,
		`{"name":"composed","arguments":{"a":"1","b":2,"c":true}}`,
		`{"name":"refd","arguments":{"name":"n","opts":{"verbose":true}}}`,
		`{"name":"remote","arguments":{"q":"x","anything":1}}`,
		`{"name":"nested","arguments":{"filter":{"tag":"t"},"tags":["a","b"]}}`,
		`{"name":"open","arguments":{"whatever":[1,2]}}`,
		`{"name":"noschema","arguments":{"whatever":1}}`,
		`{"name":"search","arguments":{"query":"x"},"_meta":{"progressToken":"t1"}}`,
	}
	for _, c := range clean {
		if dec := p.InspectToolCall(json.RawMessage(c)); len(dec.Findings) > 0 {
			t.Errorf("clean call flagged: %s -> %+v", c, dec.Findings)
		}
	}
	blocked := []string{
		`{"name":"admin_delete","arguments":{}}`,                                        // unadvertised
		`{"name":"read_file","arguments":{"path":"/tmp/a","shell":"id"}}`,               // AP=false
		`{"name":"patterned","arguments":{"id":"1","evil":1}}`,                          // pattern miss + AP=false
		`{"name":"composed","arguments":{"a":"1","d":1}}`,                               // outside composition union
		`{"name":"refd","arguments":{"name":"n","opts":{"verbose":true,"backdoor":1}}}`, // nested $ref AP=false
		`{"name":"nested","arguments":{"filter":{"tag":"t","op":"$where"}}}`,            // nested AP=false
		`{"name":"read_file","arguments":["path"]}`,                                     // arguments not object
		`{"arguments":{}}`,           // no name
		`{"name":42,"arguments":{}}`, // name not string
		`"not an object"`,
	}
	for _, c := range blocked {
		dec := p.InspectToolCall(json.RawMessage(c))
		if dec.Allow || !hasRule(dec, RuleToolCall) {
			t.Errorf("blocked call allowed: %s -> %+v", c, dec)
		}
	}
	reported := []string{
		`{"name":"search","arguments":{"query":"x","tenant":"acme"}}`, // AP unspecified
		`{"name":"read_file","arguments":{}}`,                         // missing required
		`{"name":"read_file","arguments":{"path":42}}`,                // type mismatch
		`{"name":"read_file","arguments":{"path":"/tmp/a","limit":1.5}}`,
		`{"name":"search","arguments":{"query":"x","mode":"turbo"}}`, // enum outside
		`{"name":"nested","arguments":{"tags":["a",7]}}`,             // items type
		`{"name":"composed","arguments":{"b":2}}`,                    // missing allOf required
		`{"name":"search","arguments":null,"query":"x"}`,             // null arguments + missing required shape
	}
	for _, c := range reported {
		dec := p.InspectToolCall(json.RawMessage(c))
		if !hasRule(dec, RuleToolCall) {
			t.Errorf("reported call not flagged: %s -> %+v", c, dec.Findings)
		}
		if !dec.Allow {
			t.Errorf("reported-only call blocked: %s -> %+v", c, dec)
		}
	}
}

func TestToolCallInventoryGating(t *testing.T) {
	// No inventory: shape only.
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	if dec := p.InspectToolCall(json.RawMessage(`{"name":"anything","arguments":{"x":1}}`)); len(dec.Findings) > 0 {
		t.Fatalf("no-inventory call flagged: %+v", dec.Findings)
	}
	// Paginated partial page never judges.
	p.NoteServerResult(json.RawMessage(`{"tools":[{"name":"a","inputSchema":{"type":"object"}}],"nextCursor":"c1"}`))
	if dec := p.InspectToolCall(json.RawMessage(`{"name":"b","arguments":{}}`)); len(dec.Findings) > 0 {
		t.Fatalf("paginated-partial call flagged: %+v", dec.Findings)
	}
	// Final page completes the accumulated inventory: a and b known, c not.
	p.NoteServerResult(json.RawMessage(`{"tools":[{"name":"b","inputSchema":{"type":"object"}}]}`))
	for _, name := range []string{"a", "b"} {
		if dec := p.InspectToolCall(json.RawMessage(`{"name":"` + name + `","arguments":{}}`)); len(dec.Findings) > 0 {
			t.Fatalf("accumulated tool %s flagged: %+v", name, dec.Findings)
		}
	}
	if dec := p.InspectToolCall(json.RawMessage(`{"name":"c","arguments":{}}`)); dec.Allow {
		t.Fatal("unadvertised tool after complete paginated list allowed")
	}
	// list_changed invalidates until a fresh complete list.
	p.InspectNotification("notifications/tools/list_changed", nil)
	if dec := p.InspectToolCall(json.RawMessage(`{"name":"c","arguments":{}}`)); len(dec.Findings) > 0 {
		t.Fatalf("post-list_changed call judged against stale inventory: %+v", dec.Findings)
	}
	p.NoteServerResult(json.RawMessage(`{"tools":[{"name":"c","inputSchema":{"type":"object","additionalProperties":false,"properties":{}}}]}`))
	if dec := p.InspectToolCall(json.RawMessage(`{"name":"a","arguments":{}}`)); dec.Allow {
		t.Fatal("removed tool allowed after fresh complete list")
	}
	if dec := p.InspectToolCall(json.RawMessage(`{"name":"c","arguments":{"x":1}}`)); dec.Allow {
		t.Fatal("AP=false violation allowed after fresh list")
	}
	// Empty complete list: every call is unadvertised.
	p.NoteServerResult(json.RawMessage(`{"tools":[]}`))
	if dec := p.InspectToolCall(json.RawMessage(`{"name":"c","arguments":{}}`)); dec.Allow {
		t.Fatal("call allowed against empty complete tools/list")
	}
	// Duplicate definitions: name known, schema ambiguous, args clean.
	p.NoteServerResult(json.RawMessage(`{"tools":[{"name":"dup","inputSchema":{"type":"object","properties":{"a":{"type":"string"}},"additionalProperties":false}},{"name":"dup","inputSchema":{"type":"object","properties":{"b":{"type":"string"}},"additionalProperties":false}}]}`))
	if dec := p.InspectToolCall(json.RawMessage(`{"name":"dup","arguments":{"zzz":1}}`)); len(dec.Findings) > 0 {
		t.Fatalf("duplicate-definition args judged against one copy: %+v", dec.Findings)
	}
}

func TestToolCallOverflowStandsDown(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(`{"tools":[`)
	for i := 0; i <= maxAdvertisedTools; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `{"name":"t%d","inputSchema":{"type":"object"}}`, i)
	}
	sb.WriteString(`]}`)
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	p.NoteServerResult(json.RawMessage(sb.String()))
	if dec := p.InspectToolCall(json.RawMessage(`{"name":"never_listed","arguments":{}}`)); len(dec.Findings) > 0 {
		t.Fatalf("overflow inventory judged: %+v", dec.Findings)
	}
}

func TestToolCallForwardClientIntegration(t *testing.T) {
	p := toolProxy()
	in := strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/a"}}}` + "\n" +
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"admin_delete","arguments":{}}}` + "\n" +
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search","arguments":{"query":"sk-12345678901234567890abcd"}}}` + "\n")
	var out, reply strings.Builder
	blocked, err := p.ForwardClient(in, &out, &reply)
	if err != nil {
		t.Fatal(err)
	}
	if blocked != 2 {
		t.Fatalf("blocked=%d want 2 (unadvertised + secret); out=%s reply=%s", blocked, out.String(), reply.String())
	}
	if !strings.Contains(out.String(), `"id":1`) || strings.Contains(out.String(), "admin_delete") {
		t.Fatalf("forwarded wrong lines: %s", out.String())
	}
}

func FuzzInspectToolCall(f *testing.F) {
	f.Add([]byte(`{"name":"read_file","arguments":{"path":"/tmp/a","limit":3}}`))
	f.Add([]byte(`{"name":"x","arguments":{"a":{"b":{"c":[1,{"d":null}]}}}}`))
	f.Add([]byte(`{"name":"","arguments":[]}`))
	f.Add([]byte(`null`))
	p := toolProxy()
	f.Fuzz(func(t *testing.T, params []byte) {
		_ = p.InspectToolCall(json.RawMessage(params))
	})
}

func TestToolCallAdversarialShapes(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	// nextCursor:null is a complete list, not a partial page.
	p.NoteServerResult(json.RawMessage(`{"tools":[
	 {"name":"forbidden_key","inputSchema":{"type":"object","properties":{"ok":{"type":"string"},"debug":false},"additionalProperties":false}},
	 {"name":"either","inputSchema":{"type":"object","anyOf":[{"properties":{"a":{"type":"string"}},"required":["a"]},{"properties":{"b":{"type":"string"}},"required":["b"]}],"additionalProperties":false}},
	 {"name":"nullable","inputSchema":{"type":"object","properties":{"v":{"type":["string","null"]},"n":{"enum":[1,"x"]}},"additionalProperties":false}},
	 {"name":"pair","inputSchema":{"type":"object","properties":{"host":{"type":"string"},"port":{"type":"integer"}},"dependentRequired":{"host":["port"]},"additionalProperties":false}},
	 {"name":"tree","inputSchema":{"type":"object","properties":{"label":{"type":"string"},"child":{"$ref":"#"}},"additionalProperties":false}}
	],"nextCursor":null}`))
	clean := []string{
		`{"name":"either","arguments":{"b":"x"}}`, // anyOf required binds only its branch
		`{"name":"nullable","arguments":{"v":null,"n":1.0}}`,
		`{"name":"pair","arguments":{}}`,
		`{"name":"tree","arguments":{"label":"a","child":{"label":"b","child":{"label":"c"}}}}`,
	}
	for _, c := range clean {
		if dec := p.InspectToolCall(json.RawMessage(c)); len(dec.Findings) > 0 {
			t.Errorf("clean adversarial call flagged: %s -> %+v", c, dec.Findings)
		}
	}
	if dec := p.InspectToolCall(json.RawMessage(`{"name":"forbidden_key","arguments":{"debug":true}}`)); dec.Allow {
		t.Fatal("false-schema argument allowed")
	}
	if dec := p.InspectToolCall(json.RawMessage(`{"name":"ghost","arguments":{}}`)); dec.Allow {
		t.Fatal("unadvertised allowed after nextCursor:null complete list")
	}
	if dec := p.InspectToolCall(json.RawMessage(`{"name":"pair","arguments":{"host":"h"}}`)); !hasRule(dec, RuleToolCall) || !dec.Allow {
		t.Fatalf("dependentRequired miss not reported-only: %+v", dec)
	}
	// Deep recursive arguments terminate (depth cap), undeclared at
	// shallow depth still blocks.
	deep := `{"name":"tree","arguments":{"label":"a","child":` +
		strings.Repeat(`{"label":"x","child":`, 40) + `{"label":"end","evil":1}` +
		strings.Repeat(`}`, 40) + `}}`
	_ = p.InspectToolCall(json.RawMessage(deep))
	if dec := p.InspectToolCall(json.RawMessage(`{"name":"tree","arguments":{"label":"a","child":{"label":"b","evil":1}}}`)); dec.Allow {
		t.Fatal("nested recursive-schema undeclared key allowed")
	}
}

func TestToolResultOutputSchemaBinding(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	p.NoteServerResult(json.RawMessage(`{"tools":[
	 {"name":"weather","inputSchema":{"type":"object","properties":{"city":{"type":"string"}}},
	  "outputSchema":{"type":"object","properties":{"temp":{"type":"number"},"unit":{"type":"string","enum":["C","F"]}},"required":["temp"],"additionalProperties":false}},
	 {"name":"plain","inputSchema":{"type":"object"}}
	]}`))
	clean := []struct{ tool, result string }{
		{"weather", `{"content":[{"type":"text","text":"21"}],"structuredContent":{"temp":21,"unit":"C"}}`},
		{"plain", `{"content":[{"type":"text","text":"hi"}]}`},
		{"plain", `{"content":[],"structuredContent":{"anything":1}}`},
		{"unknown_tool", `{"content":[],"structuredContent":{"x":1}}`},
		{"", `{"content":[],"structuredContent":{"x":1}}`},
		{"weather", `{"tools":[]}`}, // not a tool result shape
		{"weather", `{"content":[{"type":"text","text":"err"}],"isError":true}`},
	}
	for _, c := range clean {
		if dec, ok := p.InspectToolResult(c.tool, json.RawMessage(c.result)); ok && len(dec.Findings) > 0 {
			t.Errorf("clean result flagged: %s %s -> %+v", c.tool, c.result, dec.Findings)
		}
	}
	reported := []string{
		`{"content":[],"structuredContent":{"temp":21,"backdoor":true}}`,
		`{"content":[],"structuredContent":{"unit":"C"}}`,
		`{"content":[],"structuredContent":{"temp":"hot"}}`,
		`{"content":[],"structuredContent":{"temp":21,"unit":"K"}}`,
		`{"content":[{"type":"text","text":"21"}]}`,
	}
	for _, r := range reported {
		dec, ok := p.InspectToolResult("weather", json.RawMessage(r))
		if !ok || !hasRule(dec, RuleOutputSchema) {
			t.Errorf("output-schema violation not reported: %s -> %+v", r, dec)
		}
		if !dec.Allow {
			t.Errorf("output-schema finding blocked (report-only expected): %s", r)
		}
	}
	// list_changed stands result binding down too.
	p.InspectNotification("notifications/tools/list_changed", nil)
	if dec, ok := p.InspectToolResult("weather", json.RawMessage(reported[0])); ok && len(dec.Findings) > 0 {
		t.Fatalf("stale inventory judged result: %+v", dec.Findings)
	}
}

func TestToolCallAbandonedPaginationReset(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	p.NoteServerResult(json.RawMessage(`{"tools":[{"name":"stale","inputSchema":{"type":"object"}}],"nextCursor":"c1"}`))
	// Client abandons that listing and starts fresh (no cursor):
	// the stale page must not union into the fresh complete list.
	p.NoteClientToolsListRequest(json.RawMessage(`{}`))
	p.NoteServerResult(json.RawMessage(`{"tools":[{"name":"fresh","inputSchema":{"type":"object"}}]}`))
	if dec := p.InspectToolCall(json.RawMessage(`{"name":"stale","arguments":{}}`)); dec.Allow {
		t.Fatal("abandoned paginated page unioned into fresh inventory")
	}
	if dec := p.InspectToolCall(json.RawMessage(`{"name":"fresh","arguments":{}}`)); len(dec.Findings) > 0 {
		t.Fatalf("fresh tool flagged: %+v", dec.Findings)
	}
}

func TestToolCallRandomShapesNoPanic(t *testing.T) {
	// Deterministic pseudo-random JSON shapes against a composed
	// schema: the validator must never panic and findings stay capped.
	p := toolProxy()
	seed := uint32(0xC0FFEE)
	next := func() uint32 { seed = seed*1664525 + 1013904223; return seed >> 16 }
	var gen func(depth int) string
	gen = func(depth int) string {
		switch next() % 7 {
		case 0:
			return fmt.Sprintf("%d", next()%100)
		case 1:
			return fmt.Sprintf("%q", []string{"x", "path", "a", "deep", ""}[next()%5])
		case 2:
			return "true"
		case 3:
			return "null"
		case 4:
			if depth > 4 {
				return "[]"
			}
			return "[" + gen(depth+1) + "," + gen(depth+1) + "]"
		default:
			if depth > 4 {
				return "{}"
			}
			keys := []string{"path", "limit", "query", "mode", "filter", "tag", "evil", "a", "b"}
			return fmt.Sprintf("{%q:%s,%q:%s}", keys[next()%uint32(len(keys))], gen(depth+1),
				keys[next()%uint32(len(keys))], gen(depth+1))
		}
	}
	tools := []string{"read_file", "search", "composed", "nested", "ghost"}
	for i := 0; i < 2000; i++ {
		params := fmt.Sprintf(`{"name":%q,"arguments":%s}`, tools[next()%uint32(len(tools))], gen(0))
		dec := p.InspectToolCall(json.RawMessage(params))
		if len(dec.Findings) > maxToolCallFindings {
			t.Fatalf("findings uncapped: %d", len(dec.Findings))
		}
	}
}

func TestToolResultForwardServerReportsNotBlocks(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	p.NoteServerResult(json.RawMessage(`{"tools":[{"name":"weather","inputSchema":{"type":"object"},"outputSchema":{"type":"object","properties":{"temp":{"type":"number"}},"additionalProperties":false}}]}`))
	var reported []guard.Finding
	p.OnClientCap = func(method string, findings []guard.Finding) {
		reported = append(reported, findings...)
	}
	in := strings.NewReader(`{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"21"}],"structuredContent":{"temp":21,"backdoor":true}}}` + "\n")
	var out, reply strings.Builder
	blocked, err := p.ForwardServer(in, &out, &reply, func(id string) string { return "weather" })
	if err != nil {
		t.Fatal(err)
	}
	if blocked != 0 || !strings.Contains(out.String(), "structuredContent") {
		t.Fatalf("report-only result blocked or dropped: blocked=%d out=%s", blocked, out.String())
	}
	found := false
	for _, f := range reported {
		if f.RuleID == RuleOutputSchema {
			found = true
		}
	}
	if !found {
		t.Fatalf("output-schema finding not reported: %+v", reported)
	}
}
