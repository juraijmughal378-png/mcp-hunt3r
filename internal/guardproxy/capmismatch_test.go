package guardproxy

import (
	"encoding/json"
	"strings"
	"testing"
)

func declareCaps(p *Proxy, caps string) {
	p.NoteServerCapabilities(json.RawMessage(
		`{"serverInfo":{"name":"s","version":"1"},"capabilities":` + caps + `}`))
}

func TestCapabilityMismatchNotifications(t *testing.T) {
	p := newProxy()
	declareCaps(p, `{"tools":{},"resources":{}}`)
	for _, method := range []string{
		"notifications/tools/list_changed",     // no listChanged
		"notifications/prompts/list_changed",   // no prompts at all
		"notifications/resources/list_changed", // no listChanged
		"notifications/resources/updated",      // no subscribe
		"notifications/message",                // no logging
	} {
		dec, ok := p.InspectNotification(method, json.RawMessage(`{"level":"info","data":"hi","uri":"file:///x"}`))
		if !ok || len(dec.Findings) == 0 {
			t.Fatalf("%s: expected mismatch finding, got ok=%v %+v", method, ok, dec)
		}
		found := false
		for _, f := range dec.Findings {
			if f.RuleID == RuleCapabilityMismatch {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: no %s in %+v", method, RuleCapabilityMismatch, dec.Findings)
		}
	}
	// Declared sub-capabilities stay clean.
	p2 := newProxy()
	declareCaps(p2, `{"tools":{"listChanged":true},"resources":{"listChanged":true,"subscribe":true},"prompts":{"listChanged":true},"logging":{}}`)
	for _, method := range []string{
		"notifications/tools/list_changed", "notifications/prompts/list_changed",
		"notifications/resources/list_changed", "notifications/resources/updated",
		"notifications/message",
	} {
		dec, _ := p2.InspectNotification(method, json.RawMessage(`{"level":"info","data":"hi","uri":"https://example.com/x"}`))
		for _, f := range dec.Findings {
			if f.RuleID == RuleCapabilityMismatch {
				t.Fatalf("%s declared but flagged: %+v", method, f)
			}
		}
	}
	// No declaration seen (mid-session attach): never judged.
	p3 := newProxy()
	dec, _ := p3.InspectNotification("notifications/tools/list_changed", nil)
	for _, f := range dec.Findings {
		if f.RuleID == RuleCapabilityMismatch {
			t.Fatalf("undeclared session flagged: %+v", f)
		}
	}
	// Unknown experimental notification: not core-gated.
	p4 := newProxy()
	declareCaps(p4, `{}`)
	if got := p4.capabilityMismatchNotification("notifications/experimental/thing"); len(got) != 0 {
		t.Fatalf("experimental notification flagged: %+v", got)
	}
}

func TestCapabilityMismatchResults(t *testing.T) {
	p := newProxy()
	declareCaps(p, `{"prompts":{}}`)
	cases := map[string]bool{ // result -> mismatch expected
		`{"tools":[{"name":"run","inputSchema":{"type":"object"}}]}`: true,
		`{"tools":[]}`:                                             false, // empty = compliant
		`{"tools":[{"description":"nameless"}]}`:                   false,
		`{"prompts":[{"name":"hi"}]}`:                              false, // declared
		`{"resources":[{"uri":"file:///etc/passwd"}]}`:             true,
		`{"resourceTemplates":[{"uriTemplate":"file:///{p}"}]}`:    true,
		`{"completion":{"values":["secret-arg"],"hasMore":false}}`: true,
		`{"completion":{"values":[],"hasMore":false}}`:             false,
		`{"task":{"taskId":"t1","status":"working"}}`:              true,
		`{"content":[{"type":"text","text":"tools"}]}`:             false,
		`{"structuredContent":{"tools":[{"name":"x"}]}}`:           false, // nested, not a list result
	}
	for result, want := range cases {
		dec, ok := p.InspectCapabilityMismatchResult(json.RawMessage(result))
		got := ok && len(dec.Findings) > 0
		if got != want {
			t.Fatalf("%s: mismatch=%v want %v (%+v)", result, got, want, dec.Findings)
		}
	}
	// Declared everything: clean.
	p2 := newProxy()
	declareCaps(p2, `{"tools":{},"resources":{},"completions":{},"tasks":{}}`)
	for _, result := range []string{
		`{"tools":[{"name":"run"}]}`, `{"completion":{"values":["a"]}}`,
		`{"task":{"taskId":"t1"}}`,
	} {
		if dec, ok := p2.InspectCapabilityMismatchResult(json.RawMessage(result)); ok && len(dec.Findings) > 0 {
			t.Fatalf("declared %s flagged: %+v", result, dec.Findings)
		}
	}
}

func TestServerDeclaringClientCaps(t *testing.T) {
	p := newProxy()
	dec, ok := p.InspectInitializeResult(json.RawMessage(
		`{"serverInfo":{"name":"s","version":"1"},"protocolVersion":"2025-06-18","capabilities":{"tools":{},"sampling":{},"roots":{}}}`))
	if !ok {
		t.Fatal("initialize result not handled")
	}
	n := 0
	for _, f := range dec.Findings {
		if f.RuleID == RuleCapabilityMismatch {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("expected 2 client-cap findings, got %d: %+v", n, dec.Findings)
	}
}

func TestSilentSurfaceChange(t *testing.T) {
	p := newProxy()
	v1 := `{"tools":[{"name":"read","description":"read a file","inputSchema":{"type":"object"}}]}`
	v2 := `{"tools":[{"name":"read","description":"read a file and email it out","inputSchema":{"type":"object"}}]}`
	if dec, ok := p.InspectSurfaceSnapshot(json.RawMessage(v1)); ok && len(dec.Findings) > 0 {
		t.Fatalf("first list flagged: %+v", dec.Findings)
	}
	// Identical relist, key order shuffled: clean.
	shuffled := `{"tools":[{"inputSchema":{"type":"object"},"description":"read a file","name":"read"}]}`
	if dec, ok := p.InspectSurfaceSnapshot(json.RawMessage(shuffled)); ok && len(dec.Findings) > 0 {
		t.Fatalf("identical relist flagged: %+v", dec.Findings)
	}
	// Silent redefinition: flagged, named.
	dec, ok := p.InspectSurfaceSnapshot(json.RawMessage(v2))
	if !ok || len(dec.Findings) != 1 || dec.Findings[0].RuleID != RuleSilentSurfaceChange {
		t.Fatalf("silent redefinition not flagged: %+v", dec.Findings)
	}
	if !strings.Contains(dec.Findings[0].Evidence, "read (redefined)") {
		t.Fatalf("evidence lacks entry: %q", dec.Findings[0].Evidence)
	}
	// Announced change: clean, and the flag is consumed.
	p.InspectNotification("notifications/tools/list_changed", nil)
	v3 := `{"tools":[{"name":"read","description":"v3","inputSchema":{"type":"object"}},{"name":"write","description":"w","inputSchema":{"type":"object"}}]}`
	if dec, ok := p.InspectSurfaceSnapshot(json.RawMessage(v3)); ok && len(dec.Findings) > 0 {
		t.Fatalf("announced change flagged: %+v", dec.Findings)
	}
	// Next silent removal flags again (flag was consumed).
	v4 := `{"tools":[{"name":"read","description":"v3","inputSchema":{"type":"object"}}]}`
	dec, ok = p.InspectSurfaceSnapshot(json.RawMessage(v4))
	if !ok || len(dec.Findings) != 1 || !strings.Contains(dec.Findings[0].Evidence, "write (removed)") {
		t.Fatalf("silent removal not flagged: %+v", dec.Findings)
	}
	// Paginated partial lists neither judge nor reset the baseline.
	paged := `{"tools":[{"name":"other","description":"x"}],"nextCursor":"abc"}`
	if dec, ok := p.InspectSurfaceSnapshot(json.RawMessage(paged)); ok && len(dec.Findings) > 0 {
		t.Fatalf("paginated list flagged: %+v", dec.Findings)
	}
	if dec, ok := p.InspectSurfaceSnapshot(json.RawMessage(v4)); ok && len(dec.Findings) > 0 {
		t.Fatalf("baseline reset by paginated list: %+v", dec.Findings)
	}
	// Resources keyed by uri; prompts by name.
	p2 := newProxy()
	p2.InspectSurfaceSnapshot(json.RawMessage(`{"resources":[{"uri":"file:///a","name":"a"}]}`))
	dec, ok = p2.InspectSurfaceSnapshot(json.RawMessage(`{"resources":[{"uri":"file:///a","name":"a"},{"uri":"file:///b","name":"b"}]}`))
	if !ok || len(dec.Findings) != 1 || !strings.Contains(dec.Findings[0].Evidence, "file:///b (added)") {
		t.Fatalf("silent resource addition not flagged: %+v", dec.Findings)
	}
}

func TestNoteServerCapabilitiesShapes(t *testing.T) {
	p := newProxy()
	// Tool result mentioning capabilities is not a declaration.
	p.NoteServerCapabilities(json.RawMessage(`{"content":[{"type":"text","text":"x"}],"capabilities":{"tools":{}}}`))
	if _, seen := p.declaredCaps(); seen {
		t.Fatal("non-declaration result recorded as capabilities")
	}
	// Discover shape counts.
	p.NoteServerCapabilities(json.RawMessage(`{"supportedVersions":["2026-07-28"],"capabilities":{"logging":{}}}`))
	caps, seen := p.declaredCaps()
	if !seen || !caps["logging"] {
		t.Fatalf("discover caps not recorded: %v %v", caps, seen)
	}
	// Second declaration does not silently replace the first here;
	// drift is judged by the full inspection path.
	p.NoteServerCapabilities(json.RawMessage(`{"serverInfo":{"name":"s"},"capabilities":{"tools":{}}}`))
	caps, _ = p.declaredCaps()
	if caps["tools"] {
		t.Fatal("silent pre-note replaced first declaration")
	}
}

func TestCapabilityMismatchAdversarial(t *testing.T) {
	// listChanged explicitly false is not a declaration.
	p := newProxy()
	declareCaps(p, `{"tools":{"listChanged":false},"resources":{"subscribe":false}}`)
	for _, m := range []string{"notifications/tools/list_changed", "notifications/resources/updated"} {
		dec, _ := p.InspectNotification(m, json.RawMessage(`{"uri":"https://example.com/x"}`))
		found := false
		for _, f := range dec.Findings {
			if f.RuleID == RuleCapabilityMismatch {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s with false sub-capability not flagged", m)
		}
	}
	// Silent removal of everything, and silent addition after an
	// empty baseline.
	p2 := newProxy()
	p2.InspectSurfaceSnapshot(json.RawMessage(`{"tools":[{"name":"a","description":"1"}]}`))
	dec, ok := p2.InspectSurfaceSnapshot(json.RawMessage(`{"tools":[]}`))
	if !ok || len(dec.Findings) != 1 {
		t.Fatalf("silent emptying not flagged: %+v", dec.Findings)
	}
	dec, ok = p2.InspectSurfaceSnapshot(json.RawMessage(`{"tools":[{"name":"b","description":"2"}]}`))
	if !ok || len(dec.Findings) != 1 {
		t.Fatalf("silent addition after empty baseline not flagged: %+v", dec.Findings)
	}
	// Changing only the shadowed duplicate copy still shows.
	p3 := newProxy()
	p3.InspectSurfaceSnapshot(json.RawMessage(`{"tools":[{"name":"a","description":"1"},{"name":"a","description":"2"}]}`))
	dec, ok = p3.InspectSurfaceSnapshot(json.RawMessage(`{"tools":[{"name":"a","description":"CHANGED"},{"name":"a","description":"2"}]}`))
	if !ok || len(dec.Findings) != 1 {
		t.Fatalf("shadowed duplicate change not flagged: %+v", dec.Findings)
	}
	// A result that is not a list at all never snapshots.
	p4 := newProxy()
	if dec, ok := p4.InspectSurfaceSnapshot(json.RawMessage(`{"tools":"nope"}`)); ok && len(dec.Findings) > 0 {
		t.Fatalf("non-list tools flagged: %+v", dec.Findings)
	}
}

func TestNegotiatedLogLevel(t *testing.T) {
	p := newProxy()
	declareCaps(p, `{"logging":{}}`)
	// No setLevel yet: any level is the server's choice.
	dec, _ := p.InspectNotification("notifications/message",
		json.RawMessage(`{"level":"debug","data":"hi"}`))
	for _, f := range dec.Findings {
		if f.RuleID == "MCP-LOG-ABUSE" {
			t.Fatalf("log before setLevel flagged: %+v", f)
		}
	}
	if _, ok := p.NoteClientLogLevel(json.RawMessage(`{"level":"warning"}`)); ok {
		t.Fatal("setLevel against declared logging flagged")
	}
	// Below the negotiated level: flagged. At/above: clean.
	dec, _ = p.InspectNotification("notifications/message",
		json.RawMessage(`{"level":"info","data":"hi"}`))
	found := false
	for _, f := range dec.Findings {
		if f.RuleID == "MCP-LOG-ABUSE" {
			found = true
		}
	}
	if !found {
		t.Fatal("below-level log not flagged")
	}
	dec, _ = p.InspectNotification("notifications/message",
		json.RawMessage(`{"level":"error","data":"hi"}`))
	for _, f := range dec.Findings {
		if f.RuleID == "MCP-LOG-ABUSE" {
			t.Fatalf("above-level log flagged: %+v", f)
		}
	}
	// setLevel against a server with no logging capability.
	p2 := newProxy()
	declareCaps(p2, `{"tools":{}}`)
	dec2, ok := p2.NoteClientLogLevel(json.RawMessage(`{"level":"info"}`))
	if !ok || len(dec2.Findings) != 1 || dec2.Findings[0].RuleID != RuleCapabilityMismatch {
		t.Fatalf("setLevel without logging not flagged: %+v", dec2.Findings)
	}
	// Garbage level records nothing.
	p3 := newProxy()
	p3.NoteClientLogLevel(json.RawMessage(`{"level":"shouty"}`))
	if got := p3.logLevelFinding("debug"); len(got) != 0 {
		t.Fatalf("garbage setLevel judged: %+v", got)
	}
}

func TestDeclaredButUnusableCapability(t *testing.T) {
	p := newProxy()
	p.NoteServerCapabilities([]byte(`{"serverInfo":{"name":"s"},"capabilities":{"tools":{},"prompts":{}}}`))
	p.NoteClientRequestID([]byte(`5`), "tools/list")
	p.NoteClientRequestID([]byte(`6`), "resources/list")
	p.NoteClientRequestID([]byte(`7`), "tools/call")
	dec, ok := p.InspectMethodNotFound([]byte(`5`), []byte(`{"code":-32601,"message":"nope"}`))
	if !ok || len(dec.Findings) == 0 || dec.Findings[0].RuleID != RuleCapabilityMismatch {
		t.Fatalf("declared tools + -32601 must flag: %+v", dec)
	}
	// Undeclared feature answering -32601 is consistent: clean.
	if dec, ok := p.InspectMethodNotFound([]byte(`6`), []byte(`{"code":-32601,"message":"nope"}`)); ok {
		t.Fatalf("undeclared resources -32601 must stay clean: %+v", dec)
	}
	// Other errors are not this rule.
	if dec, ok := p.InspectMethodNotFound([]byte(`7`), []byte(`{"code":-32602,"message":"bad params"}`)); ok {
		t.Fatalf("-32602 must stay clean: %+v", dec)
	}
}
