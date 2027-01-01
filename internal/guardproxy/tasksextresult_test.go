package guardproxy

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const taskHandle = `{"resultType":"task","taskId":"secret-handle","status":"working","ttlMs":3600000,"pollIntervalMs":1000}`

func registerModern(t *testing.T, p *Proxy, id, method, caps string) {
	t.Helper()
	params := json.RawMessage(`{"name":"x","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":` + caps + `}}`)
	p.InspectClientRequestID(json.RawMessage(id), method, params)
	p.InspectClientRequestMeta(json.RawMessage(id), method, params)
}

func TestServerTaskHandleUndeclaredBlocks(t *testing.T) {
	for _, caps := range []string{`{}`, `{"extensions":{}}`,
		`{"extensions":{"io.modelcontextprotocol/tasks":null}}`,
		`{"extensions":{"io.modelcontextprotocol/tasks":"yes"}}`,
		`{"tasks":{}}`} {
		p := newProxy()
		registerModern(t, p, "2", "tools/call", caps)
		dec, ok := p.InspectServerTasksExtensionResult(json.RawMessage("2"), json.RawMessage(taskHandle))
		if !ok || dec.Allow || len(dec.Findings) != 1 || dec.Findings[0].Severity != "high" ||
			dec.Findings[0].RuleID != RuleEraConfusion {
			t.Fatalf("caps %s: %+v ok=%v", caps, dec, ok)
		}
		if strings.Contains(dec.Findings[0].Evidence+dec.Findings[0].Message, "secret-handle") {
			t.Fatalf("evidence leaks taskId: %+v", dec.Findings[0])
		}
	}
	// Missing caps entirely: declares nothing, handle still blocks.
	p := newProxy()
	params := json.RawMessage(`{"name":"x","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)
	p.InspectClientRequestID(json.RawMessage("2"), "tools/call", params)
	p.InspectClientRequestMeta(json.RawMessage("2"), "tools/call", params)
	if dec, ok := p.InspectServerTasksExtensionResult(json.RawMessage("2"), json.RawMessage(taskHandle)); !ok || dec.Allow {
		t.Fatalf("missing caps handle: %+v ok=%v", dec, ok)
	}
}

func TestServerTaskHandleDeclaredClean(t *testing.T) {
	p := newProxy()
	registerModern(t, p, "2", "tools/call", tasksDeclared)
	if dec, ok := p.InspectServerTasksExtensionResult(json.RawMessage("2"), json.RawMessage(taskHandle)); ok || len(dec.Findings) != 0 {
		t.Fatalf("declared handle flagged: %+v ok=%v", dec, ok)
	}
	// resultType task is a known discriminator now, not unknown.
	if dec, _ := p.InspectModernResult(json.RawMessage(taskHandle)); len(dec.Findings) != 0 {
		t.Fatalf("declared handle unknown-resultType: %+v", dec.Findings)
	}
	// Per-request: declaration on id 2 grants nothing on id 3.
	registerModern(t, p, "3", "tools/call", `{}`)
	if dec, ok := p.InspectServerTasksExtensionResult(json.RawMessage("3"), json.RawMessage(taskHandle)); !ok || dec.Allow {
		t.Fatalf("later undeclared handle (latch?): %+v ok=%v", dec, ok)
	}
	// Operator-stripped declaration is not effective.
	p2 := newProxy()
	p2.StripCaps = []string{tasksExtensionID}
	registerModern(t, p2, "2", "tools/call", tasksDeclared)
	if dec, ok := p2.InspectServerTasksExtensionResult(json.RawMessage("2"), json.RawMessage(taskHandle)); !ok || dec.Allow {
		t.Fatalf("stripped declaration honoured: %+v ok=%v", dec, ok)
	}
}

func TestServerTaskHandleUnsupportedMethod(t *testing.T) {
	for _, m := range []string{"prompts/get", "resources/read", "tools/list", "tasks/get", "server/discover"} {
		p := newProxy()
		registerModern(t, p, "2", m, tasksDeclared)
		dec, ok := p.InspectServerTasksExtensionResult(json.RawMessage("2"), json.RawMessage(taskHandle))
		if !ok || dec.Allow || len(dec.Findings) != 1 || dec.Findings[0].Severity != "high" {
			t.Fatalf("%s declared handle: %+v ok=%v", m, dec, ok)
		}
	}
	// Vendor method with declaration: clean (own supported requests).
	p := newProxy()
	registerModern(t, p, "2", "com.example/long-job", tasksDeclared)
	if dec, ok := p.InspectServerTasksExtensionResult(json.RawMessage("2"), json.RawMessage(taskHandle)); ok || len(dec.Findings) != 0 {
		t.Fatalf("vendor declared handle flagged: %+v", dec.Findings)
	}
	// Undeclared + unsupported: one finding, not two.
	p = newProxy()
	registerModern(t, p, "2", "prompts/get", `{}`)
	if dec, _ := p.InspectServerTasksExtensionResult(json.RawMessage("2"), json.RawMessage(taskHandle)); len(dec.Findings) != 1 {
		t.Fatalf("undeclared+unsupported findings=%d", len(dec.Findings))
	}
}

func TestServerTaskHandleNestedLegacyShape(t *testing.T) {
	nested := `{"task":{"taskId":"secret-handle","status":"working","ttl":3600000}}`
	p := newProxy()
	registerModern(t, p, "2", "tools/call", `{}`)
	if dec, ok := p.InspectServerTasksExtensionResult(json.RawMessage("2"), json.RawMessage(nested)); !ok || dec.Allow {
		t.Fatalf("nested undeclared: %+v ok=%v", dec, ok)
	}
	p = newProxy()
	registerModern(t, p, "2", "tools/call", tasksDeclared)
	dec, ok := p.InspectServerTasksExtensionResult(json.RawMessage("2"), json.RawMessage(nested))
	if !ok || !dec.Allow || len(dec.Findings) != 1 || dec.Findings[0].Severity != "medium" {
		t.Fatalf("nested declared: %+v ok=%v", dec, ok)
	}
	// Mistyped status must not let a nested handle slip.
	p = newProxy()
	registerModern(t, p, "2", "tools/call", `{}`)
	if dec, ok := p.InspectServerTasksExtensionResult(json.RawMessage("2"),
		json.RawMessage(`{"task":{"taskId":"x","status":7}}`)); !ok || dec.Allow {
		t.Fatalf("nested mistyped status escaped: %+v ok=%v", dec, ok)
	}
	// Ordinary results carrying a task-ish field without status: clean.
	p = newProxy()
	registerModern(t, p, "2", "tools/call", `{}`)
	for _, r := range []string{
		`{"resultType":"complete","content":[{"type":"text","text":"done"}]}`,
		`{"resultType":"input_required","inputRequests":{}}`,
		`{"task":{"title":"not a handle"}}`,
		`{"resultType":"Task","taskId":"x","status":"working"}`,
	} {
		if dec, ok := p.InspectServerTasksExtensionResult(json.RawMessage("2"), json.RawMessage(r)); ok || len(dec.Findings) != 0 {
			t.Fatalf("ordinary result %s flagged: %+v", r, dec.Findings)
		}
	}
}

func TestServerTaskHandleStandDowns(t *testing.T) {
	// Unobserved origin (mid-session attach): never guess.
	if dec, ok := newProxy().InspectServerTasksExtensionResult(json.RawMessage("9"), json.RawMessage(taskHandle)); ok || len(dec.Findings) != 0 {
		t.Fatalf("unobserved origin judged: %+v", dec.Findings)
	}
	// Legacy session: legacy rules govern.
	p := legacyProxy(t)
	p.InspectClientRequestID(json.RawMessage("2"), "tools/call", json.RawMessage(`{"name":"x","task":{"ttl":1}}`))
	if dec, ok := p.InspectServerTasksExtensionResult(json.RawMessage("2"), json.RawMessage(taskHandle)); ok || len(dec.Findings) != 0 {
		t.Fatalf("legacy handle judged: %+v", dec.Findings)
	}
	// Dual-era: modern request then legacy initialize seen.
	p = newProxy()
	registerModern(t, p, "2", "tools/call", `{}`)
	p.NoteInitialize([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`))
	if dec, ok := p.InspectServerTasksExtensionResult(json.RawMessage("2"), json.RawMessage(taskHandle)); ok || len(dec.Findings) != 0 {
		t.Fatalf("dual-era handle judged: %+v", dec.Findings)
	}
	// Nil id with two in-flight meta-judged requests: attribution guess, stand down.
	p = newProxy()
	registerModern(t, p, "2", "tools/call", `{}`)
	registerModern(t, p, "3", "tools/call", tasksDeclared)
	if dec, ok := p.InspectServerTasksExtensionResult(nil, json.RawMessage(taskHandle)); ok || len(dec.Findings) != 0 {
		t.Fatalf("ambiguous nil-id judged: %+v", dec.Findings)
	}
	// Nil id, single in-flight: binds (benchmark shape).
	p = newProxy()
	registerModern(t, p, "2", "tools/call", `{}`)
	if dec, ok := p.InspectServerTasksExtensionResult(nil, json.RawMessage(taskHandle)); !ok || dec.Allow {
		t.Fatalf("single nil-id not bound: %+v ok=%v", dec, ok)
	}
	// String id distinct from numeric id.
	p = newProxy()
	registerModern(t, p, `"2"`, "tools/call", `{}`)
	if dec, ok := p.InspectServerTasksExtensionResult(json.RawMessage("2"), json.RawMessage(taskHandle)); ok || len(dec.Findings) != 0 {
		t.Fatalf("numeric id bound to string request: %+v", dec.Findings)
	}
}

func TestServerTaskHandleForwardBlocks(t *testing.T) {
	p := newProxy()
	registerModern(t, p, "2", "tools/call", `{}`)
	registerModern(t, p, "3", "tools/call", tasksDeclared)
	var out, reply bytes.Buffer
	handle := `{"resultType":"task","taskId":"9f2c7a1e-4b6d-4e8a-9c1f-2d5e7a9b3c6f","status":"working","ttlMs":3600000}`
	in := strings.NewReader(
		`{"jsonrpc":"2.0","id":2,"result":` + handle + `}` + "\n" +
			`{"jsonrpc":"2.0","id":3,"result":` + handle + `}` + "\n")
	blocked, err := p.ForwardServer(in, &out, &reply, nil)
	if err != nil || blocked != 1 {
		t.Fatalf("blocked=%d err=%v out=%s", blocked, err, out.String())
	}
	if strings.Count(out.String(), "9f2c7a1e") != 1 {
		t.Fatalf("undeclared handle leaked or declared handle dropped: %s", out.String())
	}
}

func FuzzServerTaskHandleSequence(f *testing.F) {
	f.Add([]byte(taskHandle), []byte(`{}`))
	f.Add([]byte(`{"task":{"taskId":"x","status":"working"}}`), []byte(tasksDeclared))
	f.Add([]byte(`{}`), []byte(`{}`))
	f.Fuzz(func(t *testing.T, result, caps []byte) {
		if !json.Valid(result) || !json.Valid(caps) {
			return
		}
		p := newProxy()
		params := json.RawMessage(`{"name":"x","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":` + string(caps) + `}}`)
		p.InspectClientRequestID(json.RawMessage("2"), "tools/call", params)
		p.InspectClientRequestMeta(json.RawMessage("2"), "tools/call", params)
		dec, _ := p.InspectServerTasksExtensionResult(json.RawMessage("2"), json.RawMessage(result))
		for _, fd := range dec.Findings {
			if fd.RuleID != RuleEraConfusion || strings.Contains(fd.Evidence, "secret") {
				t.Fatalf("unexpected finding %+v", fd)
			}
		}
	})
}
