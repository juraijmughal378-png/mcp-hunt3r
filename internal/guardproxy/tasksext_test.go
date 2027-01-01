package guardproxy

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func tasksParams(caps string) json.RawMessage {
	return json.RawMessage(`{"taskId":"secret-task-id","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":` + caps + `}}`)
}

const tasksDeclared = `{"extensions":{"io.modelcontextprotocol/tasks":{}}}`

func TestTasksExtModernUndeclared(t *testing.T) {
	for _, m := range []string{"tasks/get", "tasks/update", "tasks/cancel"} {
		dec, ok := modernProxy(t).InspectClientTasksExtension(json.RawMessage("2"), m, tasksParams(`{}`))
		if !ok || len(dec.Findings) != 1 || dec.Findings[0].RuleID != RuleEraConfusion ||
			dec.Findings[0].Severity != "medium" || !dec.Allow {
			t.Fatalf("%s undeclared: %+v ok=%v", m, dec.Findings, ok)
		}
		if strings.Contains(dec.Findings[0].Evidence, "secret-task-id") ||
			strings.Contains(dec.Findings[0].Message, "secret-task-id") {
			t.Fatalf("evidence leaks taskId: %+v", dec.Findings[0])
		}
		// Declared for this request: clean. Settings object too.
		for _, caps := range []string{tasksDeclared,
			`{"extensions":{"io.modelcontextprotocol/tasks":{"poll":true},"com.example/x":{}}}`} {
			if dec, _ := modernProxy(t).InspectClientTasksExtension(json.RawMessage("2"), m, tasksParams(caps)); len(dec.Findings) != 0 {
				t.Fatalf("%s declared %s flagged: %+v", m, caps, dec.Findings)
			}
		}
		// Self-declared modern, no prior traffic: judged on itself.
		if dec, ok := newProxy().InspectClientTasksExtension(json.RawMessage("2"), m, tasksParams(`{}`)); !ok || len(dec.Findings) != 1 {
			t.Fatalf("%s self-declared modern undeclared: %+v ok=%v", m, dec.Findings, ok)
		}
	}
}

func TestTasksExtPerRequestNeverLatch(t *testing.T) {
	p := modernProxy(t)
	if dec, _ := p.InspectClientTasksExtension(json.RawMessage("2"), "tasks/get", tasksParams(tasksDeclared)); len(dec.Findings) != 0 {
		t.Fatalf("declared first request flagged: %+v", dec.Findings)
	}
	// Declaration on an earlier request grants nothing later.
	if dec, ok := p.InspectClientTasksExtension(json.RawMessage("3"), "tasks/get", tasksParams(`{}`)); !ok || len(dec.Findings) != 1 {
		t.Fatalf("later undeclared request not judged (latch?): %+v ok=%v", dec.Findings, ok)
	}
}

func TestTasksExtMalformedGrantsNothing(t *testing.T) {
	for _, caps := range []string{
		`{"extensions":{"io.modelcontextprotocol/tasks":null}}`,
		`{"extensions":{"io.modelcontextprotocol/tasks":"yes"}}`,
		`{"extensions":{"io.modelcontextprotocol/tasks":true}}`,
		`{"extensions":{"io.modelcontextprotocol/tasks":7}}`,
		`{"extensions":{"io.modelcontextprotocol/tasks":[]}}`,
		`{"extensions":"all"}`,
		`{"extensions":null}`,
		`{"tasks":{}}`, // legacy core field is not the extension
	} {
		dec, ok := modernProxy(t).InspectClientTasksExtension(json.RawMessage("2"), "tasks/get", tasksParams(caps))
		if !ok || len(dec.Findings) != 1 {
			t.Fatalf("caps %s: %+v ok=%v", caps, dec.Findings, ok)
		}
	}
	// Malformed value no longer counts as declared anywhere:
	// parseClientCapabilities must not grant it.
	cc, _, _, valid := parseClientCapabilities(
		json.RawMessage(`{"extensions":{"io.modelcontextprotocol/tasks":null,"com.example/ok":{}}}`), nil)
	if !valid || cc.Extensions[tasksExtensionID] || !cc.Extensions["com.example/ok"] {
		t.Fatalf("malformed extension granted: %+v valid=%v", cc.Extensions, valid)
	}
}

func TestTasksExtMissingCapsNoDoubleReport(t *testing.T) {
	// No clientCapabilities at all, and malformed caps: _meta
	// completeness stands alone here.
	for _, params := range []string{
		`{"taskId":"x","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`,
		`{"taskId":"x","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":"all"}}`,
		`{"taskId":"x"}`,
	} {
		if dec, ok := modernProxy(t).InspectClientTasksExtension(json.RawMessage("2"), "tasks/get", json.RawMessage(params)); ok || len(dec.Findings) != 0 {
			t.Fatalf("params %s double-reported: %+v ok=%v", params, dec.Findings, ok)
		}
	}
}

func TestTasksExtLegacyDualUnobservedVendorStandDown(t *testing.T) {
	for _, m := range []string{"tasks/get", "tasks/update", "tasks/cancel", "tasks/result", "tasks/list"} {
		if dec, _ := legacyProxy(t).InspectClientTasksExtension(json.RawMessage("2"), m, json.RawMessage(`{"taskId":"x"}`)); len(dec.Findings) != 0 {
			t.Fatalf("legacy %s flagged: %+v", m, dec.Findings)
		}
		if dec, _ := newProxy().InspectClientTasksExtension(json.RawMessage("2"), m, json.RawMessage(`{"taskId":"x"}`)); len(dec.Findings) != 0 {
			t.Fatalf("unobserved %s flagged: %+v", m, dec.Findings)
		}
	}
	// Dual-era: modern then legacy initialize stands down.
	p := modernProxy(t)
	p.NoteInitialize([]byte(`{"jsonrpc":"2.0","id":9,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`))
	if dec, _ := p.InspectClientTasksExtension(json.RawMessage("3"), "tasks/get", tasksParams(`{}`)); len(dec.Findings) != 0 {
		t.Fatalf("dual-era tasks/get flagged: %+v", dec.Findings)
	}
	// Vendor task-like methods clean even undeclared on modern.
	for _, m := range []string{"com.example/tasks/get", "example/tasks", "tasks/getExtra", "tasks/"} {
		if dec, ok := modernProxy(t).InspectClientTasksExtension(json.RawMessage("2"), m, tasksParams(`{}`)); ok || len(dec.Findings) != 0 {
			t.Fatalf("vendor %s flagged: %+v ok=%v", m, dec.Findings, ok)
		}
	}
}

func TestTasksExtLegacyMethodsOnModern(t *testing.T) {
	for _, m := range []string{"tasks/result", "tasks/list"} {
		// Report whether or not the extension is declared, once.
		for _, caps := range []string{`{}`, tasksDeclared} {
			dec, ok := modernProxy(t).InspectClientTasksExtension(json.RawMessage("2"), m, tasksParams(caps))
			if !ok || len(dec.Findings) != 1 || dec.Findings[0].Severity != "medium" || !dec.Allow {
				t.Fatalf("%s modern caps=%s: %+v ok=%v", m, caps, dec.Findings, ok)
			}
		}
	}
}

func TestTasksExtCreationSurface(t *testing.T) {
	aug := func(caps string) json.RawMessage {
		return json.RawMessage(`{"name":"x","task":{"ttl":60000},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":` + caps + `}}`)
	}
	for _, m := range []string{"tools/call", "prompts/get", "resources/read"} {
		if dec, ok := modernProxy(t).InspectClientTasksExtension(json.RawMessage("2"), m, aug(`{}`)); !ok || len(dec.Findings) != 1 {
			t.Fatalf("%s augmented undeclared: %+v ok=%v", m, dec.Findings, ok)
		}
		if dec, _ := modernProxy(t).InspectClientTasksExtension(json.RawMessage("2"), m, aug(tasksDeclared)); len(dec.Findings) != 0 {
			t.Fatalf("%s augmented declared flagged: %+v", m, dec.Findings)
		}
		// No params.task, and params.task:null, augment nothing.
		for _, params := range []string{
			`{"name":"x","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}`,
			`{"name":"x","task":null,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}`,
		} {
			if dec, ok := modernProxy(t).InspectClientTasksExtension(json.RawMessage("2"), m, json.RawMessage(params)); ok || len(dec.Findings) != 0 {
				t.Fatalf("%s unaugmented flagged: %+v ok=%v", m, dec.Findings, ok)
			}
		}
		// Legacy augmented call keeps legacy rules: stand down.
		if dec, _ := legacyProxy(t).InspectClientTasksExtension(json.RawMessage("2"), m, json.RawMessage(`{"name":"x","task":{"ttl":60000}}`)); len(dec.Findings) != 0 {
			t.Fatalf("legacy %s augmented flagged: %+v", m, dec.Findings)
		}
	}
}

func TestTasksExtListenTaskIDs(t *testing.T) {
	listen := func(caps, taskIDs string) json.RawMessage {
		return json.RawMessage(`{"notifications":{"taskIds":` + taskIDs + `},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":` + caps + `}}`)
	}
	if dec, ok := modernProxy(t).InspectClientTasksExtension(json.RawMessage("2"), "subscriptions/listen", listen(`{}`, `["secret-task-id"]`)); !ok || len(dec.Findings) != 1 ||
		strings.Contains(dec.Findings[0].Evidence, "secret-task-id") {
		t.Fatalf("listen taskIds undeclared: %+v ok=%v", dec.Findings, ok)
	}
	if dec, _ := modernProxy(t).InspectClientTasksExtension(json.RawMessage("2"), "subscriptions/listen", listen(tasksDeclared, `["t1"]`)); len(dec.Findings) != 0 {
		t.Fatalf("listen taskIds declared flagged: %+v", dec.Findings)
	}
	// Empty/absent taskIds requests no task notifications.
	for _, ids := range []string{`[]`, `null`} {
		if dec, ok := modernProxy(t).InspectClientTasksExtension(json.RawMessage("2"), "subscriptions/listen", listen(`{}`, ids)); ok || len(dec.Findings) != 0 {
			t.Fatalf("listen taskIds=%s flagged: %+v ok=%v", ids, dec.Findings, ok)
		}
	}
}

func TestTasksExtStripCapsNotEffective(t *testing.T) {
	for _, strip := range [][]string{{tasksExtensionID}, {"extensions"}} {
		p := modernProxy(t)
		p.StripCaps = strip
		if dec, ok := p.InspectClientTasksExtension(json.RawMessage("2"), "tasks/get", tasksParams(tasksDeclared)); !ok || len(dec.Findings) != 1 {
			t.Fatalf("strip %v: declared-but-stripped not judged: %+v ok=%v", strip, dec.Findings, ok)
		}
	}
}

func TestTasksExtForwardReportsNotBlocks(t *testing.T) {
	p := modernProxy(t)
	var out, reply bytes.Buffer
	in := strings.NewReader(
		`{"jsonrpc":"2.0","id":2,"method":"tasks/get","params":{"taskId":"x","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}` + "\n" +
			`{"jsonrpc":"2.0","id":3,"method":"tasks/get","params":{"taskId":"x","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}}}}}` + "\n")
	blocked, err := p.ForwardClient(in, &out, &reply)
	if err != nil || blocked != 0 {
		t.Fatalf("blocked=%d err=%v out=%s reply=%s", blocked, err, out.String(), reply.String())
	}
	if strings.Count(out.String(), `"tasks/get"`) != 2 {
		t.Fatalf("tasks requests must be forwarded (report only): %s", out.String())
	}
}

func FuzzTasksExtSequence(f *testing.F) {
	f.Add([]byte(`{"taskId":"x","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}`))
	f.Add([]byte(`{"task":{"ttl":1},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"extensions":{"io.modelcontextprotocol/tasks":null}}}}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, params []byte) {
		if !json.Valid(params) {
			return
		}
		p := &Proxy{Guard: newProxy().Guard, wireModern: true}
		for _, m := range []string{"tasks/get", "tasks/update", "tasks/cancel",
			"tasks/result", "tasks/list", "tools/call", "com.example/tasks/get"} {
			dec, _ := p.InspectClientTasksExtension(json.RawMessage("2"), m, json.RawMessage(params))
			for _, fd := range dec.Findings {
				if fd.Severity != "medium" || fd.RuleID != RuleEraConfusion {
					t.Fatalf("unexpected finding %+v", fd)
				}
			}
			if !dec.Allow && len(dec.Findings) > 0 {
				// Medium under default policy reports, never blocks;
				// Allow may be false only via other policy paths.
				t.Fatalf("tasks extension blocked: %+v", dec)
			}
		}
	})
}
