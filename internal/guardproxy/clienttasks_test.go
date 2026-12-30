package guardproxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

func clientTaskProxy(caps string) *Proxy {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	if caps != "" {
		init := json.RawMessage(fmt.Sprintf(
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":%s}}`, caps))
		p.NoteInitialize(init)
		p.MarkOperational()
	}
	return p
}

const capsClientTasks = `{"sampling":{},"elicitation":{"form":{}},"tasks":{"list":{},"cancel":{},"requests":{"sampling":{"createMessage":{}},"elicitation":{"create":{}}}}}`

func TestClientTaskCapabilityBinding(t *testing.T) {
	// Declared: augmented sampling/elicitation, list, cancel, get clean.
	p := clientTaskProxy(capsClientTasks)
	for _, tc := range []struct{ method, params string }{
		{"sampling/createMessage", `{"messages":[],"maxTokens":10,"task":{"ttl":3600000}}`},
		{"elicitation/create", `{"message":"hi","requestedSchema":{"type":"object","properties":{}},"task":{}}`},
		{"tasks/list", `{}`},
		{"tasks/cancel", fmt.Sprintf(`{"taskId":%q}`, taskID)},
		{"tasks/get", fmt.Sprintf(`{"taskId":%q}`, taskID)},
	} {
		dec, ok := p.InspectServerRequest(tc.method, json.RawMessage(tc.params))
		if !ok || !dec.Allow || hasRule(dec, "MCP-CAPABILITY-ESCALATION") || hasRule(dec, RuleClientTask) {
			t.Fatalf("declared %s flagged %+v", tc.method, dec.Findings)
		}
	}
	// Undeclared task support: augmentation, list, cancel, get escalate.
	p = clientTaskProxy(`{"sampling":{},"elicitation":{"form":{}}}`)
	for _, tc := range []struct{ method, params string }{
		{"sampling/createMessage", `{"messages":[],"maxTokens":10,"task":{"ttl":3600000}}`},
		{"tasks/list", `{}`},
		{"tasks/cancel", fmt.Sprintf(`{"taskId":%q}`, taskID)},
		{"tasks/get", fmt.Sprintf(`{"taskId":%q}`, taskID)},
		{"tasks/result", fmt.Sprintf(`{"taskId":%q}`, taskID)},
	} {
		dec, ok := p.InspectServerRequest(tc.method, json.RawMessage(tc.params))
		if !ok || dec.Allow || !hasRule(dec, "MCP-CAPABILITY-ESCALATION") {
			t.Fatalf("undeclared %s not blocked %+v", tc.method, dec)
		}
	}
	// Partial declaration: sampling tasks only; elicitation
	// augmentation and list still escalate, sampling stays clean.
	p = clientTaskProxy(`{"sampling":{},"elicitation":{"form":{}},"tasks":{"requests":{"sampling":{"createMessage":{}}}}}`)
	if dec, _ := p.InspectServerRequest("sampling/createMessage",
		json.RawMessage(`{"messages":[],"maxTokens":10,"task":{}}`)); hasRule(dec, "MCP-CAPABILITY-ESCALATION") {
		t.Fatalf("declared sampling task flagged %+v", dec.Findings)
	}
	if dec, _ := p.InspectServerRequest("elicitation/create",
		json.RawMessage(`{"message":"hi","requestedSchema":{"type":"object","properties":{}},"task":{}}`)); dec.Allow {
		t.Fatal("undeclared elicitation task not blocked")
	}
	if dec, _ := p.InspectServerRequest("tasks/list", json.RawMessage(`{}`)); dec.Allow {
		t.Fatal("undeclared tasks/list not blocked")
	}
	// No initialize seen: capability judgement stands down.
	p = clientTaskProxy("")
	if dec, _ := p.InspectServerRequest("tasks/list", json.RawMessage(`{}`)); !dec.Allow {
		t.Fatalf("mid-session proxy judged tasks/list %+v", dec.Findings)
	}
	// Stripped tasks capability: server was told it does not exist.
	p = clientTaskProxy(capsClientTasks)
	p.StripCaps = []string{"tasks"}
	p.NoteInitialize(json.RawMessage(fmt.Sprintf(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":%s}}`, capsClientTasks)))
	if dec, _ := p.InspectServerRequest("tasks/list", json.RawMessage(`{}`)); dec.Allow {
		t.Fatal("stripped tasks/list not blocked")
	}
}

func TestClientTaskAugmentationShape(t *testing.T) {
	p := clientTaskProxy(capsClientTasks)
	// roots/list cannot be task-augmented (exhaustive set).
	if dec, _ := p.InspectServerRequest("roots/list",
		json.RawMessage(`{"task":{"ttl":1000}}`)); dec.Allow || !hasRule(dec, RuleClientTask) {
		t.Fatalf("task-augmented roots/list not blocked %+v", dec)
	}
	// Huge / negative / malformed ttl reports, does not block.
	for _, params := range []string{
		`{"messages":[],"maxTokens":10,"task":{"ttl":99999999999}}`,
		`{"messages":[],"maxTokens":10,"task":{"ttl":-5}}`,
		`{"messages":[],"maxTokens":10,"task":{"ttl":"soon"}}`,
		`{"messages":[],"maxTokens":10,"task":"yes"}`,
	} {
		dec, _ := p.InspectServerRequest("sampling/createMessage", json.RawMessage(params))
		if !dec.Allow || !hasRule(dec, RuleClientTask) {
			t.Fatalf("ttl shape %s not report-only %+v", params, dec)
		}
	}
	// Ordinary ttl clean.
	if dec, _ := p.InspectServerRequest("sampling/createMessage",
		json.RawMessage(`{"messages":[],"maxTokens":10,"task":{"ttl":86400000}}`)); hasRule(dec, RuleClientTask) {
		t.Fatalf("ordinary ttl flagged %+v", dec.Findings)
	}
}

func TestClientTaskNamespaceSeparation(t *testing.T) {
	// Same taskId string in both namespaces is two tasks: a
	// server-hosted completion does not make a client-hosted
	// working report a resurrection, and vice versa.
	p := clientTaskProxy(capsClientTasks)
	if dec, _ := p.InspectTaskResult(createResult("completed")); !dec.Allow {
		t.Fatal("server creation blocked")
	}
	if dec, _ := p.InspectClientTaskResult(createResult("working")); !dec.Allow || hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("client task judged in server namespace %+v", dec.Findings)
	}
	if dec, _ := p.InspectClientTaskResult(getResult("completed")); !dec.Allow {
		t.Fatal("client completion blocked")
	}
	if dec, _ := p.InspectTaskResult(getResult("completed")); !dec.Allow || hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("server repeated terminal flagged %+v", dec.Findings)
	}
	// Resurrection inside the client namespace blocks.
	if dec, _ := p.InspectClientTaskResult(getResult("working")); dec.Allow || !hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("client resurrection not blocked %+v", dec)
	}
	// Client status notification resurrection blocks; clean status
	// notification for a working task stays clean.
	p = clientTaskProxy(capsClientTasks)
	_, _ = p.InspectClientTaskResult(createResult("working"))
	if dec, ok := p.InspectClientNotificationParams("notifications/tasks/status", getResult("working")); !ok || !dec.Allow || len(dec.Findings) > 0 {
		t.Fatalf("clean client status notification flagged %+v", dec.Findings)
	}
	_, _ = p.InspectClientTaskResult(getResult("completed"))
	if dec, _ := p.InspectClientNotificationParams("notifications/tasks/status", getResult("working")); dec.Allow {
		t.Fatal("client status notification resurrection not blocked")
	}
	// Extension notifications/tasks from a client is wrong-direction.
	if dec, ok := p.InspectClientNotificationParams("notifications/tasks", getResult("working")); !ok || !dec.Allow || !hasRule(dec, RuleWrongDirection) {
		t.Fatalf("client notifications/tasks not report-only wrong-direction %+v", dec)
	}
}

func TestClientTaskAnswerBinding(t *testing.T) {
	other := "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
	// tasks/get substitution by the client blocks.
	p := clientTaskProxy(capsClientTasks)
	p.NoteServerTaskRequest(json.RawMessage(`7`), "tasks/get",
		json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, taskID)))
	dec, _ := p.InspectClientTaskResultFor(json.RawMessage(`7`),
		json.RawMessage(fmt.Sprintf(`{"taskId":%q,"status":"working"}`, other)))
	if dec.Allow || !hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("client tasks/get substitution not blocked %+v", dec)
	}
	// Cancel returning non-cancelled reports; cancelled clean.
	p = clientTaskProxy(capsClientTasks)
	_, _ = p.InspectClientTaskResult(createResult("working"))
	p.NoteServerTaskRequest(json.RawMessage(`8`), "tasks/cancel",
		json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, taskID)))
	if dec, _ := p.InspectClientTaskResultFor(json.RawMessage(`8`), getResult("working")); !dec.Allow || !hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("client cancel returning working not report-only %+v", dec)
	}
	// tasks/result related-task mismatch blocks, missing reports,
	// matching clean.
	p = clientTaskProxy(capsClientTasks)
	_, _ = p.InspectClientTaskResult(createResult("completed"))
	p.NoteServerTaskRequest(json.RawMessage(`9`), "tasks/result",
		json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, taskID)))
	if dec, _ := p.InspectClientTaskResultFor(json.RawMessage(`9`),
		json.RawMessage(fmt.Sprintf(`{"role":"assistant","content":{"type":"text","text":"x"},"_meta":{"io.modelcontextprotocol/related-task":{"taskId":%q}}}`, other))); dec.Allow {
		t.Fatal("client related-task mismatch not blocked")
	}
	p.NoteServerTaskRequest(json.RawMessage(`9`), "tasks/result",
		json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, taskID)))
	if dec, _ := p.InspectClientTaskResultFor(json.RawMessage(`9`),
		json.RawMessage(`{"role":"assistant","content":{"type":"text","text":"x"}}`)); !dec.Allow || !hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("client missing related-task not report-only %+v", dec)
	}
	// Unsolicited creation: sampling never augmented, client
	// returns a handle anyway. Augmented creation stays clean.
	p = clientTaskProxy(capsClientTasks)
	p.NoteServerTaskRequest(json.RawMessage(`5`), "sampling/createMessage",
		json.RawMessage(`{"messages":[],"maxTokens":10}`))
	if dec, _ := p.InspectClientTaskResultFor(json.RawMessage(`5`), createResult("working")); !dec.Allow || !hasRule(dec, RuleClientTask) {
		t.Fatalf("unsolicited creation not report-only %+v", dec)
	}
	p = clientTaskProxy(capsClientTasks)
	p.NoteServerTaskRequest(json.RawMessage(`5`), "sampling/createMessage",
		json.RawMessage(`{"messages":[],"maxTokens":10,"task":{"ttl":3600000}}`))
	if dec, _ := p.InspectClientTaskResultFor(json.RawMessage(`5`), createResult("working")); !dec.Allow || len(dec.Findings) > 0 {
		t.Fatalf("negotiated creation flagged %+v", dec.Findings)
	}
	// -32602 from the client forgets the handle; reuse starts fresh.
	p.NoteServerTaskRequest(json.RawMessage(`7`), "tasks/get",
		json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, taskID)))
	p.InspectClientTaskError(json.RawMessage(`7`),
		json.RawMessage(`{"code":-32602,"message":"task not found"}`))
	_, _ = p.InspectClientTaskResult(createResult("completed"))
	if dec, _ := p.InspectClientTaskResult(createResult("working")); dec.Allow {
		t.Fatal("client creation reuse after completion not blocked")
	}
}

func TestClientTaskEnumeration(t *testing.T) {
	p := clientTaskProxy(capsClientTasks)
	// A few unknown ids (durable recovery) stay clean.
	for i := 0; i < maxUnknownClientTaskProbes; i++ {
		id := fmt.Sprintf("9f1c2a44-7b3e-4d5a-8c6f-%012d", i)
		dec, _ := p.InspectServerRequest("tasks/get",
			json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, id)))
		if hasRule(dec, RuleClientTask) {
			t.Fatalf("unknown probe %d flagged early %+v", i, dec.Findings)
		}
	}
	// Beyond that: report-only, then blocking sweep. Evidence
	// never carries a full probed id.
	reported := false
	for i := maxUnknownClientTaskProbes; i < blockUnknownClientTaskProbes+2; i++ {
		id := fmt.Sprintf("9f1c2a44-7b3e-4d5a-8c6f-%012d", i)
		dec, _ := p.InspectServerRequest("tasks/result",
			json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, id)))
		if hasRule(dec, RuleClientTask) {
			reported = true
		}
		for _, f := range dec.Findings {
			if strings.Contains(f.Evidence, id) {
				t.Fatalf("evidence leaks probed taskId: %+v", f)
			}
		}
		if i == blockUnknownClientTaskProbes && dec.Allow {
			t.Fatal("enumeration sweep not blocked")
		}
	}
	if !reported {
		t.Fatal("enumeration never reported")
	}
	// Polling a known task repeatedly never counts as probing.
	p = clientTaskProxy(capsClientTasks)
	_, _ = p.InspectClientTaskResult(createResult("working"))
	for i := 0; i < 50; i++ {
		dec, _ := p.InspectServerRequest("tasks/get",
			json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, taskID)))
		if hasRule(dec, RuleClientTask) {
			t.Fatalf("known-task poll %d flagged %+v", i, dec.Findings)
		}
	}
	// Malformed taskId blocks; related-task mismatch reports.
	p = clientTaskProxy(capsClientTasks)
	for _, params := range []string{`{}`, `{"taskId":""}`, `{"taskId":42}`, `{"taskId":null}`} {
		if dec, _ := p.InspectServerRequest("tasks/get", json.RawMessage(params)); dec.Allow || !hasRule(dec, RuleClientTask) {
			t.Fatalf("malformed taskId %s not blocked %+v", params, dec)
		}
	}
	other := "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
	dec, _ := p.InspectServerRequest("tasks/get", json.RawMessage(fmt.Sprintf(
		`{"taskId":%q,"_meta":{"io.modelcontextprotocol/related-task":{"taskId":%q}}}`, taskID, other)))
	if !dec.Allow || !hasRule(dec, RuleClientTask) {
		t.Fatalf("related-task mismatch not report-only %+v", dec)
	}
}

func TestClientTaskAugmentedElicitationSchemaTransfer(t *testing.T) {
	p := clientTaskProxy(capsClientTasks)
	schema := `{"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}`
	p.NoteElicitationRequest(json.RawMessage(`5`), json.RawMessage(
		`{"message":"hi","requestedSchema":`+schema+`,"task":{"ttl":3600000}}`))
	p.NoteServerTaskRequest(json.RawMessage(`5`), "elicitation/create",
		json.RawMessage(`{"message":"hi","task":{"ttl":3600000}}`))
	// Creation handle is not judged as the elicitation answer.
	if dec, ok := p.InspectElicitationResult(json.RawMessage(`5`), createResult("working")); ok && len(dec.Findings) > 0 {
		t.Fatalf("creation handle judged as elicitation answer %+v", dec.Findings)
	}
	if dec, _ := p.InspectClientTaskResultFor(json.RawMessage(`5`), createResult("working")); len(dec.Findings) > 0 {
		t.Fatalf("negotiated elicitation creation flagged %+v", dec.Findings)
	}
	// The underlying answer arrives via tasks/result and binds to
	// the original schema: extra content key reports.
	p.NoteServerTaskRequest(json.RawMessage(`9`), "tasks/result",
		json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, taskID)))
	dec, ok := p.InspectElicitationResult(json.RawMessage(`9`), json.RawMessage(
		`{"action":"accept","content":{"name":"x","secret":"leak"}}`))
	if !ok || !hasRule(dec, RuleElicitationResult) {
		t.Fatalf("tasks/result elicitation answer not schema-bound %+v", dec)
	}
}

func TestRelatedTaskTerminalNestedRequest(t *testing.T) {
	p := clientTaskProxy(capsClientTasks)
	// Unknown related task: durable, clean. Working task: clean.
	for _, setup := range []string{"", "working"} {
		if setup != "" {
			_, _ = p.InspectTaskResult(createResult(setup))
		}
		dec, _ := p.InspectServerRequest("elicitation/create", json.RawMessage(fmt.Sprintf(
			`{"message":"hi","requestedSchema":{"type":"object","properties":{}},"_meta":{"io.modelcontextprotocol/related-task":{"taskId":%q}}}`, taskID)))
		if hasRule(dec, RuleTaskLifecycle) {
			t.Fatalf("related-task setup %q flagged %+v", setup, dec.Findings)
		}
	}
	// Terminal task cannot need nested input: blocks.
	_, _ = p.InspectTaskResult(getResult("completed"))
	dec, _ := p.InspectServerRequest("elicitation/create", json.RawMessage(fmt.Sprintf(
		`{"message":"hi","requestedSchema":{"type":"object","properties":{}},"_meta":{"io.modelcontextprotocol/related-task":{"taskId":%q}}}`, taskID)))
	if dec.Allow || !hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("nested request for terminal task not blocked %+v", dec)
	}
	// Malformed related-task reports.
	dec, _ = p.InspectServerRequest("sampling/createMessage", json.RawMessage(
		`{"messages":[],"maxTokens":10,"_meta":{"io.modelcontextprotocol/related-task":{"taskId":42}}}`))
	if !dec.Allow || !hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("malformed related-task not report-only %+v", dec)
	}
}

func TestClientTaskSecondAdversarial(t *testing.T) {
	// task:null is not augmentation: no escalation, and a creation
	// answering it is still unsolicited.
	p := clientTaskProxy(`{"sampling":{}}`)
	if dec, _ := p.InspectServerRequest("sampling/createMessage",
		json.RawMessage(`{"messages":[],"maxTokens":10,"task":null}`)); hasRule(dec, "MCP-CAPABILITY-ESCALATION") || hasRule(dec, RuleClientTask) {
		t.Fatalf("task:null judged as augmentation %+v", dec.Findings)
	}
	p.NoteServerTaskRequest(json.RawMessage(`5`), "sampling/createMessage",
		json.RawMessage(`{"messages":[],"maxTokens":10,"task":null}`))
	if dec, _ := p.InspectClientTaskResultFor(json.RawMessage(`5`), createResult("working")); !hasRule(dec, RuleClientTask) {
		t.Fatalf("creation after task:null not unsolicited %+v", dec.Findings)
	}
	// Request-id reuse across kinds retires the stale binding.
	p = clientTaskProxy(capsClientTasks)
	p.NoteServerTaskRequest(json.RawMessage(`7`), "tasks/get",
		json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, taskID)))
	p.NoteServerTaskRequest(json.RawMessage(`7`), "sampling/createMessage",
		json.RawMessage(`{"messages":[],"maxTokens":10,"task":{}}`))
	other := "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
	if dec, _ := p.InspectClientTaskResultFor(json.RawMessage(`7`),
		json.RawMessage(fmt.Sprintf(`{"task":{"taskId":%q,"status":"working"}}`, other))); !dec.Allow {
		t.Fatalf("stale tasks/get binding judged creation %+v", dec.Findings)
	}
	// List-only declaration: tasks/get for listed tasks is not
	// escalation (get has no separate capability).
	p = clientTaskProxy(`{"sampling":{},"tasks":{"list":{}}}`)
	if dec, _ := p.InspectServerRequest("tasks/get",
		json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, taskID))); hasRule(dec, "MCP-CAPABILITY-ESCALATION") {
		t.Fatalf("list-only tasks/get escalated %+v", dec.Findings)
	}
	// Overflow stands enumeration down: untracked real tasks must
	// not read as guessing.
	p = clientTaskProxy(capsClientTasks)
	p.clientTaskOverflow = true
	for i := 0; i < 40; i++ {
		id := fmt.Sprintf("9f1c2a44-7b3e-4d5a-8c6f-%012d", i)
		dec, _ := p.InspectServerRequest("tasks/get",
			json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, id)))
		if hasRule(dec, RuleClientTask) {
			t.Fatalf("overflow enumeration judged at %d %+v", i, dec.Findings)
		}
	}
}

func TestClientTaskLiveForward(t *testing.T) {
	// End to end: declared augmented sampling passes server->client,
	// client creation passes back, server poll passes, and a
	// substituted client answer is blocked toward the server.
	p := clientTaskProxy(capsClientTasks)
	var out, reply bytes.Buffer
	serverIn := strings.NewReader(
		`{"jsonrpc":"2.0","id":5,"method":"sampling/createMessage","params":{"messages":[],"maxTokens":10,"task":{"ttl":3600000}}}` + "\n" +
			fmt.Sprintf(`{"jsonrpc":"2.0","id":7,"method":"tasks/get","params":{"taskId":%q}}`, taskID) + "\n")
	blocked, err := p.ForwardServer(serverIn, &out, &reply, nil)
	if err != nil || blocked != 0 {
		t.Fatalf("server forward blocked=%d err=%v out=%s reply=%s", blocked, err, out.String(), reply.String())
	}
	other := "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
	clientIn := strings.NewReader(
		fmt.Sprintf(`{"jsonrpc":"2.0","id":5,"result":{"task":{"taskId":%q,"status":"working"}}}`, taskID) + "\n" +
			fmt.Sprintf(`{"jsonrpc":"2.0","id":7,"result":{"taskId":%q,"status":"working"}}`, other) + "\n")
	var cout, creply bytes.Buffer
	blocked, err = p.ForwardClient(clientIn, &cout, &creply)
	if err != nil || blocked != 1 {
		t.Fatalf("client forward blocked=%d err=%v out=%s", blocked, err, cout.String())
	}
	if !strings.Contains(cout.String(), `"id":5`) || strings.Contains(cout.String(), other) {
		t.Fatalf("client stream wrong: %s", cout.String())
	}
	if !strings.Contains(cout.String(), "blocked by mcp-hunt3r guard") {
		t.Fatalf("substitution error not sent to server: %s", cout.String())
	}
	// Undeclared tasks/list from the server is refused, not forwarded.
	p = clientTaskProxy(`{"sampling":{}}`)
	out.Reset()
	reply.Reset()
	blocked, err = p.ForwardServer(strings.NewReader(
		`{"jsonrpc":"2.0","id":3,"method":"tasks/list","params":{}}`+"\n"), &out, &reply, nil)
	if err != nil || blocked != 1 || strings.Contains(out.String(), "tasks/list") {
		t.Fatalf("undeclared tasks/list forwarded blocked=%d err=%v out=%s", blocked, err, out.String())
	}
}
