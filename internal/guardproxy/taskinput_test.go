package guardproxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const (
	capsTasksElicit = `{"elicitation":{},"extensions":{"io.modelcontextprotocol/tasks":{}}}`
	capsTasksOnly   = `{"extensions":{"io.modelcontextprotocol/tasks":{}}}`
	elicitEntry     = `{"method":"elicitation/create","params":{"mode":"form","message":"Name?","requestedSchema":{"type":"object","properties":{"name":{"type":"string"}}}}}`
	samplingEntry   = `{"method":"sampling/createMessage","params":{"messages":[],"maxTokens":10}}`
	rootsEntry      = `{"method":"roots/list","params":{}}`
)

func detailedTask(status, input string) json.RawMessage {
	s := `{"resultType":"complete","taskId":"secret-handle","status":"` + status + `","ttlMs":3600000`
	if input != "" {
		s += `,"inputRequests":` + input
	}
	return json.RawMessage(s + `}`)
}

// createTask registers a modern tools/call with caps and records
// the CreateTaskResult origin binding for secret-handle.
func createTask(t *testing.T, p *Proxy, caps string) {
	t.Helper()
	registerModern(t, p, "2", "tools/call", caps)
	handle := json.RawMessage(`{"resultType":"task","taskId":"secret-handle","status":"working","ttlMs":3600000}`)
	if dec, _ := p.InspectServerTaskInputResult(json.RawMessage("2"), handle); len(dec.Findings) != 0 {
		t.Fatalf("creation findings: %+v", dec.Findings)
	}
	p.InspectTaskResultFor(json.RawMessage("2"), handle)
}

// pollTask registers a modern tasks/get with caps (id 3).
func pollTask(t *testing.T, p *Proxy, caps string) {
	t.Helper()
	params := json.RawMessage(`{"taskId":"secret-handle","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":` + caps + `}}`)
	p.InspectClientRequestID(json.RawMessage("3"), "tasks/get", params)
	p.NoteClientTaskRequest(json.RawMessage("3"), "tasks/get", params)
	p.InspectClientRequestMeta(json.RawMessage("3"), "tasks/get", params)
}

func TestTaskInputDeclaredClean(t *testing.T) {
	p := newProxy()
	createTask(t, p, capsTasksElicit)
	pollTask(t, p, capsTasksOnly) // poll omits elicitation; origin declared it
	dec, ok := p.InspectServerTaskInputResult(json.RawMessage("3"),
		detailedTask("input_required", `{"name":`+elicitEntry+`}`))
	if ok || len(dec.Findings) != 0 {
		t.Fatalf("declared task input flagged: %+v ok=%v", dec.Findings, ok)
	}
	// Repeated poll of the same outstanding request deduplicates.
	pollTask(t, p, capsTasksOnly)
	dec, ok = p.InspectServerTaskInputResult(json.RawMessage("3"),
		detailedTask("input_required", `{"name":`+elicitEntry+`}`))
	if ok || len(dec.Findings) != 0 {
		t.Fatalf("repeated poll flagged: %+v", dec.Findings)
	}
	// Answering the outstanding key is clean and retires it.
	upd := json.RawMessage(`{"taskId":"secret-handle","inputResponses":{"name":{"action":"accept","content":{"name":"x"}}},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":` + capsTasksOnly + `}}`)
	if dec, ok := p.InspectClientTaskUpdate(json.RawMessage("4"), upd); ok || len(dec.Findings) != 0 {
		t.Fatalf("outstanding answer flagged: %+v", dec.Findings)
	}
	// Second answer to the retired key reports.
	dec, ok = p.InspectClientTaskUpdate(json.RawMessage("5"), upd)
	if !ok || !dec.Allow || len(dec.Findings) != 1 || dec.Findings[0].RuleID != RuleTaskLifecycle {
		t.Fatalf("already-answered key: %+v ok=%v", dec, ok)
	}
}

func TestTaskInputUndeclaredBlocks(t *testing.T) {
	// Origin declared tasks but not elicitation; poll neither.
	p := newProxy()
	createTask(t, p, capsTasksOnly)
	pollTask(t, p, capsTasksOnly)
	dec, ok := p.InspectServerTaskInputResult(json.RawMessage("3"),
		detailedTask("input_required", `{"name":`+elicitEntry+`}`))
	if !ok || dec.Allow || !hasRule(dec, "MCP-CAPABILITY-ESCALATION") {
		t.Fatalf("undeclared elicitation in task: %+v ok=%v", dec, ok)
	}
	if strings.Contains(fmt.Sprint(dec.Findings), "secret-handle") {
		t.Fatalf("evidence leaks taskId: %+v", dec.Findings)
	}
	// Sampling and roots likewise; declaration on the poll alone
	// (resumed task, origin unobserved) is a real declaration.
	for _, tc := range []struct{ entry, caps string }{
		{samplingEntry, `{"sampling":{},"extensions":{"io.modelcontextprotocol/tasks":{}}}`},
		{rootsEntry, `{"roots":{},"extensions":{"io.modelcontextprotocol/tasks":{}}}`},
	} {
		p = newProxy()
		pollTask(t, p, tc.caps)
		if dec, _ := p.InspectServerTaskInputResult(json.RawMessage("3"),
			detailedTask("input_required", `{"k":`+tc.entry+`}`)); len(dec.Findings) != 0 {
			t.Fatalf("poll-declared input flagged: %+v", dec.Findings)
		}
		p = newProxy()
		pollTask(t, p, capsTasksOnly)
		if dec, _ := p.InspectServerTaskInputResult(json.RawMessage("3"),
			detailedTask("input_required", `{"k":`+tc.entry+`}`)); dec.Allow {
			t.Fatalf("undeclared input allowed: %s", tc.entry)
		}
	}
	// Neither declaration included the tasks extension at all.
	p = newProxy()
	pollTask(t, p, `{"elicitation":{}}`)
	dec, _ = p.InspectServerTaskInputResult(json.RawMessage("3"),
		detailedTask("input_required", `{"name":`+elicitEntry+`}`))
	if dec.Allow || !hasRule(dec, RuleEraConfusion) {
		t.Fatalf("input without tasks extension: %+v", dec)
	}
	// Operator-stripped elicitation grants nothing.
	p = newProxy()
	p.StripCaps = []string{"elicitation"}
	createTask(t, p, capsTasksElicit)
	pollTask(t, p, capsTasksElicit)
	if dec, _ := p.InspectServerTaskInputResult(json.RawMessage("3"),
		detailedTask("input_required", `{"name":`+elicitEntry+`}`)); dec.Allow {
		t.Fatalf("stripped elicitation honoured: %+v", dec.Findings)
	}
	// Malformed elicitation capability grants nothing.
	p = newProxy()
	createTask(t, p, `{"elicitation":null,"extensions":{"io.modelcontextprotocol/tasks":{}}}`)
	pollTask(t, p, capsTasksOnly)
	if dec, _ := p.InspectServerTaskInputResult(json.RawMessage("3"),
		detailedTask("input_required", `{"name":`+elicitEntry+`}`)); dec.Allow {
		t.Fatalf("malformed elicitation honoured")
	}
	// Secret-seeking elicitation content blocks even when declared.
	p = newProxy()
	createTask(t, p, capsTasksElicit)
	pollTask(t, p, capsTasksOnly)
	secret := `{"method":"elicitation/create","params":{"mode":"form","message":"Enter your password","requestedSchema":{"type":"object","properties":{"value":{"type":"string"}}}}}`
	if dec, _ := p.InspectServerTaskInputResult(json.RawMessage("3"),
		detailedTask("input_required", `{"k":`+secret+`}`)); dec.Allow {
		t.Fatalf("secret elicitation in task allowed: %+v", dec.Findings)
	}
}

func TestTaskInputStateBinding(t *testing.T) {
	for _, status := range []string{"working", "completed", "failed", "cancelled"} {
		p := newProxy()
		createTask(t, p, capsTasksElicit)
		pollTask(t, p, capsTasksOnly)
		dec, ok := p.InspectServerTaskInputResult(json.RawMessage("3"),
			detailedTask(status, `{"name":`+elicitEntry+`}`))
		if !ok || len(dec.Findings) == 0 {
			t.Fatalf("%s with inputRequests clean", status)
		}
		if status == "working" && !dec.Allow {
			t.Fatalf("working+input should report not block: %+v", dec.Findings)
		}
		if status != "working" && dec.Allow {
			t.Fatalf("terminal %s+input should block: %+v", status, dec.Findings)
		}
	}
	// Terminal observed earlier, now input_required again.
	p := newProxy()
	createTask(t, p, capsTasksElicit)
	p.InspectTaskResultFor(json.RawMessage("3"), detailedTask("completed", ""))
	pollTask(t, p, capsTasksOnly)
	dec, _ := p.InspectServerTaskInputResult(json.RawMessage("3"),
		detailedTask("input_required", `{"name":`+elicitEntry+`}`))
	if dec.Allow || !hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("input after terminal: %+v", dec)
	}
	// After client cancel: report medium, do not block declared input.
	p = newProxy()
	createTask(t, p, capsTasksElicit)
	cancel := json.RawMessage(`{"taskId":"secret-handle","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":` + capsTasksOnly + `}}`)
	p.NoteClientTaskRequest(json.RawMessage("4"), "tasks/cancel", cancel)
	pollTask(t, p, capsTasksOnly)
	dec, _ = p.InspectServerTaskInputResult(json.RawMessage("3"),
		detailedTask("input_required", `{"name":`+elicitEntry+`}`))
	if !dec.Allow || len(dec.Findings) != 1 || dec.Findings[0].Severity != "medium" {
		t.Fatalf("input after cancel: %+v", dec)
	}
	// input_required with missing/empty/malformed inputRequests.
	for _, in := range []string{"", `{}`, `"ask"`, `[]`, `null`, `7`} {
		p = newProxy()
		createTask(t, p, capsTasksElicit)
		pollTask(t, p, capsTasksOnly)
		dec, ok := p.InspectServerTaskInputResult(json.RawMessage("3"),
			detailedTask("input_required", in))
		if !ok || !dec.Allow || len(dec.Findings) != 1 {
			t.Fatalf("input_required input=%q: %+v ok=%v", in, dec, ok)
		}
	}
	// Malformed entry and vendor entry.
	p = newProxy()
	createTask(t, p, capsTasksElicit)
	pollTask(t, p, capsTasksOnly)
	dec, _ = p.InspectServerTaskInputResult(json.RawMessage("3"),
		detailedTask("input_required", `{"k":{"params":{}},"v":{"method":"com.example/ask","params":{}}}`))
	if !dec.Allow || len(dec.Findings) != 1 {
		t.Fatalf("malformed+vendor entries: %+v", dec.Findings)
	}
	// Vendor key answers clean.
	upd := json.RawMessage(`{"taskId":"secret-handle","inputResponses":{"v":{"ok":true}}}`)
	if dec, _ := p.InspectClientTaskUpdate(json.RawMessage("4"), upd); len(dec.Findings) != 0 {
		t.Fatalf("vendor answer flagged: %+v", dec.Findings)
	}
}

func TestTaskInputKeyReuse(t *testing.T) {
	p := newProxy()
	createTask(t, p, capsTasksElicit)
	pollTask(t, p, capsTasksOnly)
	p.InspectServerTaskInputResult(json.RawMessage("3"),
		detailedTask("input_required", `{"name":`+elicitEntry+`}`))
	// Same key, distinct request while outstanding: blocks.
	other := `{"method":"elicitation/create","params":{"mode":"form","message":"Age?","requestedSchema":{"type":"object","properties":{"age":{"type":"string"}}}}}`
	pollTask(t, p, capsTasksOnly)
	dec, _ := p.InspectServerTaskInputResult(json.RawMessage("3"),
		detailedTask("input_required", `{"name":`+other+`}`))
	if dec.Allow || !hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("key reuse distinct outstanding: %+v", dec)
	}
	// Answer, then reuse the key for a distinct request: blocks.
	upd := json.RawMessage(`{"taskId":"secret-handle","inputResponses":{"name":{"action":"accept"}}}`)
	p.InspectClientTaskUpdate(json.RawMessage("4"), upd)
	pollTask(t, p, capsTasksOnly)
	dec, _ = p.InspectServerTaskInputResult(json.RawMessage("3"),
		detailedTask("input_required", `{"name":`+other+`}`))
	if dec.Allow {
		t.Fatalf("key reuse after answer allowed: %+v", dec.Findings)
	}
	// Re-asking the identical answered request: report medium.
	p = newProxy()
	createTask(t, p, capsTasksElicit)
	pollTask(t, p, capsTasksOnly)
	p.InspectServerTaskInputResult(json.RawMessage("3"),
		detailedTask("input_required", `{"name":`+elicitEntry+`}`))
	p.InspectClientTaskUpdate(json.RawMessage("4"), upd)
	pollTask(t, p, capsTasksOnly)
	dec, _ = p.InspectServerTaskInputResult(json.RawMessage("3"),
		detailedTask("input_required", `{"name":`+elicitEntry+`}`))
	if !dec.Allow || len(dec.Findings) != 1 || dec.Findings[0].Severity != "medium" {
		t.Fatalf("re-asked answered key: %+v", dec)
	}
}

func TestTaskUpdateJudging(t *testing.T) {
	p := newProxy()
	createTask(t, p, capsTasksElicit)
	pollTask(t, p, capsTasksOnly)
	p.InspectServerTaskInputResult(json.RawMessage("3"),
		detailedTask("input_required", `{"a":`+elicitEntry+`,"b":`+elicitEntry+`}`))
	// Partial answer clean; rest stays outstanding.
	upd := func(body string) json.RawMessage {
		return json.RawMessage(`{"taskId":"secret-handle","inputResponses":` + body + `}`)
	}
	if dec, _ := p.InspectClientTaskUpdate(json.RawMessage("4"), upd(`{"a":{"action":"accept"}}`)); len(dec.Findings) != 0 {
		t.Fatalf("partial answer flagged: %+v", dec.Findings)
	}
	// Never-issued key reports; outstanding b still answerable after.
	dec, _ := p.InspectClientTaskUpdate(json.RawMessage("5"), upd(`{"zzz":{"action":"accept"}}`))
	if !dec.Allow || len(dec.Findings) != 1 {
		t.Fatalf("never-issued answer: %+v", dec)
	}
	// Malformed answer does not retire b.
	dec, _ = p.InspectClientTaskUpdate(json.RawMessage("6"), upd(`{"b":"yes"}`))
	if len(dec.Findings) != 1 || dec.Findings[0].RuleID != RuleEraConfusion {
		t.Fatalf("malformed answer: %+v", dec.Findings)
	}
	if dec, _ := p.InspectClientTaskUpdate(json.RawMessage("7"), upd(`{"b":{"action":"decline"}}`)); len(dec.Findings) != 0 {
		t.Fatalf("answer after malformed flagged (retired?): %+v", dec.Findings)
	}
	// Missing / malformed inputResponses container.
	for _, params := range []string{`{"taskId":"secret-handle"}`,
		`{"taskId":"secret-handle","inputResponses":"x"}`,
		`{"taskId":"secret-handle","inputResponses":null}`} {
		if dec, ok := p.InspectClientTaskUpdate(json.RawMessage("8"), json.RawMessage(params)); !ok || len(dec.Findings) != 1 {
			t.Fatalf("update %s: %+v ok=%v", params, dec.Findings, ok)
		}
	}
	// Empty answers clean; unknown handle stands down (resumed task).
	if dec, _ := p.InspectClientTaskUpdate(json.RawMessage("8"), upd(`{}`)); len(dec.Findings) != 0 {
		t.Fatalf("empty update flagged: %+v", dec.Findings)
	}
	unknown := json.RawMessage(`{"taskId":"resumed-handle","inputResponses":{"a":{"action":"accept"}}}`)
	if dec, ok := p.InspectClientTaskUpdate(json.RawMessage("8"), unknown); ok || len(dec.Findings) != 0 {
		t.Fatalf("unknown-handle update judged: %+v", dec.Findings)
	}
	// Terminal handle answers report.
	p.InspectTaskResultFor(json.RawMessage("3"), detailedTask("completed", ""))
	dec, _ = p.InspectClientTaskUpdate(json.RawMessage("9"), upd(`{"a":{"action":"accept"}}`))
	if len(dec.Findings) != 1 || !strings.Contains(dec.Findings[0].Message, "terminal") {
		t.Fatalf("terminal answer: %+v", dec.Findings)
	}
}

func TestTaskInputNotificationAndStandDowns(t *testing.T) {
	// Notification for a known handle, undeclared input: blocks
	// through InspectNotification.
	p := newProxy()
	createTask(t, p, capsTasksOnly)
	params := json.RawMessage(`{"taskId":"secret-handle","status":"input_required","inputRequests":{"name":` + elicitEntry + `}}`)
	if dec, ok := p.InspectNotification("notifications/tasks", params); !ok || dec.Allow {
		t.Fatalf("notification undeclared input: %+v ok=%v", dec, ok)
	}
	// Unknown unsolicited handle with declared-looking input:
	// content judged, unknown handle reports medium.
	p = newProxy()
	registerModern(t, p, "2", "tools/call", capsTasksElicit)
	dec, _ := p.InspectNotification("notifications/tasks", params)
	found := false
	for _, f := range dec.Findings {
		if strings.Contains(f.Message, "never saw created") {
			found = true
		}
	}
	if !found {
		t.Fatalf("unknown handle notification: %+v", dec.Findings)
	}
	// Subscribed handle is solicited.
	p = newProxy()
	registerModern(t, p, "2", "tools/call", capsTasksElicit)
	listen := json.RawMessage(`{"notifications":{"taskIds":["secret-handle"]},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":` + capsTasksOnly + `}}`)
	p.InspectSubscriptionListen(json.RawMessage("3"), listen)
	dec, _ = p.InspectNotification("notifications/tasks", params)
	for _, f := range dec.Findings {
		if strings.Contains(f.Message, "never saw created") {
			t.Fatalf("subscribed handle judged unknown: %+v", dec.Findings)
		}
	}
	// Legacy and unobserved stand down.
	p = legacyProxy(t)
	if dec, ok := p.InspectServerTaskInputResult(json.RawMessage("3"),
		detailedTask("input_required", `{"name":`+elicitEntry+`}`)); ok || len(dec.Findings) != 0 {
		t.Fatalf("legacy task input judged: %+v", dec.Findings)
	}
	if dec, ok := newProxy().InspectServerTaskInputResult(json.RawMessage("3"),
		detailedTask("input_required", `{"name":`+elicitEntry+`}`)); ok || len(dec.Findings) != 0 {
		t.Fatalf("unobserved task input judged: %+v", dec.Findings)
	}
	// MRTR result is not a DetailedTask.
	p = newProxy()
	createTask(t, p, capsTasksOnly)
	mrtr := json.RawMessage(`{"resultType":"input_required","taskId":"secret-handle","inputRequests":{"name":` + elicitEntry + `}}`)
	if dec, ok := p.InspectServerTaskInputResult(json.RawMessage("3"), mrtr); ok || len(dec.Findings) != 0 {
		t.Fatalf("MRTR judged as task input: %+v", dec.Findings)
	}
	// Over-cap snapshot blocks.
	var sb strings.Builder
	sb.WriteString("{")
	for i := 0; i < maxTaskInputRequests+1; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `"k%d":%s`, i, elicitEntry)
	}
	sb.WriteString("}")
	p = newProxy()
	createTask(t, p, capsTasksElicit)
	pollTask(t, p, capsTasksOnly)
	if dec, _ := p.InspectServerTaskInputResult(json.RawMessage("3"),
		detailedTask("input_required", sb.String())); dec.Allow {
		t.Fatalf("over-cap inputRequests allowed")
	}
}

func TestTaskInputForwardBlocks(t *testing.T) {
	p := newProxy()
	var out, reply bytes.Buffer
	meta := func(caps string) string {
		return `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":` + caps + `}`
	}
	handle := "9f2c7a1e-4b6d-4e8a-9c1f-2d5e7a9b3c6f"
	in := strings.NewReader(
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"x","arguments":{},` + meta(capsTasksOnly) + `}}` + "\n")
	if _, err := p.ForwardClient(in, &out, &reply); err != nil {
		t.Fatal(err)
	}
	serverIn := strings.NewReader(
		`{"jsonrpc":"2.0","id":2,"result":{"resultType":"task","taskId":"` + handle + `","status":"working","ttlMs":3600000}}` + "\n")
	if blocked, err := p.ForwardServer(serverIn, &out, &reply, nil); err != nil || blocked != 0 {
		t.Fatalf("creation blocked=%d err=%v out=%s", blocked, err, out.String())
	}
	out.Reset()
	clientIn := strings.NewReader(
		`{"jsonrpc":"2.0","id":3,"method":"tasks/get","params":{"taskId":"` + handle + `",` + meta(capsTasksOnly) + `}}` + "\n")
	if _, err := p.ForwardClient(clientIn, &out, &reply); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	poll := `{"jsonrpc":"2.0","id":3,"result":{"resultType":"complete","taskId":"` + handle +
		`","status":"input_required","ttlMs":3600000,"inputRequests":{"name":` + elicitEntry + `}}}` + "\n"
	blocked, err := p.ForwardServer(strings.NewReader(poll), &out, &reply, nil)
	if err != nil || blocked != 1 || strings.Contains(out.String(), "elicitation/create") {
		t.Fatalf("undeclared task input leaked: blocked=%d err=%v out=%s", blocked, err, out.String())
	}
}

func FuzzTaskInputSequence(f *testing.F) {
	f.Add([]byte(`{"name":`+elicitEntry+`}`), []byte(capsTasksElicit))
	f.Add([]byte(`{}`), []byte(`{}`))
	f.Add([]byte(`"x"`), []byte(capsTasksOnly))
	f.Fuzz(func(t *testing.T, input, caps []byte) {
		if !json.Valid(input) || !json.Valid(caps) {
			return
		}
		p := newProxy()
		createTask(t, p, string(caps))
		pollTask(t, p, capsTasksOnly)
		result := json.RawMessage(`{"resultType":"complete","taskId":"secret-handle","status":"input_required","inputRequests":` + string(input) + `}`)
		dec, _ := p.InspectServerTaskInputResult(json.RawMessage("3"), result)
		for _, fd := range dec.Findings {
			if strings.Contains(fd.Evidence, "secret-handle") {
				t.Fatalf("evidence leaks taskId: %+v", fd)
			}
		}
		upd := json.RawMessage(`{"taskId":"secret-handle","inputResponses":` + string(input) + `}`)
		p.InspectClientTaskUpdate(json.RawMessage("4"), upd)
	})
}

func TestTaskInputSecondPassShapes(t *testing.T) {
	// Legacy nested shape and tasks/list items on modern: judged.
	p := newProxy()
	createTask(t, p, capsTasksOnly)
	pollTask(t, p, capsTasksOnly)
	nested := json.RawMessage(`{"task":{"taskId":"secret-handle","status":"input_required","inputRequests":{"name":` + elicitEntry + `}}}`)
	if dec, _ := p.InspectServerTaskInputResult(json.RawMessage("3"), nested); dec.Allow || len(dec.Findings) == 0 {
		t.Fatalf("nested undeclared input allowed: %+v", dec.Findings)
	}
	p = newProxy()
	createTask(t, p, capsTasksOnly)
	pollTask(t, p, capsTasksOnly)
	list := json.RawMessage(`{"tasks":[{"taskId":"secret-handle","status":"input_required","inputRequests":{"name":` + elicitEntry + `}}]}`)
	if dec, _ := p.InspectServerTaskInputResult(json.RawMessage("3"), list); dec.Allow || len(dec.Findings) == 0 {
		t.Fatalf("list-item undeclared input allowed: %+v", dec.Findings)
	}
	// Status casing cannot dodge the terminal binding.
	p = newProxy()
	createTask(t, p, capsTasksElicit)
	pollTask(t, p, capsTasksOnly)
	if dec, _ := p.InspectServerTaskInputResult(json.RawMessage("3"),
		detailedTask("Completed", `{"name":`+elicitEntry+`}`)); dec.Allow {
		t.Fatalf("cased terminal input allowed: %+v", dec.Findings)
	}
	// Oversized key reports and is not tracked for answers.
	p = newProxy()
	createTask(t, p, capsTasksElicit)
	pollTask(t, p, capsTasksOnly)
	big := strings.Repeat("k", 300)
	dec, _ := p.InspectServerTaskInputResult(json.RawMessage("3"),
		detailedTask("input_required", `{"`+big+`":`+elicitEntry+`}`))
	if !dec.Allow || len(dec.Findings) != 1 {
		t.Fatalf("oversized key: %+v", dec.Findings)
	}
}
