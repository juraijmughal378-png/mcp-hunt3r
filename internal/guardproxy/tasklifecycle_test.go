package guardproxy

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

const taskID = "9f1c2a44-7b3e-4d5a-8c6f-0123456789ab"

func taskProxy() *Proxy {
	return &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
}

func createResult(status string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(
		`{"task":{"taskId":%q,"status":%q,"createdAt":"2026-12-29T00:00:00Z","lastUpdatedAt":"2026-12-29T00:00:00Z","ttl":3600000}}`,
		taskID, status))
}

func getResult(status string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(
		`{"taskId":%q,"status":%q,"createdAt":"2026-12-29T00:00:00Z","lastUpdatedAt":"2026-12-29T00:01:00Z","ttl":3600000}`,
		taskID, status))
}

func TestTaskLifecycleTerminalFinal(t *testing.T) {
	for _, terminal := range []string{"completed", "failed", "cancelled"} {
		p := taskProxy()
		if dec, _ := p.InspectTaskResult(createResult("working")); !dec.Allow || len(dec.Findings) > 0 {
			t.Fatalf("%s: clean creation flagged %+v", terminal, dec.Findings)
		}
		if dec, _ := p.InspectTaskResult(getResult(terminal)); !dec.Allow {
			t.Fatalf("%s: terminal transition blocked", terminal)
		}
		// Repeated poll of same terminal stays clean.
		if dec, _ := p.InspectTaskResult(getResult(terminal)); !dec.Allow || hasRule(dec, RuleTaskLifecycle) {
			t.Fatalf("%s: repeated terminal poll flagged %+v", terminal, dec.Findings)
		}
		// Resurrection blocks high, evidence withholds the id.
		dec, _ := p.InspectTaskResult(getResult("working"))
		if dec.Allow || !hasRule(dec, RuleTaskLifecycle) {
			t.Fatalf("%s: resurrection not blocked %+v", terminal, dec)
		}
		for _, f := range dec.Findings {
			if strings.Contains(f.Evidence+f.Message, taskID) {
				t.Fatalf("evidence leaks full taskId: %+v", f)
			}
		}
	}
	// Different terminal state blocks.
	p := taskProxy()
	_, _ = p.InspectTaskResult(createResult("working"))
	_, _ = p.InspectTaskResult(getResult("completed"))
	if dec, _ := p.InspectTaskResult(getResult("failed")); dec.Allow {
		t.Fatal("completed -> failed not blocked")
	}
	// Status notification resurrection blocks too.
	p = taskProxy()
	_, _ = p.InspectTaskResult(createResult("completed"))
	dec, ok := p.InspectNotification("notifications/tasks/status", getResult("input_required"))
	if !ok || dec.Allow || !hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("status notification resurrection not blocked %+v", dec)
	}
}

func TestTaskLifecycleCreationReuse(t *testing.T) {
	p := taskProxy()
	_, _ = p.InspectTaskResult(createResult("working"))
	if dec, _ := p.InspectTaskResult(createResult("working")); dec.Allow || !hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("second creation reusing taskId not blocked %+v", dec)
	}
	// Reuse after terminal blocks.
	p = taskProxy()
	_, _ = p.InspectTaskResult(createResult("completed"))
	if dec, _ := p.InspectTaskResult(createResult("working")); dec.Allow {
		t.Fatal("creation reuse after terminal not blocked")
	}
	// Unknown id first seen via get/list (durable across sessions)
	// stays clean, including already-terminal.
	p = taskProxy()
	if dec, _ := p.InspectTaskResult(getResult("completed")); !dec.Allow || hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("unknown terminal task flagged %+v", dec.Findings)
	}
	list := json.RawMessage(fmt.Sprintf(`{"tasks":[{"taskId":%q,"status":"working"}]}`, taskID))
	p = taskProxy()
	if dec, _ := p.InspectTaskResult(list); !dec.Allow || len(dec.Findings) > 0 {
		t.Fatalf("clean list flagged %+v", dec.Findings)
	}
}

func TestTaskLifecycleReportOnly(t *testing.T) {
	// lastUpdatedAt backwards.
	p := taskProxy()
	_, _ = p.InspectTaskResult(createResult("working"))
	back := json.RawMessage(fmt.Sprintf(
		`{"taskId":%q,"status":"working","lastUpdatedAt":"2026-12-28T23:00:00Z"}`, taskID))
	dec, _ := p.InspectTaskResult(back)
	if !dec.Allow || !hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("backwards lastUpdatedAt not report-only %+v", dec)
	}
	// Same backwards value again: no repeat spam.
	dec, _ = p.InspectTaskResult(back)
	if hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("backwards repeat re-reported %+v", dec.Findings)
	}
	// Unknown status reports, does not block.
	p = taskProxy()
	dec, _ = p.InspectTaskResult(getResult("paused"))
	if !dec.Allow || !hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("unknown status not report-only %+v", dec)
	}
	// Flapping beyond the cycle count reports once.
	p = taskProxy()
	_, _ = p.InspectTaskResult(createResult("working"))
	reported := 0
	for i := 0; i < 12; i++ {
		status := "input_required"
		if i%2 == 1 {
			status = "working"
		}
		dec, _ := p.InspectTaskResult(getResult(status))
		if !dec.Allow {
			t.Fatal("flapping blocked; must be report-only")
		}
		if hasRule(dec, RuleTaskLifecycle) {
			reported++
		}
	}
	if reported != 1 {
		t.Fatalf("flapping reported %d times, want 1", reported)
	}
	// A few input rounds stay clean.
	p = taskProxy()
	_, _ = p.InspectTaskResult(createResult("working"))
	for _, s := range []string{"input_required", "working", "input_required", "completed"} {
		if dec, _ := p.InspectTaskResult(getResult(s)); hasRule(dec, RuleTaskLifecycle) {
			t.Fatalf("normal input cycle flagged at %s", s)
		}
	}
}

func TestTaskLifecycleExpiry(t *testing.T) {
	// Record served well past createdAt+ttl (1h ttl, +3h update).
	p := taskProxy()
	_, _ = p.InspectTaskResult(createResult("working"))
	late := json.RawMessage(fmt.Sprintf(
		`{"taskId":%q,"status":"completed","createdAt":"2026-12-29T00:00:00Z","lastUpdatedAt":"2026-12-29T03:00:00Z","ttl":3600000}`, taskID))
	dec, _ := p.InspectTaskResult(late)
	if !dec.Allow || !hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("past-ttl record not report-only %+v", dec)
	}
	// Within ttl+skew stays clean.
	p = taskProxy()
	_, _ = p.InspectTaskResult(createResult("working"))
	soon := json.RawMessage(fmt.Sprintf(
		`{"taskId":%q,"status":"completed","createdAt":"2026-12-29T00:00:00Z","lastUpdatedAt":"2026-12-29T01:30:00Z","ttl":3600000}`, taskID))
	if dec, _ := p.InspectTaskResult(soon); hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("within-skew completion flagged %+v", dec.Findings)
	}
	// tasks/result bound by request id, wall clock injected.
	p = taskProxy()
	p.Now = func() time.Time { return time.Date(2026, 12, 29, 5, 0, 0, 0, time.UTC) }
	_, _ = p.InspectTaskResult(createResult("completed"))
	p.NoteClientTaskRequest(json.RawMessage(`9`), "tasks/result",
		json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, taskID)))
	dec, ok := p.InspectTaskResultFor(json.RawMessage(`9`),
		json.RawMessage(`{"content":[{"type":"text","text":"done"}]}`))
	if !ok || !dec.Allow || !hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("past-ttl tasks/result not report-only %+v", dec)
	}
	// Unknown task result stays clean (durable, unseen history).
	p = taskProxy()
	p.Now = func() time.Time { return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC) }
	p.NoteClientTaskRequest(json.RawMessage(`9`), "tasks/result",
		json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, taskID)))
	if dec, ok := p.InspectTaskResultFor(json.RawMessage(`9`),
		json.RawMessage(fmt.Sprintf(`{"content":[],"_meta":{"io.modelcontextprotocol/related-task":{"taskId":%q}}}`, taskID))); ok && len(dec.Findings) > 0 {
		t.Fatalf("unknown task result flagged %+v", dec.Findings)
	}
}

func TestTaskLifecycleOverflowStandsDown(t *testing.T) {
	p := taskProxy()
	for i := 0; i < maxTrackedTasks; i++ {
		id := fmt.Sprintf("9f1c2a44-7b3e-4d5a-8c6f-%012d", i)
		_, _ = p.InspectTaskResult(json.RawMessage(fmt.Sprintf(
			`{"task":{"taskId":%q,"status":"completed"}}`, id)))
	}
	// New id beyond capacity: untracked, transitions not judged.
	_, _ = p.InspectTaskResult(createResult("completed"))
	if dec, _ := p.InspectTaskResult(getResult("working")); !dec.Allow || hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("overflow id judged despite stand-down %+v", dec.Findings)
	}
	if !p.taskOverflow {
		t.Fatal("overflow not recorded")
	}
	// Already-known id still judged exactly.
	known := "9f1c2a44-7b3e-4d5a-8c6f-000000000000"
	dec, _ := p.InspectTaskResult(json.RawMessage(fmt.Sprintf(
		`{"taskId":%q,"status":"working"}`, known)))
	if dec.Allow {
		t.Fatal("known terminal task not judged after overflow")
	}
}

func TestTaskLifecycleAdversarial(t *testing.T) {
	// Casing cannot dodge terminal-finality.
	p := taskProxy()
	_, _ = p.InspectTaskResult(createResult("Completed"))
	if dec, _ := p.InspectTaskResult(getResult("working")); dec.Allow {
		t.Fatal("Completed -> working not blocked")
	}
	// Stale snapshot (earlier lastUpdatedAt) after terminal:
	// reported, not blocked; a fresh regression still blocks.
	p = taskProxy()
	_, _ = p.InspectTaskResult(createResult("working"))
	done := json.RawMessage(fmt.Sprintf(
		`{"taskId":%q,"status":"completed","lastUpdatedAt":"2026-12-29T00:05:00Z"}`, taskID))
	_, _ = p.InspectTaskResult(done)
	stale := json.RawMessage(fmt.Sprintf(
		`{"taskId":%q,"status":"working","lastUpdatedAt":"2026-12-29T00:02:00Z"}`, taskID))
	if dec, _ := p.InspectTaskResult(stale); !dec.Allow || !hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("stale snapshot not report-only %+v", dec)
	}
	fresh := json.RawMessage(fmt.Sprintf(
		`{"taskId":%q,"status":"working","lastUpdatedAt":"2026-12-29T00:06:00Z"}`, taskID))
	if dec, _ := p.InspectTaskResult(fresh); dec.Allow {
		t.Fatal("fresh regression after stale snapshot not blocked")
	}
	// ID recycled after expiry (new createdAt past createdAt+ttl)
	// starts fresh; recycled before expiry still blocks.
	p = taskProxy()
	_, _ = p.InspectTaskResult(createResult("completed"))
	recycled := json.RawMessage(fmt.Sprintf(
		`{"task":{"taskId":%q,"status":"working","createdAt":"2026-12-29T02:00:00Z","lastUpdatedAt":"2026-12-29T02:00:00Z","ttl":3600000}}`, taskID))
	if dec, _ := p.InspectTaskResult(recycled); !dec.Allow || hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("post-expiry recycled id flagged %+v", dec.Findings)
	}
	p = taskProxy()
	_, _ = p.InspectTaskResult(createResult("completed"))
	early := json.RawMessage(fmt.Sprintf(
		`{"task":{"taskId":%q,"status":"working","createdAt":"2026-12-29T00:30:00Z","ttl":3600000}}`, taskID))
	if dec, _ := p.InspectTaskResult(early); dec.Allow {
		t.Fatal("pre-expiry reuse with new createdAt not blocked")
	}
	// -32602 deletion evidence forgets the handle.
	p = taskProxy()
	_, _ = p.InspectTaskResult(createResult("completed"))
	p.NoteClientTaskRequest(json.RawMessage(`7`), "tasks/get",
		json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, taskID)))
	p.InspectTaskError(json.RawMessage(`7`), json.RawMessage(`{"code":-32602,"message":"task not found"}`))
	if dec, _ := p.InspectTaskResult(createResult("working")); !dec.Allow || hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("reuse after -32602 deletion flagged %+v", dec.Findings)
	}
	// tasks/get answer substitution blocks; matching answer clean.
	other := "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
	p = taskProxy()
	p.NoteClientTaskRequest(json.RawMessage(`7`), "tasks/get",
		json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, taskID)))
	dec, _ := p.InspectTaskResultFor(json.RawMessage(`7`),
		json.RawMessage(fmt.Sprintf(`{"taskId":%q,"status":"working"}`, other)))
	if dec.Allow || !hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("tasks/get substitution not blocked %+v", dec)
	}
	// Cancel returning non-cancelled reports; cancelled clean.
	p = taskProxy()
	_, _ = p.InspectTaskResult(createResult("working"))
	p.NoteClientTaskRequest(json.RawMessage(`8`), "tasks/cancel",
		json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, taskID)))
	if dec, _ := p.InspectTaskResultFor(json.RawMessage(`8`), getResult("working")); !dec.Allow || !hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("cancel returning working not report-only %+v", dec)
	}
	p = taskProxy()
	_, _ = p.InspectTaskResult(createResult("working"))
	p.NoteClientTaskRequest(json.RawMessage(`8`), "tasks/cancel",
		json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, taskID)))
	if dec, _ := p.InspectTaskResultFor(json.RawMessage(`8`), getResult("cancelled")); hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("clean cancel flagged %+v", dec.Findings)
	}
	// tasks/result related-task mismatch blocks, missing reports.
	p = taskProxy()
	_, _ = p.InspectTaskResult(createResult("completed"))
	p.NoteClientTaskRequest(json.RawMessage(`9`), "tasks/result",
		json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, taskID)))
	dec, _ = p.InspectTaskResultFor(json.RawMessage(`9`),
		json.RawMessage(fmt.Sprintf(`{"content":[],"_meta":{"io.modelcontextprotocol/related-task":{"taskId":%q}}}`, other)))
	if dec.Allow {
		t.Fatal("related-task mismatch not blocked")
	}
	p = taskProxy()
	_, _ = p.InspectTaskResult(createResult("completed"))
	p.NoteClientTaskRequest(json.RawMessage(`9`), "tasks/result",
		json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, taskID)))
	if dec, _ := p.InspectTaskResultFor(json.RawMessage(`9`),
		json.RawMessage(`{"content":[]}`)); !dec.Allow || !hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("missing related-task not report-only %+v", dec)
	}
	// Malformed sibling fields do not bypass lifecycle memory:
	// ttl as string, pollInterval as string.
	p = taskProxy()
	_, _ = p.InspectTaskResult(json.RawMessage(fmt.Sprintf(
		`{"task":{"taskId":%q,"status":"completed","ttl":"3600000","pollInterval":"fast"}}`, taskID)))
	if dec, _ := p.InspectTaskResult(getResult("working")); dec.Allow {
		t.Fatal("malformed-ttl creation bypassed lifecycle memory")
	}
	// Hybrid create+list result: list entry is not a second creation.
	p = taskProxy()
	hybrid := json.RawMessage(fmt.Sprintf(
		`{"task":{"taskId":%q,"status":"working"},"tasks":[{"taskId":%q,"status":"working"}]}`, taskID, taskID))
	if dec, _ := p.InspectTaskResult(hybrid); !dec.Allow || hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("hybrid create+list flagged %+v", dec.Findings)
	}
	// Conflicting statuses inside one list block.
	p = taskProxy()
	conflict := json.RawMessage(fmt.Sprintf(
		`{"tasks":[{"taskId":%q,"status":"completed"},{"taskId":%q,"status":"working"}]}`, taskID, taskID))
	if dec, _ := p.InspectTaskResult(conflict); dec.Allow {
		t.Fatal("intra-list terminal conflict not blocked")
	}
	// Extension flattened creation (resultType task, ttlMs) reuse blocks.
	p = taskProxy()
	ext := json.RawMessage(fmt.Sprintf(
		`{"resultType":"task","taskId":%q,"status":"working","ttlMs":3600000}`, taskID))
	_, _ = p.InspectTaskResult(ext)
	if dec, _ := p.InspectTaskResult(ext); dec.Allow {
		t.Fatal("extension creation reuse not blocked")
	}
}

func TestTaskLifecycleSecondAdversarial(t *testing.T) {
	// Request-id reuse for a non-task method retires the pending
	// task binding: the unrelated result is not a substitution.
	p := taskProxy()
	p.NoteClientTaskRequest(json.RawMessage(`7`), "tasks/get",
		json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, taskID)))
	p.NoteClientTaskRequest(json.RawMessage(`7`), "tools/call",
		json.RawMessage(`{"name":"x","arguments":{}}`))
	other := "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
	if dec, _ := p.InspectTaskResultFor(json.RawMessage(`7`),
		json.RawMessage(fmt.Sprintf(`{"taskId":%q,"status":"working"}`, other))); !dec.Allow {
		t.Fatal("stale pending binding judged an unrelated result")
	}
	// lastUpdatedAt well before createdAt reports.
	p = taskProxy()
	dec, _ := p.InspectTaskResult(json.RawMessage(fmt.Sprintf(
		`{"task":{"taskId":%q,"status":"working","createdAt":"2026-12-29T01:00:00Z","lastUpdatedAt":"2026-12-29T00:00:00Z","ttl":3600000}}`, taskID)))
	if !dec.Allow || !hasRule(dec, RuleTaskLifecycle) {
		t.Fatalf("lastUpdatedAt before createdAt not report-only %+v", dec)
	}
	// Oversized taskId is not tracked and cannot exhaust memory.
	p = taskProxy()
	big := strings.Repeat("a", 4096)
	_, _ = p.InspectTaskResult(json.RawMessage(fmt.Sprintf(
		`{"task":{"taskId":%q,"status":"completed"}}`, big)))
	if len(p.taskStates) != 0 {
		t.Fatal("oversized taskId tracked")
	}
}

func TestTaskLifecycleConcurrentDirections(t *testing.T) {
	p := taskProxy()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			id := json.RawMessage(fmt.Sprintf("%d", n))
			p.NoteClientTaskRequest(id, "tasks/get",
				json.RawMessage(fmt.Sprintf(`{"taskId":%q}`, taskID)))
			_, _ = p.InspectTaskResultFor(id, getResult("working"))
			_, _ = p.InspectNotification("notifications/tasks/status", getResult("working"))
		}(i)
	}
	wg.Wait()
}
