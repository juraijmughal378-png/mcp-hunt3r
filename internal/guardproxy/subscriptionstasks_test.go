package guardproxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

const (
	taskHandleA = "6b515673-9e13-49c7-b0e5-7df71c068504"
	taskHandleB = "7c626784-0f24-4a08-c1f6-8e82d179615"
)

func taskListen(t *testing.T, p *Proxy, id, taskIDs, caps string) {
	t.Helper()
	params := json.RawMessage(`{"notifications":{"taskIds":` + taskIDs + `},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":` + caps + `}}`)
	p.InspectClientRequestID(json.RawMessage(id), "subscriptions/listen", params)
	p.InspectClientRequestMeta(json.RawMessage(id), "subscriptions/listen", params)
	p.InspectSubscriptionListen(json.RawMessage(id), params)
}

func taskAck(p *Proxy, subID, taskIDs string) {
	p.InspectNotification("notifications/subscriptions/acknowledged",
		json.RawMessage(`{"notifications":{"taskIds":`+taskIDs+`},"_meta":{"io.modelcontextprotocol/subscriptionId":`+subID+`}}`))
}

func taskPush(p *Proxy, subID, taskID, status string) (decFindings int, allow bool, joined string) {
	params := `{"taskId":"` + taskID + `","status":"` + status + `","ttlMs":3600000`
	if subID != "" {
		params += `,"_meta":{"io.modelcontextprotocol/subscriptionId":` + subID + `}`
	}
	dec, _ := p.InspectNotification("notifications/tasks", json.RawMessage(params+`}`))
	for _, f := range dec.Findings {
		joined += f.RuleID + " " + f.Severity + " " + f.Message + " " + f.Evidence + "\n"
	}
	return len(dec.Findings), dec.Allow, joined
}

func TestTaskSubscriptionCleanAndTerminalOnce(t *testing.T) {
	p := newProxy()
	taskListen(t, p, "10", `["`+taskHandleA+`"]`, capsTasksOnly)
	taskAck(p, "10", `["`+taskHandleA+`"]`)
	if n, allow, joined := taskPush(p, "10", taskHandleA, "working"); n != 0 || !allow {
		t.Fatalf("acked working push flagged: %s", joined)
	}
	if n, allow, joined := taskPush(p, "10", taskHandleA, "completed"); n != 0 || !allow {
		t.Fatalf("acked terminal push flagged: %s", joined)
	}
	// Repeated terminal on the same subscription reports, not blocks.
	n, allow, joined := taskPush(p, "10", taskHandleA, "completed")
	if n == 0 || !allow || !strings.Contains(joined, surface.RuleSubscriptionFilter) {
		t.Fatalf("repeated terminal push: n=%d allow=%v %s", n, allow, joined)
	}
	if strings.Contains(joined, taskHandleA) {
		t.Fatalf("evidence leaks taskId: %s", joined)
	}
}

func TestTaskSubscriptionUnackedBeforeAckAndTags(t *testing.T) {
	// Requested two, acked one: the unacked handle blocks.
	p := newProxy()
	taskListen(t, p, "10", `["`+taskHandleA+`","`+taskHandleB+`"]`, capsTasksOnly)
	// Before ack.
	if _, allow, joined := taskPush(p, "10", taskHandleA, "working"); allow || !strings.Contains(joined, "before the subscriptions/acknowledged") {
		t.Fatalf("before-ack push: allow=%v %s", allow, joined)
	}
	taskAck(p, "10", `["`+taskHandleA+`"]`)
	if _, allow, joined := taskPush(p, "10", taskHandleB, "working"); allow || !strings.Contains(joined, "outside the acknowledged") {
		t.Fatalf("unacked handle push: allow=%v %s", allow, joined)
	} else if strings.Contains(joined, taskHandleB) {
		t.Fatalf("evidence leaks taskId: %s", joined)
	}
	// Missing and unknown subscriptionId.
	if _, allow, _ := taskPush(p, "", taskHandleA, "working"); allow {
		t.Fatal("untagged push allowed")
	}
	if _, allow, _ := taskPush(p, "99", taskHandleA, "working"); allow {
		t.Fatal("unknown-tag push allowed")
	}
	// Prefix of an acked handle is a different handle.
	if _, allow, _ := taskPush(p, "10", taskHandleA+"x", "working"); allow {
		t.Fatal("prefix-sibling handle allowed")
	}
}

func TestTaskSubscriptionAckSupersetAndDuplicateAck(t *testing.T) {
	p := newProxy()
	taskListen(t, p, "10", `["`+taskHandleA+`"]`, capsTasksOnly)
	dec, _ := p.InspectNotification("notifications/subscriptions/acknowledged",
		json.RawMessage(`{"notifications":{"taskIds":["`+taskHandleA+`","`+taskHandleB+`"]},"_meta":{"io.modelcontextprotocol/subscriptionId":10}}`))
	if dec.Allow || !hasRule(dec, surface.RuleSubscriptionFilter) {
		t.Fatalf("ack superset taskId allowed: %+v", dec)
	}
	if strings.Contains(fmt.Sprint(dec.Findings), taskHandleB) {
		t.Fatalf("ack evidence leaks taskId: %+v", dec.Findings)
	}
	// Duplicate ack cannot widen the first honoured subset.
	p = newProxy()
	taskListen(t, p, "10", `["`+taskHandleA+`"]`, capsTasksOnly)
	taskAck(p, "10", `[]`)
	taskAck(p, "10", `["`+taskHandleA+`"]`)
	if _, allow, _ := taskPush(p, "10", taskHandleA, "working"); allow {
		t.Fatal("duplicate ack widened the honoured subset")
	}
}

func TestTaskSubscriptionDeclarationAndMalformed(t *testing.T) {
	for _, caps := range []string{`{}`, `{"extensions":{"io.modelcontextprotocol/tasks":null}}`} {
		p := newProxy()
		taskListen(t, p, "10", `["`+taskHandleA+`"]`, caps)
		taskAck(p, "10", `["`+taskHandleA+`"]`)
		if _, allow, joined := taskPush(p, "10", taskHandleA, "working"); allow || !strings.Contains(joined, "did not declare") {
			t.Fatalf("caps %s: allow=%v %s", caps, allow, joined)
		}
	}
	// Operator-stripped extension declaration grants nothing.
	p := newProxy()
	p.StripCaps = []string{"io.modelcontextprotocol/tasks"}
	taskListen(t, p, "10", `["`+taskHandleA+`"]`, capsTasksOnly)
	taskAck(p, "10", `["`+taskHandleA+`"]`)
	if _, allow, _ := taskPush(p, "10", taskHandleA, "working"); allow {
		t.Fatal("stripped declaration allowed push")
	}
	// Malformed taskIds grants nothing, valid entries included.
	for _, ids := range []string{`"` + taskHandleA + `"`, `[42]`, `["` + taskHandleA + `",42]`, `[""]`} {
		p = newProxy()
		taskListen(t, p, "10", ids, capsTasksOnly)
		taskAck(p, "10", `["`+taskHandleA+`"]`)
		if _, allow, _ := taskPush(p, "10", taskHandleA, "working"); allow {
			t.Fatalf("malformed taskIds %s allowed push", ids)
		}
	}
	// Malformed ack taskIds grants nothing.
	p = newProxy()
	taskListen(t, p, "10", `["`+taskHandleA+`"]`, capsTasksOnly)
	taskAck(p, "10", `[42]`)
	if _, allow, _ := taskPush(p, "10", taskHandleA, "working"); allow {
		t.Fatal("malformed ack taskIds allowed push")
	}
}

func TestTaskSubscriptionEndedAndConcurrency(t *testing.T) {
	// Client cancellation ends the stream.
	p := newProxy()
	taskListen(t, p, "10", `["`+taskHandleA+`"]`, capsTasksOnly)
	taskAck(p, "10", `["`+taskHandleA+`"]`)
	p.InspectClientNotificationParams("notifications/cancelled", json.RawMessage(`{"requestId":10}`))
	if _, allow, joined := taskPush(p, "10", taskHandleA, "working"); allow || !strings.Contains(joined, "after its subscriptions/listen stream ended") {
		t.Fatalf("post-cancel push: allow=%v %s", allow, joined)
	}
	// Graceful closure result answering the listen ends it.
	p = newProxy()
	taskListen(t, p, "10", `["`+taskHandleA+`"]`, capsTasksOnly)
	taskAck(p, "10", `["`+taskHandleA+`"]`)
	p.InspectServerResponseID(json.RawMessage("10"))
	if _, allow, _ := taskPush(p, "10", taskHandleA, "working"); allow {
		t.Fatal("post-closure push allowed")
	}
	// Concurrent listens: tagged subscription governs; the other
	// listen's ack does not rescue a wrong tag, and an ended listen
	// does not poison a live one.
	p = newProxy()
	taskListen(t, p, "10", `["`+taskHandleA+`"]`, capsTasksOnly)
	taskListen(t, p, "11", `["`+taskHandleB+`"]`, capsTasksOnly)
	taskAck(p, "10", `["`+taskHandleA+`"]`)
	taskAck(p, "11", `["`+taskHandleB+`"]`)
	if _, allow, _ := taskPush(p, "11", taskHandleA, "working"); allow {
		t.Fatal("wrong-tag push rescued by concurrent listen")
	}
	if n, allow, joined := taskPush(p, "10", taskHandleA, "working"); n != 0 || !allow {
		t.Fatalf("concurrent clean push flagged: %s", joined)
	}
	p.InspectClientNotificationParams("notifications/cancelled", json.RawMessage(`{"requestId":10}`))
	if n, allow, joined := taskPush(p, "11", taskHandleB, "working"); n != 0 || !allow {
		t.Fatalf("live listen poisoned by ended one: %s", joined)
	}
}

func TestTaskSubscriptionStandDownsAndRequestingSide(t *testing.T) {
	// Legacy, unobserved and dual-era stand down.
	p := legacyProxy(t)
	taskListen(t, p, "10", `["`+taskHandleA+`"]`, capsTasksOnly)
	taskAck(p, "10", `["`+taskHandleA+`"]`)
	if _, _, joined := taskPush(p, "10", taskHandleB, "working"); strings.Contains(joined, surface.RuleSubscriptionFilter) {
		t.Fatalf("legacy task push filter-judged: %s", joined)
	}
	p = newProxy()
	p.InspectSubscriptionListen(json.RawMessage("10"),
		json.RawMessage(`{"notifications":{"taskIds":["`+taskHandleA+`"]}}`))
	taskAck(p, "10", `["`+taskHandleA+`"]`)
	if _, _, joined := taskPush(p, "10", taskHandleB, "working"); strings.Contains(joined, surface.RuleSubscriptionFilter) {
		t.Fatalf("unobserved task push filter-judged: %s", joined)
	}
	// Vendor task-like notification stays clean.
	p = newProxy()
	taskListen(t, p, "10", `["`+taskHandleA+`"]`, capsTasksOnly)
	taskAck(p, "10", `["`+taskHandleA+`"]`)
	if dec, ok := p.InspectNotification("notifications/com.example/tasks",
		json.RawMessage(`{"taskId":"`+taskHandleB+`"}`)); ok && len(dec.Findings) != 0 {
		t.Fatalf("vendor notification flagged: %+v", dec.Findings)
	}
	// Requesting side: unknown (resumed) handle is clean, duplicate
	// reports low, bulk reports medium.
	p = newProxy()
	params := json.RawMessage(`{"notifications":{"taskIds":["` + taskHandleA + `"]},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":` + capsTasksOnly + `}}`)
	if dec := p.InspectSubscriptionListen(json.RawMessage("10"), params); len(dec.Findings) != 0 {
		t.Fatalf("resumed-handle listen flagged: %+v", dec.Findings)
	}
	params = json.RawMessage(`{"notifications":{"taskIds":["` + taskHandleA + `","` + taskHandleA + `"]},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":` + capsTasksOnly + `}}`)
	if dec := p.InspectSubscriptionListen(json.RawMessage("11"), params); !hasRule(dec, surface.RuleSubscriptionFilter) {
		t.Fatalf("duplicate taskIds not reported: %+v", dec.Findings)
	}
	var sb strings.Builder
	sb.WriteString(`{"notifications":{"taskIds":[`)
	for i := 0; i <= maxSubscriptionTaskIDs; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `"%s-%d"`, taskHandleA, i)
	}
	sb.WriteString(`]},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":` + capsTasksOnly + `}}`)
	if dec := p.InspectSubscriptionListen(json.RawMessage("12"), json.RawMessage(sb.String())); !hasRule(dec, surface.RuleSubscriptionFilter) {
		t.Fatalf("bulk taskIds not reported: %+v", dec.Findings)
	}
}

func TestTaskSubscriptionForwardBlocks(t *testing.T) {
	p := newProxy()
	taskListen(t, p, "10", `["`+taskHandleA+`"]`, capsTasksOnly)
	taskAck(p, "10", `["`+taskHandleA+`"]`)
	var out bytes.Buffer
	line := `{"jsonrpc":"2.0","method":"notifications/tasks","params":{"taskId":"` + taskHandleB + `","status":"completed","ttlMs":3600000,"result":{"content":[{"type":"text","text":"done"}]},"_meta":{"io.modelcontextprotocol/subscriptionId":10}}}` + "\n"
	blocked, err := p.ForwardServer(strings.NewReader(line), &out, nil, nil)
	if err != nil || blocked != 1 || out.Len() != 0 {
		t.Fatalf("unsubscribed push forwarded: blocked=%d out=%q err=%v", blocked, out.String(), err)
	}
	line = `{"jsonrpc":"2.0","method":"notifications/tasks","params":{"taskId":"` + taskHandleA + `","status":"working","ttlMs":3600000,"_meta":{"io.modelcontextprotocol/subscriptionId":10}}}` + "\n"
	blocked, err = p.ForwardServer(strings.NewReader(line), &out, nil, nil)
	if err != nil || blocked != 0 || out.Len() == 0 {
		t.Fatalf("subscribed push blocked: blocked=%d out=%q err=%v", blocked, out.String(), err)
	}
}

func FuzzTaskSubscriptionSequence(f *testing.F) {
	f.Add([]byte(`["`+taskHandleA+`"]`), []byte(`["`+taskHandleA+`"]`), []byte(taskHandleA))
	f.Add([]byte(`[42]`), []byte(`{}`), []byte("x"))
	f.Add([]byte(`[]`), []byte(`[]`), []byte(""))
	f.Fuzz(func(t *testing.T, listenIDs, ackIDs []byte, pushID []byte) {
		if !json.Valid(listenIDs) || !json.Valid(ackIDs) {
			return
		}
		p := newProxy()
		taskListen(t, p, "10", string(listenIDs), capsTasksOnly)
		taskAck(p, "10", string(ackIDs))
		idJSON, _ := json.Marshal(string(pushID))
		params := json.RawMessage(`{"taskId":` + string(idJSON) + `,"status":"working","ttlMs":3600000,"_meta":{"io.modelcontextprotocol/subscriptionId":10}}`)
		dec, _ := p.InspectNotification("notifications/tasks", params)
		for _, fd := range dec.Findings {
			// Only subscription-filter evidence is hash-only by
			// design; the entropy rule names guessable ids outright.
			if fd.RuleID == surface.RuleSubscriptionFilter && len(pushID) > 8 && strings.Contains(fd.Evidence, string(pushID)) {
				t.Fatalf("evidence leaks taskId: %+v", fd)
			}
		}
		p.InspectClientNotificationParams("notifications/cancelled", json.RawMessage(`{"requestId":10}`))
		p.InspectNotification("notifications/tasks", params)
	})
}

func TestTaskSubscriptionSecondPassShapes(t *testing.T) {
	// Numeric subscriptionId echo in another form names the same
	// subscription; a string echo does not.
	p := newProxy()
	taskListen(t, p, "10", `["`+taskHandleA+`"]`, capsTasksOnly)
	taskAck(p, "10.0", `["`+taskHandleA+`"]`)
	if n, allow, joined := taskPush(p, "10.0", taskHandleA, "working"); n != 0 || !allow {
		t.Fatalf("canonical numeric tag flagged: %s", joined)
	}
	if _, allow, _ := taskPush(p, `"10"`, taskHandleA, "working"); allow {
		t.Fatal("string tag matched numeric listen")
	}
	// Legacy nested task shape and status casing cannot dodge.
	p = newProxy()
	taskListen(t, p, "10", `["`+taskHandleA+`"]`, capsTasksOnly)
	taskAck(p, "10", `["`+taskHandleA+`"]`)
	nested := json.RawMessage(`{"task":{"taskId":"` + taskHandleB + `","status":"working","ttlMs":3600000},"_meta":{"io.modelcontextprotocol/subscriptionId":10}}`)
	if dec, _ := p.InspectNotification("notifications/tasks", nested); dec.Allow {
		t.Fatalf("nested unacked push allowed: %+v", dec.Findings)
	}
	// Cased terminal status: lifecycle reports the unknown casing,
	// but the subscription still records the terminal delivery.
	if _, allow, joined := taskPush(p, "10", taskHandleA, "Completed"); !allow {
		t.Fatalf("cased terminal push blocked: %s", joined)
	}
	if _, allow, joined := taskPush(p, "10", taskHandleA, "working"); allow || !strings.Contains(joined, "terminal notification already") {
		t.Fatalf("post-terminal push: allow=%v %s", allow, joined)
	}
	// Same listen id reused after ending is a fresh subscription.
	p.InspectClientNotificationParams("notifications/cancelled", json.RawMessage(`{"requestId":10}`))
	taskListen(t, p, "10", `["`+taskHandleB+`"]`, capsTasksOnly)
	taskAck(p, "10", `["`+taskHandleB+`"]`)
	if n, allow, joined := taskPush(p, "10", taskHandleB, "working"); n != 0 || !allow {
		t.Fatalf("reused-id fresh listen flagged: %s", joined)
	}
	if _, allow, _ := taskPush(p, "10", taskHandleA, "working"); allow {
		t.Fatal("ended subscription permission survived id reuse")
	}
	// Declaration on an earlier request does not carry to the listen.
	p = newProxy()
	registerModern(t, p, "2", "tools/call", capsTasksOnly)
	taskListen(t, p, "10", `["`+taskHandleA+`"]`, `{}`)
	taskAck(p, "10", `["`+taskHandleA+`"]`)
	if _, allow, _ := taskPush(p, "10", taskHandleA, "working"); allow {
		t.Fatal("earlier declaration latched onto listen")
	}
}
