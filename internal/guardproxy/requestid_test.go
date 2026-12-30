package guardproxy

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

func reqProxy(version string) *Proxy {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	if version != "" {
		p.NoteNegotiatedVersion(version)
	}
	return p
}

func TestRequestIDInFlightDuplicateBlocks(t *testing.T) {
	p := reqProxy("")
	if dec, ok := p.InspectClientRequestID(json.RawMessage(`7`), "tools/call", nil); ok && !dec.Allow {
		t.Fatalf("first request blocked: %+v", dec)
	}
	dec, ok := p.InspectClientRequestID(json.RawMessage(`7`), "tools/list", nil)
	if !ok || dec.Allow || len(dec.Findings) != 1 || dec.Findings[0].RuleID != RuleRequestID || dec.Findings[0].Severity != "high" {
		t.Errorf("in-flight duplicate must block high: %+v", dec)
	}
	// Original still owns the id: its answer is clean, and a
	// server request with the same id is a different namespace.
	if dec, ok := p.InspectServerRequestID(json.RawMessage(`7`), "ping", nil); ok && !dec.Allow {
		t.Errorf("same id other direction must be clean: %+v", dec)
	}
	if dec, ok := p.InspectServerResponseID(json.RawMessage(`7`)); ok && !dec.Allow {
		t.Errorf("answer to original must be clean: %+v", dec)
	}
}

func TestRequestIDTypedIdentity(t *testing.T) {
	p := reqProxy("")
	p.InspectClientRequestID(json.RawMessage(`1`), "tools/call", nil)
	if dec, ok := p.InspectClientRequestID(json.RawMessage(`"1"`), "tools/list", nil); ok && !dec.Allow {
		t.Errorf(`1 and "1" are distinct ids: %+v`, dec)
	}
	if dec, _ := p.InspectClientRequestID(json.RawMessage(`1.0`), "ping", nil); dec.Allow {
		t.Error("1.0 is the same numeric id as 1 and must block in flight")
	}
	p2 := reqProxy("")
	p2.InspectClientRequestID(json.RawMessage(`"a"`), "tools/call", nil)
	if dec, _ := p2.InspectClientRequestID(json.RawMessage(`"\u0061"`), "ping", nil); dec.Allow {
		t.Error("escaped string id must collide with its plain form")
	}
	// Null/bool/object ids are envelope territory, not tracked.
	for _, id := range []string{`null`, `true`, `{}`, `[]`} {
		if _, ok := p.InspectClientRequestID(json.RawMessage(id), "ping", nil); ok {
			t.Errorf("id %s must not be lifecycle-tracked", id)
		}
	}
}

func TestRequestIDReuseAfterAnswerVersionGated(t *testing.T) {
	for _, tc := range []struct {
		version string
		report  bool
	}{
		{"2025-11-25", true},
		{"2025-06-18", true},
		{"2026-07-28", false},
		{"", false}, // version/session start not observed: clean
	} {
		p := reqProxy(tc.version)
		p.InspectClientRequestID(json.RawMessage(`3`), "tools/call", nil)
		p.InspectServerResponseID(json.RawMessage(`3`))
		dec, ok := p.InspectClientRequestID(json.RawMessage(`3`), "tools/list", nil)
		if tc.report {
			if !ok || !dec.Allow || len(dec.Findings) != 1 || dec.Findings[0].Severity != "medium" {
				t.Errorf("version %q reuse after answer must report medium, allow: %+v", tc.version, dec)
			}
		} else if ok && len(dec.Findings) != 0 {
			t.Errorf("version %q reuse after answer must be clean: %+v", tc.version, dec)
		}
	}
}

func TestRequestIDReuseAfterCancelAndResultAfterCancel(t *testing.T) {
	p := reqProxy("2025-11-25")
	p.InspectClientRequestID(json.RawMessage(`4`), "tools/call", nil)
	if dec, ok := p.InspectClientNotificationParams("notifications/cancelled",
		json.RawMessage(`{"requestId":4,"reason":"stop"}`)); ok && len(dec.Findings) != 0 {
		t.Errorf("own cancellation must be clean: %+v", dec)
	}
	// Result after cancel: report-only, never blocked.
	dec, ok := p.InspectServerResponseID(json.RawMessage(`4`))
	if !ok || !dec.Allow || len(dec.Findings) != 1 || dec.Findings[0].RuleID != RuleRequestID {
		t.Errorf("result after cancel must report and allow: %+v", dec)
	}
	// Second response is the duplicate-response race: blocks.
	if dec, _ := p.InspectServerResponseID(json.RawMessage(`4`)); dec.Allow {
		t.Error("second response after cancel must block as duplicate")
	}
	// Reuse after cancel on legacy version reports.
	p2 := reqProxy("2025-11-25")
	p2.InspectServerRequestID(json.RawMessage(`"s1"`), "sampling/createMessage", nil)
	p2.InspectNotification("notifications/cancelled", json.RawMessage(`{"requestId":"s1"}`))
	dec, ok = p2.InspectServerRequestID(json.RawMessage(`"s1"`), "roots/list", nil)
	if !ok || !dec.Allow || len(dec.Findings) != 1 {
		t.Errorf("legacy reuse after cancel must report: %+v", dec)
	}
}

func TestCancellationJudgement(t *testing.T) {
	p := reqProxy("2025-11-25")
	p.InspectClientRequestID(json.RawMessage(`1`), "initialize", nil)
	p.InspectServerRequestID(json.RawMessage(`2`), "sampling/createMessage", nil)
	p.InspectClientRequestID(json.RawMessage(`3`), "tools/call",
		json.RawMessage(`{"name":"x","task":{"ttl":1000}}`))
	// Client cancelling own initialize blocks.
	if dec, _ := p.InspectClientNotificationParams("notifications/cancelled",
		json.RawMessage(`{"requestId":1}`)); dec.Allow {
		t.Error("cancelling initialize must block")
	}
	// Client cancelling the server's request blocks (wrong direction).
	dec, _ := p.InspectClientNotificationParams("notifications/cancelled",
		json.RawMessage(`{"requestId":2}`))
	if dec.Allow || len(dec.Findings) == 0 || dec.Findings[0].RuleID != RuleWrongDirection {
		t.Errorf("cross-direction cancel must block wrong-direction: %+v", dec)
	}
	// Task-augmented cancel via notification reports medium.
	dec, ok := p.InspectClientNotificationParams("notifications/cancelled",
		json.RawMessage(`{"requestId":3}`))
	if !ok || !dec.Allow || len(dec.Findings) != 1 || dec.Findings[0].RuleID != RuleRequestID {
		t.Errorf("task-augmented notification cancel must report: %+v", dec)
	}
	// Unknown and malformed.
	if dec, ok := p.InspectClientNotificationParams("notifications/cancelled",
		json.RawMessage(`{"requestId":404}`)); ok && len(dec.Findings) != 0 {
		t.Errorf("unknown cancelled id must be clean: %+v", dec)
	}
	dec, ok = p.InspectClientNotificationParams("notifications/cancelled",
		json.RawMessage(`{"reason":"no id"}`))
	if !ok || !dec.Allow || len(dec.Findings) != 1 {
		t.Errorf("malformed cancellation must report medium: %+v", dec)
	}
	// Cancel after answer is a clean race.
	p.InspectClientRequestID(json.RawMessage(`9`), "ping", nil)
	p.InspectServerResponseID(json.RawMessage(`9`))
	if dec, ok := p.InspectClientNotificationParams("notifications/cancelled",
		json.RawMessage(`{"requestId":9}`)); ok && len(dec.Findings) != 0 {
		t.Errorf("cancel after answer must be clean: %+v", dec)
	}
	// Same id in flight both directions: cancelling own is clean.
	p.InspectClientRequestID(json.RawMessage(`5`), "tools/call", nil)
	p.InspectServerRequestID(json.RawMessage(`5`), "ping", nil)
	if dec, ok := p.InspectNotification("notifications/cancelled",
		json.RawMessage(`{"requestId":5}`)); ok && len(dec.Findings) != 0 {
		t.Errorf("server cancelling own id that also exists client-side must be clean: %+v", dec)
	}
}

func TestProgressAfterCancelRepeated(t *testing.T) {
	p := reqProxy("2025-11-25")
	p.InspectClientRequestID(json.RawMessage(`7`), "tools/call",
		json.RawMessage(`{"_meta":{"progressToken":"tok"}}`))
	p.InspectClientNotificationParams("notifications/cancelled",
		json.RawMessage(`{"requestId":7}`))
	for i := 1; i <= 3; i++ {
		dec, ok := p.InspectNotification("notifications/progress",
			json.RawMessage(`{"progressToken":"tok","progress":`+strings.Repeat("1", i)+`}`))
		found := false
		for _, f := range dec.Findings {
			if f.RuleID == RuleRequestID {
				found = true
			}
			if f.RuleID == RuleProgressAbuse && strings.Contains(f.Message, "never issued") {
				t.Errorf("cancelled token must not also read as unknown: %+v", f)
			}
		}
		// First post-terminal progress reports only (race);
		// repeated drops and is surfaced.
		if !ok || !found || dec.Allow != (i == 1) {
			t.Errorf("post-cancel progress #%d: first must allow, repeated must drop: %+v", i, dec)
		}
	}
	// Client progress for a cancelled server request mirrors.
	p.InspectServerRequestID(json.RawMessage(`8`), "sampling/createMessage",
		json.RawMessage(`{"_meta":{"progressToken":42}}`))
	p.InspectNotification("notifications/cancelled", json.RawMessage(`{"requestId":8}`))
	dec, ok := p.InspectClientNotificationParams("notifications/progress",
		json.RawMessage(`{"progressToken":42,"progress":1}`))
	if !ok || !dec.Allow || len(dec.Findings) != 1 || dec.Findings[0].RuleID != RuleRequestID {
		t.Errorf("client progress after server cancel must report: %+v", dec)
	}
}

func TestProgressTokenReuseAfterCompletion(t *testing.T) {
	p := reqProxy("")
	p.InspectClientRequestID(json.RawMessage(`1`), "tools/call",
		json.RawMessage(`{"_meta":{"progressToken":"t"}}`))
	p.InspectServerResponseID(json.RawMessage(`1`))
	// Progress after completion reports (progress abuse).
	dec, _ := p.InspectNotification("notifications/progress",
		json.RawMessage(`{"progressToken":"t","progress":5}`))
	found := false
	for _, f := range dec.Findings {
		if f.RuleID == RuleProgressAbuse {
			found = true
		}
	}
	if !found {
		t.Errorf("progress after completion must report: %+v", dec)
	}
	// Token reuse by a new request is legal and progress restarts.
	p.InspectClientRequestID(json.RawMessage(`2`), "tools/call",
		json.RawMessage(`{"_meta":{"progressToken":"t"}}`))
	dec, _ = p.InspectNotification("notifications/progress",
		json.RawMessage(`{"progressToken":"t","progress":1}`))
	if len(dec.Findings) != 0 {
		t.Errorf("reused token progress must be clean: %+v", dec)
	}
}

func TestForwardDuplicateIDDroppedWithoutAnswer(t *testing.T) {
	p := reqProxy("")
	var out, reply bytes.Buffer
	in := strings.NewReader(
		"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n" +
			"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\"}\n")
	blocked, err := p.ForwardClient(in, &out, &reply)
	if err != nil || blocked != 1 {
		t.Fatalf("blocked=%d err=%v", blocked, err)
	}
	if reply.Len() != 0 {
		t.Errorf("duplicate must not be answered on the shared id, reply=%s", reply.String())
	}
	if strings.Count(out.String(), "\n") != 1 {
		t.Errorf("only first request forwarded: %q", out.String())
	}
	// Original still in flight: server answer clean, then reuse clean
	// (unknown version).
	if dec, ok := p.InspectServerResponseID(json.RawMessage(`7`)); ok && !dec.Allow {
		t.Errorf("original answer after duplicate drop must be clean: %+v", dec)
	}
}

func TestForwardBlockedRequestFreesID(t *testing.T) {
	p := reqProxy("")
	var out, reply bytes.Buffer
	// Client initiating elicitation/create is wrong-direction blocked
	// and answered by the guard; reusing the id afterwards is not
	// an in-flight collision.
	in := strings.NewReader(
		"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"elicitation/create\",\"params\":{}}\n" +
			"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n")
	blocked, err := p.ForwardClient(in, &out, &reply)
	if err != nil || blocked != 1 {
		t.Fatalf("blocked=%d err=%v out=%s reply=%s", blocked, err, out.String(), reply.String())
	}
	if !strings.Contains(out.String(), "ping") {
		t.Errorf("reuse after guard answer must forward: %q", out.String())
	}
}

func TestRequestIDBoundedResetStandsDown(t *testing.T) {
	p := reqProxy("2025-11-25")
	for i := 0; i <= maxTrackedIDs; i++ {
		p.InspectClientRequestID(json.RawMessage(json.Number("1").String()), "ping", nil)
		// distinct ids via string form
		id, _ := json.Marshal(i)
		p.InspectClientRequestID(id, "ping", nil)
	}
	if !p.requestIDsReset {
		t.Fatal("overflow must reset and stand judging down")
	}
	// After reset, even an in-flight duplicate is not judged.
	p.InspectClientRequestID(json.RawMessage(`"x"`), "ping", nil)
	if dec, ok := p.InspectClientRequestID(json.RawMessage(`"x"`), "ping", nil); ok && !dec.Allow {
		t.Errorf("post-reset duplicate must stand down: %+v", dec)
	}
}
