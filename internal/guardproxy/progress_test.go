package guardproxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func progressParams(token string, value string) json.RawMessage {
	return json.RawMessage(`{"progressToken":` + token + `,"progress":` + value + `}`)
}

func TestProgressUnknownTokenSessionStart(t *testing.T) {
	// Observed from initialize: never-issued token drops high.
	p := reqProxy("2025-11-25")
	dec, _ := p.InspectNotification("notifications/progress", progressParams(`"ghost"`, "1"))
	if dec.Allow || !hasRule(dec, RuleProgressAbuse) {
		t.Errorf("unknown token after session start must drop: %+v", dec)
	}
	for _, f := range dec.Findings {
		if strings.Contains(f.Evidence, "ghost") {
			t.Errorf("evidence carries raw token: %+v", f)
		}
	}
	// Mid-session attach, nothing issued yet: clean.
	p2 := reqProxy("")
	dec, _ = p2.InspectNotification("notifications/progress", progressParams(`"ghost"`, "1"))
	if !dec.Allow || hasRule(dec, RuleProgressAbuse) {
		t.Errorf("mid-session unknown with no issuance must stay clean: %+v", dec)
	}
	// Mid-session but this direction has issued tokens: low report.
	p2.NoteClientRequest(json.RawMessage(`{"_meta":{"progressToken":"real"}}`))
	dec, _ = p2.InspectNotification("notifications/progress", progressParams(`"ghost"`, "2"))
	if !dec.Allow || !hasRule(dec, RuleProgressAbuse) {
		t.Errorf("mid-session unknown after issuance must report low: %+v", dec)
	}
	// Client progress mirrors against server-issued tokens.
	p3 := reqProxy("2025-11-25")
	dec, ok := p3.InspectClientNotificationParams("notifications/progress", progressParams(`"ghost"`, "1"))
	if !ok || dec.Allow || !hasRule(dec, RuleProgressAbuse) {
		t.Errorf("client unknown-token progress must drop: %+v", dec)
	}
}

func TestProgressDirectionsAndTypedTokensSeparate(t *testing.T) {
	p := reqProxy("2025-11-25")
	p.InspectClientRequestID(json.RawMessage(`1`), "tools/call",
		json.RawMessage(`{"_meta":{"progressToken":"t"}}`))
	p.InspectServerRequestID(json.RawMessage(`1`), "sampling/createMessage",
		json.RawMessage(`{"_meta":{"progressToken":"t"}}`))
	// Same token string both directions: independent watermarks.
	if dec, _ := p.InspectNotification("notifications/progress", progressParams(`"t"`, "5")); len(dec.Findings) != 0 {
		t.Errorf("server progress clean expected: %+v", dec.Findings)
	}
	if dec, ok := p.InspectClientNotificationParams("notifications/progress", progressParams(`"t"`, "1")); ok && len(dec.Findings) != 0 {
		t.Errorf("client progress must not share server watermark: %+v", dec.Findings)
	}
	// Typed tokens distinct: 1 and "1".
	p.InspectClientRequestID(json.RawMessage(`2`), "tools/call",
		json.RawMessage(`{"_meta":{"progressToken":1}}`))
	p.InspectClientRequestID(json.RawMessage(`3`), "tools/call",
		json.RawMessage(`{"_meta":{"progressToken":"1"}}`))
	if dec, _ := p.InspectNotification("notifications/progress", progressParams(`1`, "5")); len(dec.Findings) != 0 {
		t.Errorf("integer token progress: %+v", dec.Findings)
	}
	if dec, _ := p.InspectNotification("notifications/progress", progressParams(`"1"`, "1")); len(dec.Findings) != 0 {
		t.Errorf("string token must not share integer watermark: %+v", dec.Findings)
	}
}

func TestProgressRegressingWatermarkHeld(t *testing.T) {
	p := reqProxy("2025-11-25")
	p.InspectClientRequestID(json.RawMessage(`1`), "tools/call",
		json.RawMessage(`{"_meta":{"progressToken":"t"}}`))
	p.InspectNotification("notifications/progress", progressParams(`"t"`, "5"))
	if dec, _ := p.InspectNotification("notifications/progress", progressParams(`"t"`, "3")); dec.Allow {
		t.Errorf("regressing progress must drop: %+v", dec)
	}
	// Watermark stays 5: 4 is still regressing, not a fresh increase.
	if dec, _ := p.InspectNotification("notifications/progress", progressParams(`"t"`, "4")); dec.Allow {
		t.Errorf("progress below held watermark must drop: %+v", dec)
	}
	if dec, _ := p.InspectNotification("notifications/progress", progressParams(`"t"`, "6")); !dec.Allow || len(dec.Findings) != 0 {
		t.Errorf("genuine increase after regression must pass: %+v", dec)
	}
	// Equal drops too.
	if dec, _ := p.InspectNotification("notifications/progress", progressParams(`"t"`, "6")); dec.Allow {
		t.Errorf("equal progress must drop: %+v", dec)
	}
}

func TestProgressPostAnsweredFirstReportsRepeatedDrops(t *testing.T) {
	p := reqProxy("2025-11-25")
	p.InspectClientRequestID(json.RawMessage(`1`), "tools/call",
		json.RawMessage(`{"_meta":{"progressToken":"t"}}`))
	p.InspectServerResponseID(json.RawMessage(`1`))
	if dec, _ := p.InspectNotification("notifications/progress", progressParams(`"t"`, "1")); !dec.Allow || !hasRule(dec, RuleProgressAbuse) {
		t.Errorf("first post-answer progress report-only: %+v", dec)
	}
	if dec, _ := p.InspectNotification("notifications/progress", progressParams(`"t"`, "2")); dec.Allow {
		t.Errorf("repeated post-answer progress must drop: %+v", dec)
	}
}

func TestProgressDuplicateActiveIssuance(t *testing.T) {
	p := reqProxy("2025-11-25")
	p.InspectClientRequestID(json.RawMessage(`1`), "tools/call",
		json.RawMessage(`{"_meta":{"progressToken":"t"}}`))
	dec, ok := p.InspectClientRequestID(json.RawMessage(`2`), "tools/call",
		json.RawMessage(`{"_meta":{"progressToken":"t"}}`))
	if !ok || !hasRule(dec, RuleProgressAbuse) {
		t.Errorf("duplicate active token issuance must report: %+v", dec)
	}
	// Answering the duplicate must not free the first owner's token:
	// progress is still active-bound (dup finding only, no unknown /
	// post-terminal).
	p.InspectServerResponseID(json.RawMessage(`2`))
	dec, _ = p.InspectNotification("notifications/progress", progressParams(`"t"`, "1"))
	for _, f := range dec.Findings {
		if strings.Contains(f.Message, "never issued") || strings.Contains(f.Message, "already answered") {
			t.Errorf("duplicate answer freed first owner's token: %+v", f)
		}
	}
	if !hasRule(dec, RuleProgressAbuse) {
		t.Errorf("duplicate token progress must still report dup: %+v", dec)
	}
}

func TestProgressTaskTokenLifetime(t *testing.T) {
	p := reqProxy("2025-11-25")
	p.InspectClientRequestID(json.RawMessage(`1`), "tools/call",
		json.RawMessage(`{"name":"x","task":{"ttl":60000},"_meta":{"progressToken":"t"}}`))
	p.InspectServerResponseID(json.RawMessage(`1`))
	p.InspectTaskResultFor(json.RawMessage(`1`),
		json.RawMessage(`{"task":{"taskId":"task-1","status":"working","createdAt":"2026-12-30T00:00:00Z","lastUpdatedAt":"2026-12-30T00:00:01Z","ttl":60000}}`))
	// Token lives past CreateTaskResult.
	if dec, _ := p.InspectNotification("notifications/progress", progressParams(`"t"`, "1")); len(dec.Findings) != 0 {
		t.Errorf("task progress after CreateTaskResult must be clean: %+v", dec.Findings)
	}
	if dec, _ := p.InspectNotification("notifications/progress", progressParams(`"t"`, "2")); len(dec.Findings) != 0 {
		t.Errorf("increasing task progress clean: %+v", dec.Findings)
	}
	// Terminal status retires it.
	p.InspectNotification("notifications/tasks/status",
		json.RawMessage(`{"taskId":"task-1","status":"completed","createdAt":"2026-12-30T00:00:00Z","lastUpdatedAt":"2026-12-30T00:00:02Z","ttl":60000}`))
	if dec, _ := p.InspectNotification("notifications/progress", progressParams(`"t"`, "3")); !dec.Allow || !hasRule(dec, RuleProgressAbuse) {
		t.Errorf("first progress after terminal task report-only: %+v", dec)
	}
	if dec, _ := p.InspectNotification("notifications/progress", progressParams(`"t"`, "4")); dec.Allow {
		t.Errorf("repeated progress after terminal task must drop: %+v", dec)
	}
}

func TestProgressTaskTokenRetiredOnErrorAndOrdinaryResult(t *testing.T) {
	for _, mode := range []string{"error", "ordinary"} {
		p := reqProxy("2025-11-25")
		p.InspectClientRequestID(json.RawMessage(`1`), "tools/call",
			json.RawMessage(`{"name":"x","task":{"ttl":60000},"_meta":{"progressToken":"t"}}`))
		p.InspectServerResponseID(json.RawMessage(`1`))
		if mode == "error" {
			p.InspectTaskError(json.RawMessage(`1`), json.RawMessage(`{"code":-32603,"message":"boom"}`))
		} else {
			p.InspectTaskResultFor(json.RawMessage(`1`),
				json.RawMessage(`{"content":[{"type":"text","text":"done"}]}`))
		}
		dec, _ := p.InspectNotification("notifications/progress", progressParams(`"t"`, "1"))
		if !hasRule(dec, RuleProgressAbuse) {
			t.Errorf("%s: progress after augmented request ended without task must report: %+v", mode, dec)
		}
	}
}

func TestProgressShapesAndTotals(t *testing.T) {
	p := reqProxy("2025-11-25")
	// Huge integer and empty-string tokens are spec-legal.
	p.InspectClientRequestID(json.RawMessage(`1`), "tools/call",
		json.RawMessage(`{"_meta":{"progressToken":123456789012345678901234567890}}`))
	if dec, _ := p.InspectNotification("notifications/progress",
		progressParams(`123456789012345678901234567890`, "1")); len(dec.Findings) != 0 {
		t.Errorf("huge integer token clean: %+v", dec.Findings)
	}
	p.InspectClientRequestID(json.RawMessage(`2`), "tools/call",
		json.RawMessage(`{"_meta":{"progressToken":""}}`))
	if dec, _ := p.InspectNotification("notifications/progress", progressParams(`""`, "1")); len(dec.Findings) != 0 {
		t.Errorf("empty string token clean: %+v", dec.Findings)
	}
	// Fractional token flagged at issuance.
	if dec, ok := p.InspectClientRequestID(json.RawMessage(`3`), "tools/call",
		json.RawMessage(`{"_meta":{"progressToken":1.5}}`)); !ok || !hasRule(dec, RuleProgressAbuse) {
		t.Errorf("fractional token issuance must report: %+v", dec)
	}
	// Non-number progress/total/message judged, not read as absent.
	p.InspectClientRequestID(json.RawMessage(`4`), "tools/call",
		json.RawMessage(`{"_meta":{"progressToken":"s"}}`))
	for _, params := range []string{
		`{"progressToken":"s","progress":"half"}`,
		`{"progressToken":"s","progress":1,"total":"10"}`,
		`{"progressToken":"s","progress":1e999}`,
		`{"progressToken":"s","progress":1,"message":{"x":1}}`,
	} {
		if dec, _ := p.InspectNotification("notifications/progress", json.RawMessage(params)); !hasRule(dec, RuleProgressAbuse) {
			t.Errorf("params %s must report: %+v", params, dec)
		}
	}
	// Total changing is not a spec violation; past-total is low only.
	p.InspectClientRequestID(json.RawMessage(`5`), "tools/call",
		json.RawMessage(`{"_meta":{"progressToken":"tot"}}`))
	if dec, _ := p.InspectNotification("notifications/progress",
		json.RawMessage(`{"progressToken":"tot","progress":5,"total":10}`)); len(dec.Findings) != 0 {
		t.Errorf("clean total progress: %+v", dec.Findings)
	}
	if dec, _ := p.InspectNotification("notifications/progress",
		json.RawMessage(`{"progressToken":"tot","progress":8,"total":20}`)); len(dec.Findings) != 0 {
		t.Errorf("total changing must stay clean: %+v", dec.Findings)
	}
	dec, _ := p.InspectNotification("notifications/progress",
		json.RawMessage(`{"progressToken":"tot","progress":25,"total":20}`))
	if !dec.Allow || !hasRule(dec, RuleProgressAbuse) {
		t.Errorf("past-total low anomaly, allowed: %+v", dec)
	}
}

func TestProgressPerTokenFloodAndOverflowStandDown(t *testing.T) {
	p := reqProxy("2025-11-25")
	p.InspectClientRequestID(json.RawMessage(`1`), "tools/call",
		json.RawMessage(`{"_meta":{"progressToken":"t"}}`))
	var dec interface{ String() string }
	_ = dec
	var lastAllow bool
	var lastFindings int
	for i := 1; i <= maxProgressPerToken+2; i++ {
		d, _ := p.InspectNotification("notifications/progress",
			progressParams(`"t"`, fmt.Sprint(i)))
		lastAllow, lastFindings = d.Allow, len(d.Findings)
		if i == maxProgressPerToken && len(d.Findings) != 0 {
			t.Fatalf("progress at bound must stay clean: %+v", d.Findings)
		}
	}
	if !lastAllow || lastFindings == 0 {
		t.Errorf("per-token flood past bound must report: allow=%v findings=%d", lastAllow, lastFindings)
	}
	// Overflow: issuing past the bound stands unknown judging down.
	p2 := reqProxy("2025-11-25")
	for i := 0; i <= maxTrackedIDs; i++ {
		p2.NoteClientRequest(json.RawMessage(fmt.Sprintf(`{"_meta":{"progressToken":"tok-%d"}}`, i)))
	}
	d, _ := p2.InspectNotification("notifications/progress", progressParams(`"never-seen"`, "1"))
	for _, f := range d.Findings {
		if f.Severity == "high" {
			t.Errorf("overflow must stand unknown-token judging down: %+v", f)
		}
	}
}

func TestProgressModernClientDirection(t *testing.T) {
	p := reqProxy("2026-07-28")
	dec, ok := p.InspectClientNotificationParams("notifications/progress", progressParams(`"t"`, "1"))
	if !ok || !hasRule(dec, RuleProgressAbuse) {
		t.Errorf("modern client progress must report: %+v", dec)
	}
}

func TestForwardProgressDropped(t *testing.T) {
	p := reqProxy("2025-11-25")
	var out bytes.Buffer
	in := strings.NewReader(
		`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"ghost","progress":1}}` + "\n")
	blocked, err := p.ForwardServer(in, &out, nil, nil)
	if err != nil || blocked != 1 || out.Len() != 0 {
		t.Errorf("unknown server progress must be dropped: blocked=%d err=%v out=%q", blocked, err, out.String())
	}
	// Client regressing progress dropped toward server.
	p2 := reqProxy("2025-11-25")
	p2.InspectServerRequestID(json.RawMessage(`9`), "sampling/createMessage",
		json.RawMessage(`{"_meta":{"progressToken":"t"}}`))
	var out2, reply2 bytes.Buffer
	in2 := strings.NewReader(
		`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"t","progress":5}}` + "\n" +
			`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"t","progress":5}}` + "\n")
	blocked, err = p2.ForwardClient(in2, &out2, &reply2)
	if err != nil || blocked != 1 || strings.Count(out2.String(), "notifications/progress") != 1 {
		t.Errorf("regressing client progress must be dropped: blocked=%d err=%v out=%q", blocked, err, out2.String())
	}
}

func TestProgressClientTaskTokenLifetime(t *testing.T) {
	p := reqProxy("2025-11-25")
	p.InspectServerRequestID(json.RawMessage(`9`), "sampling/createMessage",
		json.RawMessage(`{"messages":[],"maxTokens":10,"task":{"ttl":60000},"_meta":{"progressToken":"ct"}}`))
	p.InspectClientResponseID(json.RawMessage(`9`))
	p.InspectClientTaskResultFor(json.RawMessage(`9`),
		json.RawMessage(`{"task":{"taskId":"ctask-1","status":"working","createdAt":"2026-12-30T00:00:00Z","lastUpdatedAt":"2026-12-30T00:00:01Z","ttl":60000}}`))
	if dec, ok := p.InspectClientNotificationParams("notifications/progress", progressParams(`"ct"`, "1")); ok && len(dec.Findings) != 0 {
		t.Errorf("client task progress after CreateTaskResult clean: %+v", dec.Findings)
	}
	p.InspectClientNotificationParams("notifications/tasks/status",
		json.RawMessage(`{"taskId":"ctask-1","status":"failed","createdAt":"2026-12-30T00:00:00Z","lastUpdatedAt":"2026-12-30T00:00:02Z","ttl":60000}`))
	if dec, _ := p.InspectClientNotificationParams("notifications/progress", progressParams(`"ct"`, "2")); !dec.Allow || !hasRule(dec, RuleProgressAbuse) {
		t.Errorf("first client progress after terminal task report-only: %+v", dec)
	}
	if dec, _ := p.InspectClientNotificationParams("notifications/progress", progressParams(`"ct"`, "3")); dec.Allow {
		t.Errorf("repeated client progress after terminal task must drop: %+v", dec)
	}
}
