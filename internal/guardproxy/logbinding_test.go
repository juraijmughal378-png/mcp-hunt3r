package guardproxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func logParams(level string) json.RawMessage {
	return json.RawMessage(`{"level":"` + level + `","logger":"srv","data":"hello"}`)
}

func modernLogRequest(p *Proxy, id, method, logLevel string) {
	params := json.RawMessage(`{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/logLevel":` + logLevel + `}}`)
	p.InspectClientRequestID(json.RawMessage(id), method, params)
	p.NoteClientRequestMeta(params)
	p.NoteClientRequestLogLevel(json.RawMessage(id), params)
}

func TestLogBindingUnsolicitedModernDrops(t *testing.T) {
	// Modern session, request without logLevel: log drops high.
	p := reqProxy("2026-07-28")
	p.InspectClientRequestID(json.RawMessage(`1`), "tools/list", nil)
	dec, _ := p.InspectNotification("notifications/message", logParams("info"))
	if dec.Allow || !hasRule(dec, RuleEraConfusion) {
		t.Errorf("unsolicited modern log must drop: %+v", dec)
	}
	// No request at all on a known modern session: also unsolicited.
	p2 := reqProxy("2026-07-28")
	dec, _ = p2.InspectNotification("notifications/message", logParams("error"))
	if dec.Allow || !hasRule(dec, RuleEraConfusion) {
		t.Errorf("modern log with zero requests must drop: %+v", dec)
	}
	// Repeated unsolicited logs are surfaced with a count.
	dec, _ = p2.InspectNotification("notifications/message", logParams("error"))
	found := false
	for _, f := range dec.Findings {
		if strings.Contains(f.Evidence, "count=2") {
			found = true
		}
	}
	if !found {
		t.Errorf("repeated unsolicited log must carry count: %+v", dec.Findings)
	}
}

func TestLogBindingPermittedAtOrAbove(t *testing.T) {
	p := reqProxy("2026-07-28")
	modernLogRequest(p, `1`, "tools/call", `"warning"`)
	for _, level := range []string{"warning", "error", "emergency"} {
		if dec, _ := p.InspectNotification("notifications/message", logParams(level)); len(dec.Findings) != 0 {
			t.Errorf("log at/above requested level must be clean (%s): %+v", level, dec.Findings)
		}
	}
	// Below every permitting request: report medium, not drop.
	dec, _ := p.InspectNotification("notifications/message", logParams("info"))
	if !dec.Allow || !hasRule(dec, "MCP-LOG-ABUSE") {
		t.Errorf("below-level modern log must report: %+v", dec)
	}
	// Concurrency union: a second active request permitting info
	// makes the same log clean (attribution is ambiguous).
	modernLogRequest(p, `2`, "tools/call", `"debug"`)
	if dec, _ := p.InspectNotification("notifications/message", logParams("info")); len(dec.Findings) != 0 {
		t.Errorf("any permitting active request makes log clean: %+v", dec.Findings)
	}
}

func TestLogBindingExpiresWithRequest(t *testing.T) {
	// Answered: permission expires at the final response.
	p := reqProxy("2026-07-28")
	modernLogRequest(p, `1`, "tools/call", `"debug"`)
	p.InspectServerResponseID(json.RawMessage(`1`))
	if dec, _ := p.InspectNotification("notifications/message", logParams("info")); dec.Allow {
		t.Errorf("log after final response must drop: %+v", dec)
	}
	// Cancelled: permission expires with cancellation.
	p2 := reqProxy("2026-07-28")
	modernLogRequest(p2, `1`, "tools/call", `"debug"`)
	p2.InspectClientNotificationParams("notifications/cancelled",
		json.RawMessage(`{"requestId":1}`))
	if dec, _ := p2.InspectNotification("notifications/message", logParams("info")); dec.Allow {
		t.Errorf("log after cancellation must drop: %+v", dec)
	}
	// Guard-refused (marked answered): no permission survives.
	p3 := reqProxy("2026-07-28")
	modernLogRequest(p3, `1`, "tools/call", `"debug"`)
	p3.MarkClientRequestAnswered(json.RawMessage(`1`))
	if dec, _ := p3.InspectNotification("notifications/message", logParams("info")); dec.Allow {
		t.Errorf("log for guard-refused request must drop: %+v", dec)
	}
	// Id reuse after answer without logLevel: old permission gone.
	p4 := reqProxy("2026-07-28")
	modernLogRequest(p4, `1`, "tools/call", `"debug"`)
	p4.InspectServerResponseID(json.RawMessage(`1`))
	p4.InspectClientRequestID(json.RawMessage(`1`), "tools/call", nil)
	if dec, _ := p4.InspectNotification("notifications/message", logParams("info")); dec.Allow {
		t.Errorf("reused id without logLevel must not inherit permission: %+v", dec)
	}
}

func TestLogBindingInvalidLevelGrantsNothing(t *testing.T) {
	for _, bad := range []string{`"verbose"`, `"INFO"`, `3`, `null`, `{"level":"info"}`, `true`} {
		p := reqProxy("2026-07-28")
		params := json.RawMessage(`{"_meta":{"io.modelcontextprotocol/logLevel":` + bad + `}}`)
		if dec, ok := p.NoteClientRequestLogLevel(json.RawMessage(`1`), params); !ok || !dec.Allow || !hasRule(dec, "MCP-LOG-ABUSE") {
			t.Errorf("invalid logLevel %s must report at issuance, not block: %+v", bad, dec)
		}
		modernLogRequest(p, `1`, "tools/call", bad)
		if dec, _ := p.InspectNotification("notifications/message", logParams("emergency")); dec.Allow {
			t.Errorf("invalid logLevel %s must grant no permission: %+v", bad, dec)
		}
	}
}

func TestLogBindingDuplicateCannotGrant(t *testing.T) {
	// A dropped duplicate in-flight id carrying logLevel must not
	// license logs for the original request that never opted in.
	p := reqProxy("2026-07-28")
	p.InspectClientRequestID(json.RawMessage(`1`), "tools/call", nil)
	params := json.RawMessage(`{"_meta":{"io.modelcontextprotocol/logLevel":"debug"}}`)
	if dec, _ := p.InspectClientRequestID(json.RawMessage(`1`), "tools/call", params); dec.Allow {
		t.Fatalf("duplicate must drop: %+v", dec)
	}
	p.NoteClientRequestLogLevel(json.RawMessage(`1`), params)
	if dec, _ := p.InspectNotification("notifications/message", logParams("info")); dec.Allow {
		t.Errorf("dropped duplicate must not grant log permission: %+v", dec)
	}
	// After the original answers, a fresh issuance of the id with
	// logLevel binds normally (stale dupDrop must not poison it).
	p.InspectServerResponseID(json.RawMessage(`1`))
	modernLogRequest(p, `1`, "tools/call", `"debug"`)
	if dec, _ := p.InspectNotification("notifications/message", logParams("info")); len(dec.Findings) != 0 {
		t.Errorf("fresh issuance after duplicate must bind: %+v", dec.Findings)
	}
}

func TestLogBindingVersionGate(t *testing.T) {
	// Legacy: modern binding never applies; no setLevel = clean.
	p := reqProxy("2025-11-25")
	p.InspectClientRequestID(json.RawMessage(`1`), "tools/call", nil)
	if dec, _ := p.InspectNotification("notifications/message", logParams("info")); len(dec.Findings) != 0 {
		t.Errorf("legacy log without setLevel must be clean: %+v", dec.Findings)
	}
	// Legacy setLevel still governs below-level.
	p.NoteClientLogLevel(json.RawMessage(`{"level":"warning"}`))
	if dec, _ := p.InspectNotification("notifications/message", logParams("info")); !hasRule(dec, "MCP-LOG-ABUSE") {
		t.Errorf("legacy below-setLevel log must report: %+v", dec)
	}
	// Version/session start unobserved: stand down.
	p2 := reqProxy("")
	if dec, _ := p2.InspectNotification("notifications/message", logParams("info")); len(dec.Findings) != 0 {
		t.Errorf("unobserved session must stand down: %+v", dec.Findings)
	}
	// Dual-era (legacy initialize also seen): stand down.
	p3 := reqProxy("2026-07-28")
	p3.mu.Lock()
	p3.legacySeen = true
	p3.mu.Unlock()
	if dec, _ := p3.InspectNotification("notifications/message", logParams("info")); len(dec.Findings) != 0 {
		t.Errorf("dual-era log must stand down: %+v", dec.Findings)
	}
	// Modern: a stale setLevel level must not double-judge; the
	// per-request permission alone decides.
	p4 := reqProxy("2026-07-28")
	p4.NoteClientLogLevel(json.RawMessage(`{"level":"emergency"}`))
	modernLogRequest(p4, `1`, "tools/call", `"debug"`)
	if dec, _ := p4.InspectNotification("notifications/message", logParams("info")); len(dec.Findings) != 0 {
		t.Errorf("modern log must not be judged by setLevel: %+v", dec.Findings)
	}
}

func TestLogBindingListenPermitsNothing(t *testing.T) {
	// Logs must never ride the subscriptions/listen stream, so a
	// listen request's logLevel is not a usable permission.
	p := reqProxy("2026-07-28")
	modernLogRequest(p, `1`, "subscriptions/listen", `"debug"`)
	if dec, _ := p.InspectNotification("notifications/message", logParams("info")); dec.Allow {
		t.Errorf("listen logLevel must permit nothing: %+v", dec)
	}
}

func TestLogShapeAndEvidenceHygiene(t *testing.T) {
	p := reqProxy("2025-11-25")
	// Non-string logger + missing data: shape findings, raw values
	// never in evidence or message.
	dec, _ := p.InspectNotification("notifications/message",
		json.RawMessage(`{"level":"info","logger":{"secret":"hunter2-secret-value"}}`))
	if !hasRule(dec, "MCP-LOG-ABUSE") {
		t.Errorf("malformed logger/missing data must report: %+v", dec)
	}
	for _, f := range dec.Findings {
		if strings.Contains(f.Evidence, "hunter2") || strings.Contains(f.Message, "hunter2") {
			t.Errorf("raw logger leaked: %+v", f)
		}
	}
	// Unknown level: raw level string never echoed.
	dec, _ = p.InspectNotification("notifications/message",
		json.RawMessage(`{"level":"hunter2-secret-value","data":"x"}`))
	for _, f := range dec.Findings {
		if strings.Contains(f.Evidence, "hunter2") || strings.Contains(f.Message, "hunter2") {
			t.Errorf("raw unknown level leaked: %+v", f)
		}
	}
	// Data of any JSON type is spec shape; logger optional.
	for _, params := range []string{
		`{"level":"info","data":{"k":"v"}}`,
		`{"level":"info","data":42}`,
		`{"level":"info","data":null}`,
		`{"level":"info","logger":"srv","data":"x"}`,
	} {
		if dec, _ := p.InspectNotification("notifications/message", json.RawMessage(params)); len(dec.Findings) != 0 {
			t.Errorf("spec-shaped log must be clean %s: %+v", params, dec.Findings)
		}
	}
}

func TestLogBindingForwardSmoke(t *testing.T) {
	// End to end: opted-in request's log passes, post-answer log is
	// dropped by ForwardServer.
	p := reqProxy("2026-07-28")
	var toServer, reply bytes.Buffer
	client := "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"x\",\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{},\"io.modelcontextprotocol/logLevel\":\"warning\"}}}\n"
	if _, err := p.ForwardClient(strings.NewReader(client), &toServer, &reply); err != nil {
		t.Fatal(err)
	}
	var toClient bytes.Buffer
	server := "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{\"level\":\"error\",\"data\":\"working\"}}\n" +
		"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[]}}\n" +
		"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{\"level\":\"error\",\"data\":\"late\"}}\n"
	blocked, err := p.ForwardServer(strings.NewReader(server), &toClient, &reply, nil)
	if err != nil {
		t.Fatal(err)
	}
	if blocked != 1 || strings.Contains(toClient.String(), "late") || !strings.Contains(toClient.String(), "working") {
		t.Errorf("forward smoke: blocked=%d out=%s", blocked, toClient.String())
	}
}

func FuzzLogBindingSequence(f *testing.F) {
	f.Add([]byte(`{"level":"info","data":"x"}`), "warning")
	f.Add([]byte(`{"level":"debug","logger":7}`), "bogus")
	f.Add([]byte(`null`), "")
	f.Fuzz(func(t *testing.T, params []byte, logLevel string) {
		p := reqProxy("2026-07-28")
		raw, _ := json.Marshal(logLevel)
		modernLogRequest(p, `1`, "tools/call", string(raw))
		dec, _ := p.InspectNotification("notifications/message", json.RawMessage(params))
		for _, find := range dec.Findings {
			if len(find.Evidence) > 200 {
				t.Errorf("evidence unbounded: %q", find.Evidence)
			}
		}
		p.InspectServerResponseID(json.RawMessage(`1`))
		p.InspectNotification("notifications/message", json.RawMessage(params))
	})
}

func TestLogBindingConcurrentDirections(t *testing.T) {
	// ForwardClient and ForwardServer run concurrently in the live
	// guard; binding state must be race-free across both.
	p := reqProxy("2026-07-28")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func(n int) {
			defer wg.Done()
			modernLogRequest(p, fmt.Sprint(n), "tools/call", `"debug"`)
		}(i)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				p.InspectNotification("notifications/message", logParams("info"))
			}
		}()
	}
	wg.Wait()
}

func TestCanonicalIDHugeExponent(t *testing.T) {
	// Fuzz-found guard DoS: 1e10000000 must canonicalise in
	// O(input) time/memory, never expand through big.Rat.
	a, okA := canonicalID(json.RawMessage(`1e10000000`))
	b, okB := canonicalID(json.RawMessage(`10e9999999`))
	if !okA || !okB || a != b || len(a) > 32 {
		t.Errorf("huge exponent canonicalisation: %q %q", a, b)
	}
	for _, pair := range [][2]string{
		{`1`, `1.0`}, {`100`, `1e2`}, {`1`, `100e-2`},
		{`-0`, `0`}, {`1.50`, `1.5`}, {`0.1e1`, `1`},
	} {
		x, _ := canonicalID(json.RawMessage(pair[0]))
		y, _ := canonicalID(json.RawMessage(pair[1]))
		if x != y {
			t.Errorf("canonical %s != %s (%q vs %q)", pair[0], pair[1], x, y)
		}
	}
	for _, bad := range []string{`1p10000000`, `0x10`, `1/2`, `01`, `1.`, `.5`, `1e`, `+1`} {
		if _, ok := canonicalID(json.RawMessage(bad)); ok {
			t.Errorf("non-JSON number %s must not canonicalise", bad)
		}
	}
	if !validProgressToken(json.RawMessage(`1e10000000`)) {
		t.Errorf("huge integer token is spec-shaped")
	}
	if validProgressToken(json.RawMessage(`1.5e-1`)) {
		t.Errorf("fractional token must be invalid")
	}
	if _, _, bad := rawNumber(json.RawMessage(`1e10000000`)); !bad {
		t.Errorf("huge progress magnitude must be bad, not expanded")
	}
}
