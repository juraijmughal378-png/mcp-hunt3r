package guardproxy

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func modernProxy(t *testing.T) *Proxy {
	t.Helper()
	p := newProxy()
	p.InspectClientRequestMeta(json.RawMessage("1"), "tools/list",
		json.RawMessage(`{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}`))
	return p
}

func legacyProxy(t *testing.T) *Proxy {
	t.Helper()
	p := newProxy()
	p.NoteInitialize([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`))
	return p
}

func TestNotifSetModernClientLegacyOnly(t *testing.T) {
	for _, m := range []string{"notifications/initialized", "notifications/roots/list_changed"} {
		dec, ok := modernProxy(t).InspectClientNotificationParams(m, json.RawMessage(`{}`))
		if !ok || len(dec.Findings) != 1 || dec.Findings[0].RuleID != RuleEraConfusion {
			t.Fatalf("%s modern: %+v ok=%v", m, dec.Findings, ok)
		}
	}
	dec, ok := modernProxy(t).InspectClientNotificationParams("notifications/tasks/status",
		json.RawMessage(`{"taskId":"t1","status":"completed"}`))
	foundEra := false
	for _, f := range dec.Findings {
		if f.RuleID == RuleEraConfusion {
			foundEra = true
		}
	}
	if !ok || !foundEra {
		t.Fatalf("client tasks/status modern: %+v", dec.Findings)
	}
	// Legacy and unobserved stand down.
	if dec, _ := legacyProxy(t).InspectClientNotificationParams("notifications/roots/list_changed", json.RawMessage(`{}`)); len(dec.Findings) != 0 {
		t.Fatalf("legacy roots clean: %+v", dec.Findings)
	}
	if dec, _ := newProxy().InspectClientNotificationParams("notifications/initialized", json.RawMessage(`{}`)); len(dec.Findings) != 0 {
		t.Fatalf("unobserved initialized clean: %+v", dec.Findings)
	}
}

func TestNotifSetModernServerLegacyOnly(t *testing.T) {
	dec, _ := modernProxy(t).InspectNotification("notifications/elicitation/complete",
		json.RawMessage(`{"elicitationId":"e1"}`))
	found := false
	for _, f := range dec.Findings {
		if f.RuleID == RuleEraConfusion && f.Severity == "high" {
			found = true
		}
		if strings.Contains(f.Evidence, "e1") && f.RuleID == RuleEraConfusion {
			t.Fatalf("era evidence leaks params: %+v", f)
		}
	}
	if !found || dec.Allow {
		t.Fatalf("modern elicitation/complete must block: %+v allow=%v", dec.Findings, dec.Allow)
	}
	dec, _ = modernProxy(t).InspectNotification("notifications/tasks/status",
		json.RawMessage(`{"taskId":"t1","status":"working","statusMessage":"hi"}`))
	found = false
	for _, f := range dec.Findings {
		if f.RuleID == RuleEraConfusion {
			found = true
		}
	}
	if !found {
		t.Fatalf("modern server tasks/status: %+v", dec.Findings)
	}
}

func TestNotifSetModernListChangedNoListen(t *testing.T) {
	for _, m := range []string{"notifications/tools/list_changed", "notifications/prompts/list_changed",
		"notifications/resources/list_changed", "notifications/resources/updated"} {
		dec, _ := modernProxy(t).InspectNotification(m, json.RawMessage(`{"uri":"https://example.com/x"}`))
		found := false
		for _, f := range dec.Findings {
			if f.RuleID == RuleEraConfusion {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s modern no-listen: %+v", m, dec.Findings)
		}
	}
	// With a listen, filter binding governs: no era finding, and an
	// acked tools stream stays clean.
	p := modernProxy(t)
	p.InspectSubscriptionListen(json.RawMessage("9"),
		json.RawMessage(`{"notifications":{"toolsListChanged":true},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}`))
	p.InspectNotification("notifications/subscriptions/acknowledged",
		json.RawMessage(`{"notifications":{"toolsListChanged":true},"_meta":{"io.modelcontextprotocol/subscriptionId":9}}`))
	dec, _ := p.InspectNotification("notifications/tools/list_changed",
		json.RawMessage(`{"_meta":{"io.modelcontextprotocol/subscriptionId":9}}`))
	for _, f := range dec.Findings {
		if f.RuleID == RuleEraConfusion {
			t.Fatalf("acked listen stream era-flagged: %+v", dec.Findings)
		}
	}
	// Legacy list_changed: capability-gated, no era finding.
	dec, _ = legacyProxy(t).InspectNotification("notifications/tools/list_changed", json.RawMessage(`{}`))
	for _, f := range dec.Findings {
		if f.RuleID == RuleEraConfusion {
			t.Fatalf("legacy list_changed era-flagged: %+v", dec.Findings)
		}
	}
	// Vendor list_changed suffix is not core listen surface.
	dec, _ = modernProxy(t).InspectNotification("notifications/com.example/list_changed", json.RawMessage(`{}`))
	for _, f := range dec.Findings {
		if f.RuleID == RuleEraConfusion {
			t.Fatalf("vendor list_changed era-flagged: %+v", dec.Findings)
		}
	}
	// Events extension list_changed is not core listen surface.
	dec, _ = modernProxy(t).InspectNotification("notifications/events/list_changed", json.RawMessage(`{}`))
	for _, f := range dec.Findings {
		if f.RuleID == RuleEraConfusion {
			t.Fatalf("events list_changed era-flagged: %+v", dec.Findings)
		}
	}
}

func TestNotifSetLegacyAckAndDualEra(t *testing.T) {
	dec, _ := legacyProxy(t).InspectNotification("notifications/subscriptions/acknowledged",
		json.RawMessage(`{"notifications":{"toolsListChanged":true},"_meta":{"io.modelcontextprotocol/subscriptionId":9}}`))
	found := false
	for _, f := range dec.Findings {
		if f.RuleID == RuleEraConfusion {
			found = true
		}
	}
	if !found {
		t.Fatalf("legacy ack: %+v", dec.Findings)
	}
	// Dual-era (modern request then legacy initialize fallback): stand down.
	p := modernProxy(t)
	p.NoteInitialize([]byte(`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`))
	if dec, _ := p.InspectClientNotificationParams("notifications/roots/list_changed", json.RawMessage(`{}`)); len(dec.Findings) != 0 {
		t.Fatalf("dual-era roots: %+v", dec.Findings)
	}
	dec, _ = p.InspectNotification("notifications/tools/list_changed", json.RawMessage(`{}`))
	for _, f := range dec.Findings {
		if f.RuleID == RuleEraConfusion {
			t.Fatalf("dual-era list_changed: %+v", dec.Findings)
		}
	}
}

func TestNotifSetVendorAndCancelledClean(t *testing.T) {
	p := modernProxy(t)
	if _, ok := p.InspectNotification("notifications/com.example/thing", json.RawMessage(`{"x":1}`)); ok {
		t.Fatal("vendor server notification must stay clean")
	}
	if _, ok := p.InspectClientNotificationParams("notifications/com.example/thing", json.RawMessage(`{}`)); ok {
		t.Fatal("vendor client notification must stay clean")
	}
	// Client elicitation/complete is wrong-direction in every era.
	dec, ok := legacyProxy(t).InspectClientNotificationParams("notifications/elicitation/complete",
		json.RawMessage(`{"elicitationId":"e1"}`))
	if !ok || len(dec.Findings) == 0 || dec.Findings[0].RuleID != RuleWrongDirection {
		t.Fatalf("client elicitation/complete: %+v", dec.Findings)
	}
}

func TestNotifSetIDBearingNotification(t *testing.T) {
	p := newProxy()
	dec, ok := p.InspectEnvelope([]byte(`{"jsonrpc":"2.0","id":7,"method":"notifications/progress","params":{"progressToken":1,"progress":1}}`), "server")
	if !ok || len(dec.Findings) == 0 {
		t.Fatalf("id-bearing progress: %+v", dec.Findings)
	}
	// Vendor request-shaped method with id stays clean.
	if dec, ok := p.InspectEnvelope([]byte(`{"jsonrpc":"2.0","id":7,"method":"com.example/do","params":{}}`), "server"); ok {
		t.Fatalf("vendor request flagged: %+v", dec.Findings)
	}
	// Ordinary notification without id clean.
	if dec, ok := p.InspectEnvelope([]byte(`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":1,"progress":1}}`), "server"); ok {
		t.Fatalf("plain notification flagged: %+v", dec.Findings)
	}
}

func FuzzNotifSetSequence(f *testing.F) {
	f.Add([]byte(`{"elicitationId":"e1"}`), uint8(0))
	f.Add([]byte(`{"uri":"https://example.com"}`), uint8(3))
	f.Fuzz(func(t *testing.T, data []byte, pick uint8) {
		p := newProxy()
		if pick%2 == 0 {
			p.InspectClientRequestMeta(json.RawMessage("1"), "tools/list",
				json.RawMessage(`{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}`))
		} else {
			p.NoteInitialize([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`))
		}
		methods := []string{"notifications/initialized", "notifications/roots/list_changed",
			"notifications/elicitation/complete", "notifications/tasks/status",
			"notifications/tools/list_changed", "notifications/resources/updated",
			"notifications/subscriptions/acknowledged", "notifications/com.example/x"}
		m := methods[int(pick)%len(methods)]
		p.InspectNotification(m, data)
		p.InspectClientNotificationParams(m, data)
		p.InspectEnvelope(data, "server")
		p.InspectEnvelope(data, "client")
	})
}

func TestNotifSetForwardDropsModernNoListen(t *testing.T) {
	p := modernProxy(t)
	var out, reply bytes.Buffer
	in := strings.NewReader(
		"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\",\"params\":{}}\n" +
			"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/com.example/thing\",\"params\":{}}\n")
	blocked, err := p.ForwardServer(in, &out, &reply, nil)
	if err != nil || blocked != 1 {
		t.Fatalf("blocked=%d err=%v out=%s", blocked, err, out.String())
	}
	if strings.Contains(out.String(), "list_changed") || !strings.Contains(out.String(), "com.example") {
		t.Fatalf("forward output wrong: %s", out.String())
	}
}
