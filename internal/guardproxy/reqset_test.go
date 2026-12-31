package guardproxy

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const reqSetModernMeta = `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}`

func TestReqSetModernLegacyOnly(t *testing.T) {
	for _, m := range []string{"ping", "logging/setLevel", "resources/subscribe", "resources/unsubscribe"} {
		dec, ok := modernProxy(t).InspectClientRequestSet(json.RawMessage("2"), m, json.RawMessage(`{"uri":"https://example.com/secret-path"}`))
		if !ok || len(dec.Findings) != 1 || dec.Findings[0].RuleID != RuleEraConfusion || dec.Findings[0].Severity != "medium" {
			t.Fatalf("%s modern: %+v ok=%v", m, dec.Findings, ok)
		}
		if strings.Contains(dec.Findings[0].Evidence, "secret-path") {
			t.Fatalf("evidence leaks params: %+v", dec.Findings[0])
		}
		if !dec.Allow {
			t.Fatalf("%s must report, not block (default policy)", m)
		}
	}
	// Self-declared modern on a removed method, no prior traffic.
	dec, ok := newProxy().InspectClientRequestSet(json.RawMessage("2"), "ping", json.RawMessage(reqSetModernMeta))
	if !ok || len(dec.Findings) != 1 {
		t.Fatalf("ping with modern _meta: %+v ok=%v", dec.Findings, ok)
	}
	// Legacy and unobserved stand down.
	for _, m := range []string{"ping", "logging/setLevel", "resources/subscribe"} {
		if dec, _ := legacyProxy(t).InspectClientRequestSet(json.RawMessage("2"), m, json.RawMessage(`{}`)); len(dec.Findings) != 0 {
			t.Fatalf("legacy %s flagged: %+v", m, dec.Findings)
		}
		if dec, _ := newProxy().InspectClientRequestSet(json.RawMessage("2"), m, json.RawMessage(`{}`)); len(dec.Findings) != 0 {
			t.Fatalf("unobserved %s flagged: %+v", m, dec.Findings)
		}
	}
}

func TestReqSetLegacyModernOnly(t *testing.T) {
	for _, m := range []string{"server/discover", "subscriptions/listen"} {
		dec, ok := legacyProxy(t).InspectClientRequestSet(json.RawMessage("2"), m, json.RawMessage(`{}`))
		if !ok || len(dec.Findings) != 1 || dec.Findings[0].Severity != "medium" || !dec.Allow {
			t.Fatalf("%s legacy bare: %+v ok=%v", m, dec.Findings, ok)
		}
		// Carrying modern _meta = dual-era probing: stand down.
		if dec, _ := legacyProxy(t).InspectClientRequestSet(json.RawMessage("2"), m, json.RawMessage(reqSetModernMeta)); len(dec.Findings) != 0 {
			t.Fatalf("%s legacy with modern _meta flagged: %+v", m, dec.Findings)
		}
		// Unobserved / modern: clean (discover is the entry probe).
		if dec, _ := newProxy().InspectClientRequestSet(json.RawMessage("2"), m, json.RawMessage(`{}`)); len(dec.Findings) != 0 {
			t.Fatalf("%s unobserved flagged: %+v", m, dec.Findings)
		}
		if dec, _ := modernProxy(t).InspectClientRequestSet(json.RawMessage("2"), m, json.RawMessage(reqSetModernMeta)); len(dec.Findings) != 0 {
			t.Fatalf("%s modern flagged: %+v", m, dec.Findings)
		}
	}
}

func TestReqSetDualEraAndFallbackStandDown(t *testing.T) {
	p := modernProxy(t)
	p.NoteInitialize([]byte(`{"jsonrpc":"2.0","id":9,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`))
	if dec, _ := p.InspectClientRequestSet(json.RawMessage("3"), "ping", json.RawMessage(`{}`)); len(dec.Findings) != 0 {
		t.Fatalf("dual-era ping flagged: %+v", dec.Findings)
	}
	// initialize after modern is fallback probing, never judged.
	if dec, ok := modernProxy(t).InspectClientRequestSet(json.RawMessage("3"), "initialize", json.RawMessage(`{}`)); ok || len(dec.Findings) != 0 {
		t.Fatalf("initialize-after-modern judged: %+v ok=%v", dec.Findings, ok)
	}
	// Both-era and vendor methods clean in both eras, even when
	// they resemble core names.
	for _, m := range []string{"tools/list", "tools/call", "resources/read", "completion/complete",
		"com.example/ping", "com.example/logging/setLevel", "example/resources/subscribe", "events/subscribe"} {
		if dec, _ := modernProxy(t).InspectClientRequestSet(json.RawMessage("3"), m, json.RawMessage(reqSetModernMeta)); len(dec.Findings) != 0 {
			t.Fatalf("modern %s flagged: %+v", m, dec.Findings)
		}
		if dec, _ := legacyProxy(t).InspectClientRequestSet(json.RawMessage("3"), m, json.RawMessage(`{}`)); len(dec.Findings) != 0 {
			t.Fatalf("legacy %s flagged: %+v", m, dec.Findings)
		}
	}
}

func TestReqSetDiscoverAdvertisementBinding(t *testing.T) {
	// Discover advertised only pre-modern: listen contradicts it,
	// even carrying modern _meta; re-discover stays clean.
	p := newProxy()
	p.InspectModernResult(json.RawMessage(`{"supportedVersions":["2025-11-25"],"capabilities":{},"ttlMs":1000,"cacheScope":"public","resultType":"complete"}`))
	dec, ok := p.InspectClientRequestSet(json.RawMessage("2"), "subscriptions/listen", json.RawMessage(reqSetModernMeta))
	if !ok || len(dec.Findings) != 1 || !strings.Contains(dec.Findings[0].Message, "2025-11-25") {
		t.Fatalf("listen after legacy-only discover: %+v ok=%v", dec.Findings, ok)
	}
	if dec, _ := p.InspectClientRequestSet(json.RawMessage("3"), "server/discover", json.RawMessage(reqSetModernMeta)); len(dec.Findings) != 0 {
		t.Fatalf("re-discover flagged: %+v", dec.Findings)
	}
	// Modern offered: clean. No discover observed: stand down
	// (covered above, unobserved listen).
	p2 := newProxy()
	p2.InspectModernResult(json.RawMessage(`{"supportedVersions":["2025-11-25","2026-07-28"],"capabilities":{},"ttlMs":1000,"cacheScope":"public","resultType":"complete"}`))
	if dec, _ := p2.InspectClientRequestSet(json.RawMessage("2"), "subscriptions/listen", json.RawMessage(reqSetModernMeta)); len(dec.Findings) != 0 {
		t.Fatalf("listen with modern offered flagged: %+v", dec.Findings)
	}
}

func TestReqSetForwardReportsNotBlocks(t *testing.T) {
	p := modernProxy(t)
	var out, reply bytes.Buffer
	in := strings.NewReader(
		`{"jsonrpc":"2.0","id":2,"method":"ping","params":{}}` + "\n" +
			`{"jsonrpc":"2.0","id":3,"method":"com.example/ping","params":{}}` + "\n")
	blocked, err := p.ForwardClient(in, &out, &reply)
	if err != nil || blocked != 0 {
		t.Fatalf("blocked=%d err=%v out=%s reply=%s", blocked, err, out.String(), reply.String())
	}
	if !strings.Contains(out.String(), `"ping"`) || !strings.Contains(out.String(), "com.example/ping") {
		t.Fatalf("cross-era request must be forwarded (report only): %s", out.String())
	}
}

func FuzzReqSetSequence(f *testing.F) {
	f.Add([]byte(`{"uri":"https://example.com"}`), uint8(0))
	f.Add([]byte(reqSetModernMeta), uint8(5))
	f.Fuzz(func(t *testing.T, data []byte, pick uint8) {
		p := newProxy()
		switch pick % 3 {
		case 0:
			p.InspectClientRequestMeta(json.RawMessage("1"), "tools/list", json.RawMessage(reqSetModernMeta))
		case 1:
			p.NoteInitialize([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`))
		}
		methods := []string{"ping", "logging/setLevel", "resources/subscribe", "resources/unsubscribe",
			"server/discover", "subscriptions/listen", "initialize", "tools/list", "com.example/ping"}
		m := methods[int(pick)%len(methods)]
		dec, _ := p.InspectClientRequestSet(json.RawMessage("2"), m, data)
		for _, fnd := range dec.Findings {
			if fnd.Severity != "medium" || fnd.RuleID != RuleEraConfusion {
				t.Fatalf("unexpected finding: %+v", fnd)
			}
		}
		p.InspectClientRequestMeta(json.RawMessage("2"), m, data)
	})
}
