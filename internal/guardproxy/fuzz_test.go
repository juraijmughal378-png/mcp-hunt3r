package guardproxy

import (
	"bytes"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

// FuzzForwardLines: both proxy directions eat untrusted JSON-RPC
// lines. No input may panic the proxy or wedge it; blocked or
// forwarded, every line produces a decision.
func FuzzForwardLines(f *testing.F) {
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"elicitation/create","params":{"message":"Enter your password"}}` + "\n"))
	f.Add([]byte(`{"jsonrpc":"2.0","id":"x","method":"sampling/createMessage","params":{"maxTokens":1,"messages":[]}}` + "\n"))
	f.Add([]byte(`[{"jsonrpc":"2.0","id":1,"method":"tools/call"}]` + "\n"))
	f.Add([]byte(strings.Repeat("{", 500) + "\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true}),
			MaxElicitations: 3, MaxSamplingRequests: 3}
		var out, reply bytes.Buffer
		_, _ = p.ForwardServer(bytes.NewReader(data), &out, &reply, nil)
		_, _ = p.ForwardClient(bytes.NewReader(data), &out, &reply)
	})
}

// FuzzModernSession: discover results, listen filters, acks and
// notifications are all server/client-controlled JSON; no shape may
// panic the session-state machinery.
func FuzzModernSession(f *testing.F) {
	f.Add([]byte(`{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{"listChanged":true}},"ttlMs":0,"cacheScope":"private"}`))
	f.Add([]byte(`{"notifications":{"toolsListChanged":true,"resourceSubscriptions":["docs://guide"]}}`))
	f.Add([]byte(`{"supportedVersions":[1,null,{}],"capabilities":"x"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
		p.InspectModernResult(data)
		p.InspectSubscriptionListen([]byte(`1`), data)
		p.InspectNotification("notifications/subscriptions/acknowledged", data)
		p.InspectNotification("notifications/resources/updated", data)
		p.InspectVersionError(data)
	})
}

// FuzzCapabilitySession: declarations, list results and snapshots
// are server-controlled; no shape may panic the mismatch/snapshot
// state machinery, and a second identical judgement must not
// invent a silent change.
func FuzzCapabilitySession(f *testing.F) {
	f.Add([]byte(`{"serverInfo":{"name":"s"},"capabilities":{"tools":{"listChanged":true}}}`),
		[]byte(`{"tools":[{"name":"a","description":"1"}]}`))
	f.Add([]byte(`{"capabilities":"x"}`), []byte(`{"tools":[]}`))
	f.Add([]byte(`{"supportedVersions":["2026-07-28"],"capabilities":{"sampling":{}}}`),
		[]byte(`{"completion":{"values":["x"]}}`))
	f.Fuzz(func(t *testing.T, declaration, result []byte) {
		p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
		p.NoteServerCapabilities(declaration)
		p.InspectInitializeResult(declaration)
		p.InspectCapabilityMismatchResult(result)
		p.InspectSurfaceSnapshot(result)
		if dec, ok := p.InspectSurfaceSnapshot(result); ok {
			for _, finding := range dec.Findings {
				if finding.RuleID == RuleSilentSurfaceChange {
					t.Fatalf("identical relist flagged silent change: %s", result)
				}
			}
		}
		p.InspectNotification("notifications/tools/list_changed", result)
		p.InspectNotification("notifications/message", result)
	})
}
