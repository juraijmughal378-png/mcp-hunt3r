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
