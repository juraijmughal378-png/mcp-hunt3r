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
