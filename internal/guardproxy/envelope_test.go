package guardproxy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

func TestEnvelopeIntegrity(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	bad := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","result":{"content":[]}}`,
		`{"jsonrpc":"2.0","id":{"x":1},"method":"ping"}`,
		`{"jsonrpc":"2.0","id":true,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"method":42}`,
		`"just a string"`,
		`{"jsonrpc":"2.0","id":1}`,
	}
	for _, line := range bad {
		dec, ok := p.InspectEnvelope([]byte(line), "server")
		if !ok || !hasRule(dec, RuleEnvelopeIntegrity) {
			t.Errorf("envelope missed %s: %+v", line, dec)
		}
	}
	// Medium shapes are reported but allowed at default policy.
	for _, line := range []string{
		`{"id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1.5,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping","params":[1,2]}`,
	} {
		dec, ok := p.InspectEnvelope([]byte(line), "server")
		if !ok || !dec.Allow {
			t.Errorf("medium envelope should report+allow %s: %+v", line, dec)
		}
	}
	clean := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":"a","result":{"tools":[]}}`,
		`{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"no"}}`,
		`{"jsonrpc":"2.0","id":1e3,"method":"ping","params":null}`,
		`garbage`,
	}
	for _, line := range clean {
		if dec, ok := p.InspectEnvelope([]byte(line), "server"); ok {
			t.Errorf("clean envelope flagged %s: %+v", line, dec.Findings)
		}
	}
	// Wire: method+result server frame never reaches the client.
	var out, reply strings.Builder
	blocked, err := p.ForwardServer(strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"elicitation/create","result":{}}`+"\n"), &out, &reply, nil)
	if err != nil || blocked != 1 || strings.Contains(out.String(), "elicitation") {
		t.Fatalf("wire envelope: blocked=%d err=%v out=%q", blocked, err, out.String())
	}
}

func FuzzInspectEnvelope(f *testing.F) {
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"x","result":{}}`))
	f.Add([]byte(`{"id":[1],"params":"x"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
		_, _ = p.InspectEnvelope(data, "server")
		_, _ = p.InspectEnvelope(data, "client")
	})
}
