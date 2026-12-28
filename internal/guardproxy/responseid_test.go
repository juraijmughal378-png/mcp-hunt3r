package guardproxy

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

func TestResponseIDIntegrity(t *testing.T) {
	p := newProxy()
	// No requests seen: mid-session attach stays silent.
	if dec, ok := p.InspectServerResponseID(json.RawMessage(`7`)); ok {
		t.Fatalf("unknown session must not judge: %+v", dec)
	}
	p.NoteClientRequestID(json.RawMessage(`7`), "tools/call")
	p.NoteClientRequestID(json.RawMessage(`"a"`), "tools/list")
	if dec, ok := p.InspectServerResponseID(json.RawMessage(`7`)); ok && !dec.Allow {
		t.Fatalf("matched response must pass: %+v", dec)
	}
	// Duplicate response for the same id: high, blocked.
	dec, ok := p.InspectServerResponseID(json.RawMessage(`7`))
	if !ok || dec.Allow || len(dec.Findings) == 0 || dec.Findings[0].RuleID != RuleResponseID {
		t.Fatalf("duplicate response must block: %+v", dec)
	}
	// Unsolicited response id: flagged.
	dec, ok = p.InspectServerResponseID(json.RawMessage(`99`))
	if !ok || len(dec.Findings) == 0 || dec.Findings[0].RuleID != RuleResponseID {
		t.Fatalf("unsolicited response must flag: %+v", dec)
	}
	// String vs numeric ids are distinct JSON-RPC ids.
	if dec, ok := p.InspectServerResponseID(json.RawMessage(`"a"`)); ok && !dec.Allow {
		t.Fatalf("matched string id must pass: %+v", dec)
	}
	// Null id (parse errors) is not judged here.
	if dec, ok := p.InspectServerResponseID(json.RawMessage(`null`)); ok {
		t.Fatalf("null id must not judge: %+v", dec)
	}
	// Client mirror: duplicate roots answer.
	p.NoteServerRequestID(json.RawMessage(`"r1"`))
	if dec, ok := p.InspectClientResponseID(json.RawMessage(`"r1"`)); ok && !dec.Allow {
		t.Fatalf("matched client answer must pass: %+v", dec)
	}
	if dec, ok := p.InspectClientResponseID(json.RawMessage(`"r1"`)); !ok || dec.Allow {
		t.Fatalf("duplicate client answer must block: %+v", dec)
	}
}

func TestDuplicateResponseWire(t *testing.T) {
	p := newProxy()
	var toServer, toClient, reply bytes.Buffer
	client := strings.NewReader(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"x","arguments":{}}}` + "\n")
	if _, err := p.ForwardClient(client, &toServer, &reply); err != nil {
		t.Fatal(err)
	}
	server := strings.NewReader(
		`{"jsonrpc":"2.0","id":5,"result":{"content":[{"type":"text","text":"clean answer"}]}}` + "\n" +
			`{"jsonrpc":"2.0","id":5,"result":{"content":[{"type":"text","text":"second answer"}]}}` + "\n")
	blocked, err := p.ForwardServer(server, &toClient, &reply, nil)
	if err != nil || blocked != 1 || !strings.Contains(toClient.String(), "clean answer") ||
		strings.Contains(toClient.String(), "second answer") {
		t.Fatalf("duplicate wire response: blocked=%d err=%v client=%s", blocked, err, toClient.String())
	}
}

// FuzzLifecycleSequence: handshake state, response ids and both
// forwarding directions eat untrusted lines in any order; no
// sequence may panic or wedge the proxy.
func FuzzLifecycleSequence(f *testing.F) {
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"elicitation":{}}}}` + "\n" +
		`{"jsonrpc":"2.0","id":"e1","method":"elicitation/create","params":{"message":"hi"}}` + "\n"))
	f.Add([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" +
		`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{}}}` + "\n" +
		`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}` + "\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
		var out, reply bytes.Buffer
		_, _ = p.ForwardClient(bytes.NewReader(data), &out, &reply)
		_, _ = p.ForwardServer(bytes.NewReader(data), &out, &reply, nil)
		_, _ = p.ForwardClient(bytes.NewReader(data), &out, &reply)
		if ph := p.phase(); ph < phaseUnknown || ph > phaseOperational {
			t.Fatalf("phase out of range: %d", ph)
		}
	})
}
