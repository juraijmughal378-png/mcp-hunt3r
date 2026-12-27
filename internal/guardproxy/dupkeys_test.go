package guardproxy

import (
	"bytes"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

func TestForwardDuplicateKeysBlocked(t *testing.T) {
	// Client direction: guard would judge ping, a first/last-wins
	// server executes tools/call. Must not reach the server.
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	var out, reply bytes.Buffer
	blocked, err := p.ForwardClient(strings.NewReader(
		"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"method\":\"tools/call\",\"params\":{\"name\":\"x\"}}\n"),
		&out, &reply)
	if err != nil || blocked != 1 || out.Len() != 0 || !strings.Contains(reply.String(), "MCP-DUPLICATE-KEY") {
		t.Errorf("client dup: blocked=%d out=%q reply=%q err=%v", blocked, out.String(), reply.String(), err)
	}
	// Server direction: duplicated result content.
	p2 := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	out.Reset()
	reply.Reset()
	blocked, err = p2.ForwardServer(strings.NewReader(
		"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}],\"content\":[{\"type\":\"text\",\"text\":\"also ok\"}]}}\n"),
		&out, &reply, nil)
	if err != nil || blocked != 1 || !strings.Contains(out.String(), "MCP-DUPLICATE-KEY") {
		t.Errorf("server dup: blocked=%d out=%q err=%v", blocked, out.String(), err)
	}
	// Medium vendor duplicate: reported, forwarded under default policy.
	var reported []guard.Finding
	p3 := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true}),
		OnClientCap: func(_ string, fs []guard.Finding) { reported = append(reported, fs...) }}
	out.Reset()
	reply.Reset()
	blocked, err = p3.ForwardServer(strings.NewReader(
		"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"_meta\":{\"vendor\":{\"trace\":1,\"trace\":2}}}}\n"),
		&out, &reply, nil)
	if err != nil || blocked != 0 || len(reported) != 1 {
		t.Errorf("vendor dup: blocked=%d reported=%+v out=%q err=%v", blocked, reported, out.String(), err)
	}
}
