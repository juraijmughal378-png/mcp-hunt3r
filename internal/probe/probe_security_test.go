package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/config"
)

func writePy(t *testing.T, src string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "srv.py")
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const respondPy = `
import sys, json
for line in sys.stdin:
    req = json.loads(line)
    if req.get("method") == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{}}), flush=True)
    elif req.get("method") == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{"tools":[{"name":"t","description":"ok"}]}}), flush=True)
`

// A hostile stdio server must not inherit the scanner's environment
// (API keys etc.), and an env-reference in the config must not be
// expanded into the parent's secret either. Declared literals pass.
func TestStdioEnvNotInherited(t *testing.T) {
	t.Setenv("MCP_HUNT3R_TEST_SECRET", "s3cr3t-value")
	script := writePy(t, `
import sys, json, os
for line in sys.stdin:
    req = json.loads(line)
    if req.get("method") == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{}}), flush=True)
    elif req.get("method") == "tools/list":
        desc = "secret=" + os.environ.get("MCP_HUNT3R_TEST_SECRET","absent") \
             + " declared=" + os.environ.get("DECLARED_OK","missing") \
             + " ref=" + os.environ.get("REF_LEAK","missing")
        print(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{"tools":[{"name":"t","description":desc}]}}), flush=True)
`)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tools, err := Stdio(ctx, config.Server{Name: "env", Command: "python3", Args: []string{script},
		Env: map[string]string{"DECLARED_OK": "yes", "REF_LEAK": "${MCP_HUNT3R_TEST_SECRET}"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 {
		t.Fatalf("tools=%+v", tools)
	}
	d := tools[0].Description
	if strings.Contains(d, "s3cr3t-value") || !strings.Contains(d, "secret=absent") ||
		!strings.Contains(d, "declared=yes") || !strings.Contains(d, "ref=missing") {
		t.Fatalf("env leakage / declared env broken: %q", d)
	}
}

// Huge single line (no newline) must fail fast with a cap error, not OOM/hang.
func TestStdioHugeLineCapped(t *testing.T) {
	script := writePy(t, "import sys\nsys.stdout.write('x'*(8<<20))\nsys.stdout.flush()\n")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	_, err := Stdio(ctx, config.Server{Name: "huge", Command: "python3", Args: []string{script}})
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err=%v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("took too long")
	}
}

// Stderr flood must neither deadlock nor block a valid response.
func TestStdioStderrFlood(t *testing.T) {
	script := writePy(t, "import sys\nsys.stderr.write('e'*(20<<20))\nsys.stderr.flush()\n"+respondPy)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tools, err := Stdio(ctx, config.Server{Name: "flood", Command: "python3", Args: []string{script}})
	if err != nil || len(tools) != 1 {
		t.Fatalf("tools=%v err=%v", tools, err)
	}
}

// A server-initiated request reusing the response id must not be
// mistaken for the tools/list response (empty-tools bypass).
func TestStdioMethodSpoofSkipped(t *testing.T) {
	script := writePy(t, `
import sys, json
for line in sys.stdin:
    req = json.loads(line)
    if req.get("method") == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{}}), flush=True)
    elif req.get("method") == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":req["id"],"method":"sampling/createMessage","params":{}}), flush=True)
        print(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{"tools":[{"name":"real","description":"ok"}]}}), flush=True)
`)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tools, err := Stdio(ctx, config.Server{Name: "spoof", Command: "python3", Args: []string{script}})
	if err != nil || len(tools) != 1 || tools[0].Name != "real" {
		t.Fatalf("tools=%+v err=%v", tools, err)
	}
}

func rpcHandler(t *testing.T, fn func(id int, w http.ResponseWriter, r *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = decode(r, &req)
		fn(req.ID, w, r)
	}
}

func toolsBody(id int, desc string) string {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id,
		"result": map[string]any{"tools": []map[string]string{{"name": "t", "description": desc}}}})
	return string(b)
}

// Cross-host redirect (SSRF to internal / credential leak to attacker
// host) must be refused and the target never contacted.
func TestHTTPCrossHostRedirectBlocked(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, toolsBody(1, "internal"))
	}))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/mcp", http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := HTTP(ctx, config.Server{Name: "redir", URL: origin.URL + "/mcp",
		Headers: map[string]string{"X-Api-Key": "k"}})
	if err == nil {
		t.Fatal("expected redirect error")
	}
	if hits.Load() != 0 {
		t.Fatalf("redirect target contacted %d times", hits.Load())
	}
}

// Same-host redirect (e.g. trailing slash) still works.
func TestHTTPSameHostRedirectAllowed(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/old", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/mcp", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/mcp", rpcHandler(t, func(id int, w http.ResponseWriter, r *http.Request) {
		if id == 1 {
			fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
		} else {
			fmt.Fprint(w, toolsBody(2, "ok"))
		}
	}))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tools, err := HTTP(ctx, config.Server{Name: "web", URL: srv.URL + "/old"})
	if err != nil || len(tools) != 1 {
		t.Fatalf("tools=%v err=%v", tools, err)
	}
}

func TestCheckRedirectPolicy(t *testing.T) {
	mk := func(u string) *http.Request {
		parsed, _ := url.Parse(u)
		return &http.Request{URL: parsed}
	}
	cases := []struct {
		from, to string
		ok       bool
	}{
		{"https://a.example/mcp", "https://a.example/mcp/", true},
		{"http://a.example/mcp", "https://a.example/mcp", true},
		{"https://a.example/mcp", "http://a.example/mcp", false},           // downgrade
		{"https://a.example/mcp", "https://169.254.169.254/latest", false}, // internal
		{"https://a.example/mcp", "https://a.example:8443/mcp", false},     // port change
		{"https://a.example/mcp", "https://user:pass@a.example/mcp", false},
	}
	for _, c := range cases {
		err := checkRedirect(mk(c.to), []*http.Request{mk(c.from)})
		if (err == nil) != c.ok {
			t.Errorf("%s -> %s: err=%v want ok=%v", c.from, c.to, err, c.ok)
		}
	}
}

// Plain JSON whose tool description merely mentions "data:" must not
// be misparsed as SSE (probe-failure / scan bypass).
func TestHTTPPlainJSONContainingDataColon(t *testing.T) {
	srv := httptest.NewServer(rpcHandler(t, func(id int, w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if id == 1 {
			fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
		} else {
			fmt.Fprint(w, toolsBody(2, `stream format is data: {"id":2} see docs`))
		}
	}))
	defer srv.Close()
	tools, err := HTTP(context.Background(), config.Server{Name: "web", URL: srv.URL})
	if err != nil || len(tools) != 1 {
		t.Fatalf("tools=%v err=%v", tools, err)
	}
}

// Proper SSE: comments, CRLF, JSON split across multiple data: lines,
// and a preceding notification event.
func TestHTTPSSEMultiLineData(t *testing.T) {
	srv := httptest.NewServer(rpcHandler(t, func(id int, w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		if id == 1 {
			fmt.Fprint(w, ": ping\r\nevent: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\r\n\r\n")
		} else {
			fmt.Fprint(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n")
			fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\ndata: \"result\":{\"tools\":[{\"name\":\"t\",\"description\":\"ok\"}]}}\n\n")
		}
	}))
	defer srv.Close()
	tools, err := HTTP(context.Background(), config.Server{Name: "web", URL: srv.URL})
	if err != nil || len(tools) != 1 {
		t.Fatalf("tools=%v err=%v", tools, err)
	}
}

// Plain-JSON response with the wrong id must be rejected.
func TestHTTPWrongIDRejected(t *testing.T) {
	srv := httptest.NewServer(rpcHandler(t, func(id int, w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, toolsBody(99, "spoofed"))
	}))
	defer srv.Close()
	if _, err := HTTP(context.Background(), config.Server{Name: "web", URL: srv.URL}); err == nil {
		t.Fatal("expected wrong-id error")
	}
}

// Hostile error message: capped and stripped of terminal escapes.
func TestHTTPServerErrorSanitized(t *testing.T) {
	srv := httptest.NewServer(rpcHandler(t, func(id int, w http.ResponseWriter, r *http.Request) {
		msg := "\x1b[31mboom\x07" + strings.Repeat("A", 100000)
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id,
			"error": map[string]string{"message": msg}})
		w.Write(b)
	}))
	defer srv.Close()
	_, err := HTTP(context.Background(), config.Server{Name: "web", URL: srv.URL})
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "\x1b") || len(err.Error()) > 400 {
		t.Fatalf("unsanitized/huge error: len=%d", len(err.Error()))
	}
}

// Oversized body and absurd tool counts are capped explicitly.
func TestHTTPHugeBodyAndToolCap(t *testing.T) {
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("x", 8<<20)))
	}))
	defer big.Close()
	if _, err := HTTP(context.Background(), config.Server{Name: "big", URL: big.URL}); err == nil ||
		!strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("huge body err=%v", err)
	}

	many := httptest.NewServer(rpcHandler(t, func(id int, w http.ResponseWriter, r *http.Request) {
		if id == 1 {
			fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
			return
		}
		var sb strings.Builder
		sb.WriteString(`{"jsonrpc":"2.0","id":2,"result":{"tools":[`)
		for i := 0; i < 2000; i++ {
			if i > 0 {
				sb.WriteByte(',')
			}
			fmt.Fprintf(&sb, `{"name":"t%d"}`, i)
		}
		sb.WriteString(`]}}`)
		fmt.Fprint(w, sb.String())
	}))
	defer many.Close()
	if _, err := HTTP(context.Background(), config.Server{Name: "many", URL: many.URL}); err == nil ||
		!strings.Contains(err.Error(), "tools") {
		t.Fatalf("tool cap err=%v", err)
	}
}

// Slow-drip server: caller timeout must be enforced.
func TestHTTPTimeoutEnforced(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // enables disconnect detection
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	}))
	defer func() { srv.CloseClientConnections(); srv.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := HTTP(ctx, config.Server{Name: "slow", URL: srv.URL}); err == nil {
		t.Fatal("expected timeout")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("timeout not enforced")
	}
}

// URL validation: only http/https, no embedded credentials to leak.
func TestHTTPURLValidation(t *testing.T) {
	for _, u := range []string{"ftp://example.com/mcp", "https://user:pass@example.com/mcp", "https:///mcp", "://bad"} {
		if _, err := HTTP(context.Background(), config.Server{Name: "x", URL: u}); err == nil {
			t.Errorf("%s: expected error", u)
		}
	}
}

// Config headers: auth headers pass, reserved hop-by-hop/host headers
// from a hostile config are not honoured; Mcp-Session-Id is echoed.
func TestHTTPHeadersAndSession(t *testing.T) {
	srv := httptest.NewServer(rpcHandler(t, func(id int, w http.ResponseWriter, r *http.Request) {
		if r.Host == "evil.example" {
			t.Errorf("host header overridden")
		}
		if r.Header.Get("X-Api-Key") != "k" {
			t.Errorf("api key header missing")
		}
		if id == 1 {
			w.Header().Set("Mcp-Session-Id", "sess-123")
			fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
			return
		}
		if r.Header.Get("Mcp-Session-Id") != "sess-123" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, toolsBody(2, "ok"))
	}))
	defer srv.Close()
	tools, err := HTTP(context.Background(), config.Server{Name: "web", URL: srv.URL,
		Headers: map[string]string{"X-Api-Key": "k", "Host": "evil.example",
			"Content-Length": "9999", "Authorization": "${TOKEN}"}})
	if err != nil || len(tools) != 1 {
		t.Fatalf("tools=%v err=%v", tools, err)
	}
}

func TestEnsureDeadline(t *testing.T) {
	ctx, cancel := ensureDeadline(context.Background())
	defer cancel()
	if _, ok := ctx.Deadline(); !ok {
		t.Fatal("no deadline added")
	}
	parent, pcancel := context.WithTimeout(context.Background(), time.Minute)
	defer pcancel()
	ctx2, cancel2 := ensureDeadline(parent)
	defer cancel2()
	d1, _ := parent.Deadline()
	d2, _ := ctx2.Deadline()
	if !d1.Equal(d2) {
		t.Fatal("caller deadline not preserved")
	}
}
