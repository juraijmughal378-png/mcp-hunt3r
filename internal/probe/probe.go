// Package probe fetches tools/list from a live MCP server.
// It only runs when the user explicitly invokes the probe command:
// scanning a config file never executes the servers inside it.
//
// The server being probed is treated as hostile: every response is
// size-capped, every wait is deadline-bound, the child process (and
// its process group) is always killed, the scanner's environment is
// not inherited, and HTTP redirects cannot leave the configured host.
package probe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/config"
)

const (
	maxResponse    = 4 << 20 // 4 MiB cap: a hostile server cannot OOM the scanner
	maxTools       = 1024    // absurd tool counts are a flood, not a server
	defaultTimeout = 60 * time.Second
	maxErrorText   = 256 // runes of server-supplied text quoted in an error
)

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcResponse struct {
	ID     int    `json:"id"`
	Method string `json:"method,omitempty"` // set => server-initiated request, not a response
	Result struct {
		Tools []config.Tool `json:"tools"`
	} `json:"result"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

func initParams() map[string]any {
	return map[string]any{
		"protocolVersion": "2025-03-26",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]string{"name": "mcp-hunt3r", "version": "0.2.0"},
	}
}

// ensureDeadline guarantees a bound on every probe, even when the
// caller passed a context with no deadline. A caller deadline is
// preserved as-is (the CLI validates its --timeout flag).
func ensureDeadline(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, defaultTimeout)
}

// cleanText makes server-supplied text safe to print: control
// characters (terminal escapes included) are stripped and the result
// is truncated, so a hostile server cannot flood or repaint the
// operator's terminal through an error message.
func cleanText(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		if n >= maxErrorText {
			b.WriteString("...")
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// validate checks a parsed message really is the response we asked
// for: matching id, not a server-initiated request reusing that id,
// no RPC error, and a sane tool count.
func (resp *rpcResponse) validate(wantID int) error {
	if resp.Method != "" {
		return fmt.Errorf("server sent a %q request instead of a response", cleanText(resp.Method))
	}
	if resp.ID != wantID {
		return fmt.Errorf("response id %d, want %d", resp.ID, wantID)
	}
	if resp.Error != nil {
		return fmt.Errorf("server error: %s", cleanText(resp.Error.Message))
	}
	if len(resp.Result.Tools) > maxTools {
		return fmt.Errorf("server returned %d tools, cap is %d", len(resp.Result.Tools), maxTools)
	}
	return nil
}

// envAllowlist is the only part of the scanner's environment a probed
// server inherits: enough for interpreters/package runners to start,
// nothing that looks like a credential. A hostile config must not be
// handed the operator's API keys just for being probed. (A malicious
// local binary runs as the same user and could still read files; this
// stops the scanner itself from volunteering secrets, and protects
// against semi-trusted servers that log or forward their env.)
var envAllowlist = []string{
	"PATH", "HOME", "USER", "LOGNAME", "SHELL",
	"LANG", "LC_ALL", "LC_CTYPE", "TZ",
	"TMPDIR", "TEMP", "TMP",
	"XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
	// Windows essentials
	"SystemRoot", "WINDIR", "COMSPEC", "PATHEXT",
	"USERPROFILE", "APPDATA", "LOCALAPPDATA", "ProgramFiles", "ProgramData",
}

// childEnv builds the probed server's environment: allowlisted parent
// variables plus the server's declared literal env. Declared
// env-references (${VAR}) are deliberately NOT expanded: a hostile
// config could otherwise name any parent secret and have it delivered.
func childEnv(declared map[string]string) []string {
	env := make([]string, 0, len(envAllowlist)+len(declared))
	for _, k := range envAllowlist {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	for k, v := range declared {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.Contains(v, "\x00") {
			continue
		}
		if config.IsEnvRef(v) {
			continue
		}
		env = append(env, k+"="+v)
	}
	return env
}

// Stdio starts command, performs initialize + tools/list, then kills
// it and its whole process group. The command comes only from the
// explicit probe invocation / config the user pointed at.
func Stdio(ctx context.Context, s config.Server) ([]config.Tool, error) {
	if s.Command == "" {
		return nil, fmt.Errorf("server %q: no command", cleanText(s.Name))
	}
	ctx, cancel := ensureDeadline(ctx)
	defer cancel()

	cmd := exec.CommandContext(ctx, s.Command, s.Args...)
	cmd.Env = childEnv(s.Env)
	setProcessGroup(cmd)
	// Kill the whole group, not just the direct child: grandchildren
	// (npx -> node, shell wrappers, deliberate forks) must not survive
	// the probe or hold the stdout pipe open past the deadline.
	cmd.Cancel = func() error {
		killProcessGroup(cmd)
		return nil
	}
	// Bound Wait even if an escaped descendant keeps a pipe open.
	cmd.WaitDelay = 2 * time.Second

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	// Stderr goes straight to the null device: no pipe, no copying
	// goroutine, so a stderr flood costs the scanner nothing and can
	// never deadlock or repaint the terminal.
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return nil, err
	}
	defer devnull.Close()
	cmd.Stderr = devnull

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %q: %w", cleanText(s.Name), err)
	}
	var finished atomic.Bool
	kill := func() {
		if !finished.Load() {
			killProcessGroup(cmd)
		}
	}
	// On deadline, kill the group AND close our pipe ends: a
	// descendant that escaped the group (setsid) may still hold
	// stdout open, and closing the read end is what unblocks the
	// pending read so the timeout is actually enforced.
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			kill()
			_ = stdin.Close()
			_ = stdout.Close()
		case <-done:
		}
	}()
	defer func() {
		close(done)
		kill()
		_ = stdin.Close()
		_ = cmd.Wait()
		finished.Store(true)
	}()

	enc := json.NewEncoder(stdin)
	send := func(r rpcRequest) error { return enc.Encode(r) }
	if err := send(rpcRequest{"2.0", 1, "initialize", initParams()}); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(io.LimitReader(stdout, maxResponse+1))
	total := 0
	readResp := func(wantID int) (*rpcResponse, error) {
		for {
			line, err := reader.ReadBytes('\n')
			total += len(line)
			if total > maxResponse {
				return nil, fmt.Errorf("response from %q exceeds %d byte cap", cleanText(s.Name), maxResponse)
			}
			if len(bytes.TrimSpace(line)) > 0 {
				var resp rpcResponse
				// Skip notifications, server-initiated requests and
				// non-JSON noise; only a real response with our id
				// counts. Volume is bounded by the cap above and
				// time by the context deadline.
				if json.Unmarshal(bytes.TrimSpace(line), &resp) == nil &&
					resp.ID == wantID && resp.Method == "" {
					if verr := resp.validate(wantID); verr != nil {
						return nil, verr
					}
					return &resp, nil
				}
			}
			if err != nil {
				if ctx.Err() != nil {
					return nil, fmt.Errorf("probing %q: %w", cleanText(s.Name), ctx.Err())
				}
				return nil, fmt.Errorf("reading from %q: %w", cleanText(s.Name), err)
			}
		}
	}
	if _, err := readResp(1); err != nil {
		return nil, err
	}
	_ = send(rpcRequest{JSONRPC: "2.0", Method: "notifications/initialized"})
	if err := send(rpcRequest{"2.0", 2, "tools/list", map[string]any{}}); err != nil {
		return nil, err
	}
	resp, err := readResp(2)
	if err != nil {
		return nil, err
	}
	for i := range resp.Result.Tools {
		resp.Result.Tools[i].Server = s.Name
	}
	return resp.Result.Tools, nil
}

// checkRedirect confines redirects to the configured host: same host
// (including port), no https->http downgrade, no embedded
// credentials, at most 5 hops. A probed endpoint must not bounce the
// scanner (carrying the config's auth headers) at an internal
// service or an attacker host. The configured URL itself may be
// local/internal — that is the user's explicit choice.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("too many redirects")
	}
	prev, next := via[len(via)-1].URL, req.URL
	if next.User != nil {
		return errors.New("redirect to URL with embedded credentials refused")
	}
	if next.Scheme != "http" && next.Scheme != "https" {
		return fmt.Errorf("redirect to scheme %q refused", next.Scheme)
	}
	if prev.Scheme == "https" && next.Scheme != "https" {
		return errors.New("https to http redirect downgrade refused")
	}
	if !strings.EqualFold(prev.Host, next.Host) {
		return fmt.Errorf("cross-host redirect to %q refused", cleanText(next.Host))
	}
	return nil
}

// reservedHeaders are never taken from the config: a hostile config
// must not override the request's host/framing or smuggle hop-by-hop
// headers. Ordinary auth headers (Authorization, X-Api-Key, ...)
// pass through to the configured host only.
var reservedHeaders = map[string]bool{
	"Host": true, "Content-Length": true, "Content-Type": true,
	"Accept": true, "Transfer-Encoding": true, "Connection": true,
	"Te": true, "Trailer": true, "Upgrade": true,
	"Proxy-Authorization": true, "Proxy-Connection": true,
	"Mcp-Session-Id": true,
}

// HTTP posts JSON-RPC to a streamable-HTTP MCP endpoint. Handles both
// plain JSON and text/event-stream (SSE) responses.
func HTTP(ctx context.Context, s config.Server) ([]config.Tool, error) {
	if s.URL == "" {
		return nil, fmt.Errorf("server %q: no url", cleanText(s.Name))
	}
	u, err := url.Parse(s.URL)
	if err != nil {
		return nil, fmt.Errorf("server %q: invalid url", cleanText(s.Name))
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("server %q: only http/https urls can be probed", cleanText(s.Name))
	}
	if u.Host == "" {
		return nil, fmt.Errorf("server %q: url has no host", cleanText(s.Name))
	}
	if u.User != nil {
		// Credentials belong in headers; userinfo would also leak
		// into error messages and logs.
		return nil, fmt.Errorf("server %q: url with embedded credentials refused; use headers", cleanText(s.Name))
	}
	ctx, cancel := ensureDeadline(ctx)
	defer cancel()

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxResponseHeaderBytes = 64 << 10
	transport.DisableKeepAlives = true
	client := &http.Client{Transport: transport, CheckRedirect: checkRedirect}

	var sessionID string
	post := func(r rpcRequest) (*rpcResponse, error) {
		body, _ := json.Marshal(r)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		for k, v := range s.Headers {
			if config.IsEnvRef(v) || reservedHeaders[http.CanonicalHeaderKey(k)] {
				continue
			}
			if strings.ContainsAny(k, " \t\r\n:") || strings.ContainsAny(v, "\r\n\x00") {
				return nil, fmt.Errorf("server %q: invalid header %q in config", cleanText(s.Name), cleanText(k))
			}
			req.Header.Set(k, v)
		}
		if sessionID != "" {
			req.Header.Set("Mcp-Session-Id", sessionID)
		}
		res, err := client.Do(req)
		if err != nil {
			// url.Error embeds the full URL (query included, where
			// configs sometimes park api keys); never quote it.
			var ue *url.Error
			if errors.As(err, &ue) {
				err = ue.Err
			}
			return nil, fmt.Errorf("probing %q: %w", cleanText(s.Name), err)
		}
		defer res.Body.Close()
		if res.StatusCode >= 300 {
			return nil, fmt.Errorf("%q: HTTP %d", cleanText(s.Name), res.StatusCode)
		}
		if h := res.Header.Get("Mcp-Session-Id"); h != "" && len(h) <= 512 &&
			!strings.ContainsAny(h, "\r\n\x00") {
			sessionID = h
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
		if err != nil {
			return nil, err
		}
		if len(data) > maxResponse {
			return nil, fmt.Errorf("response from %q exceeds %d byte cap", cleanText(s.Name), maxResponse)
		}
		return parseRPC(data, res.Header.Get("Content-Type"), r.ID)
	}
	if _, err := post(rpcRequest{"2.0", 1, "initialize", initParams()}); err != nil {
		return nil, err
	}
	resp, err := post(rpcRequest{"2.0", 2, "tools/list", map[string]any{}})
	if err != nil {
		return nil, err
	}
	for i := range resp.Result.Tools {
		resp.Result.Tools[i].Server = s.Name
	}
	return resp.Result.Tools, nil
}

// parseRPC decides plain-JSON vs SSE by Content-Type, never by
// sniffing the body: a tool description that merely mentions "data:"
// must not flip the parser (that was a probe-failure bypass). If the
// body is not valid plain JSON and no SSE content type was declared,
// SSE is tried as a fallback for mislabelled servers.
func parseRPC(data []byte, contentType string, wantID int) (*rpcResponse, error) {
	if strings.Contains(strings.ToLower(contentType), "text/event-stream") {
		return parseSSE(data, wantID)
	}
	var resp rpcResponse
	if err := json.Unmarshal(bytes.TrimSpace(data), &resp); err == nil {
		if verr := resp.validate(wantID); verr != nil {
			return nil, verr
		}
		return &resp, nil
	}
	if sseResp, sseErr := parseSSE(data, wantID); sseErr == nil {
		return sseResp, nil
	}
	return nil, fmt.Errorf("invalid JSON-RPC response")
}

// parseSSE parses a text/event-stream body: events are separated by
// blank lines, an event's data: lines are joined with newlines
// (JSON may be split across them), comments and other fields are
// ignored, and notifications/other-id messages are skipped.
func parseSSE(data []byte, wantID int) (*rpcResponse, error) {
	normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
	for _, event := range strings.Split(normalized, "\n\n") {
		var dataLines []string
		for _, line := range strings.Split(event, "\n") {
			if strings.HasPrefix(line, "data:") {
				dataLines = append(dataLines, strings.TrimPrefix(line[5:], " "))
			}
		}
		if len(dataLines) == 0 {
			continue
		}
		payload := strings.Join(dataLines, "\n")
		if payload == "[DONE]" {
			continue
		}
		var resp rpcResponse
		if json.Unmarshal([]byte(payload), &resp) != nil ||
			resp.ID != wantID || resp.Method != "" {
			continue
		}
		if verr := resp.validate(wantID); verr != nil {
			return nil, verr
		}
		return &resp, nil
	}
	return nil, fmt.Errorf("no JSON-RPC response id %d in event stream", wantID)
}

// Server dispatches on transport: url -> HTTP, command -> stdio.
func Server(ctx context.Context, s config.Server) ([]config.Tool, error) {
	if s.URL != "" {
		return HTTP(ctx, s)
	}
	return Stdio(ctx, s)
}
