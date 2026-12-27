// Package httpprobe is the explicit-probe HTTP transport: streamable
// HTTP JSON-RPC collection (initialize + paginated lists) and OAuth
// discovery fetching, both only under a validated authprobe probe
// plan. Redirects cannot leave the configured host, responses are
// size-capped, discovery URLs pass SSRF validation, and the request
// budget from the plan is enforced in code.
package httpprobe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/authprobe"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/collect"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

// MaxResponseBytes caps one HTTP response body.
const MaxResponseBytes = 4 << 20

// Client is one authorized HTTP probe session.
type Client struct {
	base      string
	host      string
	headers   map[string]string
	http      *http.Client
	plan      authprobe.ProbePlan
	requests  atomic.Int64
	nextID    atomic.Int64
	sessionID string
	// Notifications records list_changed signals seen in SSE streams.
	Notifications []collect.ListChanged
	// Observed folds server-initiated elicitation/sampling requests
	// seen in responses into a surface fragment for scanning.
	Observed surface.ServerSurface
	// UnrecordedRequests counts server-initiated requests whose
	// payload could not be folded into the surface (e.g. roots/list):
	// seen, but not scanned, and reported as such.
	UnrecordedRequests int
	// DupKeyFindings records duplicate-JSON-key parser differentials
	// seen on the raw wire; decoded messages have already picked a
	// winner, so this is the only place they remain visible.
	DupKeyFindings []surface.Finding
}

// New validates the plan before any request can be made.
func New(target string, headers map[string]string, plan authprobe.ProbePlan) (*Client, error) {
	if plan.Target == "" {
		plan.Target = target
	}
	if err := authprobe.ValidateProbePlan(plan); err != nil {
		return nil, err
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("invalid probe target %q", target)
	}
	c := &Client{base: target, host: u.Host, headers: headers, plan: plan}
	c.http = &http.Client{
		Timeout: plan.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Host != c.host {
				return fmt.Errorf("redirect leaves configured host %s", c.host)
			}
			if len(via) >= 3 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}
	return c, nil
}

func (c *Client) budget() error {
	if c.plan.MaxRequests > 0 && c.requests.Add(1) > int64(c.plan.MaxRequests) {
		return fmt.Errorf("probe request budget %d exhausted", c.plan.MaxRequests)
	}
	return nil
}

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc,omitempty"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data,omitempty"`
	} `json:"error,omitempty"`
	Raw []byte `json:"-"`
}

// call POSTs one JSON-RPC request and returns its result, handling
// both application/json and text/event-stream responses.
func (c *Client) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	if err := c.budget(); err != nil {
		return nil, err
	}
	id := int(c.nextID.Add(1))
	payload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": id, "method": method, "params": params,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	// Protocol headers are set after config headers: a hostile or
	// sloppy config must not override the transport framing or spoof
	// a session id the server never issued.
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if c.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", c.sessionID)
	} else {
		req.Header.Del("Mcp-Session-Id")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" && len(sid) <= 512 {
		// An oversized session id is not echoed back on every
		// subsequent request; treat it as no session.
		c.sessionID = sid
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("%s: HTTP %d (auth required)", method, resp.StatusCode)
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("%s: HTTP %d", method, resp.StatusCode)
	}
	msgs := parseMessages(resp.Header.Get("Content-Type"), body)
	for _, msg := range msgs {
		c.DupKeyFindings = append(c.DupKeyFindings,
			surface.ScanDuplicateKeys("", msg.Raw)...)
		if msg.Method != "" && !hasID(msg) {
			if lc, ok := collect.ParseListChanged(msg.Method); ok {
				c.Notifications = append(c.Notifications, lc)
			}
			continue
		}
		if msg.Method != "" {
			// Server-initiated request inside an HTTP response: there
			// is no channel to answer it here, but its payload is
			// recorded and scanned instead of silently dropped.
			if !c.Observed.RecordServerRequest(msg.Method, msg.Params) {
				c.UnrecordedRequests++
			}
			continue
		}
		if string(msg.ID) == fmt.Sprint(id) {
			if msg.Error != nil {
				return nil, fmt.Errorf("%s: server error %d: %s", method, msg.Error.Code, truncate(msg.Error.Message, 256))
			}
			return msg.Result, nil
		}
	}
	return nil, fmt.Errorf("%s: no matching response", method)
}

// parseMessages decodes a JSON or SSE response body into messages.
// SSE events may split one JSON payload across several data: lines
// (joined with newlines per the SSE spec) and either transport may
// carry a JSON-RPC batch array, which is flattened so no message in
// it escapes inspection.
// hasID reports a real JSON-RPC id; an explicit "id":null on a
// method message is a notification, not a request.
func hasID(msg rpcMessage) bool {
	return len(msg.ID) > 0 && string(msg.ID) != "null"
}

func parseMessages(contentType string, body []byte) []rpcMessage {
	body = bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")) // UTF-8 BOM
	var payloads [][]byte
	trimmedBody := bytes.TrimSpace(body)
	isSSE := strings.Contains(strings.ToLower(contentType), "text/event-stream") ||
		bytes.HasPrefix(trimmedBody, []byte("data:")) ||
		bytes.HasPrefix(trimmedBody, []byte("event:")) ||
		bytes.HasPrefix(trimmedBody, []byte(":"))
	if isSSE {
		// SSE permits CR, LF and CRLF line endings; normalize so a
		// CR-only stream cannot hide its events in one giant line.
		normalized := bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n"))
		normalized = bytes.ReplaceAll(normalized, []byte("\r"), []byte("\n"))
		sc := bufio.NewScanner(bytes.NewReader(normalized))
		sc.Buffer(make([]byte, 64<<10), MaxResponseBytes+64<<10)
		var data []string
		flush := func() {
			if len(data) > 0 {
				payloads = append(payloads, []byte(strings.Join(data, "\n")))
				data = nil
			}
		}
		for sc.Scan() {
			line := strings.TrimRight(sc.Text(), "\r")
			switch {
			case line == "":
				flush()
			case strings.HasPrefix(line, "data:"):
				data = append(data, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
			}
		}
		flush()
	} else if len(bytes.TrimSpace(body)) > 0 {
		payloads = append(payloads, body)
	}
	var out []rpcMessage
	var decode func(payload []byte, depth int)
	decode = func(payload []byte, depth int) {
		trimmed := bytes.TrimSpace(payload)
		if len(trimmed) == 0 || depth > 3 {
			return
		}
		if trimmed[0] == '[' {
			// Flatten batches, including a batch nested in a batch,
			// so no message escapes inspection by wrapping.
			var batch []json.RawMessage
			if json.Unmarshal(trimmed, &batch) == nil {
				for _, item := range batch {
					decode(item, depth+1)
				}
			}
			return
		}
		var msg rpcMessage
		if json.Unmarshal(trimmed, &msg) == nil {
			msg.Raw = append([]byte{}, trimmed...)
			out = append(out, msg)
		}
	}
	for _, payload := range payloads {
		decode(payload, 0)
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func paginate[T any](ctx context.Context, c *Client, method, key string, limits collect.Limits) (collect.Result[T], error) {
	return collect.Paginate(ctx, func(ctx context.Context, cursor string, hasCursor bool) (collect.Page[T], error) {
		params := map[string]any{}
		if hasCursor {
			params["cursor"] = cursor
		}
		result, err := c.call(ctx, method, params)
		if err != nil {
			return collect.Page[T]{}, err
		}
		return collect.DecodePage[T](result, key)
	}, limits)
}

// Collect runs initialize + paginated lists over HTTP and assembles
// the surface, recording failures in NotScanned.
func (c *Client) Collect(ctx context.Context, server string, limits collect.Limits) (collect.Assembled, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
	}
	result, err := c.call(ctx, "initialize", map[string]any{
		"protocolVersion": "2025-03-26",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]string{"name": "mcp-hunt3r", "version": "1.0.0"},
	})
	if err != nil {
		return collect.Assembled{}, err
	}
	init := surface.ParseInitializeResult(result)
	tools, toolsErr := paginate[surface.Tool](ctx, c, "tools/list", "tools", limits)
	prompts, promptsErr := paginate[surface.Prompt](ctx, c, "prompts/list", "prompts", limits)
	resources, resourcesErr := paginate[surface.Resource](ctx, c, "resources/list", "resources", limits)
	templates, templatesErr := paginate[surface.ResourceTemplate](ctx, c, "resources/templates/list", "resourceTemplates", limits)
	a := collect.Assemble(server, init.Instructions, tools, prompts, resources, templates)
	collect.ApplyInitialize(&a, init)
	var skills collect.Result[surface.Skill]
	var skillsErr error
	var events collect.Result[surface.EventType]
	var eventsErr error
	if collect.DeclaredExtension(a, "io.modelcontextprotocol/skills") {
		skills, skillsErr = paginate[surface.Skill](ctx, c, "skills/list", "skills", limits)
	}
	if collect.DeclaredExtension(a, "io.modelcontextprotocol/events") {
		events, eventsErr = paginate[surface.EventType](ctx, c, "events/list", "events", limits)
	}
	collect.ApplyExtensionLists(&a, skills, skillsErr, events, eventsErr)
	if uris, note := collect.AppResourceURIs(a.Surface.Resources); len(uris) > 0 {
		if note != "" {
			a.Surface.NotScanned = append(a.Surface.NotScanned, note)
		}
		for _, uri := range uris {
			raw, err := c.call(ctx, "resources/read", map[string]any{"uri": uri})
			if err != nil {
				a.Surface.NotScanned = append(a.Surface.NotScanned,
					fmt.Sprintf("Apps HTML fetch for %q failed: %s", uri, truncate(err.Error(), 160)))
				continue
			}
			if text := surface.ResourceReadText(raw, uri); text != "" {
				collect.ApplyAppHTML(&a, uri, text)
			} else {
				a.Surface.NotScanned = append(a.Surface.NotScanned,
					fmt.Sprintf("Apps HTML for %q: resources/read returned no text content", uri))
			}
		}
	}
	for _, e := range []struct {
		kind string
		err  error
	}{{"tools/list", toolsErr}, {"prompts/list", promptsErr}, {"resources/list", resourcesErr}, {"resources/templates/list", templatesErr}} {
		if e.err != nil {
			a.Surface.NotScanned = append(a.Surface.NotScanned,
				fmt.Sprintf("%s failed: %s", e.kind, truncate(e.err.Error(), 256)))
		}
	}
	for _, n := range c.Notifications {
		a.Surface.NotScanned = append(a.Surface.NotScanned,
			fmt.Sprintf("list_changed signal during probe (%s): re-probe before trusting", n.Kind))
	}
	a.Surface.Elicitations = append(a.Surface.Elicitations, c.Observed.Elicitations...)
	a.Surface.SamplingRequests = append(a.Surface.SamplingRequests, c.Observed.SamplingRequests...)
	if c.UnrecordedRequests > 0 {
		a.Surface.NotScanned = append(a.Surface.NotScanned,
			fmt.Sprintf("server sent %d request(s) during probe whose payloads were not recorded for scanning (e.g. roots/list)", c.UnrecordedRequests))
	}
	a.ExtraFindings = append(a.ExtraFindings, c.DupKeyFindings...)
	if n := len(c.Observed.Elicitations) + len(c.Observed.SamplingRequests); n > 0 {
		a.Surface.NotScanned = append(a.Surface.NotScanned,
			fmt.Sprintf("server sent %d elicitation/sampling request(s) during probe despite no declared client capabilities; payloads recorded and scanned", n))
	}
	return a, nil
}

// FetchDiscovery fetches OAuth protected-resource and (first)
// authorization-server metadata for the target, under the plan
// budget, with SSRF validation on every URL. It returns an
// observation ready for authprobe.Check.
func (c *Client) FetchDiscovery(ctx context.Context, server string) (authprobe.Observation, error) {
	u, err := url.Parse(c.base)
	if err != nil {
		return authprobe.Observation{}, err
	}
	origin := u.Scheme + "://" + u.Host
	prURL := origin + "/.well-known/oauth-protected-resource"
	if err := authprobe.SafeDiscoveryURL(prURL); err != nil && !isLoopback(u.Hostname()) {
		return authprobe.Observation{}, err
	}
	data, err := c.get(ctx, prURL)
	if err != nil {
		return authprobe.Observation{}, err
	}
	pr, err := authprobe.ParseProtectedResource(data)
	if err != nil {
		return authprobe.Observation{}, err
	}
	var as *authprobe.AuthServer
	if len(pr.AuthorizationServers) > 0 {
		asURL := strings.TrimSuffix(pr.AuthorizationServers[0], "/") + "/.well-known/oauth-authorization-server"
		if err := authprobe.SafeDiscoveryURL(asURL); err != nil {
			return authprobe.Observation{}, err
		}
		data, err := c.get(ctx, asURL)
		if err != nil {
			return authprobe.Observation{}, err
		}
		parsed, err := authprobe.ParseAuthServer(data)
		if err != nil {
			return authprobe.Observation{}, err
		}
		as = &parsed
	}
	return authprobe.ObserveDiscovery(server, c.base, pr, as), nil
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func (c *Client) get(ctx context.Context, rawURL string) ([]byte, error) {
	if err := c.budget(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("GET %s: HTTP %d", rawURL, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
}
