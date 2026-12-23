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
	ID     *int            `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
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
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	if c.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", c.sessionID)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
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
		if msg.Method != "" && msg.ID == nil {
			if lc, ok := collect.ParseListChanged(msg.Method); ok {
				c.Notifications = append(c.Notifications, lc)
			}
			continue
		}
		if msg.ID != nil && *msg.ID == id {
			if msg.Error != nil {
				return nil, fmt.Errorf("%s: server error %d: %s", method, msg.Error.Code, truncate(msg.Error.Message, 256))
			}
			return msg.Result, nil
		}
	}
	return nil, fmt.Errorf("%s: no matching response", method)
}

func parseMessages(contentType string, body []byte) []rpcMessage {
	var out []rpcMessage
	if strings.Contains(contentType, "text/event-stream") {
		sc := bufio.NewScanner(bytes.NewReader(body))
		sc.Buffer(make([]byte, 64<<10), MaxResponseBytes)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			var msg rpcMessage
			if json.Unmarshal([]byte(strings.TrimSpace(line[5:])), &msg) == nil {
				out = append(out, msg)
			}
		}
		return out
	}
	var msg rpcMessage
	if json.Unmarshal(body, &msg) == nil {
		out = append(out, msg)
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
	return collect.Paginate(ctx, func(ctx context.Context, cursor string) (collect.Page[T], error) {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		result, err := c.call(ctx, method, params)
		if err != nil {
			return collect.Page[T]{}, err
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(result, &raw); err != nil {
			return collect.Page[T]{}, err
		}
		var page collect.Page[T]
		if items, ok := raw[key]; ok {
			if err := json.Unmarshal(items, &page.Items); err != nil {
				return collect.Page[T]{}, err
			}
		}
		if next, ok := raw["nextCursor"]; ok {
			_ = json.Unmarshal(next, &page.NextCursor)
		}
		return page, nil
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
	var init struct {
		Instructions string `json:"instructions"`
	}
	_ = json.Unmarshal(result, &init)
	tools, toolsErr := paginate[surface.Tool](ctx, c, "tools/list", "tools", limits)
	prompts, promptsErr := paginate[surface.Prompt](ctx, c, "prompts/list", "prompts", limits)
	resources, resourcesErr := paginate[surface.Resource](ctx, c, "resources/list", "resources", limits)
	templates, templatesErr := paginate[surface.ResourceTemplate](ctx, c, "resources/templates/list", "resourceTemplates", limits)
	a := collect.Assemble(server, init.Instructions, tools, prompts, resources, templates)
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
