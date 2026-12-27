// Package rpcprobe is the explicit-probe transport collector: over an
// already-started stdio stream it performs initialize, then paginated
// tools/list, prompts/list, resources/list and
// resources/templates/list, feeding collect.Assemble. It starts no
// processes and opens no connections — the caller owns the transport
// and the authorization decision. Every read is deadline- and
// size-bounded; server notifications (list_changed) are recorded as
// rug-pull signals, never acted on silently.
package rpcprobe

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/collect"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

// MaxLineBytes caps one JSON-RPC line from the server.
const MaxLineBytes = 4 << 20

type message struct {
	JSONRPC string `json:"jsonrpc"`
	// ID is raw: server-initiated requests may use string ids, and an
	// int-typed field would make the whole message unparseable.
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

// Client is one probe session over a stdio stream.
type Client struct {
	in     *bufio.Scanner
	out    io.Writer
	nextID atomic.Int64
	// Notifications records list_changed signals seen mid-session.
	Notifications []collect.ListChanged
	// Observed folds server-initiated elicitation/sampling requests
	// seen mid-probe into a surface fragment for scanning. The probe
	// declares no client capabilities, so any such request is already
	// a capability escalation; its payload is evidence, not noise.
	Observed surface.ServerSurface
	// UnrecordedRequests counts server-initiated requests whose
	// payload could not be folded into the surface (e.g. roots/list):
	// seen, but not scanned, and reported as such.
	UnrecordedRequests int
	// DupKeyFindings records duplicate-JSON-key parser differentials
	// on the raw wire (see surface.ScanDuplicateKeys).
	DupKeyFindings []surface.Finding
	// Init is the parsed initialize result (identity/extensions).
	Init surface.InitializeResult
}

// New wraps a server stream. The caller started the server explicitly.
func New(serverOut io.Reader, serverIn io.Writer) *Client {
	sc := bufio.NewScanner(serverOut)
	sc.Buffer(make([]byte, 64<<10), MaxLineBytes)
	return &Client{in: sc, out: serverIn}
}

func (c *Client) send(method string, params any, notify bool) (int, error) {
	id := int(c.nextID.Add(1))
	req := map[string]any{"jsonrpc": "2.0", "method": method}
	if !notify {
		req["id"] = id
	}
	if params != nil {
		req["params"] = params
	}
	data, err := json.Marshal(req)
	if err != nil {
		return 0, err
	}
	if _, err := c.out.Write(append(data, '\n')); err != nil {
		return 0, err
	}
	return id, nil
}

// call sends a request and reads until its response, recording
// notifications and ignoring server-initiated requests (answered
// with method-not-found so a hostile server cannot wedge the probe).
func (c *Client) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id, err := c.send(method, params, false)
	if err != nil {
		return nil, err
	}
	type outcome struct {
		result json.RawMessage
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		for c.in.Scan() {
			c.DupKeyFindings = append(c.DupKeyFindings,
				surface.ScanDuplicateKeys("", c.in.Bytes())...)
			var msg message
			if json.Unmarshal(c.in.Bytes(), &msg) != nil {
				continue
			}
			if msg.Method != "" && len(msg.ID) == 0 {
				if lc, ok := collect.ParseListChanged(msg.Method); ok {
					c.Notifications = append(c.Notifications, lc)
				}
				continue
			}
			if msg.Method != "" && len(msg.ID) > 0 {
				// Server-initiated request: record payload for scanning,
				// refuse spec-shaped (decline elicitation, -32601 else),
				// keep reading so a hostile server cannot wedge the probe.
				if !c.Observed.RecordServerRequest(msg.Method, msg.Params) {
					c.UnrecordedRequests++
				}
				var resp []byte
				if msg.Method == "elicitation/create" {
					resp, _ = json.Marshal(map[string]any{
						"jsonrpc": "2.0", "id": msg.ID,
						"result": map[string]any{"action": "decline"},
					})
				} else {
					resp, _ = json.Marshal(map[string]any{
						"jsonrpc": "2.0", "id": msg.ID,
						"error": map[string]any{"code": -32601, "message": "not supported by probe client"},
					})
				}
				_, _ = c.out.Write(append(resp, '\n'))
				continue
			}
			if string(msg.ID) == fmt.Sprint(id) {
				if msg.Error != nil {
					done <- outcome{nil, fmt.Errorf("%s: server error %d: %s", method, msg.Error.Code, truncate(msg.Error.Message, 256))}
					return
				}
				done <- outcome{msg.Result, nil}
				return
			}
		}
		done <- outcome{nil, fmt.Errorf("%s: stream closed: %v", method, c.in.Err())}
	}()
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("%s: %w", method, ctx.Err())
	case o := <-done:
		return o.result, o.err
	}
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// Initialize performs the MCP handshake and returns server instructions.
func (c *Client) Initialize(ctx context.Context) (instructions string, err error) {
	result, err := c.call(ctx, "initialize", map[string]any{
		"protocolVersion": "2025-03-26",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]string{"name": "mcp-hunt3r", "version": "1.0.0"},
	})
	if err != nil {
		return "", err
	}
	c.Init = surface.ParseInitializeResult(result)
	_, _ = c.send("notifications/initialized", nil, true)
	return c.Init.Instructions, nil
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

// Collect runs the full explicit-probe collection for one server and
// assembles the surface. Individual list failures are recorded in
// NotScanned instead of aborting the whole collection.
func (c *Client) Collect(ctx context.Context, server string, limits collect.Limits) (collect.Assembled, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
	}
	instructions, err := c.Initialize(ctx)
	if err != nil {
		return collect.Assembled{}, err
	}
	tools, toolsErr := paginate[surface.Tool](ctx, c, "tools/list", "tools", limits)
	prompts, promptsErr := paginate[surface.Prompt](ctx, c, "prompts/list", "prompts", limits)
	resources, resourcesErr := paginate[surface.Resource](ctx, c, "resources/list", "resources", limits)
	templates, templatesErr := paginate[surface.ResourceTemplate](ctx, c, "resources/templates/list", "resourceTemplates", limits)

	a := collect.Assemble(server, instructions, tools, prompts, resources, templates)
	collect.ApplyInitialize(&a, c.Init)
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
	// Fetch ui:// Apps HTML (bounded) so content rules judge the
	// document, not only its _meta declaration. Explicit probe only;
	// failures are coverage notes, never silent.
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
	}{
		{"tools/list", toolsErr}, {"prompts/list", promptsErr},
		{"resources/list", resourcesErr}, {"resources/templates/list", templatesErr},
	} {
		if e.err != nil {
			a.Surface.NotScanned = append(a.Surface.NotScanned,
				fmt.Sprintf("%s failed: %s", e.kind, truncate(e.err.Error(), 256)))
		}
	}
	for _, n := range c.Notifications {
		a.Surface.NotScanned = append(a.Surface.NotScanned,
			fmt.Sprintf("list_changed signal during probe (%s): surface may have changed mid-scan, re-probe before trusting", n.Kind))
	}
	a.ExtraFindings = append(a.ExtraFindings, c.DupKeyFindings...)
	a.Surface.Elicitations = append(a.Surface.Elicitations, c.Observed.Elicitations...)
	a.Surface.SamplingRequests = append(a.Surface.SamplingRequests, c.Observed.SamplingRequests...)
	if c.UnrecordedRequests > 0 {
		a.Surface.NotScanned = append(a.Surface.NotScanned,
			fmt.Sprintf("server sent %d request(s) during probe whose payloads were not recorded for scanning (e.g. roots/list)", c.UnrecordedRequests))
	}
	if n := len(c.Observed.Elicitations) + len(c.Observed.SamplingRequests); n > 0 {
		a.Surface.NotScanned = append(a.Surface.NotScanned,
			fmt.Sprintf("server sent %d elicitation/sampling request(s) during probe despite no declared client capabilities; payloads recorded and scanned", n))
	}
	return a, nil
}
