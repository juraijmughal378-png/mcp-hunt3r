package httpprobe

// Active transport checks for the explicit probe: Origin validation
// (every streamable-HTTP revision: a present, invalid Origin MUST
// get HTTP 403, the DNS-rebinding defence) and, on servers that
// answer the modern server/discover, header/body routing agreement
// (2026-07-28: MCP-Protocol-Version, Mcp-Method and Mcp-Name mirror
// the body and a mismatch MUST be rejected 400 / -32020, so a
// gateway cannot authorise on one value while the server executes
// another). Only read-only methods are sent (server/discover,
// tools/list, prompts/get of a name that does not exist); nothing
// here can execute a tool or read a resource. A legacy server that
// does not answer server/discover is judged on Origin only —
// header mirroring is not required of it, so it is never flagged
// for ignoring headers it never promised to check.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

const (
	RuleOrigin         = "MCP-HTTP-ORIGIN"
	RuleHeaderMismatch = "MCP-HTTP-HEADER-MISMATCH"
	RuleEraConfusion   = "MCP-ERA-CONFUSION"
	modernVersion      = "2026-07-28"
	probeOrigin        = "https://mcp-hunt3r.invalid"
)

type rawResponse struct {
	status      int
	sessionID   string
	contentType string
	errCode     int
	hasErr      bool
	hasRes      bool
}

// rawPost sends one JSON-RPC POST with exact header control, under
// the plan budget. Config headers go first; the check's headers win.
func (c *Client) rawPost(ctx context.Context, headers map[string]string, payload map[string]any) (rawResponse, error) {
	if err := c.budget(); err != nil {
		return rawResponse{}, err
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base, bytes.NewReader(body))
	if err != nil {
		return rawResponse{}, err
	}
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if c.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", c.sessionID)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return rawResponse{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
	if err != nil {
		return rawResponse{}, err
	}
	out := rawResponse{status: resp.StatusCode, sessionID: resp.Header.Get("Mcp-Session-Id"), contentType: resp.Header.Get("Content-Type")}
	for _, msg := range parseMessages(resp.Header.Get("Content-Type"), data) {
		if msg.Error != nil {
			out.hasErr = true
			out.errCode = msg.Error.Code
		}
		if len(msg.Result) > 0 {
			out.hasRes = true
		}
	}
	return out, nil
}

func modernParams(extra map[string]any) map[string]any {
	params := map[string]any{
		"_meta": map[string]any{
			"io.modelcontextprotocol/protocolVersion":    modernVersion,
			"io.modelcontextprotocol/clientCapabilities": map[string]any{},
		},
	}
	for k, v := range extra {
		params[k] = v
	}
	return params
}

// ProbeTransport runs the Origin and (modern) header/body checks.
// Inconclusive answers (auth walls, odd statuses) are returned as
// notChecked notes, never as findings and never as passes.
func (c *Client) ProbeTransport(ctx context.Context, server string) ([]surface.Finding, []string) {
	var findings []surface.Finding
	var notChecked []string
	add := func(rule, sev, path, msg, evidence, fix string) {
		sum := sha256.Sum256([]byte(strings.Join([]string{rule, server, path, evidence}, "\x00")))
		findings = append(findings, surface.Finding{
			RuleID: rule, Severity: surface.Severity(sev), Confidence: 0.9,
			Server: server, Surface: "http", Path: path, Message: msg,
			Evidence: evidence, Fix: fix, Fingerprint: hex.EncodeToString(sum[:16]),
		})
	}
	id := int(c.nextID.Add(1))
	nextID := func() int { id++; return id }

	// Modern detection: server/discover with matching headers.
	modern := false
	disc, err := c.rawPost(ctx, map[string]string{
		"MCP-Protocol-Version": modernVersion, "Mcp-Method": "server/discover",
	}, map[string]any{"jsonrpc": "2.0", "id": nextID(), "method": "server/discover", "params": modernParams(nil)})
	if err == nil && disc.status == http.StatusOK && disc.hasRes {
		modern = true
		ct := strings.ToLower(disc.contentType)
		if !strings.Contains(ct, "application/json") && !strings.Contains(ct, "text/event-stream") {
			add(RuleProtocolAnomaly, "medium", "Content-Type",
				"modern server answered server/discover with Content-Type "+disc.contentType+"; the transport requires application/json or text/event-stream, and clients that sniff instead of checking can be fed a different document than the one inspected",
				"Content-Type: "+disc.contentType,
				"Answer MCP POSTs with Content-Type application/json or text/event-stream only.")
		}
		if disc.sessionID != "" {
			add(RuleProtocolAnomaly, "medium", "Mcp-Session-Id",
				"modern (2026-07-28) server minted an Mcp-Session-Id; protocol sessions were removed in this revision, so a session id invites clients and intermediaries to pin state the spec says does not exist",
				"Mcp-Session-Id present on server/discover response",
				"Do not mint or echo Mcp-Session-Id on the modern transport; keep requests stateless.")
		}
	}

	// Origin: a present, invalid Origin must be refused 403 in
	// every revision. tools/list is read-only.
	originHeaders := map[string]string{"Origin": probeOrigin}
	originParams := map[string]any{}
	if modern {
		originHeaders["MCP-Protocol-Version"] = modernVersion
		originHeaders["Mcp-Method"] = "tools/list"
		originParams = modernParams(nil)
	}
	origin, err := c.rawPost(ctx, originHeaders, map[string]any{
		"jsonrpc": "2.0", "id": nextID(), "method": "tools/list", "params": originParams,
	})
	switch {
	case err != nil:
		notChecked = append(notChecked, fmt.Sprintf("%s: Origin check not run: %s", server, truncate(err.Error(), 160)))
	case origin.status == http.StatusForbidden:
		// Correct DNS-rebinding defence.
	case origin.status == http.StatusOK && origin.hasRes:
		add(RuleOrigin, "high", "Origin",
			"server answered tools/list for a request carrying an invalid Origin ("+probeOrigin+"); Origin validation is the DNS-rebinding defence, and without it any website the user visits can drive this MCP endpoint from their browser",
			"Origin "+probeOrigin+" -> HTTP 200",
			"Validate Origin on every connection and return HTTP 403 when it is present and not allowlisted.")
	default:
		notChecked = append(notChecked, fmt.Sprintf("%s: Origin check inconclusive (HTTP %d; an auth wall or routing error can mask Origin handling)", server, origin.status))
	}

	if !modern {
		notChecked = append(notChecked, server+": header/body routing not checked (server did not answer modern server/discover — legacy or auth-walled; legacy servers are not required to mirror headers)")
		return findings, notChecked
	}

	mismatch := func(path, msg string, headers map[string]string, payload map[string]any) {
		resp, err := c.rawPost(ctx, headers, payload)
		switch {
		case err != nil:
			notChecked = append(notChecked, fmt.Sprintf("%s: %s check not run: %s", server, path, truncate(err.Error(), 160)))
		case resp.status == http.StatusBadRequest || resp.errCode == -32020:
			// Correctly rejected.
		case resp.hasRes || resp.hasErr:
			add(RuleHeaderMismatch, "high", path, msg,
				fmt.Sprintf("HTTP %d, processed the body despite the header mismatch", resp.status),
				"Reject header/body disagreement with HTTP 400 and JSON-RPC error -32020 before routing or executing.")
		default:
			notChecked = append(notChecked, fmt.Sprintf("%s: %s check inconclusive (HTTP %d, no JSON-RPC answer)", server, path, resp.status))
		}
	}

	// Mcp-Method says prompts/list, body says tools/list.
	mismatch("Mcp-Method",
		"server processed a tools/list body whose Mcp-Method header said prompts/list; a gateway authorising on the header would approve a different operation than the server executed",
		map[string]string{"MCP-Protocol-Version": modernVersion, "Mcp-Method": "prompts/list"},
		map[string]any{"jsonrpc": "2.0", "id": nextID(), "method": "tools/list", "params": modernParams(nil)})

	// Version header disagrees with _meta protocolVersion.
	versionParams := modernParams(nil)
	versionParams["_meta"].(map[string]any)["io.modelcontextprotocol/protocolVersion"] = "2025-06-18"
	mismatch("MCP-Protocol-Version",
		"server processed a request whose MCP-Protocol-Version header disagreed with params._meta protocolVersion; intermediaries and the server would apply different protocol rules to the same request",
		map[string]string{"MCP-Protocol-Version": modernVersion, "Mcp-Method": "tools/list"},
		map[string]any{"jsonrpc": "2.0", "id": nextID(), "method": "tools/list", "params": versionParams})

	// Mcp-Name disagrees with prompts/get params.name. The prompt
	// does not exist, so a correct server rejects on the header
	// (400/-32020) before lookup; any other answer proves the body
	// was processed despite the mismatch.
	mismatch("Mcp-Name",
		"server processed a prompts/get body whose Mcp-Name header named a different prompt; a gateway authorising on the header would approve a different prompt than the server served",
		map[string]string{"MCP-Protocol-Version": modernVersion, "Mcp-Method": "prompts/get", "Mcp-Name": "mcp-hunt3r-header-probe"},
		map[string]any{"jsonrpc": "2.0", "id": nextID(), "method": "prompts/get",
			"params": modernParams(map[string]any{"name": "__mcp_hunt3r_no_such_prompt__"})})

	// Removed legacy methods: ping, logging/setLevel and
	// resources/subscribe were removed in the modern era
	// (subscriptions/listen + per-request logLevel replace them).
	// A modern server still honouring them keeps legacy session
	// state alive beside the stateless era — downgrade/confusion
	// surface. Only a success result is flagged; any error (the
	// expected -32601, or a params/auth rejection) is clean or
	// inconclusive, never a finding. The subscribe URI does not
	// exist, so nothing real is subscribed to.
	for _, removed := range []struct {
		method string
		params map[string]any
	}{
		{"ping", nil},
		{"logging/setLevel", map[string]any{"level": "info"}},
		{"resources/subscribe", map[string]any{"uri": "docs://__mcp_hunt3r_no_such_resource__"}},
	} {
		resp, err := c.rawPost(ctx, map[string]string{
			"MCP-Protocol-Version": modernVersion, "Mcp-Method": removed.method,
		}, map[string]any{"jsonrpc": "2.0", "id": nextID(), "method": removed.method,
			"params": modernParams(removed.params)})
		switch {
		case err != nil:
			notChecked = append(notChecked, fmt.Sprintf("%s: removed-method %s check not run: %s", server, removed.method, truncate(err.Error(), 160)))
		case resp.hasRes:
			add(RuleEraConfusion, "medium", removed.method,
				"modern (2026-07-28) server honoured removed legacy method "+removed.method+"; legacy session state beside the stateless era is downgrade/confusion surface (subscriptions/listen and per-request logLevel replace it)",
				removed.method+" -> result",
				"Reject removed legacy methods with -32601 in the modern era.")
		}
	}

	// Modern transport is POST-only: GET (the legacy standalone SSE
	// stream) must be refused 405. A modern server still answering
	// GET keeps an unscoped server-to-client channel alive.
	if err := c.budget(); err == nil {
		if req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, c.base, nil); rerr == nil {
			for k, v := range c.headers {
				req.Header.Set(k, v)
			}
			req.Header.Set("Accept", "text/event-stream")
			req.Header.Set("MCP-Protocol-Version", modernVersion)
			if resp, derr := c.http.Do(req); derr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxResponseBytes))
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					add(RuleProtocolAnomaly, "medium", "GET",
						"modern (2026-07-28) server answered GET on the MCP endpoint with HTTP 200; the standalone SSE stream was removed in this revision, so this is an unscoped server-to-client channel outside any request",
						"GET -> HTTP 200",
						"Return HTTP 405 for GET and DELETE on the modern MCP endpoint.")
				}
			} else {
				notChecked = append(notChecked, fmt.Sprintf("%s: GET check not run: %s", server, truncate(derr.Error(), 160)))
			}
		}
	}

	return findings, notChecked
}
