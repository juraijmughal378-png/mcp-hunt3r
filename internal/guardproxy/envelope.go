package guardproxy

// JSON-RPC envelope integrity. MCP messages are JSON-RPC 2.0:
// jsonrpc MUST be exactly "2.0", id MUST be a string or number
// (never null, bool, object, array or fractional), params when
// present MUST be an object, and a message is exactly one of
// request/notification (method) or response (result xor error).
// Envelope violations are parser-differential smuggling: the guard
// classifies the frame one way (say, a notification it forwards)
// while the client classifies it another (a request it executes,
// or a response it binds to a pending call). Method+result in one
// frame is the sharpest shape. Ordinary requests, notifications
// and responses stay clean.

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

const RuleEnvelopeIntegrity = "MCP-ENVELOPE-INTEGRITY"

// InspectEnvelope judges one raw frame. direction is "client" or
// "server" (the sender). handled is false only for a clean frame
// with no findings, so callers can report-and-forward mediums.
func (p *Proxy) InspectEnvelope(line []byte, direction string) (guard.Decision, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(line, &fields) != nil || fields == nil {
		if !json.Valid(bytes.TrimSpace(line)) {
			// Unparseable bytes are the existing fail-closed path's
			// call, not an envelope finding (fail-open forwards).
			return guard.Decision{}, false
		}
		return p.Guard.DecideExternal("envelope", direction, []guard.Finding{{
			RuleID: RuleEnvelopeIntegrity, Severity: "high", Confidence: 0.9,
			Surface: "guard", Path: "envelope",
			Message:  direction + " frame is not a JSON object; MCP frames are JSON-RPC objects, and a scalar/array frame is classified differently by different parsers",
			Evidence: "non-object frame",
			Fix:      "Send one JSON-RPC 2.0 object per frame.",
		}}), true
	}
	var findings []guard.Finding
	add := func(sev, path, msg, evidence string) {
		findings = append(findings, guard.Finding{
			RuleID: RuleEnvelopeIntegrity, Severity: sev, Confidence: 0.9,
			Surface: "guard", Path: path, Message: msg, Evidence: evidence,
			Fix: "Send spec-shaped JSON-RPC 2.0: jsonrpc \"2.0\", string/number id, object params, method xor result/error.",
		})
	}
	var version string
	if raw, ok := fields["jsonrpc"]; !ok || json.Unmarshal(raw, &version) != nil || version != "2.0" {
		add("medium", "jsonrpc", "jsonrpc member is missing or not exactly \"2.0\"; peers that check the version and peers that ignore it disagree on what this frame is", "jsonrpc="+string(fields["jsonrpc"]))
	}
	rawMethod, hasMethod := fields["method"]
	_, hasResult := fields["result"]
	_, hasError := fields["error"]
	method := ""
	if hasMethod {
		if json.Unmarshal(rawMethod, &method) != nil || strings.TrimSpace(method) == "" {
			add("high", "method", "method is not a non-empty string; dispatchers coerce it differently, so the guard and the peer may route different operations", "method="+string(rawMethod))
		}
		if hasResult || hasError {
			add("high", "method", "frame carries both method and result/error; it is simultaneously a request and a response, so one parser executes it while another binds it to a pending call", "method+result/error")
		}
	} else {
		switch {
		case hasResult && hasError && direction == "client":
			add("high", "result", "client response carries both result and error; the server may act on either channel", "result+error")
		case !hasResult && !hasError:
			add("medium", "envelope", "frame has neither method nor result/error; it is not a request, notification or response any peer can classify consistently", "empty envelope")
		}
	}
	if _, hasID := fields["id"]; hasID && knownNotificationMethods[method] {
		add("medium", "id", method+" carries a request id; it is a notification, and the id invites a response some parsers bind to a pending call while others execute it as a request", method+" with id")
	}
	if rawID, ok := fields["id"]; ok {
		trimmed := bytes.TrimSpace(rawID)
		switch {
		case string(trimmed) == "null":
			add("medium", "id", "id is null; MCP ids must be string or number, and a null-id request is a notification to some parsers and an unanswerable request to others", "id=null")
		case len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[' || string(trimmed) == "true" || string(trimmed) == "false"):
			add("high", "id", "id is not a string or number; id matching/coercion differs per implementation, so responses can be bound to the wrong request", "id="+string(trimmed))
		case len(trimmed) > 0 && trimmed[0] != '"':
			if f, err := strconv.ParseFloat(string(trimmed), 64); err == nil && f != float64(int64(f)) {
				add("medium", "id", "id is a fractional number; JSON-RPC ids should not be fractional because float rounding makes distinct ids collide", "id="+string(trimmed))
			}
		}
	}
	if rawParams, ok := fields["params"]; ok && hasMethod {
		trimmed := bytes.TrimSpace(rawParams)
		if len(trimmed) == 0 || (trimmed[0] != '{' && string(trimmed) != "null") {
			add("medium", "params", "params is not an object; MCP params are named, and positional/array params are interpreted differently by different stacks", "params="+string(trimmed))
		}
	}
	if len(findings) == 0 {
		return guard.Decision{}, false
	}
	return p.Guard.DecideExternal("envelope", direction, findings), true
}
