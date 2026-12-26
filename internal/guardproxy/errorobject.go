package guardproxy

// Error-object inspection: a JSON-RPC error is model-visible text.
// Clients surface error.message (and often error.data) to the model
// exactly like a tool result, so a hostile server could park an
// injection or a leaked credential in an error and bypass every
// result check — previously only the -32042 elicitation error was
// inspected and all other errors were forwarded unscanned. A
// response carrying both result and error is likewise ambiguous:
// clients disagree on which wins, so the inspected half may not be
// the half the model sees.

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

const (
	RuleErrorInjection = "MCP-GUARD-ERROR-INJECTION"
	RuleErrorSecret    = "MCP-GUARD-ERROR-SECRET"
	RuleErrorMalformed = "MCP-GUARD-ERROR-MALFORMED"
)

// InspectErrorObject inspects one server->client error object.
// handled is always true: every error object is judged.
func (p *Proxy) InspectErrorObject(errObj json.RawMessage) (guard.Decision, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(errObj, &fields) != nil || fields == nil {
		return p.Guard.DecideExternal("error", "error", []guard.Finding{{
			RuleID: RuleErrorMalformed, Severity: "high", Confidence: 0.9,
			Surface: "guard", Path: "error",
			Message:  "error member is not a JSON object; clients render it unpredictably and the guard cannot scan what the model will see",
			Evidence: "error",
			Fix:      "Send a spec-shaped error object {code, message, data?}.",
		}}), true
	}
	var findings []guard.Finding
	// code must be an integer, message a string (JSON-RPC 2.0 §5.1).
	var code float64
	if raw, ok := fields["code"]; !ok || json.Unmarshal(raw, &code) != nil || code != float64(int64(code)) {
		findings = append(findings, guard.Finding{
			RuleID: RuleErrorMalformed, Severity: "medium", Confidence: 0.85,
			Surface: "guard", Path: "error.code",
			Message:  "error.code is missing or not an integer; clients that coerce it differently disagree on the failure class",
			Evidence: "error.code",
			Fix:      "Send an integer error code.",
		})
	}
	var message string
	if raw, ok := fields["message"]; !ok || json.Unmarshal(raw, &message) != nil {
		findings = append(findings, guard.Finding{
			RuleID: RuleErrorMalformed, Severity: "medium", Confidence: 0.85,
			Surface: "guard", Path: "error.message",
			Message:  "error.message is missing or not a string; the model-facing failure text is undefined",
			Evidence: "error.message",
			Fix:      "Send a short string error message.",
		})
		message = ""
	}
	// All strings in message+data, any key: error.data is arbitrary
	// server-chosen JSON and FlattenText's key whitelist would miss
	// a payload parked under a novel key.
	text := strings.TrimSpace(message + "\n" + allStrings(fields["data"], 0))
	if text != "" {
		dec := p.Guard.InspectResult("error", text)
		for _, f := range dec.Findings {
			f.Path = "error"
			switch f.RuleID {
			case guard.RuleResultInject:
				f.RuleID = RuleErrorInjection
				f.Message = "error object contains instruction-like text aimed at the model (indirect prompt injection via the error channel)"
			case guard.RuleResultSecret:
				f.RuleID = RuleErrorSecret
				f.Message = "error object contains a recognizable credential"
			}
			findings = append(findings, f)
		}
	}
	return p.Guard.DecideExternal("error", "error", findings), true
}

// InspectResultAndError flags a response carrying both members.
func (p *Proxy) InspectResultAndError() guard.Decision {
	return p.Guard.DecideExternal("error", "response", []guard.Finding{{
		RuleID: RuleErrorMalformed, Severity: "high", Confidence: 0.9,
		Surface: "guard", Path: "response",
		Message:  "response carries both result and error; clients disagree on which wins, so the inspected half may not reach the model",
		Evidence: "result+error",
		Fix:      "Send result or error, never both.",
	}})
}

// allStrings collects every string value (bounded depth/count/bytes)
// from arbitrary JSON, keys sorted for determinism.
func allStrings(raw json.RawMessage, depth int) string {
	if len(raw) == 0 || depth > 12 {
		return ""
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return string(raw)
	}
	var parts []string
	total := 0
	var walk func(any, int)
	walk = func(node any, d int) {
		if d > 12 || len(parts) > 256 || total > 1<<20 {
			return
		}
		switch n := node.(type) {
		case string:
			parts = append(parts, n)
			total += len(n)
		case []any:
			for _, e := range n {
				walk(e, d+1)
			}
		case map[string]any:
			keys := make([]string, 0, len(n))
			for k := range n {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(n[k], d+1)
			}
		}
	}
	walk(v, depth)
	return strings.Join(parts, "\n")
}
