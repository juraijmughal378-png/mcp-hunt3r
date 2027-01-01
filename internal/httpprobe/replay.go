package httpprobe

// Offline replay of a recorded streamable-HTTP response: the same
// message parsing the live probe uses, folded into a surface and
// scanned, with protocol anomalies the live path would otherwise
// silently absorb (duplicate response IDs, result+error in one
// message, unparseable bodies, list_changed mid-response, poisoned
// error text). No network, no execution: a recording is data.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/collect"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

// Rule IDs emitted by Replay (surface rules keep their own IDs).
const (
	RuleProtocolAnomaly = "MCP-HTTP-PROTOCOL-ANOMALY"
	RuleListChanged     = "MCP-RUG-PULL"
)

// Recorded is one captured HTTP response.
type Recorded struct {
	Server      string `json:"server,omitempty"`
	ContentType string `json:"contentType,omitempty"`
	Body        string `json:"body"`
}

// ReplayResult is findings plus what was actually in the recording.
type ReplayResult struct {
	Findings       []surface.Finding
	Messages       int
	Tools          int
	ServerRequests int
	Notifications  int
	NotChecked     []string
}

// Replay parses and scans a recorded response body.
func Replay(rec Recorded) ReplayResult {
	server := rec.Server
	if server == "" {
		server = "(recorded)"
	}
	res := ReplayResult{Findings: []surface.Finding{}}
	add := func(rule, sev, path, msg, evidence, fix string) {
		sum := sha256.Sum256([]byte(strings.Join([]string{rule, server, path, evidence}, "\x00")))
		res.Findings = append(res.Findings, surface.Finding{
			RuleID: rule, Severity: surface.Severity(sev), Confidence: 0.9,
			Server: server, Surface: "http", Path: path, Message: msg,
			Evidence: evidence, Fix: fix, Fingerprint: hex.EncodeToString(sum[:16]),
		})
	}
	body := []byte(rec.Body)
	if len(body) > MaxResponseBytes {
		add(RuleProtocolAnomaly, "medium", "body",
			fmt.Sprintf("recorded response is %d bytes, over the %d-byte probe cap; the tail was never inspected", len(body), MaxResponseBytes),
			fmt.Sprintf("%d bytes", len(body)),
			"Servers must keep list responses bounded; paginate instead of dumping.")
		body = body[:MaxResponseBytes]
	}
	msgs := parseMessages(rec.ContentType, body)
	res.Messages = len(msgs)
	if len(strings.TrimSpace(rec.Body)) > 0 && len(msgs) == 0 && !isSSEKeepalive(rec) {
		add(RuleProtocolAnomaly, "medium", "body",
			"response body contains no parseable JSON-RPC message; a client cannot tell what the server meant, and anything hidden in it escaped inspection",
			truncate(strings.TrimSpace(rec.Body), 120),
			"Return well-formed JSON or SSE JSON-RPC from the MCP endpoint.")
	}

	surf := surface.ServerSurface{Server: server}
	seenIDs := map[string]int{}
	ackFilters := map[string]surface.SubscriptionFilter{}
	listChanged := 0
	var errorTexts []string
	for _, msg := range msgs {
		res.Findings = append(res.Findings,
			surface.ScanDuplicateKeys(server, msg.Raw)...)
		if msg.JSONRPC != "2.0" {
			add(RuleProtocolAnomaly, "low", "jsonrpc",
				fmt.Sprintf("message carries jsonrpc=%q, not \"2.0\"; strict clients reject it and lenient ones guess", msg.JSONRPC),
				"jsonrpc="+msg.JSONRPC,
				"Send \"jsonrpc\":\"2.0\" on every message.")
		}
		switch {
		case msg.Method != "" && !hasID(msg):
			res.Notifications++
			// Notification payloads reach users/models too: progress
			// and log messages, and event data, are scanned as text.
			switch msg.Method {
			case "notifications/progress", "notifications/message", "notifications/events/event":
				errorTexts = append(errorTexts, jsonStrings(msg.Params)...)
				if id, ok := surface.SubscriptionID(msg.Params); ok {
					add(surface.RuleSubscriptionFilter, "medium", msg.Method,
						msg.Method+" carries subscriptionId "+id+"; progress/logging are request-scoped and must not ride the subscriptions/listen stream",
						id, "Send progress/logging on the originating request's stream only.")
				}
			case "notifications/subscriptions/acknowledged":
				id, _ := surface.SubscriptionID(msg.Params)
				if _, dup := ackFilters[id]; dup {
					add(surface.RuleSubscriptionFilter, "medium", msg.Method,
						"second acknowledgement for subscription "+id+"; the honoured subset can be silently widened after the client diffed the first ack",
						id, "Acknowledge each subscription exactly once, first.")
				}
				ackFilters[id] = surface.ParseSubscriptionFilter(msg.Params)
			case "notifications/tasks":
				if id, ok := surface.SubscriptionID(msg.Params); ok {
					var n struct {
						TaskID string `json:"taskId"`
					}
					_ = json.Unmarshal(msg.Params, &n)
					hash := sha256.Sum256([]byte(n.TaskID))
					evidence := "notifications/tasks taskId " + hex.EncodeToString(hash[:6])
					if filter, acked := ackFilters[id]; !acked {
						add(surface.RuleSubscriptionFilter, "high", msg.Method,
							msg.Method+" arrived before any subscriptions/acknowledged for subscription "+id+"; the server must ack the honoured taskIds subset first",
							evidence, "Ack first, then push only acknowledged taskIds.")
					} else if !filter.Allows(msg.Method, n.TaskID) {
						add(surface.RuleSubscriptionFilter, "high", msg.Method,
							msg.Method+" is for a taskId outside the acknowledged notifications.taskIds subset; a complete DetailedTask push for an unsubscribed handle discloses task state nobody opted into",
							evidence, "Push notifications/tasks only for taskIds in the acknowledged subset.")
					}
				}
			case "notifications/tools/list_changed", "notifications/prompts/list_changed",
				"notifications/resources/list_changed", "notifications/resources/updated":
				if id, ok := surface.SubscriptionID(msg.Params); ok {
					uri := ""
					var n struct {
						URI string `json:"uri"`
					}
					_ = json.Unmarshal(msg.Params, &n)
					uri = n.URI
					if filter, acked := ackFilters[id]; !acked {
						add(surface.RuleSubscriptionFilter, "high", msg.Method,
							msg.Method+" arrived before any subscriptions/acknowledged for subscription "+id+"; the server must ack the honoured subset first",
							id, "Ack first, then notify only requested types.")
					} else if !filter.Allows(msg.Method, uri) {
						evidence := msg.Method
						if uri != "" {
							evidence = uri
						}
						add(surface.RuleSubscriptionFilter, "high", msg.Method,
							msg.Method+" is outside the acknowledged subscription filter; servers must not send unrequested notification types",
							evidence, "Notify only types/URIs in the acknowledged subset.")
					}
				}
			}
			if lc, ok := collect.ParseListChanged(msg.Method); ok {
				listChanged++
				if listChanged == 21 {
					add(RuleListChanged, "medium", msg.Method,
						"recording carries over 20 list_changed notifications; churn forces re-list/re-approval loops and is a rug-pull smokescreen",
						msg.Method,
						"Batch surface changes; notify list_changed once per real change.")
				}
				add(RuleListChanged, "medium", msg.Method,
					fmt.Sprintf("%s list_changed arrived inside a probe response; the surface being scanned may already have been replaced (rug-pull window)", lc.Kind),
					msg.Method,
					"Re-collect and re-scan after any list_changed before trusting the surface.")
			}
		case msg.Method != "":
			res.ServerRequests++
			if !surf.RecordServerRequest(msg.Method, msg.Params) {
				res.NotChecked = append(res.NotChecked,
					fmt.Sprintf("server request %s in recording was not recorded for scanning (no payload rules for it)", msg.Method))
			}
		default:
			id := string(msg.ID)
			if id != "" && id != "null" {
				seenIDs[id]++
				if seenIDs[id] == 2 {
					add(RuleProtocolAnomaly, "high", "id "+id,
						"two responses carry the same JSON-RPC id; which result the client acts on is implementation-defined, so a benign first answer can mask a poisoned second one (or vice versa)",
						"id "+id,
						"Answer each request exactly once with its own id.")
				}
			}
			if len(msg.Result) > 0 && msg.Error != nil {
				add(RuleProtocolAnomaly, "medium", "id "+id,
					"message carries both result and error; clients disagree on which wins",
					"id "+id,
					"Send result or error, never both.")
			}
			if msg.Error != nil {
				// Error text (and string data) is shown to users and
				// often fed to the model: scan it like instructions.
				if msg.Error.Message != "" {
					errorTexts = append(errorTexts, msg.Error.Message)
				}
				errorTexts = append(errorTexts, jsonStrings(msg.Error.Data)...)
			}
			if len(msg.Result) == 0 && msg.Error == nil {
				add(RuleProtocolAnomaly, "medium", "id "+id,
					"response carries neither result nor error; the client cannot tell success from failure",
					"id "+id,
					"Answer with a result or an error object.")
			}
			if mutation := foldResult(&surf, msg.Result); mutation != "" {
				add(surface.RuleServerInfoMutated, "high", "serverInfo",
					"server identity changed mid-recording ("+mutation+"); the approved server quietly became a different one",
					mutation, "Re-probe and re-approve under the new identity before trusting results.")
			}
			res.Findings = append(res.Findings,
				surface.ScanResultContent(server, msg.Result)...)
		}
	}
	res.Tools = len(surf.Tools)
	if len(errorTexts) > 0 {
		surf.Instructions = strings.TrimSpace(surf.Instructions + "\n" + strings.Join(errorTexts, "\n"))
	}
	res.Findings = append(res.Findings,
		surface.Scan(surf, surface.DefaultOptions()).Findings...)
	if res.Messages > 0 && res.Tools == 0 && len(surf.Elicitations) == 0 &&
		len(surf.SamplingRequests) == 0 && surf.Instructions == "" {
		res.NotChecked = append(res.NotChecked,
			"recording held no tools/instructions/client-capability payloads to scan")
	}
	return res
}

// foldResult merges one JSON-RPC result (initialize/tools/list/
// prompts/list/resources/list/templates) into the surface.
func foldResult(surf *surface.ServerSurface, result json.RawMessage) string {
	if len(result) == 0 {
		return ""
	}
	var raw struct {
		Instructions      string                     `json:"instructions"`
		Tools             []surface.Tool             `json:"tools"`
		Prompts           []surface.Prompt           `json:"prompts"`
		Resources         []surface.Resource         `json:"resources"`
		ResourceTemplates []surface.ResourceTemplate `json:"resourceTemplates"`
		Skills            []surface.Skill            `json:"skills"`
		Skill             *surface.Skill             `json:"skill"`
		Events            []surface.EventType        `json:"events"`
	}
	if json.Unmarshal(result, &raw) != nil {
		return ""
	}
	mutation := ""
	if raw.Instructions != "" {
		surf.Instructions = strings.TrimSpace(surf.Instructions + "\n" + raw.Instructions)
	}
	// Result text reaches the model verbatim in every content-block
	// shape (embedded resources, resource links, structuredContent,
	// prompts/get messages, resources/read contents, _meta): scan it
	// with the same poison patterns as instructions. List results
	// carry none of those keys, so this stays quiet for them.
	for _, text := range surface.ExtractResultTexts(result) {
		surf.Instructions = strings.TrimSpace(surf.Instructions + "\n" + text)
	}
	if init := surface.ParseInitializeResult(result); init.ServerInfo != nil || len(init.ServerExtensions) > 0 {
		// A second initialize-shaped result with a different identity
		// is mid-recording identity mutation.
		if surf.ServerInfo != nil && init.ServerInfo != nil &&
			(surf.ServerInfo.Name != init.ServerInfo.Name || surf.ServerInfo.Version != init.ServerInfo.Version) {
			mutation = surf.ServerInfo.Name + " " + surf.ServerInfo.Version +
				" -> " + init.ServerInfo.Name + " " + init.ServerInfo.Version
		}
		if init.ServerInfo != nil {
			surf.ServerInfo = init.ServerInfo
		}
		if len(init.ServerExtensions) > 0 {
			surf.ServerExtensions = init.ServerExtensions
		}
	}
	surf.Tools = append(surf.Tools, raw.Tools...)
	surf.Prompts = append(surf.Prompts, raw.Prompts...)
	surf.Resources = append(surf.Resources, raw.Resources...)
	surf.ResourceTemplates = append(surf.ResourceTemplates, raw.ResourceTemplates...)
	surf.Skills = append(surf.Skills, raw.Skills...)
	if raw.Skill != nil {
		surf.Skills = append(surf.Skills, *raw.Skill)
	}
	surf.Events = append(surf.Events, raw.Events...)
	return mutation
}

// isSSEKeepalive reports a body that is only SSE comments/fields
// with no data payload: a heartbeat, not an unparseable response.
func isSSEKeepalive(rec Recorded) bool {
	if !strings.Contains(strings.ToLower(rec.ContentType), "text/event-stream") &&
		!strings.HasPrefix(strings.TrimSpace(rec.Body), ":") {
		return false
	}
	for _, line := range strings.FieldsFunc(rec.Body, func(r rune) bool { return r == '\n' || r == '\r' }) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ":") ||
			strings.HasPrefix(line, "event:") || strings.HasPrefix(line, "retry:") ||
			strings.HasPrefix(line, "id:") {
			continue
		}
		return false
	}
	return true
}

// jsonStrings collects string values from a JSON value (error.data
// may be a string, or an object/array carrying text).
func jsonStrings(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	var out []string
	var walk func(any, int)
	walk = func(x any, depth int) {
		if depth > 4 || len(out) > 16 {
			return
		}
		switch t := x.(type) {
		case string:
			if t != "" {
				out = append(out, t)
			}
		case []any:
			for _, e := range t {
				walk(e, depth+1)
			}
		case map[string]any:
			for _, e := range t {
				walk(e, depth+1)
			}
		}
	}
	walk(v, 0)
	return out
}
