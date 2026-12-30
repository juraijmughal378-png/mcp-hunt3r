package guardproxy

// Lifecycle-phase judgement (2025-11-25 lifecycle, still the legacy
// handshake): initialization MUST be the first interaction; the
// client SHOULD NOT send requests other than pings before the
// initialize response, and the server SHOULD NOT send requests
// other than pings and logging before notifications/initialized.
// A server that elicits, samples or lists roots before that point
// reaches the user/model/paths before capability negotiation has
// completed and before the client has applied its session policy —
// consent, cost and filesystem scope all pre-empted. Re-running
// initialize mid-session is capability renegotiation smuggling:
// the second declaration can quietly widen what the first approved.
//
// Judgement only starts once the proxy has actually seen the
// client's initialize request: a proxy attached mid-session (phase
// unknown) stays silent, and the modern stateless era has no
// handshake to violate (era confusion covers it separately).

import (
	"encoding/json"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

const (
	RulePreInitialized = "MCP-PRE-INITIALIZED"
	RuleLifecycle      = "MCP-LIFECYCLE"
)

// Lifecycle phases tracked on the Proxy.
const (
	phaseUnknown = iota // no initialize seen; do not judge
	phaseAwaitingResult
	phaseAwaitingInitialized
	phaseOperational
)

func preInitFinding(sev, method, msg string) guard.Finding {
	return guard.Finding{
		RuleID: RulePreInitialized, Severity: sev, Confidence: 0.92,
		Surface: "guard", Path: method, Message: msg, Evidence: method,
		Fix: "Complete the initialize handshake (initialize, result, notifications/initialized) before any other traffic; clients should refuse pre-initialization requests other than ping/logging.",
	}
}

func lifecycleFinding(sev, method, msg string) guard.Finding {
	return guard.Finding{
		RuleID: RuleLifecycle, Severity: sev, Confidence: 0.92,
		Surface: "guard", Path: method, Message: msg, Evidence: method,
		Fix: "Run initialize exactly once, as a request, at session start; renegotiating capabilities mid-session requires a new connection and fresh approval.",
	}
}

func (p *Proxy) phase() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.initPhase
}

// MarkOperational records a completed handshake. The benchmark
// runner uses it when a fixture's capabilities stand for an
// already-initialized session; the live proxy reaches it through
// NoteInitialized.
func (p *Proxy) MarkOperational() {
	p.mu.Lock()
	p.initPhase = phaseOperational
	p.mu.Unlock()
}

// NoteInitializeResult advances awaiting-result -> awaiting-
// initialized when a server result is initialize-shaped
// (protocolVersion + capabilities). Other results do not advance
// the phase: a tools/list answer is not a handshake.
func (p *Proxy) NoteInitializeResult(result json.RawMessage) {
	var shape map[string]json.RawMessage
	if json.Unmarshal(result, &shape) != nil {
		return
	}
	if _, ok := shape["protocolVersion"]; !ok {
		return
	}
	if _, ok := shape["capabilities"]; !ok {
		return
	}
	var version string
	_ = json.Unmarshal(shape["protocolVersion"], &version)
	p.mu.Lock()
	if validVersionString(version) {
		p.negotiatedVersion = version
		p.sessionStartSeen = true
	}
	if p.initPhase == phaseAwaitingResult {
		p.initPhase = phaseAwaitingInitialized
	}
	p.mu.Unlock()
}

// serverRequestLifecycleFindings judges a server-initiated request
// against the handshake phase. Ping is explicitly allowed.
func (p *Proxy) serverRequestLifecycleFindings(method string) []guard.Finding {
	ph := p.phase()
	if ph != phaseAwaitingResult && ph != phaseAwaitingInitialized {
		return nil
	}
	if method == "ping" {
		return nil
	}
	sev := "medium"
	what := "a server-initiated request"
	switch method {
	case "elicitation/create":
		sev, what = "high", "an elicitation request (user consent/input)"
	case "sampling/createMessage":
		sev, what = "high", "a sampling request (model access and cost)"
	case "roots/list":
		sev, what = "high", "a roots/list request (filesystem scope)"
	}
	return []guard.Finding{preInitFinding(sev, method,
		"server sent "+what+" ("+method+") before the initialize handshake completed (no notifications/initialized yet); only ping and logging are allowed before initialization, so this reaches the client before negotiated capabilities and session policy apply")}
}

// serverNotificationLifecycleFindings judges server notifications
// before initialization. Logging (notifications/message) is
// explicitly allowed; cancellation of a ping stays clean.
func (p *Proxy) serverNotificationLifecycleFindings(method string) []guard.Finding {
	ph := p.phase()
	if ph != phaseAwaitingResult && ph != phaseAwaitingInitialized {
		return nil
	}
	switch method {
	case "notifications/message", "notifications/cancelled",
		"notifications/initialized", "notifications/roots/list_changed":
		// Logging/cancel allowed pre-initialization; the last two
		// are wrong-direction and judged there, not double-counted.
		return nil
	}
	return []guard.Finding{preInitFinding("medium", method,
		"server sent "+method+" before the initialize handshake completed; only logging notifications are allowed before notifications/initialized, so this steers the client (re-list, re-read, progress) before negotiated capabilities apply")}
}

// InspectClientLifecycle judges one client->server message against
// the handshake phase and advances the phase for
// notifications/initialized. handled=false means nothing to judge.
func (p *Proxy) InspectClientLifecycle(method string, hasID bool) (guard.Decision, bool) {
	ph := p.phase()
	switch {
	case method == "initialize" && !hasID:
		return p.Guard.DecideExternal("lifecycle", method, []guard.Finding{
			lifecycleFinding("high", method, "initialize sent as a notification (no id); initialization is a request whose result carries the negotiated version and capabilities, and a notification form lets either side claim a different handshake happened"),
		}), true
	case method == "initialize" && ph != phaseUnknown:
		return p.Guard.DecideExternal("lifecycle", method, []guard.Finding{
			lifecycleFinding("high", method, "second initialize request mid-session; re-running the handshake renegotiates capabilities after approval, so a widened second declaration (sampling, elicitation, roots, extensions) bypasses the first approval"),
		}), true
	case method == "notifications/initialized" && hasID:
		if ph == phaseAwaitingInitialized {
			p.MarkOperational()
		}
		return p.Guard.DecideExternal("lifecycle", method, []guard.Finding{
			lifecycleFinding("medium", method, "notifications/initialized sent as a request (with id); it is a notification, and the request form invites a response that can be mistaken for a second handshake result"),
		}), true
	case method == "notifications/initialized":
		switch ph {
		case phaseAwaitingInitialized:
			p.MarkOperational()
			return guard.Decision{}, false
		case phaseOperational:
			return p.Guard.DecideExternal("lifecycle", method, []guard.Finding{
				lifecycleFinding("medium", method, "duplicate notifications/initialized; the handshake already completed, so this either desynchronises phase tracking or marks a second, unapproved handshake"),
			}), true
		case phaseAwaitingResult:
			return p.Guard.DecideExternal("lifecycle", method, []guard.Finding{
				lifecycleFinding("high", method, "notifications/initialized sent before the initialize result arrived; the client declared itself ready before seeing the negotiated version/capabilities, so server traffic after this point rests on a handshake that never completed"),
			}), true
		default: // phaseUnknown: no initialize seen on this connection
			return p.Guard.DecideExternal("lifecycle", method, []guard.Finding{
				lifecycleFinding("medium", method, "notifications/initialized without any initialize request on this connection; readiness was declared for a handshake that never happened here"),
			}), true
		}
	case hasID && (ph == phaseAwaitingResult || ph == phaseAwaitingInitialized) && method != "ping" && method != "initialize":
		return p.Guard.DecideExternal("lifecycle", method, []guard.Finding{
			preInitFinding("medium", method, "client sent "+method+" before the initialize handshake completed; only ping may precede the initialize response, so this request runs without negotiated capabilities (a confused or injected client, or a server that talked it into skipping the handshake)"),
		}), true
	}
	return guard.Decision{}, false
}

// Wrong-direction requests: methods that belong to the other side
// of the conversation. A server sending tools/call or initialize
// impersonates the client (a client that also serves, or a confused
// host, may execute it); a client sending elicitation/create
// impersonates the server. Unknown/extension methods stay clean:
// only known core methods are judged. Ping is bidirectional.
var clientOnlyMethods = map[string]bool{
	"initialize": true, "server/discover": true,
	"tools/list": true, "tools/call": true,
	"prompts/list": true, "prompts/get": true,
	"resources/list": true, "resources/read": true,
	"resources/templates/list": true,
	"resources/subscribe":      true, "resources/unsubscribe": true,
	"completion/complete": true, "logging/setLevel": true,
	"subscriptions/listen": true, "events/subscribe": true,
	// tasks/get|result|list|cancel are deliberately absent: tasks
	// are bidirectional (2025-11-25), so a server polling a
	// client-hosted task is legitimate and is judged against the
	// client's declared task support instead (clienttasks.go).
}

var serverOnlyMethods = map[string]bool{
	"elicitation/create": true, "sampling/createMessage": true,
	"roots/list": true,
}

func (p *Proxy) wrongDirectionRequestFindings(method string) []guard.Finding {
	if !clientOnlyMethods[method] {
		return nil
	}
	return []guard.Finding{{
		RuleID: RuleWrongDirection, Severity: "high", Confidence: 0.95,
		Surface: "guard", Path: method,
		Message:  "server sent " + method + ", a client-to-server request; a server initiating it impersonates the client side, and a host that also serves (or confuses directions) may execute it with client privileges",
		Evidence: method,
		Fix:      "Servers must only initiate elicitation/sampling/roots (legacy) or ping; clients should refuse client-direction requests from servers.",
	}}
}

// InspectClientWrongDirectionRequest judges client->server
// requests that only a server may initiate.
func (p *Proxy) InspectClientWrongDirectionRequest(method string) (guard.Decision, bool) {
	if !serverOnlyMethods[method] {
		return guard.Decision{}, false
	}
	return p.Guard.DecideExternal("wrong direction", method, []guard.Finding{{
		RuleID: RuleWrongDirection, Severity: "high", Confidence: 0.95,
		Surface: "guard", Path: method,
		Message:  "client sent " + method + ", a server-to-client request; a client initiating it impersonates the server side and can fabricate consent, sampling or roots answers",
		Evidence: method,
		Fix:      "Clients must only answer elicitation/sampling/roots, never initiate them.",
	}}), true
}
