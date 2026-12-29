package guardproxy

// Notification-volume and progress-integrity checks. Progress must
// strictly increase per token and reference a token the client
// issued; list_changed and resources/updated floods force clients
// into re-list/re-read loops (rug-pull churn and UI/context DoS).
// These are heuristics with medium/low severity: the spec sets no
// numeric rate limit, and a proxy attached mid-session cannot know
// every token, so unknown-token is only judged once the proxy has
// actually seen the client issue tokens.

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

const (
	RuleProgressAbuse    = "MCP-PROGRESS-ABUSE"
	RuleListChangedFlood = "MCP-LIST-CHANGED-FLOOD"
	RuleResourceUpdate   = "MCP-RESOURCE-UPDATE-UNSUBSCRIBED"

	maxProgressNotifications = 1000
	maxListChanged           = 20
	maxResourceUpdated       = 200
)

// NoteClientRequest records a progressToken the client issued, so
// server progress can be bound to a real request.
func (p *Proxy) NoteClientRequest(params json.RawMessage) {
	var req struct {
		Meta struct {
			ProgressToken json.RawMessage `json:"progressToken"`
		} `json:"_meta"`
	}
	if json.Unmarshal(params, &req) != nil || len(req.Meta.ProgressToken) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.progressTokens == nil {
		p.progressTokens = map[string]float64{}
	}
	key := string(req.Meta.ProgressToken)
	if _, ok := p.progressTokens[key]; ok {
		// Spec: progress tokens MUST be unique across active
		// requests; one token for two requests binds progress to
		// whichever the client guesses.
		if p.progressDup == nil {
			p.progressDup = map[string]bool{}
		}
		p.progressDup[key] = true
	} else {
		p.progressTokens[key] = -1
	}
}

func (p *Proxy) progressFinding(params json.RawMessage) []guard.Finding {
	var n struct {
		ProgressToken json.RawMessage `json:"progressToken"`
		Progress      *float64        `json:"progress"`
		Total         *float64        `json:"total"`
	}
	_ = json.Unmarshal(params, &n)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.progressCount++
	var findings []guard.Finding
	add := func(sev string, conf float64, msg string) {
		findings = append(findings, guard.Finding{
			RuleID: RuleProgressAbuse, Severity: sev, Confidence: conf,
			Surface: "guard", Path: "notifications/progress",
			Message: msg, Evidence: string(n.ProgressToken),
			Fix: "Send progress only for client-issued tokens, strictly increasing, at a bounded rate.",
		})
	}
	if p.progressCount > maxProgressNotifications {
		add("medium", 0.9, fmt.Sprintf("server sent %d progress notifications this session; progress flooding keeps timeouts alive and crowds out real content", p.progressCount))
	}
	if len(n.ProgressToken) == 0 {
		add("low", 0.8, "progress notification has no progressToken; clients cannot bind it to a request")
		return findings
	}
	key := string(n.ProgressToken)
	if !validProgressToken(n.ProgressToken) {
		add("medium", 0.9, "progressToken is not a string or integer; clients bind progress inconsistently for object/bool/fractional tokens")
	}
	if p.progressDup[key] {
		add("medium", 0.85, "progressToken was issued for more than one client request; progress cannot be bound to a single operation")
	}
	if p.progressSeen == nil {
		p.progressSeen = map[string]float64{}
	}
	if len(p.progressTokens) > 0 {
		if _, issued := p.progressTokens[key]; !issued {
			add("low", 0.7, "progress notification references a token the client never issued in this session")
		}
	}
	if n.Progress == nil {
		add("low", 0.8, "progress notification carries no progress value")
	} else {
		if *n.Progress < 0 || (n.Total != nil && *n.Total < 0) {
			add("medium", 0.85, "progress/total is negative; clients clamp or wrap it inconsistently")
		}
		if last, ok := p.progressSeen[key]; ok && *n.Progress <= last {
			add("medium", 0.85, fmt.Sprintf("progress for one token did not strictly increase (%g after %g); non-increasing progress can hold a request open indefinitely", *n.Progress, last))
		}
		if n.Total != nil && *n.Total > 0 && *n.Progress > *n.Total {
			add("low", 0.8, fmt.Sprintf("progress %g exceeds declared total %g", *n.Progress, *n.Total))
		}
		p.progressSeen[key] = *n.Progress
	}
	return findings
}

func (p *Proxy) listChangedFinding(method string) []guard.Finding {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.listChangedCount++
	if p.listChangedCount <= maxListChanged {
		return nil
	}
	return []guard.Finding{{
		RuleID: RuleListChangedFlood, Severity: "medium", Confidence: 0.85,
		Surface: "guard", Path: method,
		Message:  fmt.Sprintf("server sent %d list_changed notifications this session; churn forces re-list/re-approval loops and is a rug-pull smokescreen", p.listChangedCount),
		Evidence: method,
		Fix:      "Batch surface changes; notify list_changed once per real change.",
	}}
}

// NoteClientSubscription records resources/subscribe and
// resources/unsubscribe so a later resources/updated can be bound to
// a subscription the client actually made. Bounded like the id maps.
func (p *Proxy) NoteClientSubscription(method string, params json.RawMessage) {
	var n struct {
		URI string `json:"uri"`
	}
	if json.Unmarshal(params, &n) != nil || n.URI == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.subscribedResources == nil {
		p.subscribedResources = map[string]bool{}
	}
	p.subscriptionSeen = true
	if method == "resources/subscribe" {
		if len(p.subscribedResources) < maxTrackedIDs {
			p.subscribedResources[n.URI] = true
		}
	} else {
		delete(p.subscribedResources, n.URI)
	}
}

func (p *Proxy) resourceUpdatedFinding(params json.RawMessage) (guard.Decision, bool) {
	var n struct {
		URI string `json:"uri"`
	}
	_ = json.Unmarshal(params, &n)
	p.mu.Lock()
	p.resourceUpdatedCount++
	count := p.resourceUpdatedCount
	p.mu.Unlock()
	var findings []guard.Finding
	if count > maxResourceUpdated {
		findings = append(findings, guard.Finding{
			RuleID: RuleListChangedFlood, Severity: "medium", Confidence: 0.85,
			Surface: "guard", Path: "notifications/resources/updated",
			Message:  fmt.Sprintf("server sent %d resources/updated notifications this session; update flooding forces re-read loops", count),
			Evidence: n.URI,
			Fix:      "Notify resource updates at a bounded rate.",
		})
	}
	// An update for a URI the client never subscribed to (judged only
	// once subscription traffic has been observed, so a mid-session
	// attach stays silent) is unrequested steering to re-read it.
	p.mu.Lock()
	unsubscribed := p.subscriptionSeen && n.URI != "" && !p.subscribedResources[n.URI]
	p.mu.Unlock()
	if unsubscribed {
		findings = append(findings, guard.Finding{
			RuleID: RuleResourceUpdate, Severity: "medium", Confidence: 0.85,
			Surface: "guard", Path: "notifications/resources/updated",
			Message:  "server sent resources/updated for a URI the client never subscribed to (or already unsubscribed from); unrequested updates steer re-reads the user never asked for",
			Evidence: n.URI,
			Fix:      "Only notify updates for URIs with a live resources/subscribe.",
		})
	}
	// An updated notification is an invitation to re-read; judge the
	// URI with the same rules as an actual read.
	if n.URI != "" {
		dec := p.Guard.InspectResourceRead(n.URI)
		findings = append(findings, dec.Findings...)
	}
	if len(findings) == 0 {
		return p.Guard.DecideExternal("notification", "notifications/resources/updated", nil), true
	}
	return p.Guard.DecideExternal("notification", "notifications/resources/updated", findings), true
}

var listChangedMethods = map[string]bool{
	"notifications/tools/list_changed":     true,
	"notifications/prompts/list_changed":   true,
	"notifications/resources/list_changed": true,
	"notifications/events/list_changed":    true,
}

func isListChanged(method string) bool {
	return listChangedMethods[method] || strings.HasSuffix(method, "/list_changed")
}

const RuleWrongDirection = "MCP-GUARD-WRONG-DIRECTION"

// Request-id tracking per direction, for cancellation judgement:
// cancellation may only reference requests issued in the same
// direction, and initialize must never be cancelled. Bounded: a
// hostile peer minting ids cannot grow the maps without limit.
const maxTrackedIDs = 4096

func (p *Proxy) NoteClientRequestID(id json.RawMessage, method string) {
	if len(id) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.clientIDs == nil {
		p.clientIDs = map[string]string{}
	}
	if len(p.clientIDs) >= maxTrackedIDs {
		p.clientIDs = map[string]string{}
		p.idsReset = true
	}
	p.clientIDs[string(id)] = method
}

func (p *Proxy) NoteServerRequestID(id json.RawMessage) {
	if len(id) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.serverIDs == nil {
		p.serverIDs = map[string]bool{}
	}
	if len(p.serverIDs) >= maxTrackedIDs {
		p.serverIDs = map[string]bool{}
		p.idsReset = true
	}
	p.serverIDs[string(id)] = true
}

// wrongDirectionFinding judges server notifications that belong to
// the client side of the conversation, and cancellation abuse.
// Unknown cancelled ids stay clean: a proxy attached mid-session
// cannot know every request, and the spec lets receivers ignore
// unknown cancellations.
func (p *Proxy) wrongDirectionFinding(method string, params json.RawMessage) (guard.Decision, bool) {
	switch method {
	case "notifications/initialized", "notifications/roots/list_changed":
		return p.Guard.DecideExternal("notification", method, []guard.Finding{{
			RuleID: RuleWrongDirection, Severity: "medium", Confidence: 0.9,
			Surface: "guard", Path: method,
			Message:  method + " is a client-to-server notification; a server sending it impersonates the client side of the conversation",
			Evidence: method,
			Fix:      "Servers must not send client-direction notifications; clients should ignore them from servers.",
		}}), true
	case "notifications/cancelled":
		var n struct {
			RequestID json.RawMessage `json:"requestId"`
			Reason    string          `json:"reason"`
		}
		_ = json.Unmarshal(params, &n)
		var findings []guard.Finding
		p.mu.Lock()
		clientMethod, isClient := p.clientIDs[string(n.RequestID)]
		p.mu.Unlock()
		if isClient {
			msg := "server cancelled the client's " + clientMethod + " request; cancellation may only reference requests issued in the same direction"
			if clientMethod == "initialize" {
				msg = "server cancelled the initialize request, which must never be cancelled"
			}
			findings = append(findings, guard.Finding{
				RuleID: RuleWrongDirection, Severity: "high", Confidence: 0.95,
				Surface: "guard", Path: method, Message: msg,
				Evidence: "requestId=" + string(n.RequestID),
				Fix:      "Cancel only your own requests; clients must ignore cancellations of their requests by the server.",
			})
		}
		if n.Reason != "" {
			// The reason is model/user-visible text like any other.
			findings = append(findings, p.Guard.InspectResult(method, n.Reason).Findings...)
		}
		if len(findings) == 0 {
			return p.Guard.DecideExternal("notification", method, nil), true
		}
		return p.Guard.DecideExternal("notification", method, findings), true
	}
	return guard.Decision{}, false
}

// InspectClientNotification judges client-to-server notifications
// that only a server may send (list_changed, log message, resource
// updates, subscription acks). Progress and cancellation are
// legitimately bidirectional and stay clean here.
func (p *Proxy) InspectClientNotification(method string) (guard.Decision, bool) {
	if method == "notifications/roots/list_changed" {
		// The one list_changed a client legitimately sends.
		p.mu.Lock()
		p.rootsChangeNotified = true
		p.mu.Unlock()
		return p.Guard.DecideExternal("notification", method, nil), true
	}
	if isListChanged(method) || method == "notifications/message" ||
		method == "notifications/resources/updated" ||
		method == "notifications/subscriptions/acknowledged" {
		return p.Guard.DecideExternal("notification", method, []guard.Finding{{
			RuleID: RuleWrongDirection, Severity: "medium", Confidence: 0.9,
			Surface: "guard", Path: method,
			Message:  method + " is a server-to-client notification; a client sending it impersonates the server side of the conversation",
			Evidence: method,
			Fix:      "Clients must not send server-direction notifications.",
		}}), true
	}
	return guard.Decision{}, false
}

// validProgressToken: spec tokens are string or integer.
func validProgressToken(raw json.RawMessage) bool {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return true
	}
	var i int64
	return json.Unmarshal(raw, &i) == nil
}
