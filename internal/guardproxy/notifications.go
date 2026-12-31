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
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

const (
	RuleProgressAbuse    = "MCP-PROGRESS-ABUSE"
	RuleListChangedFlood = "MCP-LIST-CHANGED-FLOOD"
	RuleResourceUpdate   = "MCP-RESOURCE-UPDATE-UNSUBSCRIBED"

	maxProgressNotifications = 1000
	maxListChanged           = 20
	maxResourceUpdated       = 200
)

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
	_, _ = p.InspectClientRequestID(id, method, nil)
}

func (p *Proxy) NoteServerRequestID(id json.RawMessage) {
	_, _ = p.InspectServerRequestID(id, "", nil)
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
		if dec, ok := p.inspectCancellation("server", params); ok {
			return dec, true
		}
		return p.Guard.DecideExternal("notification", method, nil), true
	}
	return guard.Decision{}, false
}

// InspectClientNotification judges client-to-server notifications
// that only a server may send (list_changed, log message, resource
// updates, subscription acks). Progress and cancellation are
// legitimately bidirectional and stay clean here.
func (p *Proxy) InspectClientNotification(method string) (guard.Decision, bool) {
	return p.InspectClientNotificationParams(method, nil)
}

// InspectClientNotificationParams is InspectClientNotification
// with params, for notifications whose payload is judged: a
// client's notifications/tasks/status is the receiver->requestor
// status channel for client-hosted tasks and is folded into the
// client namespace; notifications/tasks is the extension-era
// server->client form, so a client sending it impersonates the
// server side.
func (p *Proxy) InspectClientNotificationParams(method string, params json.RawMessage) (guard.Decision, bool) {
	if method == "notifications/cancelled" {
		if len(params) == 0 {
			return guard.Decision{}, false
		}
		return p.inspectCancellation("client", params)
	}
	if method == "notifications/progress" {
		if len(params) == 0 {
			return guard.Decision{}, false // method-only check: direction is legitimate
		}
		// Client progress answers server-issued tokens and is
		// judged symmetrically (unknown/regressing/post-terminal/
		// flood), plus its message text.
		findings := p.inspectProgress("client", params)
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(params, &fields)
		if raw, ok := fields["message"]; ok {
			findings = append(findings, p.Guard.InspectResult(method, surface.FlattenText(raw)).Findings...)
		}
		if len(findings) > 0 {
			return p.Guard.DecideExternal("progress", method, findings), true
		}
		return guard.Decision{}, false
	}
	if method == "notifications/tasks/status" {
		era := p.clientNotificationSetFindings(method)
		t, ok := parseTaskRecord(params)
		if !ok {
			if len(era) > 0 {
				return p.Guard.DecideExternal("notification", method, era), true
			}
			return guard.Decision{}, false
		}
		findings := append(era, scanSurface(surface.ServerSurface{Tasks: []surface.TaskRecord{t}})...)
		findings = append(findings, p.observeTaskNS("client", t, false)...)
		return p.Guard.DecideExternal("task", method, findings), true
	}
	if method == "notifications/tasks" {
		return p.Guard.DecideExternal("notification", method, []guard.Finding{{
			RuleID: RuleWrongDirection, Severity: "medium", Confidence: 0.9,
			Surface: "guard", Path: method,
			Message:  method + " is a server-to-client extension notification; a client sending it impersonates the server side of the conversation",
			Evidence: method,
			Fix:      "Clients must not send server-direction notifications.",
		}}), true
	}
	if method == "notifications/roots/list_changed" {
		// The one list_changed a client legitimately sends (legacy).
		p.mu.Lock()
		p.rootsChangeNotified = true
		p.mu.Unlock()
		return p.Guard.DecideExternal("notification", method, p.clientNotificationSetFindings(method)), true
	}
	if method == "notifications/initialized" {
		if era := p.clientNotificationSetFindings(method); len(era) > 0 {
			return p.Guard.DecideExternal("notification", method, era), true
		}
		return guard.Decision{}, false
	}
	if isListChanged(method) || method == "notifications/message" ||
		method == "notifications/resources/updated" ||
		method == "notifications/elicitation/complete" ||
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
