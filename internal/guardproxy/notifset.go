package guardproxy

// Modern-era notification set (MCP-ERA-CONFUSION, extended).
// Audit of prior coverage: direction was judged (server sending
// initialized/roots-list_changed, client sending list_changed/
// message/resources-updated/subscriptions-acknowledged/tasks) and
// individual notifications were bound to live permission where one
// exists (progress token lifecycle, logLevel request binding,
// cancelled request-id lifecycle, subscriptions/listen filter for
// list_changed/resources-updated once a listen exists, elicitation
// completion bound to an issued id once initialize was seen). What
// was NOT judged is the closed notification set per era: on an
// established modern session the client could still send
// notifications/initialized or roots/list_changed (both removed;
// draft ClientNotification is cancelled only, client progress is
// already judged in progress.go) and the server could send
// notifications/elicitation/complete or notifications/tasks/status
// (legacy-only; elicitation completion can auto-retry the original
// request, task status is model-facing text with no modern task
// channel behind it), and list_changed/resources-updated with no
// subscriptions/listen at all escaped the filter check, which only
// engaged once a listen existed. Conversely a modern-only
// subscriptions/acknowledged on an established legacy session was
// recorded as a subscription instead of reported.
//
// Verified against the primary spec (draft / 2026-07-28): gone in
// the modern era are initialize, notifications/initialized,
// notifications/roots/list_changed and notifications/elicitation/
// complete; change notifications ride a subscriptions/listen stream
// the client opted into (server MUST NOT send unrequested types,
// ack first, subscriptionId on every notification); progress is
// server-to-client only; logging is per-request opt-in. Legacy
// 2025-11-25 ClientNotification is cancelled/initialized/progress/
// roots-list_changed/tasks-status and ServerNotification adds
// list_changed, resources/updated, message, elicitation/complete
// and tasks/status — no subscriptions/acknowledged.
//
// Judgement shape: cross-era notifications are judged only once an
// era is positively established on the wire (modern: a client
// request carried a valid >=2026-07-28 protocolVersion and no
// legacy initialize followed; legacy: initialize observed and no
// modern request). Dual-era and unobserved (mid-session attach)
// stand down. Unknown/vendor notifications stay clean in both eras:
// extensions legitimately define their own. Evidence names the
// method and the missing permission, never params content.

import "github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"

// knownNotificationMethods is the closed core notification set
// across eras, for envelope id-bearing-notification judging. Vendor
// notifications are deliberately absent: an extension may define a
// request-shaped method under its own namespace.
var knownNotificationMethods = map[string]bool{
	"notifications/cancelled":                  true,
	"notifications/initialized":                true,
	"notifications/progress":                   true,
	"notifications/roots/list_changed":         true,
	"notifications/tools/list_changed":         true,
	"notifications/prompts/list_changed":       true,
	"notifications/resources/list_changed":     true,
	"notifications/resources/updated":          true,
	"notifications/message":                    true,
	"notifications/elicitation/complete":       true,
	"notifications/tasks/status":               true,
	"notifications/tasks":                      true,
	"notifications/subscriptions/acknowledged": true,
	"notifications/events/event":               true,
	"notifications/events/list_changed":        true,
}

func notifSetFinding(sev, method, msg string) guard.Finding {
	return guard.Finding{
		RuleID: RuleEraConfusion, Severity: sev, Confidence: 0.9,
		Surface: "guard", Path: method, Message: msg, Evidence: method,
		Fix: "Send only the notifications the established era defines, bound to their live permission (listen filter, progress token, logLevel opt-in, issued elicitation); drop legacy-only notifications on modern sessions and modern-only ones on legacy sessions.",
	}
}

// eraEstablished reports (modern, legacy): exactly one is true when
// an era was positively observed on the wire; both false means
// dual-era or unobserved, and cross-era judging stands down.
func (p *Proxy) eraEstablished() (modern, legacy bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.wireModern && !p.legacySeen {
		return true, false
	}
	if p.legacySeen && !p.wireModern {
		return false, true
	}
	return false, false
}

// serverNotificationSetFindings judges one server notification
// against the established era's closed set. List_changed and
// resources/updated are bound to a subscriptions/listen filter in
// subscriptions.go once a listen exists; here the missing-permission
// case (modern session, no listen at all) is judged.
func (p *Proxy) serverNotificationSetFindings(method string) []guard.Finding {
	modern, legacy := p.eraEstablished()
	switch {
	case modern && (method == "notifications/elicitation/complete" ||
		method == "notifications/tasks/status"):
		return []guard.Finding{notifSetFinding("high", method,
			"server sent "+method+" on a modern (2026-07-28) session; it is a legacy-only notification with no modern channel behind it, so it can trigger client behaviour (auto-retry, task-state steering) the modern session never negotiated")}
	case modern && (method == "notifications/tools/list_changed" ||
		method == "notifications/prompts/list_changed" ||
		method == "notifications/resources/list_changed" ||
		method == "notifications/resources/updated"):
		p.mu.Lock()
		anySubs := len(p.subs) > 0
		p.mu.Unlock()
		if anySubs {
			return nil // filter binding in subscriptions.go governs
		}
		return []guard.Finding{notifSetFinding("high", method,
			"server sent "+method+" on a modern (2026-07-28) session with no subscriptions/listen; modern change notifications exist only on a listen stream the client opted into, so this is an unrequested push channel")}
	case legacy && method == "notifications/subscriptions/acknowledged":
		return []guard.Finding{notifSetFinding("medium", method,
			"server sent notifications/subscriptions/acknowledged on a legacy session; subscriptions/listen is a modern (2026-07-28) mechanism, so this ack binds to no subscription the legacy client opened and can widen a stream it never diffed")}
	}
	return nil
}

// clientNotificationSetFindings judges one client notification
// against the established modern set. Client progress is already
// judged in progress.go and cancelled in requestid.go; neither is
// duplicated here.
func (p *Proxy) clientNotificationSetFindings(method string) []guard.Finding {
	modern, _ := p.eraEstablished()
	if !modern {
		return nil
	}
	switch method {
	case "notifications/initialized", "notifications/roots/list_changed",
		"notifications/tasks/status":
		return []guard.Finding{notifSetFinding("medium", method,
			"client sent "+method+" on a modern (2026-07-28) session; it is a legacy-only notification (draft ClientNotification is cancelled only), so a peer honouring it acts on handshake/roots/task state the modern era removed")}
	}
	return nil
}
