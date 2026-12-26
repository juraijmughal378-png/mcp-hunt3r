package guardproxy

// subscriptions/listen filter enforcement (2026-07-28, SEP-2575).
// The client opts in per notification type, the server acknowledges
// the honoured subset FIRST, and must not send types never requested.
// A server that streams unrequested list_changed / resources/updated
// notifications gets an unscoped push channel into the client (rug-
// pull churn, re-read loops, change-timing oracle on resources the
// client never subscribed to). Legacy sessions (no listen seen) are
// not judged: list_changed there is capability-gated, not filter-
// gated, and a proxy attached mid-session cannot know the filter —
// an acknowledgement seen without its listen is recorded so later
// notifications can still be judged against the honoured subset.

import (
	"encoding/json"
	"fmt"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

const maxSubscriptionURIs = 100

type subState struct {
	requested surface.SubscriptionFilter
	acked     *surface.SubscriptionFilter
	ackSeen   bool
}

func subFinding(sev, path, msg, evidence string) guard.Finding {
	return guard.Finding{
		RuleID: surface.RuleSubscriptionFilter, Severity: sev, Confidence: 0.9,
		Surface: "guard", Path: path, Message: msg, Evidence: evidence,
		Fix: "Honour only the acknowledged subscription filter: ack first, send only requested types, tag every notification with the subscriptionId.",
	}
}

// InspectSubscriptionListen records a client subscriptions/listen
// request and judges its filter shape. Dangerous subscription URIs
// (credential files, metadata hosts) are judged like resource reads:
// subscribing is an existence/change-timing oracle for that URI.
func (p *Proxy) InspectSubscriptionListen(id, params json.RawMessage) guard.Decision {
	f := surface.ParseSubscriptionFilter(params)
	var findings []guard.Finding
	for _, m := range f.Malformed {
		findings = append(findings, subFinding("medium", "subscriptions/listen.notifications",
			"listen filter is malformed ("+m+"); client and server may disagree on what was subscribed", m))
	}
	if len(f.URIs) > maxSubscriptionURIs {
		findings = append(findings, subFinding("medium", "subscriptions/listen.notifications.resourceSubscriptions",
			fmt.Sprintf("listen subscribes to %d resource URIs, over the %d cap; bulk subscription is an enumeration/change-timing oracle", len(f.URIs), maxSubscriptionURIs),
			fmt.Sprintf("%d URIs", len(f.URIs))))
	}
	seen := map[string]bool{}
	for _, uri := range f.URIs {
		if seen[uri] {
			findings = append(findings, subFinding("low", "subscriptions/listen.notifications.resourceSubscriptions",
				"listen subscribes to the same resource URI twice; duplicate subscriptions double-deliver updates", uri))
		}
		seen[uri] = true
		if dec := p.Guard.InspectResourceRead(uri); len(dec.Findings) > 0 {
			findings = append(findings, dec.Findings...)
		}
	}
	p.mu.Lock()
	if p.subs == nil {
		p.subs = map[string]*subState{}
	}
	p.subs[string(id)] = &subState{requested: f}
	p.mu.Unlock()
	return p.Guard.DecideExternal("subscriptions/listen", "listen", findings)
}

func (p *Proxy) lookupSub(id string, hasID bool) (*subState, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.subs) == 0 {
		return nil, ""
	}
	if hasID {
		if s, ok := p.subs[id]; ok {
			return s, id
		}
		// A listen recorded without an id (benchmark fixtures) binds
		// to the single subscription the ack names.
		if s, ok := p.subs[""]; ok && len(p.subs) == 1 {
			p.subs[id] = s
			delete(p.subs, "")
			return s, id
		}
		return nil, id
	}
	if s, ok := p.subs[""]; ok {
		return s, ""
	}
	return nil, ""
}

// subscriptionFindings judges one server notification against the
// recorded listen filters. handled is true for the acknowledgement
// itself, which has no other inspection path.
func (p *Proxy) subscriptionFindings(method string, params json.RawMessage) ([]guard.Finding, bool) {
	id, hasID := surface.SubscriptionID(params)
	if method == "notifications/subscriptions/acknowledged" {
		return p.ackFindings(id, hasID, params), true
	}
	switch method {
	case "notifications/progress", "notifications/message":
		if method == "notifications/message" {
			p.mu.Lock()
			modern, legacy, logLevel := p.modernSeen, p.legacySeen, p.logLevelSeen
			p.mu.Unlock()
			if modern && !legacy && !logLevel {
				return []guard.Finding{{
					RuleID: RuleEraConfusion, Severity: "medium", Confidence: 0.8,
					Surface: "guard", Path: method,
					Message:  "server sent notifications/message on a modern session where no request declared io.modelcontextprotocol/logLevel; modern logging is opt-in per request, so unsolicited log text reaches the user/model unasked",
					Evidence: method, Fix: "Send log notifications only for requests carrying logLevel in _meta.",
				}}, false
			}
		}
		if hasID {
			return []guard.Finding{subFinding("medium", method,
				method+" carries a subscriptionId; progress/logging are request-scoped and must not ride the subscriptions/listen stream, where they reach clients that never asked for them", id)}, false
		}
		return nil, false
	case "notifications/tools/list_changed", "notifications/prompts/list_changed",
		"notifications/resources/list_changed", "notifications/resources/updated":
	default:
		return nil, false
	}
	p.mu.Lock()
	anySubs := len(p.subs) > 0
	p.mu.Unlock()
	if !anySubs {
		return nil, false // legacy session: no filter to enforce
	}
	if !hasID {
		return []guard.Finding{subFinding("high", method,
			method+" arrived while a subscriptions/listen is active but carries no subscriptionId; the client cannot demultiplex it and may apply it to the wrong subscription", method)}, false
	}
	sub, _ := p.lookupSub(id, hasID)
	if sub == nil {
		return []guard.Finding{subFinding("high", method,
			method+" carries subscriptionId "+id+", which matches no listen request this session; unsolicited push channel", id)}, false
	}
	var findings []guard.Finding
	p.mu.Lock()
	filter := sub.requested
	ackSeen := sub.ackSeen
	if ackSeen && sub.acked != nil {
		filter = *sub.acked
	}
	p.mu.Unlock()
	if !ackSeen {
		findings = append(findings, subFinding("high", method,
			method+" arrived before the subscriptions/acknowledged for its subscription; the server must ack the honoured subset first, so the client never agreed to this stream", id))
	}
	uri := ""
	if method == "notifications/resources/updated" {
		var n struct {
			URI string `json:"uri"`
		}
		_ = json.Unmarshal(params, &n)
		uri = n.URI
	}
	if !filter.Allows(method, uri) {
		evidence := method
		if uri != "" {
			evidence = uri
		}
		findings = append(findings, subFinding("high", method,
			method+" was never requested in the listen filter (or was omitted from the acknowledged subset); servers must not send unrequested notification types", evidence))
	}
	return findings, false
}

func (p *Proxy) ackFindings(id string, hasID bool, params json.RawMessage) []guard.Finding {
	acked := surface.ParseSubscriptionFilter(params)
	var findings []guard.Finding
	for _, m := range acked.Malformed {
		findings = append(findings, subFinding("medium", "notifications/subscriptions/acknowledged",
			"acknowledged filter is malformed ("+m+"); the honoured subset is ambiguous", m))
	}
	p.mu.Lock()
	anySubs := len(p.subs) > 0
	caps, capsSeen := p.serverCaps, p.serverCapsSeen
	p.mu.Unlock()
	if !anySubs {
		// Mid-session attach: record the honoured subset so later
		// notifications are still judged against it.
		p.mu.Lock()
		if p.subs == nil {
			p.subs = map[string]*subState{}
		}
		cp := acked
		p.subs[id] = &subState{requested: acked, acked: &cp, ackSeen: true}
		p.mu.Unlock()
		return findings
	}
	sub, _ := p.lookupSub(id, hasID)
	if sub == nil {
		return append(findings, subFinding("high", "notifications/subscriptions/acknowledged",
			"acknowledgement for subscriptionId "+id+", which matches no listen request this session", id))
	}
	p.mu.Lock()
	alreadyAcked := sub.ackSeen
	p.mu.Unlock()
	if alreadyAcked {
		findings = append(findings, subFinding("medium", "notifications/subscriptions/acknowledged",
			"second acknowledgement for the same subscription; the honoured subset can be silently widened after the client diffed the first ack", id))
	}
	for _, extra := range acked.SupersetOf(sub.requested) {
		findings = append(findings, subFinding("high", "notifications/subscriptions/acknowledged",
			"acknowledgement honours "+extra+", which the client never requested; the ack must be a subset of the listen filter", extra))
	}
	if capsSeen {
		gate := func(on bool, capName, what string) {
			if on && !caps[capName] {
				findings = append(findings, subFinding("high", "notifications/subscriptions/acknowledged",
					"acknowledgement honours "+what+" but the server never declared "+capName+" in its capabilities; the stream was never capability-gated", capName))
			}
		}
		gate(acked.Tools, "tools.listChanged", "toolsListChanged")
		gate(acked.Prompts, "prompts.listChanged", "promptsListChanged")
		gate(acked.Resources, "resources.listChanged", "resourcesListChanged")
		gate(len(acked.URIs) > 0, "resources.subscribe", "resourceSubscriptions")
	}
	cp := acked
	p.mu.Lock()
	sub.acked = &cp
	sub.ackSeen = true
	p.mu.Unlock()
	return findings
}
