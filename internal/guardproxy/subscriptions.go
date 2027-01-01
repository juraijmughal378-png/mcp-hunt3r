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
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

const (
	maxSubscriptionURIs    = 100
	maxSubscriptionTaskIDs = 100
	maxTrackedSubs         = 512
)

type subState struct {
	requested surface.SubscriptionFilter
	acked     *surface.SubscriptionFilter
	ackSeen   bool
	// fromListen distinguishes a listen this proxy observed from an
	// ack recorded on a mid-session attach. tasksDeclared is the
	// listen request's own per-request io.modelcontextprotocol/tasks
	// declaration (StripCaps-effective); task notifications exist
	// only under that declaration. ended is set when the listen
	// stream is torn down (cancel either direction, graceful result
	// or error answering the listen, or the guard refusing the
	// listen itself): permission dies with the stream, a new listen
	// is a fresh subscription, never a union with the ended one.
	// terminalDelivered records taskIds whose terminal
	// notifications/tasks already rode this subscription.
	fromListen        bool
	tasksDeclared     bool
	ended             bool
	terminalDelivered map[string]bool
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
	// TaskIds requesting side: subscribing to a handle this session
	// never saw created is NOT judged — tasks are durable and a
	// resumed client legitimately subscribes to handles from before
	// this session, and the spec sets no known-handle requirement.
	// Bulk and duplicates are the enumeration surface. A partial ack
	// (server honouring only some requested ids) is likewise not
	// judged as an existence leak: the acked subset is the spec's own
	// mechanism and a server may decline ids for many reasons.
	var rawTaskIDs []json.RawMessage
	var listenShape struct {
		Notifications struct {
			TaskIDs []json.RawMessage `json:"taskIds"`
		} `json:"notifications"`
	}
	if json.Unmarshal(params, &listenShape) == nil {
		rawTaskIDs = listenShape.Notifications.TaskIDs
	}
	if len(rawTaskIDs) > maxSubscriptionTaskIDs {
		findings = append(findings, subFinding("medium", "subscriptions/listen.notifications.taskIds",
			fmt.Sprintf("listen subscribes to %d taskIds, over the %d cap; bulk task subscription is a handle-enumeration/change-timing oracle", len(rawTaskIDs), maxSubscriptionTaskIDs),
			fmt.Sprintf("%d taskIds", len(rawTaskIDs))))
	}
	if len(f.TaskIDs) > 0 && len(rawTaskIDs) > len(f.TaskIDs) {
		findings = append(findings, subFinding("low", "subscriptions/listen.notifications.taskIds",
			"listen subscribes to the same taskId more than once; duplicate subscriptions double-deliver task state",
			"duplicate taskIds"))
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
	mm := parseModernMeta(params, p.StripCaps)
	tasksDeclared := mm.capsPresent && mm.capsValid && mm.caps.Extensions[tasksExtensionID]
	p.mu.Lock()
	if p.subs == nil {
		p.subs = map[string]*subState{}
	}
	if _, exists := p.subs[string(id)]; !exists && len(p.subs) >= maxTrackedSubs {
		// Bounded-map overflow: task-notification judging stands
		// down rather than guessing permission it cannot record.
		p.subOverflow = true
	} else {
		p.subs[string(id)] = &subState{requested: f, fromListen: true, tasksDeclared: tasksDeclared}
	}
	// Record well-formed taskIds the client subscribed to, so a
	// notifications/tasks inputRequests payload for one of them is
	// solicited, not an unknown handle (taskinput.go). A malformed
	// taskIds field parsed to no ids and records nothing.
	if p.listenTaskIDs == nil {
		p.listenTaskIDs = map[string]bool{}
	}
	for _, taskID := range f.TaskIDs {
		if len(p.listenTaskIDs) >= 512 {
			p.subOverflow = true
			break
		}
		p.listenTaskIDs[taskID] = true
	}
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
		// Numeric ids canonicalise: a server echoing 10.0 for a
		// listen issued as 10 names the same subscription.
		if key, ok := canonicalID(json.RawMessage(id)); ok {
			for subID, s := range p.subs {
				if k, ok := canonicalID(json.RawMessage(subID)); ok && k == key {
					return s, subID
				}
			}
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
	if method == "notifications/tasks" {
		return p.taskNotificationFindings(params, id, hasID), false
	}
	switch method {
	case "notifications/progress", "notifications/message":
		// Modern logLevel request binding lives in logbinding.go;
		// here only stream placement is judged.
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
	ended := sub.ended
	p.mu.Unlock()
	if ended {
		return []guard.Finding{subFinding("high", method,
			method+" arrived after its subscriptions/listen stream ended; permission dies with the stream and a new listen is a fresh subscription", id)}, false
	}
	p.mu.Lock()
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
	subEnded := sub.ended
	p.mu.Unlock()
	if subEnded {
		findings = append(findings, subFinding("medium", "notifications/subscriptions/acknowledged",
			"acknowledgement arrived after its subscriptions/listen stream ended; an ack for a dead stream can resurrect a subscription the client already tore down", id))
	}
	if alreadyAcked {
		findings = append(findings, subFinding("medium", "notifications/subscriptions/acknowledged",
			"second acknowledgement for the same subscription; the honoured subset can be silently widened after the client diffed the first ack", id))
	}
	// Acked-but-unrequested taskIds: the ack must be a subset of the
	// listen filter, task handles included. Evidence is a salted
	// hash prefix only, never the raw handle.
	requestedIDs := map[string]bool{}
	for _, taskID := range sub.requested.TaskIDs {
		requestedIDs[taskID] = true
	}
	extraIDs := 0
	for _, taskID := range acked.TaskIDs {
		if requestedIDs[taskID] {
			continue
		}
		extraIDs++
		if extraIDs <= 8 {
			findings = append(findings, subFinding("high", "notifications/subscriptions/acknowledged",
				"acknowledgement honours a taskId the client never requested in notifications.taskIds; the ack must be a subset of the listen filter, so this widens the stream to a task handle nobody subscribed to",
				"taskId "+p.taskIDHash(taskID)+" acked unrequested"))
		}
	}
	if extraIDs > 8 {
		findings = append(findings, subFinding("high", "notifications/subscriptions/acknowledged",
			fmt.Sprintf("acknowledgement honours %d further unrequested taskIds beyond those already reported", extraIDs-8),
			fmt.Sprintf("%d unrequested taskIds", extraIDs)))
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
	if !alreadyAcked {
		// The first ack is the honoured subset the client diffed; a
		// duplicate ack (reported above) never replaces it, so the
		// stream cannot be silently widened after the fact. The
		// stored permission is the ack intersected with the request:
		// acked-but-unrequested entries (reported above) grant
		// nothing even if the ack itself reached the client.
		cp := acked
		cp.Tools = acked.Tools && sub.requested.Tools
		cp.Prompts = acked.Prompts && sub.requested.Prompts
		cp.Resources = acked.Resources && sub.requested.Resources
		cp.URIs = nil
		for _, uri := range acked.URIs {
			for _, req := range sub.requested.URIs {
				if uri == req {
					cp.URIs = append(cp.URIs, uri)
					break
				}
			}
		}
		cp.TaskIDs = nil
		for _, taskID := range acked.TaskIDs {
			if requestedIDs[taskID] {
				cp.TaskIDs = append(cp.TaskIDs, taskID)
			}
		}
		p.mu.Lock()
		sub.acked = &cp
		sub.ackSeen = true
		p.mu.Unlock()
	}
	return findings
}

// markSubscriptionEndedLocked ends every recorded subscription
// whose listen id canonically matches rawID. Caller holds p.mu.
func (p *Proxy) markSubscriptionEndedLocked(rawID json.RawMessage) {
	key, ok := canonicalID(rawID)
	if !ok {
		return
	}
	for subID, sub := range p.subs {
		if k, ok := canonicalID(json.RawMessage(subID)); ok && k == key {
			sub.ended = true
		}
	}
}

// taskNotificationFindings binds one notifications/tasks
// DetailedTask push to a live subscription permission
// (MCP-SUBSCRIPTION-FILTER, extended; no new rule ID). Verified
// against the primary spec (2026-07-28 SEP-2575 + SEP-2663 tasks
// extension): the client opts into task pushes per handle via
// notifications.taskIds on subscriptions/listen, declaring
// io.modelcontextprotocol/tasks on that request (a server must
// error instead of streaming to a non-declaring client); the ack
// echoes the honoured subset of taskIds and must come first;
// every notification on the stream carries the listen request id
// as subscriptionId; the server must not send unrequested types,
// and each push carries the complete DetailedTask — final result
// and inputRequests included — so an unsubscribed push is a full
// task-state disclosure, not a change signal. A new listen is an
// independent subscription (concurrent listens union, an ended
// listen grants nothing). Judged only on an established modern
// session where a listen was actually observed: legacy, dual-era,
// unobserved and ack-only-attach sessions stand down, as does
// bounded-map overflow. Clean only while the tagged subscription
// is active, acked, declared the extension on its listen, and its
// acknowledged filter names this exact taskId. Unknown/missing
// subscriptionId, before-ack, after-ended and unacked-handle
// pushes block high; a repeated terminal push (or any push after
// the terminal one) on the same subscription reports medium —
// lifecycle finality itself is judged in tasklifecycle.go.
// Vendor task-like notifications stay clean (exact method match).
// Evidence is method + missing permission + salted taskId hash
// prefix only, never the raw handle or DetailedTask content.
func (p *Proxy) taskNotificationFindings(params json.RawMessage, subID string, hasSubID bool) []guard.Finding {
	modern, _ := p.eraEstablished()
	if !modern {
		return nil
	}
	fields, hasFields := detailedTaskFields(params)
	taskID := ""
	status := ""
	if hasFields {
		taskID = fieldString(fields, "taskId")
		status = strings.ToLower(strings.TrimSpace(fieldString(fields, "status")))
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	anyListen := false
	for _, sub := range p.subs {
		if sub.fromListen {
			anyListen = true
			break
		}
	}
	if !anyListen || p.subOverflow {
		return nil
	}
	evidence := "notifications/tasks"
	if taskID != "" {
		evidence += " taskId " + p.taskIDHash(taskID)
	}
	add := func(sev, msg string) []guard.Finding {
		return []guard.Finding{subFinding(sev, "notifications/tasks", msg, evidence)}
	}
	if !hasFields || taskID == "" || len(taskID) > 1024 {
		return add("medium", "notifications/tasks carries no well-formed taskId; a task push that cannot be bound to a subscribed handle grants nothing and clients disagree on which task it describes")
	}
	permitted := func(sub *subState) bool {
		return sub != nil && !sub.ended && sub.ackSeen && sub.acked != nil &&
			(!sub.fromListen || sub.tasksDeclared) && sub.acked.Allows("notifications/tasks", taskID)
	}
	if !hasSubID {
		return add("high", "notifications/tasks arrived while a subscriptions/listen is active but carries no subscriptionId; every notification on a listen stream must name its subscription, so the client cannot tell whether this task push was ever subscribed to")
	}
	tagged := p.subs[subID]
	if tagged == nil {
		if key, ok := canonicalID(json.RawMessage(subID)); ok {
			for id, sub := range p.subs {
				if k, ok := canonicalID(json.RawMessage(id)); ok && k == key {
					tagged = sub
					break
				}
			}
		}
	}
	if tagged == nil && len(p.subs) == 1 {
		if s, ok := p.subs[""]; ok {
			tagged = s
			p.subs[subID] = s
			delete(p.subs, "")
		}
	}
	if tagged == nil {
		return add("high", "notifications/tasks carries a subscriptionId matching no listen request this session; an unsolicited task-state push channel")
	}
	switch {
	case tagged.ended:
		return add("high", "notifications/tasks arrived after its subscriptions/listen stream ended; permission dies with the stream, so this task push answers a subscription the client already tore down")
	case !tagged.ackSeen:
		return add("high", "notifications/tasks arrived before the subscriptions/acknowledged for its subscription; the server must ack the honoured taskIds subset first, so the client never agreed to this task stream")
	case tagged.fromListen && !tagged.tasksDeclared:
		return add("high", "notifications/tasks streamed on a listen whose request did not declare io.modelcontextprotocol/tasks in clientCapabilities.extensions; task notifications exist only under that extension and the server must error rather than stream task state to a non-declaring client")
	case !permitted(tagged):
		return add("high", "notifications/tasks for a taskId outside the acknowledged notifications.taskIds subset; the acked filter is the permission, and a complete DetailedTask push for an unsubscribed handle discloses task state and results nobody opted into")
	}
	// Permitted: one terminal push per subscription. Anything after
	// it on this stream is a repeat the client already closed on.
	terminal := status == "completed" || status == "failed" || status == "cancelled"
	if tagged.terminalDelivered[taskID] {
		return add("medium", "notifications/tasks repeated for a taskId whose terminal notification already rode this subscription; the terminal DetailedTask closes the task on this stream, so further pushes re-present a finished outcome")
	}
	if terminal {
		if tagged.terminalDelivered == nil {
			tagged.terminalDelivered = map[string]bool{}
		}
		tagged.terminalDelivered[taskID] = true
	}
	return nil
}
