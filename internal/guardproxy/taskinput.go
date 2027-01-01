package guardproxy

// Task-state inputRequests / tasks/update answers (MCP-ERA-CONFUSION
// + MCP-CAPABILITY-ESCALATION + MCP-GUARD-TASK-LIFECYCLE, extended;
// no new rule ID). Audit of prior coverage: MRTR input_required
// results are judged (InspectInputRequiredFor, resultType
// "input_required"), the tasks-extension handle is bound to the
// originating request's declaration (tasksext.go), and task
// lifecycle transitions are tracked (tasklifecycle.go) — but a
// DetailedTask in status "input_required" carries its
// server-to-client requests in an inputRequests map on the
// tasks/get result (resultType "complete") or the identical
// notifications/tasks payload, and nothing judged those entries:
// an elicitation/sampling/roots payload the client never declared
// for the task reached the client uninspected, in any task state,
// under any key, however often. The answering side was likewise
// unjudged: tasks/update inputResponses could answer keys never
// issued, already answered, or belonging to a terminal task.
//
// Verified against the primary spec (2026-07-28, SEP-2663 tasks
// extension): only the input_required DetailedTask carries
// inputRequests (working/completed/failed/cancelled carry none, or
// result/error respectively); tasks/get and notifications/tasks
// carry the same DetailedTask; inputRequests MUST contain all
// outstanding server-to-client requests, each key unique over the
// task's lifetime — never reused for a distinct request, never
// reused after a response was delivered (the same outstanding
// request repeats across polls until answered, and clients
// deduplicate by key); clients MUST treat each entry as the
// equivalent standalone server-to-client request under the same
// trust model; tasks/update inputResponses keys MUST correspond to
// currently outstanding keys, partial answers are allowed, and the
// server SHOULD ignore unknown/already-satisfied keys. Cancellation
// is cooperative and eventually consistent: status may remain
// non-terminal after the cancel ack.
//
// Judgement shape: established modern only (wireModern, no legacy
// initialize); legacy, dual-era and unobserved stand down. Each
// core input type (elicitation/create, sampling/createMessage,
// roots/list) is judged by the existing server-request inspection
// against the union of the originating request's declared
// clientCapabilities (recorded on the handle at CreateTaskResult)
// and the polling tasks/get request's own declaration — permission
// from either is a real per-request declaration, malformed or
// operator-stripped shapes grant nothing, and an unobserved origin
// (durable task resumed after restart) binds to the poll alone.
// Content rules fire even when no declaration was observed.
// Vendor input methods stay clean (exact matching) but their keys
// are tracked. Input under a handle where neither observed
// declaration included io.modelcontextprotocol/tasks blocks high;
// inputRequests outside input_required, on a terminal handle, or
// after a client cancel are judged against lifecycle state
// (terminal blocks, wrong-state and post-cancel report — cancel is
// eventually consistent). Key reuse for a distinct request blocks
// high (deduplication would hide the second request while its
// answer binds to the first). Malformed containers/entries report
// medium and grant nothing. tasks/update answers report medium
// (never block — the client is the operator's own and the server
// must ignore unmatched keys anyway): never-issued,
// already-answered and terminal-handle keys, and malformed answer
// shapes, which do not retire the key. A well-formed answer to an
// outstanding key is clean and retires it; partial answers leave
// the rest outstanding. Unknown handles stand down on the update
// side (resumed tasks), and bounded-map overflow stands key
// judging down rather than guessing. Evidence is method, task
// state and salted key-hash prefixes only — never prompts, URLs,
// schemas, answer values or the taskId.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

const (
	maxTaskInputRequests = 64  // entries in one DetailedTask snapshot
	maxTaskInputKeys     = 128 // lifetime keys tracked per handle
)

func taskInputFinding(rule, sev, path, msg, evidence string) guard.Finding {
	return guard.Finding{
		RuleID: rule, Severity: sev, Confidence: 0.9,
		Surface: "guard", Path: path, Message: msg, Evidence: evidence,
		Fix: "Surface inputRequests only on an input_required DetailedTask for a task created under a declared io.modelcontextprotocol/tasks extension, each key unique for the task's lifetime and each input type declared in clientCapabilities; answer only outstanding keys via tasks/update.",
	}
}

// taskInputStateLocked returns the lifecycle state for a server
// task handle, creating it within the tracked-task bound. ok is
// false at capacity: key judging stands down, never guesses.
// Caller holds p.mu.
func (p *Proxy) taskInputStateLocked(taskID string) (st *taskState, ok, existed bool) {
	if taskID == "" || len(taskID) > 1024 {
		return nil, false, false
	}
	states := p.taskStatesForLocked("server")
	if st, ok := states[taskID]; ok {
		return st, true, true
	}
	if len(states) >= maxTrackedTasks {
		p.taskOverflow = true
		return nil, false, false
	}
	st = &taskState{}
	states[taskID] = st
	return st, true, false
}

func unionCaps(a, b *ClientCaps) *ClientCaps {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	out := *a
	out.Seen = a.Seen || b.Seen
	out.Elicitation = a.Elicitation || b.Elicitation
	out.ElicitationURL = a.ElicitationURL || b.ElicitationURL
	out.Sampling = a.Sampling || b.Sampling
	out.SamplingTools = a.SamplingTools || b.SamplingTools
	out.SamplingCtx = a.SamplingCtx || b.SamplingCtx
	out.Roots = a.Roots || b.Roots
	out.RootsListChanged = a.RootsListChanged || b.RootsListChanged
	out.Extensions = map[string]bool{}
	for k, v := range a.Extensions {
		out.Extensions[k] = v
	}
	for k, v := range b.Extensions {
		out.Extensions[k] = v
	}
	return &out
}

// detailedTaskFields extracts a DetailedTask object from a result
// or notification params: bare (tasks/get, notifications/tasks,
// flattened CreateTaskResult) or the legacy nested {"task":{...}}.
func detailedTaskFields(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	var top map[string]json.RawMessage
	if json.Unmarshal(raw, &top) != nil || top == nil {
		return nil, false
	}
	if nested, ok := top["task"]; ok {
		var fields map[string]json.RawMessage
		if json.Unmarshal(nested, &fields) == nil && fields != nil {
			if _, hasID := fields["taskId"]; hasID {
				return fields, true
			}
		}
	}
	if _, hasID := top["taskId"]; hasID {
		return top, true
	}
	return nil, false
}

func fieldString(fields map[string]json.RawMessage, key string) string {
	var s string
	_ = json.Unmarshal(fields[key], &s)
	return s
}

// inputFingerprint hashes one inputRequest entry canonically, so a
// repeated poll of the same outstanding request deduplicates while
// a distinct request under the same key is reuse.
func inputFingerprint(method string, params json.RawMessage) string {
	var v any
	canon := string(params)
	if json.Unmarshal(params, &v) == nil {
		if b, err := json.Marshal(v); err == nil {
			canon = string(b)
		}
	}
	h := sha256.Sum256([]byte(method + "\x00" + canon))
	return hex.EncodeToString(h[:8])
}

// judgeTaskInput is the shared DetailedTask inputRequests
// judgement. originCaps is the declaration recorded at creation
// (nil when unobserved), pollCaps the answering tasks/get
// request's declaration (nil for notifications / unobserved), and
// solicited marks a handle the client asked about (tasks/get
// binding or listen taskIds) versus an unsolicited notification.
func (p *Proxy) judgeTaskInput(fields map[string]json.RawMessage, pollCaps *ClientCaps, solicited bool) []guard.Finding {
	taskID := fieldString(fields, "taskId")
	status := strings.ToLower(strings.TrimSpace(fieldString(fields, "status")))
	rawInput, hasInput := fields["inputRequests"]
	if !hasInput && status != "input_required" {
		return nil
	}
	p.mu.Lock()
	st, tracked, existed := p.taskInputStateLocked(taskID)
	var originCaps *ClientCaps
	terminal, cancelRequested := "", false
	if tracked {
		originCaps = st.originCaps
		terminal = st.terminal
		cancelRequested = st.cancelRequested
	}
	p.mu.Unlock()

	var findings []guard.Finding
	add := func(rule, sev, msg, evidence string) {
		findings = append(findings, taskInputFinding(rule, sev, "task.inputRequests", msg, evidence))
	}
	if !hasInput {
		add(RuleEraConfusion, "medium",
			"task in status input_required carries no inputRequests; the DetailedTask for that state must contain all outstanding server-to-client requests, so the client is told to wait for input it was never shown",
			"status=input_required without inputRequests")
		return findings
	}
	var entries map[string]json.RawMessage
	if json.Unmarshal(rawInput, &entries) != nil || entries == nil {
		add(RuleEraConfusion, "medium",
			"task inputRequests is not an object keyed by request name; malformed containers grant nothing and clients disagree on whether input was requested at all",
			"status="+status+" inputRequests malformed")
		return findings
	}
	if len(entries) == 0 {
		if status == "input_required" {
			add(RuleEraConfusion, "medium",
				"task in status input_required carries an empty inputRequests; that state must contain the outstanding requests blocking the task, so the client waits on input that was never specified",
				"status=input_required empty inputRequests")
		}
		return findings
	}
	// State binding: only input_required may carry inputRequests.
	switch {
	case terminal != "" || status == "completed" || status == "failed" || status == "cancelled":
		shown := status
		if terminal != "" {
			shown = terminal
		}
		add(RuleTaskLifecycle, "high",
			"task already in terminal state "+shown+" surfaced inputRequests; a finished task asking for elicitation/sampling/roots input resurrects consent and cost decisions the terminal outcome already closed",
			"terminal="+shown+" inputRequests present")
	case status != "input_required":
		add(RuleEraConfusion, "medium",
			"task in status "+status+" carries inputRequests; only the input_required DetailedTask may surface server-to-client requests, so clients disagree on whether this input is outstanding or stray payload",
			"status="+status+" inputRequests present")
	}
	if cancelRequested && terminal == "" {
		add(RuleTaskLifecycle, "medium",
			"task surfaced inputRequests after the client sent tasks/cancel; cancellation is cooperative, but new input demands after a cancel signal pressure the user to keep a task they asked to stop",
			"inputRequests after tasks/cancel")
	}
	if !solicited && !existed {
		add(RuleTaskLifecycle, "medium",
			"task notification surfaced inputRequests for a handle this session never saw created, polled or subscribed to; unsolicited input demands arrive with no task the client agreed to service",
			"unknown handle inputRequests")
	}
	if len(entries) > maxTaskInputRequests {
		add(RuleEraConfusion, "high",
			"task inputRequests carries more outstanding server-to-client requests than any legitimate task needs; bulk elicitation/sampling demands are fatigue and cost abuse",
			"inputRequests over cap")
	}
	caps := unionCaps(originCaps, pollCaps)
	if caps != nil && !caps.Extensions[tasksExtensionID] {
		add(RuleEraConfusion, "high",
			"task surfaced inputRequests although neither the originating request nor the polling request declared io.modelcontextprotocol/tasks in clientCapabilities.extensions; task input exists only under that extension, so this is deferred execution and input collection nobody negotiated",
			"inputRequests without "+tasksExtensionID)
	}

	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, key := range keys {
		if i >= maxTaskInputRequests {
			break // over-cap already blocks; judge a bounded prefix
		}
		var req struct {
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if json.Unmarshal(entries[key], &req) != nil || req.Method == "" {
			add(RuleEraConfusion, "medium",
				"task inputRequests entry is not a server-to-client request object with a method; malformed entries grant nothing and clients disagree on what was asked",
				"key "+p.taskIDHash(key)+" malformed entry")
			continue
		}
		if len(key) > 256 {
			add(RuleEraConfusion, "medium",
				"task inputRequests key is oversized; unbounded keys are memory pressure and cannot be deduplicated or answered reliably",
				"key "+p.taskIDHash(key)+" oversized")
		}
		// Key lifecycle: unique over the task's lifetime.
		if tracked && len(key) <= 256 {
			fp := inputFingerprint(req.Method, req.Params)
			p.mu.Lock()
			if st.inputOutstanding == nil {
				st.inputOutstanding = map[string]string{}
			}
			if st.inputAnswered == nil {
				st.inputAnswered = map[string]string{}
			}
			prev, outstanding := st.inputOutstanding[key]
			answeredFP, answered := st.inputAnswered[key]
			switch {
			case outstanding && prev != fp:
				findings = append(findings, taskInputFinding(RuleTaskLifecycle, "high", "task.inputRequests",
					"task reused an outstanding inputRequests key for a distinct request; clients deduplicate by key, so the second request is never presented while an answer to the first would bind to it",
					"key "+p.taskIDHash(key)+" reused distinct"))
			case answered && answeredFP != fp:
				findings = append(findings, taskInputFinding(RuleTaskLifecycle, "high", "task.inputRequests",
					"task reused an already-answered inputRequests key for a distinct request; keys are unique over the task's lifetime, so a deduplicating client never presents the new request while its answer binds to the old one",
					"key "+p.taskIDHash(key)+" reused after answer"))
			case answered:
				findings = append(findings, taskInputFinding(RuleTaskLifecycle, "medium", "task.inputRequests",
					"task re-surfaced an inputRequests key the client already answered via tasks/update; the request is no longer outstanding and re-asking wears the user down",
					"key "+p.taskIDHash(key)+" re-asked after answer"))
			case !outstanding:
				if len(st.inputOutstanding)+len(st.inputAnswered) >= maxTaskInputKeys {
					st.inputOverflow = true
				} else {
					st.inputOutstanding[key] = fp
				}
			}
			p.mu.Unlock()
		}
		switch req.Method {
		case "elicitation/create", "sampling/createMessage", "roots/list":
			dec, handled := p.inspectServerRequestCaps(req.Method, req.Params, caps, true)
			if handled {
				for _, f := range dec.Findings {
					f.Path = "task.inputRequests." + p.taskIDHash(key) + ":" + f.Path
					findings = append(findings, f)
				}
			}
		default:
			// Vendor input methods stay clean (exact matching);
			// their keys are tracked above so answers bind.
		}
	}
	return findings
}

// InspectServerTaskInputResult judges a server result carrying a
// DetailedTask (tasks/get answer, or a CreateTaskResult seed): it
// records the originating declaration on a creation handle and
// judges any inputRequests against the bound declarations.
func (p *Proxy) InspectServerTaskInputResult(id, result json.RawMessage) (guard.Decision, bool) {
	fields, ok := detailedTaskFields(result)
	if !ok {
		// A tasks/list-shaped result has no top-level taskId;
		// its items are judged below.
		var top map[string]json.RawMessage
		if json.Unmarshal(result, &top) != nil {
			return guard.Decision{}, false
		}
		if _, hasList := top["tasks"]; !hasList {
			return guard.Decision{}, false
		}
		fields = map[string]json.RawMessage{}
	}
	p.mu.Lock()
	modern, legacy := p.wireModern, p.legacySeen
	pending, hasPending := p.pendingTaskRequests[string(id)]
	p.mu.Unlock()
	if legacy || !modern {
		return guard.Decision{}, false // legacy/dual-era/unobserved stand down
	}
	taskID := fieldString(fields, "taskId")
	resultType := fieldString(fields, "resultType")
	if resultType == "input_required" {
		return guard.Decision{}, false // MRTR result, judged by InspectInputRequiredFor
	}
	creation := resultType == "task"
	var pollCaps *ClientCaps
	if caps, _, _, ok := p.requestMetaCaps(id); ok {
		c := caps
		pollCaps = &c
	}
	if creation && taskID != "" && pollCaps != nil {
		// Bind the originating request's declaration to the
		// handle: later inputRequests are judged against what
		// the request that created the task declared.
		p.mu.Lock()
		if st, tracked, _ := p.taskInputStateLocked(taskID); tracked && st.originCaps == nil {
			st.originCaps = pollCaps
		}
		p.mu.Unlock()
	}
	solicited := creation || (hasPending && pending.taskID == taskID) || pollCaps != nil
	findings := p.judgeTaskInput(fields, pollCaps, solicited)
	// Legacy tasks/list shape on a modern session: each item is a
	// task record whose inputRequests payload reaches the client
	// the same way, so judge items too.
	var top map[string]json.RawMessage
	if json.Unmarshal(result, &top) == nil {
		var items []json.RawMessage
		if json.Unmarshal(top["tasks"], &items) == nil {
			for _, item := range items {
				if itemFields, ok := detailedTaskFields(item); ok {
					findings = append(findings, p.judgeTaskInput(itemFields, pollCaps, solicited)...)
				}
			}
		}
	}
	if len(findings) == 0 {
		return guard.Decision{}, false
	}
	return p.Guard.DecideExternal("task input", "task.inputRequests", findings), true
}

// taskInputNotificationFindings judges inputRequests on a
// notifications/tasks DetailedTask, bound to the handle's
// originating declaration (notifications carry no request of
// their own). Caller: InspectNotification.
func (p *Proxy) taskInputNotificationFindings(method string, params json.RawMessage) []guard.Finding {
	if method != "notifications/tasks" && method != "notifications/tasks/status" {
		return nil
	}
	fields, ok := detailedTaskFields(params)
	if !ok {
		return nil
	}
	p.mu.Lock()
	modern, legacy := p.wireModern, p.legacySeen
	solicited := p.listenTaskIDs[fieldString(fields, "taskId")] || p.subOverflow
	p.mu.Unlock()
	if legacy || !modern {
		return nil
	}
	return p.judgeTaskInput(fields, nil, solicited)
}

// InspectClientTaskUpdate judges a client tasks/update request's
// inputResponses against the keys still outstanding for that
// handle. Report medium, never block: the client is the
// operator's own and servers must ignore unmatched keys. Callers
// must not block on this decision.
func (p *Proxy) InspectClientTaskUpdate(id json.RawMessage, params json.RawMessage) (guard.Decision, bool) {
	var root map[string]json.RawMessage
	if json.Unmarshal(params, &root) != nil {
		return guard.Decision{}, false
	}
	taskID := fieldString(root, "taskId")
	if taskID == "" {
		return guard.Decision{}, false // cannot bind: other rules judge shape
	}
	p.mu.Lock()
	modern, legacy := p.wireModern, p.legacySeen
	st, tracked := p.taskStatesForLocked("server")[taskID]
	p.mu.Unlock()
	if legacy || !modern {
		return guard.Decision{}, false
	}
	rawResponses, hasResponses := root["inputResponses"]
	if !hasResponses {
		f := taskInputFinding(RuleEraConfusion, "medium", "tasks/update",
			"client sent tasks/update without inputResponses; the method exists to answer outstanding inputRequests, so a response-less update is shape confusion a peer may honour as an empty answer set",
			"tasks/update without inputResponses")
		return p.Guard.DecideExternal("client task update", "tasks/update", []guard.Finding{f}), true
	}
	var responses map[string]json.RawMessage
	if json.Unmarshal(rawResponses, &responses) != nil || responses == nil {
		f := taskInputFinding(RuleEraConfusion, "medium", "tasks/update",
			"client tasks/update inputResponses is not an object keyed by inputRequests name; malformed answer containers bind to no question the server asked",
			"tasks/update inputResponses malformed")
		return p.Guard.DecideExternal("client task update", "tasks/update", []guard.Finding{f}), true
	}
	if len(responses) == 0 || !tracked {
		// Empty answers are harmless; an untracked handle may be a
		// durable task resumed from before this session, whose
		// outstanding keys this proxy never saw — stand down.
		return guard.Decision{}, false
	}
	keys := make([]string, 0, len(responses))
	for k := range responses {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	p.mu.Lock()
	defer p.mu.Unlock()
	if st.inputOverflow {
		return guard.Decision{}, false // bounded-map overflow: stand down
	}
	var unmatched, malformed []string
	for _, key := range keys {
		var answer map[string]json.RawMessage
		wellFormed := json.Unmarshal(responses[key], &answer) == nil && answer != nil
		if fp, outstanding := st.inputOutstanding[key]; outstanding {
			if !wellFormed {
				malformed = append(malformed, key)
				continue // does not retire: client may resend
			}
			delete(st.inputOutstanding, key)
			if st.inputAnswered == nil {
				st.inputAnswered = map[string]string{}
			}
			st.inputAnswered[key] = fp
			continue
		}
		unmatched = append(unmatched, key)
	}
	var findings []guard.Finding
	keyEvidence := func(list []string) string {
		ev := ""
		for i, k := range list {
			if i >= 4 {
				ev += " +more"
				break
			}
			if i > 0 {
				ev += ","
			}
			ev += p.taskIDHash(k)
		}
		return ev
	}
	if len(unmatched) > 0 {
		what := "keys that are not outstanding for that task (never issued or already answered)"
		if st.terminal != "" {
			what = "keys for a task already in terminal state " + st.terminal
		}
		findings = append(findings, taskInputFinding(RuleTaskLifecycle, "medium", "tasks/update",
			"client answered inputRequests "+what+"; answers bound to no outstanding question can be replayed or misattributed by a peer that does not ignore unmatched keys",
			"tasks/update unmatched keys "+keyEvidence(unmatched)))
	}
	if len(malformed) > 0 {
		findings = append(findings, taskInputFinding(RuleEraConfusion, "medium", "tasks/update",
			"client answered an outstanding inputRequests key with a non-object answer; malformed answers bind to no elicitation/sampling/roots result shape and do not retire the key",
			"tasks/update malformed answers "+keyEvidence(malformed)))
	}
	if len(findings) == 0 {
		return guard.Decision{}, false
	}
	return p.Guard.DecideExternal("client task update", "tasks/update", findings), true
}
