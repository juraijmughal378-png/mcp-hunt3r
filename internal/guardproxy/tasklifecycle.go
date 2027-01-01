package guardproxy

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

// Guard task-lifecycle memory: the snapshot rules judge one task
// object at a time (weak ID, abusive ttl, injected statusMessage);
// this judges transitions of the same taskId across create / get /
// list / status-notification / result / cancel observations.
//
//   - Terminal is final. Once a task is observed completed, failed
//     or cancelled, a later observation reporting it in a different
//     terminal state always blocks high, and regression to working/
//     input_required blocks unless the observation's lastUpdatedAt
//     predates the terminal observation's (stale snapshot, reported
//     only). The client may already have acted on the terminal
//     outcome, so a resurrection or swapped outcome is a
//     state-integrity attack, not a status update. Repeated polls
//     of the same terminal state stay clean, and an id recycled
//     after expiry (or after a -32602 deletion answer) starts
//     fresh.
//   - A second creation returning an already-known taskId is reuse
//     and blocks high, especially after terminal: the new request's
//     result would be read through the old task's handle (or vice
//     versa). CreateTaskResult shape ({"task":{…}}) is the creation
//     signal; get/list/status observations of a known id are normal.
//   - Report-only (medium): lastUpdatedAt moving backwards, a result
//     or record served well past createdAt+ttl (generous skew), and
//     working<->input_required flapping beyond a small cycle count.
//     Each is suspicious but has benign clock/implementation
//     explanations, so none blocks.
//   - Unknown taskIds stay clean: tasks are durable across sessions,
//     so first observation starts the state and is never judged
//     against a history this proxy did not see.
//   - Bounded map: at capacity, new ids are not tracked (their
//     transitions stand down rather than guess), while already-known
//     ids keep being judged — their history is still exact.
//   - Evidence never carries the full taskId (it is a bearer handle
//     for stored results): hash prefix only.

const RuleTaskLifecycle = "MCP-GUARD-TASK-LIFECYCLE"

const (
	maxTrackedTasks    = 512
	maxPendingTaskReqs = 128
	// working<->input_required transitions allowed before flapping
	// is reported: a task may legitimately ask for input a few
	// times; a dozen direction changes is a livelock / attention
	// drain, reported once.
	maxTaskFlaps = 6
	// Skew allowance past createdAt+ttl before a served result is
	// reported: clocks differ and ttl enforcement is lazy, so only
	// "well past" counts — at least an hour, or 10% of ttl when
	// that is larger.
	minTaskExpirySkew = time.Hour
)

type taskState struct {
	status           string
	terminal         string
	terminalUpdated  time.Time
	hasTerminalUpd   bool
	createdAt        time.Time
	hasCreated       bool
	ttlMs            *int64
	lastUpdated      time.Time
	hasLastUpdated   bool
	flaps            int
	flapReported     bool
	expiryReported   bool
	backwardsFor     string
	beforeCreatedFor string
	createdReported  bool
	// Task-state input binding (taskinput.go): originating
	// declaration recorded at creation, outstanding/answered
	// inputRequests keys with request fingerprints, cancel intent.
	originCaps       *ClientCaps
	inputOutstanding map[string]string
	inputAnswered    map[string]string
	inputOverflow    bool
	cancelRequested  bool
	// observed marks a real task-record observation; state created
	// only to bind input/cancel/origin must not read as a prior
	// observation (creation reuse) in observeTaskNS.
	observed bool
}

type pendingTaskRequest struct {
	method string
	taskID string
}

// taskIDHash is a salted hash prefix: evidence must never carry
// the bearer taskId, and an unsalted hash of a low-entropy id
// would be dictionary-checkable. Salt is per-proxy, generated
// once; safe from either proxy direction concurrently.
func (p *Proxy) taskIDHash(id string) string {
	p.taskSaltOnce.Do(func() {
		p.taskSalt = make([]byte, 16)
		if _, err := rand.Read(p.taskSalt); err != nil {
			p.taskSalt = []byte("mcp-hunt3r-task-salt")
		}
	})
	h := sha256.New()
	h.Write(p.taskSalt)
	h.Write([]byte(id))
	return "sha256:" + hex.EncodeToString(h.Sum(nil))[:8]
}

func isTerminalTaskStatus(s string) bool {
	return s == "completed" || s == "failed" || s == "cancelled"
}

func isKnownTaskStatus(s string) bool {
	return s == "working" || s == "input_required" || isTerminalTaskStatus(s)
}

// NoteClientTaskRequest records tasks/get|result|cancel requests by
// request id so the answering result can be bound to its task (a
// tasks/result response carries the underlying result, not a task
// object, so without this the expiry check has nothing to bind to).
func (p *Proxy) NoteClientTaskRequest(id json.RawMessage, method string, params json.RawMessage) {
	if len(id) == 0 {
		return
	}
	switch method {
	case "tasks/get", "tasks/result", "tasks/cancel", "tasks/update":
	default:
		// Request-id reuse for a non-task method retires any
		// stale pending task binding for that id, so an unrelated
		// result is never judged as a task answer.
		p.mu.Lock()
		delete(p.pendingTaskRequests, string(id))
		p.mu.Unlock()
		return
	}
	var req struct {
		TaskID string `json:"taskId"`
	}
	if json.Unmarshal(params, &req) != nil || req.TaskID == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pendingTaskRequests == nil {
		p.pendingTaskRequests = map[string]pendingTaskRequest{}
	}
	if len(p.pendingTaskRequests) >= maxPendingTaskReqs {
		// Bounded: forget all rather than grow; binding stands
		// down for the forgotten ids instead of guessing.
		p.pendingTaskRequests = map[string]pendingTaskRequest{}
	}
	p.pendingTaskRequests[string(id)] = pendingTaskRequest{method: method, taskID: req.TaskID}
	if method == "tasks/cancel" {
		if st, tracked, _ := p.taskInputStateLocked(req.TaskID); tracked {
			st.cancelRequested = true
		}
	}
}

// observeTask folds one task observation into the lifecycle state
// and returns transition findings. creation marks CreateTaskResult
// shape. Caller must not hold p.mu.
func (p *Proxy) observeTask(t surface.TaskRecord, creation bool) []guard.Finding {
	return p.observeTaskNS("server", t, creation)
}

// observeTaskNS folds one observation into the named receiver
// namespace ("server" = server-hosted, "client" = client-hosted).
// taskIds are unique only among one receiver's tasks, so the same
// string in both namespaces is two unrelated tasks and must never
// share lifecycle state.
func (p *Proxy) observeTaskNS(ns string, t surface.TaskRecord, creation bool) []guard.Finding {
	if t.TaskID == "" || len(t.TaskID) > 1024 {
		// Oversized handles are not tracked (memory bound); the
		// snapshot rules still judge the record itself.
		return nil
	}
	// Canonicalise casing/whitespace for state purposes so a
	// "Completed" cannot dodge terminal-finality, while still
	// reporting the non-spec spelling below.
	rawStatus := t.Status
	if canon := strings.ToLower(strings.TrimSpace(t.Status)); isKnownTaskStatus(canon) {
		t.Status = canon
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	states := p.taskStatesForLocked(ns)
	st, known := states[t.TaskID]
	if !known {
		if len(states) >= maxTrackedTasks {
			if ns == "client" {
				p.clientTaskOverflow = true
			} else {
				p.taskOverflow = true
			}
			return nil // untracked: stand down, never guess
		}
		st = &taskState{}
		states[t.TaskID] = st
	}
	// ID recycling after expiry is compliant: a record whose
	// createdAt differs and starts after the previous incarnation's
	// createdAt+ttl is a new task under a recycled handle, not a
	// resurrection. Reset and judge it as first observation.
	if known && st.hasCreated && st.ttlMs != nil && *st.ttlMs > 0 && *st.ttlMs <= 90*24*60*60*1000 {
		if created, err := time.Parse(time.RFC3339, t.CreatedAt); err == nil &&
			!created.Equal(st.createdAt) &&
			created.After(st.createdAt.Add(time.Duration(*st.ttlMs)*time.Millisecond)) {
			st = &taskState{}
			states[t.TaskID] = st
			known = false
		}
	}
	var findings []guard.Finding
	add := func(sev, msg, evidence string) {
		findings = append(findings, guard.Finding{
			RuleID: RuleTaskLifecycle, Severity: sev, Confidence: 0.9,
			Surface: "guard", Path: "task.lifecycle",
			Message:  msg,
			Evidence: "taskId " + p.taskIDHash(t.TaskID) + " " + evidence + " bearer <redacted>",
			Fix:      "Treat terminal task states as final, never reuse a taskId for a new task, and delete task results at ttl expiry.",
		})
	}

	// Creation reuse: a fresh CreateTaskResult handing back a handle
	// this session already knows. First observation via creation is
	// the normal path and stays clean; state pre-created only for
	// input/cancel binding is not a prior observation.
	if creation && known && st.observed {
		if st.terminal != "" {
			add("high", "a new task creation returned a taskId already observed in terminal state "+st.terminal+"; the new work inherits the old task's handle and stored result", "reuse-after-terminal="+st.terminal)
		} else {
			add("high", "a second task creation returned an already-known taskId; two distinct requests now share one task handle and result", "reuse status="+st.status)
		}
	}

	// Terminal finality. A different terminal state can never be
	// staleness and always blocks. Regression to a non-terminal
	// state blocks too, unless the observation's own lastUpdatedAt
	// predates the terminal observation's — that is a stale
	// snapshot generated before completion and delivered late,
	// reported rather than blocked.
	if st.terminal != "" && t.Status != "" && t.Status != st.terminal {
		stale := false
		if !isTerminalTaskStatus(t.Status) && st.hasTerminalUpd {
			if upd, err := time.Parse(time.RFC3339, t.LastUpdatedAt); err == nil && upd.Before(st.terminalUpdated) {
				stale = true
			}
		}
		if stale {
			add("medium", "task already observed "+st.terminal+" was reported "+t.Status+" with an earlier lastUpdatedAt; a stale snapshot delivered after the terminal state", "terminal="+st.terminal+" stale="+t.Status)
		} else {
			add("high", "task already observed "+st.terminal+" is now reported "+t.Status+"; terminal states are final and a resurrection or swapped outcome invalidates decisions made on the terminal result", "terminal="+st.terminal+" now="+t.Status)
		}
	} else if rawStatus != "" && !isKnownTaskStatus(rawStatus) {
		add("medium", "task status "+fmt.Sprintf("%q", rawStatus)+" is not a known task status; clients disagree on unknown states, including whether the task is finished", "status="+rawStatus)
	}

	// Flapping between working and input_required.
	if (st.status == "working" && t.Status == "input_required") ||
		(st.status == "input_required" && t.Status == "working") {
		st.flaps++
		if st.flaps > maxTaskFlaps && !st.flapReported {
			st.flapReported = true
			add("medium", fmt.Sprintf("task has flipped between working and input_required %d times; repeated input demands drain user attention and can livelock the client", st.flaps), fmt.Sprintf("flaps=%d", st.flaps))
		}
	}

	// createdAt identity: the same handle reporting a different
	// creation instant is a different incarnation of the task.
	created, createdErr := time.Parse(time.RFC3339, t.CreatedAt)
	if t.CreatedAt != "" && createdErr == nil {
		if st.hasCreated && !created.Equal(st.createdAt) && !st.createdReported {
			st.createdReported = true
			add("medium", "task reports a different createdAt than when first observed; the handle appears to have been recreated under the same taskId", "createdAt changed")
		}
		if !st.hasCreated {
			st.createdAt, st.hasCreated = created, true
		}
	}
	if t.TTLms != nil && st.ttlMs == nil {
		ttl := *t.TTLms
		st.ttlMs = &ttl
	}

	// lastUpdatedAt monotonicity + expiry as of the record's own
	// timestamp (deterministic; wall clock is judged on result
	// serving below).
	updated, updatedErr := time.Parse(time.RFC3339, t.LastUpdatedAt)
	if t.LastUpdatedAt != "" && updatedErr == nil {
		if st.hasCreated && updated.Before(st.createdAt.Add(-5*time.Minute)) &&
			st.beforeCreatedFor != t.LastUpdatedAt {
			st.beforeCreatedFor = t.LastUpdatedAt
			add("medium", "task lastUpdatedAt predates its createdAt; the task clock history is inconsistent, so status ordering cannot be trusted", "lastUpdatedAt before createdAt")
		}
		if st.hasLastUpdated && updated.Before(st.lastUpdated) &&
			st.backwardsFor != t.LastUpdatedAt {
			st.backwardsFor = t.LastUpdatedAt
			add("medium", "task lastUpdatedAt moved backwards; status history cannot be ordered, so a stale state may be replayed as current", "lastUpdatedAt backwards")
		}
		if !st.hasLastUpdated || updated.After(st.lastUpdated) {
			st.lastUpdated, st.hasLastUpdated = updated, true
		}
		if f := p.taskExpiryFindingLocked(t.TaskID, st, updated); f != nil {
			findings = append(findings, *f)
		}
	}

	st.observed = true
	if t.Status != "" && isKnownTaskStatus(t.Status) {
		// A stale snapshot must not overwrite the terminal status.
		if st.terminal == "" || t.Status == st.terminal {
			st.status = t.Status
		}
		if isTerminalTaskStatus(t.Status) && st.terminal == "" {
			st.terminal = t.Status
			if upd, err := time.Parse(time.RFC3339, t.LastUpdatedAt); err == nil {
				st.terminalUpdated, st.hasTerminalUpd = upd, true
			}
			// Terminal task status ends its progress token.
			p.retireProgressTaskLocked(ns, t.TaskID)
		}
	}
	return findings
}

// taskExpiryFindingLocked reports once when servedAt is well past
// createdAt+ttl. Caller holds p.mu.
func (p *Proxy) taskExpiryFindingLocked(taskID string, st *taskState, servedAt time.Time) *guard.Finding {
	if st.expiryReported || !st.hasCreated || st.ttlMs == nil || *st.ttlMs <= 0 || *st.ttlMs > 90*24*60*60*1000 {
		// Absurd ttls are already high under the retention rule;
		// skipping also keeps duration arithmetic overflow-free.
		return nil
	}
	ttl := time.Duration(*st.ttlMs) * time.Millisecond
	skew := minTaskExpirySkew
	if tenth := ttl / 10; tenth > skew {
		skew = tenth
	}
	deadline := st.createdAt.Add(ttl).Add(skew)
	if !servedAt.After(deadline) {
		return nil
	}
	st.expiryReported = true
	return &guard.Finding{
		RuleID: RuleTaskLifecycle, Severity: "medium", Confidence: 0.8,
		Surface: "guard", Path: "task.lifecycle",
		Message:  "task result/record served well past createdAt+ttl; results retained beyond their ttl are stale untrusted input and stored-data exposure",
		Evidence: "taskId " + p.taskIDHash(taskID) + " past-ttl bearer <redacted>",
		Fix:      "Delete task state and results at ttl expiry and answer expired tasks with an error, not the stored result.",
	}
}

// taskStatesForLocked returns (creating if needed) the lifecycle
// map for one receiver namespace. Caller holds p.mu.
func (p *Proxy) taskStatesForLocked(ns string) map[string]*taskState {
	if ns == "client" {
		if p.clientTaskStates == nil {
			p.clientTaskStates = map[string]*taskState{}
		}
		return p.clientTaskStates
	}
	if p.taskStates == nil {
		p.taskStates = map[string]*taskState{}
	}
	return p.taskStates
}

// InspectTaskResultFor is InspectTaskResult bound to the client
// request it answers: a tasks/result response (underlying result,
// no task object) is judged for ttl expiry against the tracked
// task, using the proxy clock.
func (p *Proxy) InspectTaskResultFor(id, result json.RawMessage) (guard.Decision, bool) {
	return p.inspectTaskResultForNS("server", id, result)
}

// InspectClientTaskResultFor is the client-hosted mirror: a client
// result answering a server tasks/get|result|cancel request (or a
// task-augmented sampling/elicitation request) is bound to that
// request and judged in the client namespace. A CreateTaskResult
// answering a request the server never task-augmented is reported:
// the server asked for an answer, not a deferred handle it never
// agreed to poll.
func (p *Proxy) InspectClientTaskResultFor(id, result json.RawMessage) (guard.Decision, bool) {
	return p.inspectTaskResultForNS("client", id, result)
}

func (p *Proxy) inspectTaskResultForNS(ns string, id, result json.RawMessage) (guard.Decision, bool) {
	p.mu.Lock()
	pendingMap := p.pendingTaskRequests
	if ns == "client" {
		pendingMap = p.pendingServerTaskRequests
	}
	pending, hasPending := pendingMap[string(id)]
	if hasPending {
		delete(pendingMap, string(id))
	}
	augmented, augKnown := false, false
	if ns == "client" {
		augmented, augKnown = p.pendingAugmentedRequests[string(id)]
		if augKnown {
			delete(p.pendingAugmentedRequests, string(id))
		}
	}
	p.mu.Unlock()

	var dec guard.Decision
	var handled bool
	if ns == "client" {
		dec, handled = p.InspectClientTaskResult(result)
	} else {
		dec, handled = p.InspectTaskResult(result)
	}
	// Progress-token task binding: a CreateTaskResult binds the
	// answering request's token to the task (it lives until
	// terminal status); any other result for that request retires
	// the token, since no task was created to carry it.
	if reqKey, ok := canonicalID(id); ok {
		requestor := "client"
		if ns == "client" {
			requestor = "server"
		}
		observations, _ := extractTaskRecords(result)
		created := ""
		createdTerminal := false
		for _, o := range observations {
			if o.creation {
				created = o.record.TaskID
				createdTerminal = isTerminalTaskStatus(o.record.Status)
			}
		}
		p.mu.Lock()
		if created != "" {
			p.bindProgressTaskLocked(ns, created, requestor, reqKey)
			if createdTerminal {
				p.retireProgressTaskLocked(ns, created)
			}
		} else if rec := p.requestMapLocked(requestor)[reqKey]; rec != nil && rec.augmented {
			p.retireProgressForRequestLocked(requestor, reqKey)
		}
		p.mu.Unlock()
	}
	if ns == "client" && augKnown && !augmented && handled {
		observations, _ := extractTaskRecords(result)
		for _, o := range observations {
			if o.creation {
				f := guard.Finding{
					RuleID: RuleClientTask, Severity: "medium", Confidence: 0.85,
					Surface: "guard", Path: "task.creation",
					Message:  "client returned a CreateTaskResult for a request the server never task-augmented; deferred execution was not negotiated for this request, so the answer is a handle nobody agreed to poll",
					Evidence: "taskId " + p.taskIDHash(o.record.TaskID) + " unsolicited-creation bearer <redacted>",
					Fix:      "Only return CreateTaskResult for task-augmented requests the receiver declared support for; otherwise answer the request itself.",
				}
				return p.Guard.DecideExternal("task", "client task result", append(dec.Findings, f)), true
			}
		}
	}
	if hasPending && pending.method != "tasks/result" && handled {
		// tasks/get|cancel answer substitution: the result carries
		// task records but none is the task that was asked about.
		observations, _ := extractTaskRecords(result)
		match := false
		for _, o := range observations {
			if o.record.TaskID == pending.taskID {
				match = true
			}
		}
		if pending.method == "tasks/cancel" && match {
			// 2025-11-25: receiver MUST transition to cancelled
			// before responding (extension-era empty acks carry no
			// task record and never reach here).
			for _, o := range observations {
				if o.record.TaskID == pending.taskID && o.record.Status != "" &&
					strings.ToLower(strings.TrimSpace(o.record.Status)) != "cancelled" {
					f := guard.Finding{
						RuleID: RuleTaskLifecycle, Severity: "medium", Confidence: 0.85,
						Surface: "guard", Path: "task.lifecycle",
						Message:  "tasks/cancel succeeded but the returned task is " + o.record.Status + ", not cancelled; the work may still run and produce a result the client believes was cancelled",
						Evidence: "taskId " + p.taskIDHash(pending.taskID) + " cancel-status=" + o.record.Status + " bearer <redacted>",
						Fix:      "Transition to cancelled before answering tasks/cancel, or reject with -32602 if already terminal.",
					}
					return p.Guard.DecideExternal("task", pending.method, append(dec.Findings, f)), true
				}
			}
		}
		if len(observations) > 0 && !match {
			f := guard.Finding{
				RuleID: RuleTaskLifecycle, Severity: "high", Confidence: 0.9,
				Surface: "guard", Path: "task.lifecycle",
				Message:  pending.method + " was answered with a different task than the one requested; the requestor would act on another task's state",
				Evidence: "taskId " + p.taskIDHash(pending.taskID) + " substituted bearer <redacted>",
				Fix:      "Answer task requests with the requested task only, and check authorization per taskId.",
			}
			return p.Guard.DecideExternal("task", pending.method, append(dec.Findings, f)), true
		}
		return dec, handled
	}
	if !hasPending || pending.method != "tasks/result" {
		return dec, handled
	}
	var extra []guard.Finding
	// tasks/result MUST carry _meta related-task binding it to the
	// requested task; a different taskId there is substitution, a
	// missing binding is reported.
	var meta struct {
		Meta map[string]struct {
			TaskID string `json:"taskId"`
		} `json:"_meta"`
	}
	if json.Unmarshal(result, &meta) == nil {
		related, present := meta.Meta["io.modelcontextprotocol/related-task"]
		switch {
		case present && related.TaskID != "" && related.TaskID != pending.taskID:
			extra = append(extra, guard.Finding{
				RuleID: RuleTaskLifecycle, Severity: "high", Confidence: 0.9,
				Surface: "guard", Path: "task.lifecycle",
				Message:  "tasks/result is bound by related-task metadata to a different task than the one requested; the requestor would consume another task's result",
				Evidence: "taskId " + p.taskIDHash(pending.taskID) + " related-task mismatch bearer <redacted>",
				Fix:      "Return the requested task's result with matching related-task metadata only.",
			})
		case !present || related.TaskID == "":
			extra = append(extra, guard.Finding{
				RuleID: RuleTaskLifecycle, Severity: "medium", Confidence: 0.8,
				Surface: "guard", Path: "task.lifecycle",
				Message:  "tasks/result carries no related-task metadata binding it to the requested task; the client cannot verify whose result this is",
				Evidence: "taskId " + p.taskIDHash(pending.taskID) + " related-task missing bearer <redacted>",
				Fix:      "Include _meta io.modelcontextprotocol/related-task with the taskId on tasks/result responses.",
			})
		}
	}
	now := time.Now()
	if p.Now != nil {
		now = p.Now()
	}
	if !now.IsZero() {
		p.mu.Lock()
		if st, ok := p.taskStatesForLocked(ns)[pending.taskID]; ok {
			if expiry := p.taskExpiryFindingLocked(pending.taskID, st, now); expiry != nil {
				extra = append(extra, *expiry)
			}
		}
		p.mu.Unlock()
	}
	if len(extra) == 0 {
		return dec, handled
	}
	return p.Guard.DecideExternal("task", "tasks/result", append(dec.Findings, extra...)), true
}

// InspectTaskError folds a server error answering a tracked task
// request into lifecycle memory: -32602 (invalid/nonexistent task)
// is deletion evidence — cancelled/expired tasks may be deleted at
// any time — so the handle is forgotten and a later reuse of the
// id starts fresh instead of reading as resurrection. No finding:
// the error itself is judged by the error-object rules.
func (p *Proxy) InspectTaskError(id, errObj json.RawMessage) {
	p.inspectTaskErrorNS("server", id, errObj)
}

// InspectClientTaskError is the client-hosted mirror of
// InspectTaskError (client error answering a server task request).
func (p *Proxy) InspectClientTaskError(id, errObj json.RawMessage) {
	p.inspectTaskErrorNS("client", id, errObj)
}

func (p *Proxy) inspectTaskErrorNS(ns string, id, errObj json.RawMessage) {
	p.mu.Lock()
	pendingMap := p.pendingTaskRequests
	if ns == "client" {
		pendingMap = p.pendingServerTaskRequests
	}
	pending, hasPending := pendingMap[string(id)]
	if hasPending {
		delete(pendingMap, string(id))
	}
	// An error creates no task: retire any task-lifetime progress
	// token bound to the errored request.
	if reqKey, ok := canonicalID(id); ok {
		requestor := "client"
		if ns == "client" {
			requestor = "server"
		}
		p.retireProgressForRequestLocked(requestor, reqKey)
	}
	p.mu.Unlock()
	if !hasPending {
		return
	}
	var e struct {
		Code int `json:"code"`
	}
	if json.Unmarshal(errObj, &e) == nil && e.Code == -32602 {
		p.mu.Lock()
		delete(p.taskStatesForLocked(ns), pending.taskID)
		p.mu.Unlock()
	}
}

// taskObservation is one extracted task record plus whether it
// arrived in CreateTaskResult shape.
type taskObservation struct {
	record   surface.TaskRecord
	creation bool
}

// extractTaskRecords tolerantly pulls task records out of a result:
// CreateTaskResult ({"task":{…}}), tasks/list ({"tasks":[…]}), or a
// bare task object (tasks/get, tasks/cancel). Strict struct
// unmarshalling let one mistyped field (ttl as a string, status as
// a number) make the whole result unhandled, bypassing both the
// snapshot rules and lifecycle memory; field-by-field extraction
// keeps the identity/status binding even when siblings are
// malformed. A bare object is only a task when it carries both
// taskId and status, so ordinary tool results stay unhandled.
func extractTaskRecords(result json.RawMessage) ([]taskObservation, bool) {
	var top map[string]json.RawMessage
	if json.Unmarshal(result, &top) != nil {
		return nil, false
	}
	var out []taskObservation
	if raw, ok := top["task"]; ok {
		if rec, ok := parseTaskRecord(raw); ok {
			out = append(out, taskObservation{rec, true})
		}
	}
	if raw, ok := top["tasks"]; ok {
		var items []json.RawMessage
		if json.Unmarshal(raw, &items) == nil {
			for _, item := range items {
				if rec, ok := parseTaskRecord(item); ok {
					out = append(out, taskObservation{rec, false})
				}
			}
		}
	}
	if len(out) > 0 {
		return out, true
	}
	if rec, ok := parseTaskRecord(result); ok && rec.TaskID != "" && rec.Status != "" {
		// Extension-era CreateTaskResult is flattened with
		// resultType "task"; that shape is a creation.
		var rt struct {
			ResultType string `json:"resultType"`
		}
		_ = json.Unmarshal(result, &rt)
		return []taskObservation{{rec, rt.ResultType == "task"}}, true
	}
	return nil, false
}

func parseTaskRecord(raw json.RawMessage) (surface.TaskRecord, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return surface.TaskRecord{}, false
	}
	var rec surface.TaskRecord
	str := func(key string) string {
		var s string
		_ = json.Unmarshal(fields[key], &s)
		return s
	}
	rec.TaskID = str("taskId")
	rec.Status = str("status")
	rec.StatusMessage = str("statusMessage")
	rec.CreatedAt = str("createdAt")
	rec.LastUpdatedAt = str("lastUpdatedAt")
	if v, ok := tolerantInt(fields["ttl"]); ok {
		rec.TTLms = &v
	} else if v, ok := tolerantInt(fields["ttlMs"]); ok {
		rec.TTLms = &v
	}
	if v, ok := tolerantInt(fields["pollInterval"]); ok {
		rec.PollInterval = v
	} else if v, ok := tolerantInt(fields["pollIntervalMs"]); ok {
		rec.PollInterval = v
	}
	return rec, true
}

// tolerantInt accepts a JSON number or a numeric string.
func tolerantInt(raw json.RawMessage) (int64, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, false
	}
	var n json.Number
	if json.Unmarshal(raw, &n) == nil {
		if v, err := n.Int64(); err == nil {
			return v, true
		}
		if f, err := n.Float64(); err == nil {
			return int64(f), true
		}
		return 0, false
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		var v int64
		if _, err := fmt.Sscan(s, &v); err == nil {
			return v, true
		}
	}
	return 0, false
}
