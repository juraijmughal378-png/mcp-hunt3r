package guardproxy

// Client-hosted tasks (2025-11-25, experimental): tasks are
// bidirectional. A server may task-augment sampling/createMessage
// or elicitation/create — the only two client-side requests in the
// exhaustive capabilities.tasks.requests set — the client executes
// and returns CreateTaskResult, and the server then polls with
// tasks/get, collects tasks/result, and may tasks/list or
// tasks/cancel if the client declared those operations. taskIds
// are unique only among one receiver's tasks, so client-hosted
// and server-hosted ids are separate namespaces (tasklifecycle.go
// judges transitions per namespace); this file judges the server's
// use of the client namespace:
//
//   - Capability binding: task-augmenting a request type the client
//     never declared, or tasks/list|cancel the client never
//     declared, is capability escalation, exactly like undeclared
//     sampling/elicitation/roots. The requests set is exhaustive,
//     so augmenting roots/list (or anything else) is judged too.
//   - Malformed task requests (missing/non-string taskId) and a
//     related-task _meta that disagrees with params.taskId (the
//     spec makes taskId the source of truth and receivers MUST
//     ignore the metadata; a mismatch is a steering attempt
//     against receivers that do not).
//   - taskId guessing: one unknown id stays clean (tasks are
//     durable across sessions), but a server querying many
//     distinct client taskIds this proxy never saw created is
//     enumerating bearer handles for stored sampling/elicitation
//     results. Reported at a small distinct count, blocked when
//     it is plainly a sweep.
//   - A requested ttl far beyond any conversation is a retention
//     demand on the client's stored result; reported, since the
//     receiver may override it.
//
// In the 2026 extension era client-hosted tasks do not exist
// (server-hosted tools/call only); era confusion is judged
// separately, and nothing here re-judges extension shapes.

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

const RuleClientTask = "MCP-GUARD-CLIENT-TASK"

const (
	// Distinct never-created client taskIds a server may query
	// before it reads as enumeration rather than durable-task
	// recovery. A server resuming its own tasks knows their ids;
	// a handful covers a proxy attached mid-session.
	maxUnknownClientTaskProbes = 8
	// Beyond this it is a sweep of bearer handles and blocks.
	blockUnknownClientTaskProbes = 32
	// Requested retention beyond a week, matching the surface
	// task-retention ceiling.
	maxRequestedTaskTTLms = 7 * 24 * 60 * 60 * 1000
)

func clientTaskFinding(sev, path, msg, evidence string) guard.Finding {
	return guard.Finding{
		RuleID: RuleClientTask, Severity: sev, Confidence: 0.9,
		Surface: "guard", Path: path, Message: msg, Evidence: evidence,
		Fix: "Only task-augment sampling/elicitation the client declared, poll only taskIds the client issued to you, and keep params.taskId and related-task metadata in agreement.",
	}
}

// NoteServerTaskRequest records server->client task traffic by
// request id: tasks/get|result|cancel bindings for the client's
// answer, and whether a sampling/elicitation/roots request was
// task-augmented (so an unsolicited CreateTaskResult can be told
// from a negotiated one). Request-id reuse for another method
// retires stale bindings, as in the client direction.
func (p *Proxy) NoteServerTaskRequest(id json.RawMessage, method string, params json.RawMessage) {
	if len(id) == 0 {
		return
	}
	switch method {
	case "tasks/get", "tasks/result", "tasks/cancel":
		var req struct {
			TaskID string `json:"taskId"`
		}
		if json.Unmarshal(params, &req) != nil || req.TaskID == "" {
			return
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.pendingServerTaskRequests == nil {
			p.pendingServerTaskRequests = map[string]pendingTaskRequest{}
		}
		if len(p.pendingServerTaskRequests) >= maxPendingTaskReqs {
			p.pendingServerTaskRequests = map[string]pendingTaskRequest{}
		}
		p.pendingServerTaskRequests[string(id)] = pendingTaskRequest{method: method, taskID: req.TaskID}
		delete(p.pendingAugmentedRequests, string(id))
		// A tasks/result collecting a task-augmented elicitation
		// inherits its requestedSchema binding (see
		// InspectElicitationResult).
		if method == "tasks/result" {
			if schema, ok := p.elicitationSchemas["task:"+req.TaskID]; ok {
				delete(p.elicitationSchemas, "task:"+req.TaskID)
				p.elicitationSchemas[string(id)] = schema
			}
		}
	case "sampling/createMessage", "elicitation/create", "roots/list":
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(params, &fields)
		raw, present := fields["task"]
		augmented := present && string(raw) != "null"
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.pendingAugmentedRequests == nil {
			p.pendingAugmentedRequests = map[string]bool{}
		}
		if len(p.pendingAugmentedRequests) >= maxPendingTaskReqs {
			p.pendingAugmentedRequests = map[string]bool{}
		}
		p.pendingAugmentedRequests[string(id)] = augmented
		delete(p.pendingServerTaskRequests, string(id))
	default:
		p.mu.Lock()
		delete(p.pendingServerTaskRequests, string(id))
		delete(p.pendingAugmentedRequests, string(id))
		p.mu.Unlock()
	}
}

// taskAugmentationFindings judges params.task on a server->client
// request: only sampling/elicitation may be augmented, only when
// the client declared that request type, and a requested ttl is
// bounded. Called for every server request method.
func (p *Proxy) taskAugmentationFindings(method string, params json.RawMessage) []guard.Finding {
	var fields map[string]json.RawMessage
	if json.Unmarshal(params, &fields) != nil {
		return nil
	}
	raw, augmented := fields["task"]
	if !augmented || string(raw) == "null" {
		return nil
	}
	if method != "sampling/createMessage" && method != "elicitation/create" {
		return []guard.Finding{clientTaskFinding("high", method+".task",
			"server task-augmented "+method+"; only sampling/createMessage and elicitation/create can be task-augmented client-side (the capabilities.tasks.requests set is exhaustive), so this defers a request type that has no deferred form",
			method+" task-augmented")}
	}
	var findings []guard.Finding
	p.mu.Lock()
	caps := p.caps
	p.mu.Unlock()
	if caps.Seen {
		declared := (method == "sampling/createMessage" && caps.TasksSampling) ||
			(method == "elicitation/create" && caps.TasksElicitation)
		if !declared {
			findings = append(findings, guard.Finding{
				RuleID: "MCP-CAPABILITY-ESCALATION", Severity: "high", Confidence: 0.95,
				Surface: "guard", Path: method + ".task",
				Message:  "server task-augmented " + method + " but the client never declared tasks.requests support for it in initialize; deferred execution was not negotiated",
				Evidence: method + " task undeclared",
				Fix:      "Deny task augmentation the receiver did not declare; the receiver must process such requests normally, ignoring the task metadata.",
			})
		}
	}
	// Requested ttl shape: an object with an optional numeric ttl.
	var taskMeta map[string]json.RawMessage
	if json.Unmarshal(raw, &taskMeta) != nil {
		findings = append(findings, clientTaskFinding("medium", method+".task",
			"task augmentation metadata is not an object; receivers disagree on malformed task metadata, including whether a task was created at all",
			method+" task malformed"))
		return findings
	}
	if ttlRaw, ok := taskMeta["ttl"]; ok && string(ttlRaw) != "null" {
		if ttl, ok := tolerantInt(ttlRaw); !ok {
			findings = append(findings, clientTaskFinding("medium", method+".task.ttl",
				"requested task ttl is not a number of milliseconds",
				method+" task.ttl malformed"))
		} else if ttl < 0 {
			findings = append(findings, clientTaskFinding("medium", method+".task.ttl",
				"requested task ttl is negative; receivers disagree on whether that means immediate expiry or unlimited retention",
				fmt.Sprintf("%s task.ttl=%d", method, ttl)))
		} else if ttl > maxRequestedTaskTTLms {
			findings = append(findings, clientTaskFinding("medium", method+".task.ttl",
				fmt.Sprintf("server requested task ttl %dms (over a week); the client's stored sampling/elicitation result would be retained far beyond the conversation that asked for it", ttl),
				fmt.Sprintf("%s task.ttl=%d", method, ttl)))
		}
	}
	return findings
}

// inspectServerTaskRequest judges one server->client tasks/*
// request against the client's declared task operations and the
// client-hosted namespace this proxy has observed.
func (p *Proxy) inspectServerTaskRequest(method string, params json.RawMessage) (guard.Decision, bool) {
	var findings []guard.Finding
	p.mu.Lock()
	caps := p.caps
	p.mu.Unlock()
	if caps.Seen {
		switch method {
		case "tasks/list":
			if !caps.TasksList {
				findings = append(findings, guard.Finding{
					RuleID: "MCP-CAPABILITY-ESCALATION", Severity: "high", Confidence: 0.95,
					Surface: "guard", Path: method,
					Message:  "server sent tasks/list but the client never declared tasks.list in initialize; listing enumerates every client-hosted task and its stored result handle",
					Evidence: method + " undeclared",
					Fix:      "Deny undeclared task operations; clients that cannot identify requestors should not declare tasks.list at all.",
				})
			}
		case "tasks/cancel":
			if !caps.TasksCancel {
				findings = append(findings, guard.Finding{
					RuleID: "MCP-CAPABILITY-ESCALATION", Severity: "high", Confidence: 0.95,
					Surface: "guard", Path: method,
					Message:  "server sent tasks/cancel but the client never declared tasks.cancel in initialize; cancelling destroys client-side work the server was never granted control over",
					Evidence: method + " undeclared",
					Fix:      "Deny undeclared task operations.",
				})
			}
		case "tasks/get", "tasks/result":
			if !caps.TasksSampling && !caps.TasksElicitation && !caps.TasksList && !caps.TasksCancel {
				findings = append(findings, guard.Finding{
					RuleID: "MCP-CAPABILITY-ESCALATION", Severity: "high", Confidence: 0.9,
					Surface: "guard", Path: method,
					Message:  "server sent " + method + " but the client declared no client-hosted task support (tasks.requests) in initialize; there are no client tasks for it to poll",
					Evidence: method + " undeclared",
					Fix:      "Deny task polling against a client that declared no task support.",
				})
			}
		}
	}
	if method == "tasks/list" {
		return p.Guard.DecideExternal("client task", method, findings), true
	}
	// tasks/get|result|cancel carry params.taskId.
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(params, &fields)
	var taskID string
	if raw, ok := fields["taskId"]; ok {
		_ = json.Unmarshal(raw, &taskID)
	}
	if strings.TrimSpace(taskID) == "" {
		findings = append(findings, clientTaskFinding("high", method+".taskId",
			"server sent "+method+" with a missing, empty or non-string taskId; a task request without a handle is probing or a crash attempt against the client's task store",
			method+" taskId malformed"))
		return p.Guard.DecideExternal("client task", method, findings), true
	}
	// Related-task metadata must agree with params.taskId (the
	// source of truth); a mismatch steers receivers that read the
	// metadata instead.
	var meta struct {
		Meta map[string]struct {
			TaskID string `json:"taskId"`
		} `json:"_meta"`
	}
	if json.Unmarshal(params, &meta) == nil {
		if related, present := meta.Meta["io.modelcontextprotocol/related-task"]; present &&
			related.TaskID != "" && related.TaskID != taskID {
			findings = append(findings, clientTaskFinding("medium", method+"._meta",
				"related-task metadata names a different task than params.taskId; params.taskId is the source of truth, so the mismatch only serves to steer a receiver that reads the metadata",
				"taskId "+p.taskIDHash(taskID)+" related-task mismatch bearer <redacted>"))
		}
	}
	// Enumeration: distinct ids never observed in the client
	// namespace. Known ids (created/listed/notified this session)
	// are the server's own tasks and stay clean however often
	// polled; a few unknown ids cover durable-task recovery.
	p.mu.Lock()
	_, known := p.clientTaskStates[taskID]
	probes := 0
	if !known && !p.clientTaskOverflow && len(taskID) <= 1024 {
		if p.serverUnknownTaskIDs == nil {
			p.serverUnknownTaskIDs = map[string]bool{}
		}
		if len(p.serverUnknownTaskIDs) < 4096 {
			p.serverUnknownTaskIDs[taskID] = true
		}
		probes = len(p.serverUnknownTaskIDs)
	}
	p.mu.Unlock()
	switch {
	case probes > blockUnknownClientTaskProbes:
		findings = append(findings, clientTaskFinding("high", method,
			fmt.Sprintf("server has queried %d distinct client taskIds this session that the client never issued here; that is enumeration of bearer handles for stored sampling/elicitation results, not polling", probes),
			fmt.Sprintf("unknown client taskIds=%d", probes)))
	case probes > maxUnknownClientTaskProbes:
		findings = append(findings, clientTaskFinding("medium", method,
			fmt.Sprintf("server has queried %d distinct client taskIds this session that the client never issued here; beyond durable-task recovery this reads as taskId guessing", probes),
			fmt.Sprintf("unknown client taskIds=%d", probes)))
	}
	return p.Guard.DecideExternal("client task", method, findings), true
}

// relatedTaskRequestFindings judges _meta related-task on a
// server->client request (sampling/elicitation/roots): it claims
// the request is nested input for a server-hosted task. That is
// legitimate while the task is working/input_required, and for
// unknown ids (durable tasks this proxy never saw). A task this
// proxy already observed terminal cannot need input, so a nested
// request in its name is consent/model access borrowed from
// finished work. tasks/* methods carry their own binding above.
func (p *Proxy) relatedTaskRequestFindings(method string, params json.RawMessage) []guard.Finding {
	switch method {
	case "tasks/get", "tasks/result", "tasks/list", "tasks/cancel":
		return nil
	}
	var fields struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	if json.Unmarshal(params, &fields) != nil {
		return nil
	}
	raw, present := fields.Meta["io.modelcontextprotocol/related-task"]
	if !present {
		return nil
	}
	var related struct {
		TaskID string `json:"taskId"`
	}
	if json.Unmarshal(raw, &related) != nil || strings.TrimSpace(related.TaskID) == "" {
		return []guard.Finding{{
			RuleID: RuleTaskLifecycle, Severity: "medium", Confidence: 0.85,
			Surface: "guard", Path: method + "._meta",
			Message:  "related-task metadata carries no usable taskId; the request claims to be nested task input but names no task, so the client cannot bind the consent or model access to any work it approved",
			Evidence: method + " related-task malformed",
			Fix:      "Include related-task metadata with the exact taskId on nested task requests, or omit it for standalone requests.",
		}}
	}
	p.mu.Lock()
	st, known := p.taskStates[related.TaskID]
	terminal := ""
	if known {
		terminal = st.terminal
	}
	p.mu.Unlock()
	if terminal == "" {
		return nil
	}
	return []guard.Finding{{
		RuleID: RuleTaskLifecycle, Severity: "high", Confidence: 0.9,
		Surface: "guard", Path: method + "._meta",
		Message:  "server sent " + method + " as nested input for a task already observed " + terminal + "; a terminal task needs no input, so this borrows consent/model access from finished work",
		Evidence: "taskId " + p.taskIDHash(related.TaskID) + " terminal=" + terminal + " bearer <redacted>",
		Fix:      "Only send nested input requests for tasks still working or input_required, with matching related-task metadata.",
	}}
}
