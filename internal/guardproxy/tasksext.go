package guardproxy

// Modern tasks-extension client requests (MCP-ERA-CONFUSION,
// extended). Audit of prior coverage: legacy core tasks
// (2025-11-25) are judged by the task-lifecycle / client-task
// bindings, per-request clientCapabilities are parsed and bound
// to the originating request (modernmeta.go), and the closed
// cross-era client request set is judged (reqset.go) — but the
// tasks methods themselves were deliberately absent from that set
// (lifecycle.go) and nothing checked whether a modern client
// request using them declared the extension for that request.
// parseClientCapabilities also counted an extension key as
// declared whatever its value shape, so
// "io.modelcontextprotocol/tasks": null granted the extension.
//
// Verified against the primary spec (draft / 2026-07-28, SEP-2663
// tasks extension): tasks left the core protocol and became the
// io.modelcontextprotocol/tasks extension. The client declares it
// per request under clientCapabilities.extensions ({} = supported,
// no settings; the value is a settings object), the server
// advertises the same key in server/discover capabilities, and
// task creation is server-directed — a server must not return a
// task handle to a request that did not declare the extension
// (-32021 when it cannot serve without one). The extension's
// client methods are tasks/get, tasks/update and tasks/cancel;
// the legacy core methods tasks/result and tasks/list were
// removed (list cannot be scoped safely without sessions), and
// the legacy per-request params.task opt-in is gone (ignored).
// Client and server declarations are different permissions: this
// judges only the client's per-request declaration, never
// inferred from an earlier request (per-request capabilities).
//
// Judgement shape (report medium, never block — the peer may be
// probing fallback, and the client is the operator's own):
// established modern only (wire-established, or this request
// itself declares a modern protocolVersion); legacy, dual-era
// and unobserved stand down, legacy tasks/* keeps its own rules.
// Per-request, never a session latch: declaring the extension on
// one request grants nothing on the next. A malformed extension
// value (null/string/boolean/number/array) grants nothing.
// Missing or malformed clientCapabilities entirely stands down
// here — the _meta completeness finding stands alone, no
// double-report. Operator-stripped declarations (StripCaps) are
// not effective declarations. Legacy-only tasks/result|list on
// an established modern session report whether or not the
// extension is declared (they are not extension methods), as a
// single finding. Creation surface: legacy params.task
// augmentation on tools/call|prompts/get|resources/read without
// the extension declared in that request reports; with the
// extension declared it is the server's call and params.task is
// ignored, so it stays clean. Vendor task-like methods stay
// clean (exact matching). Evidence is method + missing
// extension only, never taskId or params content. Escalation
// stays with the existing bindings (taskId enumeration,
// lifecycle reuse).

import (
	"encoding/json"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

const tasksExtensionID = "io.modelcontextprotocol/tasks"

// modernTasksMethods are the tasks extension's client methods.
var modernTasksMethods = map[string]bool{
	"tasks/get": true, "tasks/update": true, "tasks/cancel": true,
}

// legacyTasksMethods were removed with core tasks in 2026-07-28.
var legacyTasksMethods = map[string]bool{
	"tasks/result": true, "tasks/list": true,
}

// legacyTaskAugmentable client requests carried params.task in
// the legacy era; creation is server-directed in the modern era.
var legacyTaskAugmentable = map[string]bool{
	"tools/call": true, "prompts/get": true, "resources/read": true,
}

func tasksExtFinding(method, msg, evidence string) guard.Finding {
	return guard.Finding{
		RuleID: RuleEraConfusion, Severity: "medium", Confidence: 0.9,
		Surface: "guard", Path: method, Message: msg, Evidence: evidence,
		Fix: "Declare io.modelcontextprotocol/tasks under clientCapabilities.extensions on every modern request that uses tasks/get|update|cancel ({} is enough); drop legacy tasks/result|list and params.task augmentation on modern sessions — creation is server-directed once the extension is declared.",
	}
}

// InspectClientTasksExtension judges one client request's use of
// the modern tasks extension against that request's own declared
// clientCapabilities. It must run before
// InspectClientRequestMeta records this request's era declaration
// (same ordering as InspectClientRequestSet). handled is false
// when nothing was judged. The finding is medium (report, not
// block) by design; callers must not block on this decision.
func (p *Proxy) InspectClientTasksExtension(id json.RawMessage, method string, params json.RawMessage) (guard.Decision, bool) {
	isModern := modernTasksMethods[method]
	isLegacy := legacyTasksMethods[method]
	if !isModern && !isLegacy && !legacyTaskAugmentable[method] &&
		method != "subscriptions/listen" {
		return guard.Decision{}, false // vendor and other methods: clean
	}
	// Creation surface only counts when params.task is actually
	// present and non-null (null augments nothing).
	augmented := false
	listenTasks := false
	if method == "subscriptions/listen" {
		var root struct {
			Notifications struct {
				TaskIDs []json.RawMessage `json:"taskIds"`
			} `json:"notifications"`
		}
		if json.Unmarshal(params, &root) == nil && len(root.Notifications.TaskIDs) > 0 {
			listenTasks = true
		}
		if !listenTasks {
			return guard.Decision{}, false
		}
	}
	if legacyTaskAugmentable[method] {
		var root map[string]json.RawMessage
		if json.Unmarshal(params, &root) == nil {
			if raw, ok := root["task"]; ok && string(raw) != "null" {
				augmented = true
			}
		}
		if !augmented {
			return guard.Decision{}, false
		}
	}
	// A dropped duplicate id is never forwarded; it binds and
	// reports nothing (same rule as _meta judging).
	key, hasID := canonicalID(id)
	p.mu.Lock()
	if hasID && p.dupDropDir == "client" && p.dupDropKey == key {
		p.mu.Unlock()
		return guard.Decision{}, false
	}
	wireModern, legacySeen := p.wireModern, p.legacySeen
	strip := p.StripCaps
	p.mu.Unlock()

	mm := parseModernMeta(params, strip)
	ownModern := mm.versionValid && mm.version >= "2026-07-28"
	if legacySeen || (!wireModern && !ownModern) {
		return guard.Decision{}, false // legacy/dual-era/unobserved stand down
	}
	// Legacy-only methods are not extension methods: report on an
	// established modern session regardless of declaration, once.
	if isLegacy {
		f := tasksExtFinding(method,
			"client sent "+method+" on a modern (2026-07-28) session; it is a legacy core-tasks request removed when tasks became the io.modelcontextprotocol/tasks extension (tasks/get|update|cancel), so a peer honouring it keeps legacy task state alive beside the stateless era — downgrade/confusion surface",
			method+" in modern era")
		return p.Guard.DecideExternal("client tasks extension", method, []guard.Finding{f}), true
	}
	// Missing/malformed clientCapabilities: the _meta completeness
	// finding stands alone; do not double-report the extension.
	if !mm.capsPresent || !mm.capsValid {
		return guard.Decision{}, false
	}
	if mm.caps.Extensions[tasksExtensionID] {
		return guard.Decision{}, false // declared (object value) for this request
	}
	// Distinguish absent from malformed for the message; both
	// grant nothing. Evidence never carries params content.
	declared := "without declaring"
	var root struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	if json.Unmarshal(params, &root) == nil {
		var caps struct {
			Extensions map[string]json.RawMessage `json:"extensions"`
		}
		if json.Unmarshal(root.Meta["io.modelcontextprotocol/clientCapabilities"], &caps) == nil {
			if _, ok := caps.Extensions[tasksExtensionID]; ok {
				declared = "with a malformed (non-object) declaration of"
			}
		}
	}
	var f guard.Finding
	if listenTasks {
		f = tasksExtFinding(method,
			"client requested task status notifications (subscriptions/listen notifications.taskIds) on a modern (2026-07-28) session "+declared+" io.modelcontextprotocol/tasks in that request's clientCapabilities.extensions; task notifications exist only under that extension, so streaming task state answers a capability this request did not declare",
			method+" taskIds without "+tasksExtensionID)
	} else if augmented {
		f = tasksExtFinding(method,
			"client task-augmented "+method+" (legacy params.task) on a modern (2026-07-28) session "+declared+" io.modelcontextprotocol/tasks in that request's clientCapabilities.extensions; modern task creation is server-directed and a server must not return a task handle to a request that did not declare the extension, so honouring the augmentation opens deferred execution nobody negotiated for this request",
			method+" task-augmented without "+tasksExtensionID)
	} else {
		f = tasksExtFinding(method,
			"client sent "+method+" on a modern (2026-07-28) session "+declared+" io.modelcontextprotocol/tasks in that request's clientCapabilities.extensions; the tasks methods exist only under that extension, declared per request and never inferred from an earlier request, so a peer honouring it acts on a capability this request did not declare",
			method+" without "+tasksExtensionID)
	}
	return p.Guard.DecideExternal("client tasks extension", method, []guard.Finding{f}), true
}

// --- Server side: extension-shaped results -------------------------
//
// Symmetric half (verified draft/2026-07-28, SEP-2663): creation is
// server-directed, but a server MUST NOT return CreateTaskResult
// (flattened, resultType "task") to a request that did not declare
// io.modelcontextprotocol/tasks on that request, regardless of
// earlier declarations; if it cannot serve without a task it must
// answer -32021 naming the extension, or fall back to a core
// result. CreateTaskResult answering an unsupported request type
// is an invalid response; the extension currently supports
// tools/call only. Audit gap: resultType "task" was flagged as an
// unknown discriminator (medium) even when declared, and nothing
// bound a task handle to the originating request's declaration, so
// an undeclared handle reached the client and deferred execution
// nobody negotiated for that request began.
//
// Judgement: bound to the originating request record's
// meta-judged clientCapabilities (per-request, StripCaps-effective;
// missing/malformed caps declare nothing). No originating record,
// a non-meta-judged (legacy/unobserved) request, or a dual-era
// session stands down — attribution is never guessed (a nil id
// binds only a single in-flight meta-judged request, as elsewhere).
// Undeclared handle and handle answering a core method other than
// tools/call block high (server is the untrusted side; blocking
// keeps the handle from the client). The legacy nested
// {"task":{...}} shape on a modern request is the same handle:
// high when undeclared/unsupported, medium when declared (wrong
// shape — modern CreateTaskResult is flattened). Vendor methods
// with the extension declared stay clean (extensions may define
// their own supported requests); evidence is method + missing
// extension only, never taskId or result content.

var coreClientMethods = map[string]bool{
	"initialize": true, "ping": true, "logging/setLevel": true,
	"tools/list": true, "tools/call": true,
	"prompts/list": true, "prompts/get": true,
	"resources/list": true, "resources/read": true,
	"resources/templates/list": true,
	"resources/subscribe":      true, "resources/unsubscribe": true,
	"completion/complete": true, "server/discover": true,
	"subscriptions/listen": true,
	"tasks/get":            true, "tasks/update": true, "tasks/cancel": true,
	"tasks/result": true, "tasks/list": true,
}

// InspectServerTasksExtensionResult judges a server result that is
// shaped as a tasks-extension CreateTaskResult against the
// originating client request's declared capabilities.
func (p *Proxy) InspectServerTasksExtensionResult(id, result json.RawMessage) (guard.Decision, bool) {
	var shape map[string]json.RawMessage
	if json.Unmarshal(result, &shape) != nil || shape == nil {
		return guard.Decision{}, false
	}
	var resultType string
	_ = json.Unmarshal(shape["resultType"], &resultType)
	flattened := resultType == "task"
	nested := false
	if raw, ok := shape["task"]; ok && !flattened {
		// Status present in any shape counts: a mistyped status
		// must not let a nested handle slip the binding.
		var taskFields map[string]json.RawMessage
		if json.Unmarshal(raw, &taskFields) == nil {
			if rec, ok := parseTaskRecord(raw); ok && rec.TaskID != "" {
				_, hasStatus := taskFields["status"]
				nested = hasStatus
			}
		}
	}
	if !flattened && !nested {
		return guard.Decision{}, false
	}
	p.mu.Lock()
	if p.legacySeen {
		p.mu.Unlock()
		return guard.Decision{}, false // dual-era/legacy stand down
	}
	var rec *requestRecord
	if len(id) > 0 {
		if key, ok := canonicalID(id); ok {
			rec = p.requestMapLocked("client")[key]
		}
	} else {
		for _, r := range p.requestMapLocked("client") {
			if r.metaJudged && r.state == reqInFlight {
				if rec != nil {
					rec = nil
					break
				}
				rec = r
			}
		}
	}
	if rec == nil || !rec.metaJudged {
		p.mu.Unlock()
		return guard.Decision{}, false // unobserved origin: never guess
	}
	method, declared := rec.method, rec.metaCaps.Extensions[tasksExtensionID]
	p.mu.Unlock()

	unsupported := coreClientMethods[method] && method != "tools/call"
	if declared && !unsupported && !nested {
		return guard.Decision{}, false // negotiated handle: clean
	}
	sev, msg := "high", ""
	switch {
	case !declared && unsupported:
		msg = "server returned a tasks-extension task handle (CreateTaskResult) answering " + method + ", which did not declare io.modelcontextprotocol/tasks in that request's clientCapabilities.extensions and is not a request type the extension supports (tools/call only); the server must fall back to a core result or answer -32021 naming the extension, never hand back a handle nobody negotiated for this request"
	case !declared:
		msg = "server returned a tasks-extension task handle (CreateTaskResult) answering " + method + ", which did not declare io.modelcontextprotocol/tasks in that request's clientCapabilities.extensions; creation is server-directed only within a per-request declaration (earlier declarations do not carry), so the server must fall back to a core result or answer -32021 naming the extension"
	case unsupported:
		msg = "server returned a tasks-extension task handle (CreateTaskResult) answering " + method + "; the extension currently supports tools/call only, so a task handle here is an invalid response that moves a core request into deferred execution outside the negotiated surface"
	default: // declared, supported, legacy nested shape
		sev = "medium"
		msg = "server returned a legacy nested CreateTaskResult ({\"task\":{...}}) answering " + method + " on a modern session; the tasks extension's CreateTaskResult is flattened with resultType \"task\", so clients disagree on whether this answer is a handle or a final result"
	}
	f := guard.Finding{
		RuleID: RuleEraConfusion, Severity: sev, Confidence: 0.9,
		Surface: "guard", Path: method, Message: msg,
		Evidence: method + " task handle without " + tasksExtensionID + " declared for that request",
		Fix:      "Return a task handle only to a tools/call that declared io.modelcontextprotocol/tasks in that request's clientCapabilities.extensions, flattened with resultType \"task\"; otherwise answer with the core result or -32021 naming io.modelcontextprotocol/tasks in requiredCapabilities.",
	}
	if declared && unsupported {
		f.Evidence = method + " task handle on unsupported request type"
	} else if declared {
		f.Evidence = method + " legacy nested task handle in modern era"
	}
	return p.Guard.DecideExternal("server tasks extension result", method, []guard.Finding{f}), true
}
