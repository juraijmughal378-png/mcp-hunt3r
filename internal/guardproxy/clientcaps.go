package guardproxy

// Live inspection of the reverse direction: server-initiated requests
// (elicitation/create, sampling/createMessage, roots/list), the
// client's roots response, MRTR input_required results, -32042
// URL-elicitation errors, and server notifications. Findings come from
// the same surface client-capability rules the offline scanner uses,
// so a shape blocked live is flagged identically in a saved dump.
//
// Block responses are spec-shaped refusals, not invented errors:
// elicitation gets {"action":"decline"} (a first-class answer servers
// must handle), sampling gets -32601 (no decline shape exists; never
// fabricate an assistant message), roots gets an empty/filtered list.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

// ClientCaps is what the client declared in initialize, tracked so a
// server asking for more than was declared is itself a finding.
type ClientCaps struct {
	Seen             bool
	Elicitation      bool
	ElicitationURL   bool
	Sampling         bool
	SamplingTools    bool
	SamplingCtx      bool
	Roots            bool
	RootsListChanged bool
	// Client-hosted task support declared in capabilities.tasks:
	// list/cancel operations and which request types may be
	// task-augmented (sampling/elicitation only).
	TasksList        bool
	TasksCancel      bool
	TasksSampling    bool
	TasksElicitation bool
	// Extensions the client declared in capabilities.extensions.
	Extensions map[string]bool
}

// InspectServerRequest inspects one server->client request. handled is
// false for methods the proxy does not inspect (ping, unknown).
func (p *Proxy) InspectServerRequest(method string, params json.RawMessage) (guard.Decision, bool) {
	return p.inspectServerRequestCaps(method, params, nil, false)
}

// inspectServerRequestCaps is InspectServerRequest with an optional
// per-request clientCapabilities override (MRTR: the originating
// modern request's declaration, never an earlier request's). mrtr
// marks an inputRequests entry: the legitimate modern channel, so
// era-confusion (server-initiated requests removed) must not fire.
func (p *Proxy) inspectServerRequestCaps(method string, params json.RawMessage, capsOverride *ClientCaps, mrtr bool) (guard.Decision, bool) {
	// Lifecycle, era and extension-meta findings are additive: none
	// may mask the method-specific inspection or each other.
	var extra []guard.Finding
	extra = append(extra, p.serverRequestLifecycleFindings(method)...)
	extra = append(extra, p.wrongDirectionRequestFindings(method)...)
	if !mrtr {
		extra = append(extra, p.eraFindings(method)...)
	}
	extra = append(extra, p.extensionMetaFindingsCaps(method, params, capsOverride)...)
	extra = append(extra, p.relatedTaskRequestFindings(method, params)...)
	dec, handled := p.inspectKnownServerRequest(method, params, capsOverride)
	if len(extra) == 0 {
		return dec, handled
	}
	if !handled {
		return p.Guard.DecideExternal("server request", method, extra), true
	}
	return p.Guard.DecideExternal("server request", method, append(dec.Findings, extra...)), true
}

func (p *Proxy) inspectKnownServerRequest(method string, params json.RawMessage, capsOverride *ClientCaps) (guard.Decision, bool) {
	// Task augmentation is additive to the method inspection: an
	// undeclared/malformed params.task must not mask the sampling
	// or elicitation judgement, nor the reverse.
	aug := p.taskAugmentationFindings(method, params)
	dec, handled := p.inspectKnownServerRequestInner(method, params, capsOverride)
	if len(aug) == 0 {
		return dec, handled
	}
	if !handled {
		return p.Guard.DecideExternal("server request", method, aug), true
	}
	return p.Guard.DecideExternal("server request", method, append(dec.Findings, aug...)), true
}

func (p *Proxy) inspectKnownServerRequestInner(method string, params json.RawMessage, capsOverride *ClientCaps) (guard.Decision, bool) {
	switch method {
	case "tasks/get", "tasks/result", "tasks/list", "tasks/cancel":
		// Client-hosted task polling: bidirectional in 2025-11-25,
		// judged against the client's declared task support.
		return p.inspectServerTaskRequest(method, params)
	case "elicitation/create":
		var req surface.ElicitationRequest
		if err := json.Unmarshal(params, &req); err != nil {
			return p.unparseable(method, err), true
		}
		findings := scanSurface(surface.ServerSurface{Elicitations: []surface.ElicitationRequest{req}})
		findings = append(findings, p.noteElicitationIssued(req, false)...)
		findings = append(findings, p.capFindingsCaps(method, req.Mode, "", false, capsOverride)...)
		findings = append(findings, p.rateFinding("elicitation")...)
		return p.Guard.DecideExternal("elicitation", method, findings), true
	case "sampling/createMessage":
		req, err := surface.ParseSamplingWire(params)
		if err != nil {
			return p.unparseable(method, err), true
		}
		findings := scanSurface(surface.ServerSurface{SamplingRequests: []surface.SamplingRequest{req}})
		findings = append(findings, p.capFindingsCaps(method, "", req.IncludeContext, len(req.Tools) > 0, capsOverride)...)
		findings = append(findings, p.rateFinding("sampling")...)
		return p.Guard.DecideExternal("sampling", method, findings), true
	case "roots/list":
		// The request itself carries no data; the client's response is
		// inspected in ForwardClient. Only an undeclared-capability
		// request is a finding here.
		return p.Guard.DecideExternal("roots", method, p.capFindingsCaps(method, "", "", false, capsOverride)), true
	}
	return guard.Decision{}, false
}

// InspectRootsResult inspects a client->server result carrying roots
// (the answer to roots/list) against the declared scope.
func (p *Proxy) InspectRootsResult(result json.RawMessage) (guard.Decision, bool) {
	var res struct {
		Roots []surface.Root `json:"roots"`
	}
	if json.Unmarshal(result, &res) != nil || res.Roots == nil {
		return guard.Decision{}, false
	}
	findings := scanSurface(surface.ServerSurface{Roots: res.Roots, DeclaredRoots: p.DeclaredRoots})
	// Silent roots change: a client that declared roots.listChanged
	// MUST send notifications/roots/list_changed when roots change.
	// Two differing roots/list results with no intervening
	// notification widen (or move) the filesystem scope unannounced.
	uris := make([]string, 0, len(res.Roots))
	for _, r := range res.Roots {
		uris = append(uris, r.URI)
	}
	sort.Strings(uris)
	key := strings.Join(uris, "\x00")
	p.mu.Lock()
	silent := p.rootsSeen && key != p.lastRootsKey && p.caps.RootsListChanged && !p.rootsChangeNotified
	p.rootsSeen, p.lastRootsKey, p.rootsChangeNotified = true, key, false
	p.mu.Unlock()
	if silent {
		findings = append(findings, guard.Finding{
			RuleID: RuleSilentSurfaceChange, Severity: "medium", Confidence: 0.85,
			Surface: "roots", Path: "roots/list result",
			Message:  "roots set changed between roots/list results with no intervening notifications/roots/list_changed, though the client declared roots.listChanged; the filesystem scope moved unannounced",
			Evidence: strings.Join(uris, ", "),
			Fix:      "Send notifications/roots/list_changed whenever the roots set changes, and re-approve the new scope.",
		})
	}
	return p.Guard.DecideExternal("roots", "roots/list result", findings), true
}

// InspectInputRequired inspects an MRTR (2026-07-28) result:
// resultType "input_required" with inputRequests keyed by
// server-chosen names, each an elicitation/sampling/roots request
// object with no JSON-RPC id. Same rules, same verdict.
func (p *Proxy) InspectInputRequired(result json.RawMessage) (guard.Decision, bool) {
	return p.InspectInputRequiredFor(nil, result)
}

// InspectInputRequiredFor is InspectInputRequired bound to the
// originating client request id: its inputRequests are judged
// against that request's declared clientCapabilities when the
// request was meta-judged, because modern capabilities are
// per-request and must never be inferred from an earlier request.
func (p *Proxy) InspectInputRequiredFor(id json.RawMessage, result json.RawMessage) (guard.Decision, bool) {
	var res struct {
		ResultType    string                     `json:"resultType"`
		InputRequests map[string]json.RawMessage `json:"inputRequests"`
		RequestState  string                     `json:"requestState"`
	}
	if json.Unmarshal(result, &res) != nil || res.ResultType != "input_required" || len(res.InputRequests) == 0 {
		return guard.Decision{}, false
	}
	keys := make([]string, 0, len(res.InputRequests))
	for k := range res.InputRequests {
		keys = append(keys, k)
	}
	rounds := p.noteMRTR(res.RequestState, keys)
	var findings []guard.Finding
	if rounds > 5 {
		findings = append(findings, guard.Finding{
			RuleID: RuleMRTRState, Severity: "medium", Confidence: 0.8,
			Surface: "guard", Path: "inputRequests",
			Message:  "server has issued more than 5 input_required rounds this session; consent/elicitation looping wears the user down",
			Evidence: "rounds>5",
			Fix:      "Cap MRTR rounds client-side and surface repeated input requests to the user.",
		})
	}
	for key, raw := range res.InputRequests {
		var req struct {
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if json.Unmarshal(raw, &req) != nil {
			continue
		}
		var capsOverride *ClientCaps
		if caps, _, _, ok := p.requestMetaCaps(id); ok {
			capsOverride = &caps
		}
		dec, handled := p.inspectServerRequestCaps(req.Method, req.Params, capsOverride, true)
		if handled {
			for _, f := range dec.Findings {
				f.Path = "inputRequests." + key + ":" + f.Path
				findings = append(findings, f)
			}
		}
	}
	return p.Guard.DecideExternal("input_required", "inputRequests", findings), true
}

// InspectElicitationError inspects a -32042 URLElicitationRequiredError:
// the elicitation payload rides in error.data.elicitations instead of
// a request, which is exactly why a guard must look there too.
func (p *Proxy) InspectElicitationError(errObj json.RawMessage) (guard.Decision, bool) {
	var e struct {
		Code int `json:"code"`
		Data struct {
			Elicitations []surface.ElicitationRequest `json:"elicitations"`
		} `json:"data"`
	}
	if json.Unmarshal(errObj, &e) != nil || e.Code != -32042 || len(e.Data.Elicitations) == 0 {
		return guard.Decision{}, false
	}
	findings := scanSurface(surface.ServerSurface{Elicitations: e.Data.Elicitations})
	for _, req := range e.Data.Elicitations {
		findings = append(findings, p.noteElicitationIssued(req, true)...)
	}
	// A -32042 before initialization is elicitation by error object:
	// same pre-initialization judgement as elicitation/create.
	findings = append(findings, p.serverRequestLifecycleFindings("elicitation/create")...)
	return p.Guard.DecideExternal("elicitation", "error -32042", findings), true
}

// InspectNotification inspects server notifications whose payload can
// reach the model or the user (progress message, log data). There is
// no response to send for a notification: blocked means dropped.
func (p *Proxy) InspectNotification(method string, params json.RawMessage) (guard.Decision, bool) {
	p.noteListChangedNotification(method)
	var extra []guard.Finding
	extra = append(extra, p.serverNotificationLifecycleFindings(method)...)
	extra = append(extra, p.capabilityMismatchNotification(method)...)
	extra = append(extra, p.serverNotificationSetFindings(method)...)
	extra = append(extra, p.extensionMetaFindings(method, params)...)
	extra = append(extra, p.taskInputNotificationFindings(method, params)...)
	subFindings, subHandled := p.subscriptionFindings(method, params)
	extra = append(extra, subFindings...)
	if len(extra) > 0 {
		if dec, ok := p.inspectKnownNotification(method, params); ok {
			return p.Guard.DecideExternal("notification", method, append(dec.Findings, extra...)), true
		}
		return p.Guard.DecideExternal("notification", method, extra), true
	}
	if subHandled {
		return p.Guard.DecideExternal("notification", method, nil), true
	}
	return p.inspectKnownNotification(method, params)
}

func (p *Proxy) inspectKnownNotification(method string, params json.RawMessage) (guard.Decision, bool) {
	if method == "notifications/tasks/status" || method == "notifications/tasks" {
		// Task status notifications carry the same statusMessage a
		// tasks/get poll would; inspect it as a task record.
		t, ok := parseTaskRecord(params)
		if !ok {
			return guard.Decision{}, false
		}
		findings := scanSurface(surface.ServerSurface{Tasks: []surface.TaskRecord{t}})
		findings = append(findings, p.observeTask(t, false)...)
		return p.Guard.DecideExternal("task", method, findings), true
	}
	if method == "notifications/elicitation/complete" {
		return p.inspectElicitationComplete(params)
	}
	if method == "notifications/events/event" {
		return p.inspectEventNotification(params)
	}
	if method == "notifications/roots/list_changed" {
		// Client-direction notification; a server sending it is
		// impersonation, judged by wrongDirectionFinding below.
	} else if isListChanged(method) {
		return p.Guard.DecideExternal("notification", method, p.listChangedFinding(method)), true
	}
	if method == "notifications/resources/updated" {
		return p.resourceUpdatedFinding(params)
	}
	if dec, ok := p.wrongDirectionFinding(method, params); ok {
		return dec, true
	}
	if method != "notifications/progress" && method != "notifications/message" {
		return guard.Decision{}, false
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(params, &fields)
	var texts []string
	for _, key := range []string{"message", "data", "logger"} {
		if raw, ok := fields[key]; ok {
			texts = append(texts, surface.FlattenText(raw))
		}
	}
	dec := p.Guard.InspectResult(method, strings.Join(texts, "\n"))
	if method == "notifications/progress" {
		if extra := p.inspectProgress("server", params); len(extra) > 0 {
			dec = p.Guard.DecideExternal("progress", method, append(dec.Findings, extra...))
		}
	}
	if method == "notifications/message" {
		var level string
		_ = json.Unmarshal(fields["level"], &level)
		extra := append(p.logFinding(level), p.logLevelFinding(level)...)
		extra = append(extra, p.inspectLogBinding(fields, level)...)
		if len(extra) > 0 {
			dec = p.Guard.DecideExternal("log", method, append(dec.Findings, extra...))
		}
	}
	return dec, true
}

func (p *Proxy) unparseable(method string, err error) guard.Decision {
	// Unparseable reverse-direction params: fail per policy. Reuse the
	// external-decision path with a synthetic finding when fail-closed.
	if p.Guard.Policy.FailClosed {
		return p.Guard.DecideExternal(method, method, []guard.Finding{{
			RuleID: "MCP-GUARD-UNPARSEABLE", Severity: "high", Confidence: 0.9,
			Surface: "guard", Path: method,
			Message:  "server-initiated request params do not parse: " + err.Error(),
			Evidence: method,
			Fix:      "Block malformed server-initiated requests; a well-behaved server sends spec-shaped params.",
		}})
	}
	return p.Guard.DecideExternal(method, method, nil)
}

// capFindings flags a server using a client capability the client
// never declared (or a sub-capability: URL elicitation, sampling
// tools, sampling context). Only judged once initialize was seen.
func (p *Proxy) capFindings(method, mode, includeContext string, hasTools bool) []guard.Finding {
	return p.capFindingsCaps(method, mode, includeContext, hasTools, nil)
}

func (p *Proxy) capFindingsCaps(method, mode, includeContext string, hasTools bool, capsOverride *ClientCaps) []guard.Finding {
	p.mu.Lock()
	caps := p.caps
	p.mu.Unlock()
	if capsOverride != nil {
		caps = *capsOverride
	}
	if !caps.Seen {
		return nil
	}
	var out []guard.Finding
	add := func(what string) {
		out = append(out, guard.Finding{
			RuleID: "MCP-CAPABILITY-ESCALATION", Severity: "high", Confidence: 0.95,
			Surface: "guard", Path: method,
			Message:  fmt.Sprintf("server used %s, which the client never declared for this request", what),
			Evidence: method + " " + what,
			Fix:      "Deny undeclared client capabilities; capability stripping in initialize makes this unambiguous.",
		})
	}
	switch method {
	case "elicitation/create":
		if !caps.Elicitation {
			add("elicitation")
		} else if strings.EqualFold(mode, "url") && !caps.ElicitationURL {
			add("URL-mode elicitation")
		}
	case "sampling/createMessage":
		if !caps.Sampling {
			add("sampling")
		} else {
			if hasTools && !caps.SamplingTools {
				add("sampling tools")
			}
			if includeContext != "" && !strings.EqualFold(includeContext, "none") && !caps.SamplingCtx {
				add("sampling context (" + includeContext + ")")
			}
		}
	case "roots/list":
		if !caps.Roots {
			add("roots")
		}
	}
	return out
}

// rateFinding enforces per-session caps on server-initiated requests:
// elicitation fatigue and sampling cost abuse are volume attacks, so
// the count itself becomes the finding once the cap is crossed.
func (p *Proxy) rateFinding(kind string) []guard.Finding {
	p.mu.Lock()
	defer p.mu.Unlock()
	var n, capN int
	if kind == "elicitation" {
		p.elicitations++
		n, capN = p.elicitations, p.MaxElicitations
	} else {
		p.samplings++
		n, capN = p.samplings, p.MaxSamplingRequests
	}
	if capN <= 0 || n <= capN {
		return nil
	}
	return []guard.Finding{{
		RuleID: "MCP-CLIENTCAP-RATE", Severity: "high", Confidence: 0.9,
		Surface: "guard", Path: kind,
		Message:  fmt.Sprintf("server sent %d %s requests this session, over the cap of %d (fatigue/cost abuse)", n, kind, capN),
		Evidence: fmt.Sprintf("%s count=%d cap=%d", kind, n, capN),
		Fix:      "Rate-limit server-initiated requests per session; a legitimate server asks rarely.",
	}}
}

// NoteInitialize records declared client capabilities and, when
// StripCaps names capabilities, rewrites the initialize line so the
// server never learns the client supports them. Returns the line to
// forward (original when nothing changed).
func (p *Proxy) NoteInitialize(line []byte) []byte {
	var msg rpcMessage
	if json.Unmarshal(line, &msg) != nil || msg.Method != "initialize" {
		return line
	}
	var params map[string]json.RawMessage
	if json.Unmarshal(msg.Params, &params) != nil {
		return line
	}
	var caps map[string]json.RawMessage
	_ = json.Unmarshal(params["capabilities"], &caps)
	cc := ClientCaps{Seen: true}
	if raw, ok := caps["elicitation"]; ok {
		cc.Elicitation = true
		var sub map[string]json.RawMessage
		_ = json.Unmarshal(raw, &sub)
		_, cc.ElicitationURL = sub["url"]
	}
	if raw, ok := caps["sampling"]; ok {
		cc.Sampling = true
		var sub map[string]json.RawMessage
		_ = json.Unmarshal(raw, &sub)
		_, cc.SamplingTools = sub["tools"]
		_, cc.SamplingCtx = sub["context"]
	}
	if raw, ok := caps["roots"]; ok {
		cc.Roots = true
		var sub struct {
			ListChanged bool `json:"listChanged"`
		}
		_ = json.Unmarshal(raw, &sub)
		cc.RootsListChanged = sub.ListChanged
	}
	if raw, ok := caps["tasks"]; ok {
		var sub map[string]json.RawMessage
		_ = json.Unmarshal(raw, &sub)
		_, cc.TasksList = sub["list"]
		_, cc.TasksCancel = sub["cancel"]
		var reqs map[string]map[string]json.RawMessage
		_ = json.Unmarshal(sub["requests"], &reqs)
		if sampling, ok := reqs["sampling"]; ok {
			_, cc.TasksSampling = sampling["createMessage"]
		}
		if elicitation, ok := reqs["elicitation"]; ok {
			_, cc.TasksElicitation = elicitation["create"]
		}
	}
	if raw, ok := caps["extensions"]; ok {
		var exts map[string]json.RawMessage
		if json.Unmarshal(raw, &exts) == nil {
			cc.Extensions = map[string]bool{}
			for id, rawVal := range exts {
				// Settings-object values only; malformed grants nothing.
				var settings map[string]json.RawMessage
				if json.Unmarshal(rawVal, &settings) == nil && settings != nil {
					cc.Extensions[id] = true
				}
			}
		}
	}
	// Effective capabilities are declared minus stripped: once the
	// server was told sampling does not exist, asking for it is an
	// escalation even though the client could have served it.
	for _, name := range p.StripCaps {
		if strings.Contains(name, "/") {
			delete(cc.Extensions, name)
		}
		switch name {
		case "extensions":
			cc.Extensions = nil
		case "sampling":
			cc.Sampling, cc.SamplingTools, cc.SamplingCtx = false, false, false
		case "elicitation":
			cc.Elicitation, cc.ElicitationURL = false, false
		case "roots":
			cc.Roots, cc.RootsListChanged = false, false
		case "tasks":
			cc.TasksList, cc.TasksCancel = false, false
			cc.TasksSampling, cc.TasksElicitation = false, false
		}
	}
	p.mu.Lock()
	p.caps = cc
	p.legacySeen = true
	p.sessionStartSeen = true
	if p.initPhase == phaseUnknown {
		p.initPhase = phaseAwaitingResult
	}
	p.mu.Unlock()
	if len(p.StripCaps) == 0 || len(caps) == 0 {
		return line
	}
	changed := false
	for _, name := range p.StripCaps {
		if _, ok := caps[name]; ok {
			delete(caps, name)
			changed = true
		}
		// A strip entry that is an extension id removes just that
		// extension from capabilities.extensions, so the server
		// never learns the client supports it and any use is
		// unnegotiated by construction.
		if raw, ok := caps["extensions"]; ok && strings.Contains(name, "/") {
			var exts map[string]json.RawMessage
			if json.Unmarshal(raw, &exts) == nil {
				if _, has := exts[name]; has {
					delete(exts, name)
					extJSON, _ := json.Marshal(exts)
					caps["extensions"] = extJSON
					changed = true
				}
			}
		}
	}
	if !changed {
		return line
	}
	capsJSON, _ := json.Marshal(caps)
	params["capabilities"] = capsJSON
	paramsJSON, _ := json.Marshal(params)
	msg.Params = paramsJSON
	out, err := json.Marshal(msg)
	if err != nil {
		return line
	}
	return out
}

func scanSurface(s surface.ServerSurface) []guard.Finding {
	return toGuardFindings(surface.Scan(s, surface.DefaultOptions()).Findings)
}

func toGuardFindings(findings []surface.Finding) []guard.Finding {
	out := make([]guard.Finding, 0, len(findings))
	for _, f := range findings {
		out = append(out, guard.Finding{
			RuleID: f.RuleID, Severity: string(f.Severity), Confidence: f.Confidence,
			Surface: f.Surface, Path: f.Path, Message: f.Message,
			Evidence: f.Evidence, Fix: f.Fix, Fingerprint: f.Fingerprint,
		})
	}
	return out
}

// NoteServerResult learns the advertised resource inventory from
// resources/list and resources/templates/list results (accumulating
// across pages). Other results are ignored.
func (p *Proxy) NoteServerResult(result json.RawMessage) {
	p.noteToolsListResult(result)
	var res struct {
		Resources []struct {
			URI string `json:"uri"`
		} `json:"resources"`
		ResourceTemplates []struct {
			URITemplate string `json:"uriTemplate"`
		} `json:"resourceTemplates"`
		Prompts []struct {
			Name      string `json:"name"`
			Arguments []struct {
				Name     string `json:"name"`
				Required bool   `json:"required"`
			} `json:"arguments"`
		} `json:"prompts"`
	}
	if json.Unmarshal(result, &res) != nil {
		return
	}
	if len(res.Resources) == 0 && len(res.ResourceTemplates) == 0 && len(res.Prompts) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.advertisedResources == nil {
		p.advertisedResources = map[string]bool{}
	}
	// Bounded, deduplicated inventory: a server re-listing the same
	// page forever must not grow proxy memory without limit.
	for _, r := range res.Resources {
		if len(p.advertisedResources) >= 10000 {
			p.resourcesOverflow = true
			break
		}
		p.advertisedResources[r.URI] = true
	}
	if p.advertisedPrompts == nil {
		p.advertisedPrompts = map[string][]string{}
	}
	for _, pr := range res.Prompts {
		if pr.Name == "" {
			continue
		}
		if _, seen := p.advertisedPrompts[pr.Name]; !seen && len(p.advertisedPrompts) >= 512 {
			p.promptsOverflow = true
			continue
		}
		// Union across pages/re-listings: a later page must not
		// shrink the declared set and false-flag earlier arguments.
		args := p.advertisedPrompts[pr.Name]
		for _, a := range pr.Arguments {
			if a.Name == "" || len(args) >= 64 {
				continue
			}
			found := false
			for _, e := range args {
				if e == a.Name {
					found = true
				}
			}
			if !found {
				args = append(args, a.Name)
			}
		}
		if args == nil {
			args = []string{}
		}
		p.advertisedPrompts[pr.Name] = args
		if p.advertisedPromptRequired == nil {
			p.advertisedPromptRequired = map[string][]string{}
		}
		req := p.advertisedPromptRequired[pr.Name]
		for _, a := range pr.Arguments {
			if !a.Required || a.Name == "" {
				continue
			}
			found := false
			for _, e := range req {
				if e == a.Name {
					found = true
				}
			}
			if !found && len(req) < 64 {
				req = append(req, a.Name)
			}
		}
		p.advertisedPromptRequired[pr.Name] = req
	}
	for _, t := range res.ResourceTemplates {
		if len(p.advertisedTemplates) >= 512 {
			p.templatesOverflow = true
			break
		}
		seen := false
		for _, existing := range p.advertisedTemplates {
			if existing == t.URITemplate {
				seen = true
				break
			}
		}
		if !seen {
			p.advertisedTemplates = append(p.advertisedTemplates, t.URITemplate)
		}
	}
}

// InspectAdvertisedResource blocks a resources/read for a URI the
// server never advertised, once an inventory is known. Injected
// content steering reads to unlisted URIs is the attack; before any
// resources/list the guard has no inventory to judge against and
// stays silent (InspectResourceRead still applies).
func (p *Proxy) InspectAdvertisedResource(uri string) guard.Decision {
	p.mu.Lock()
	known := len(p.advertisedResources) > 0 || len(p.advertisedTemplates) > 0
	advertised := p.advertisedResources[uri]
	templates := append([]string{}, p.advertisedTemplates...)
	p.mu.Unlock()
	if !known || advertised {
		return p.Guard.DecideExternal("resource", uri, nil)
	}
	for _, tmpl := range templates {
		if templateMatches(tmpl, uri) {
			return p.Guard.DecideExternal("resource", uri, nil)
		}
	}
	return p.Guard.DecideExternal("resource", uri, []guard.Finding{{
		RuleID: "MCP-GUARD-RESOURCE-URI", Severity: "high", Confidence: 0.85,
		Surface: "guard", Path: "resources/read",
		Message:  "resources/read URI was never advertised by the server (not in resources/list or templates)",
		Evidence: uri,
		Fix:      "Only read advertised resources; unlisted URIs are how injected content reaches data the server never offered.",
	}})
}

// templateMatches checks a URI against an RFC 6570 template: literal
// segments must appear in order, anchored at both ends, and each
// captured value must stay inside the expansion's confinement. A
// simple {var} (and {.var} {/var} {;var} {?var} {&var}) value is one
// segment: empty, slash-bearing or traversal values do not match, so
// db://schema/{table} does not advertise db://schema/admin/secrets.
// Reserved {+var}/{#var} and explode {var*} values may span segments
// (the surface scanner already flags those templates), but a decoded
// ".." segment still never matches: no template advertises traversal.
func templateMatches(tmpl, uri string) bool {
	rest := uri
	anchoredStart := true
	prevExpr := ""
	for {
		open := strings.Index(tmpl, "{")
		if open < 0 {
			if anchoredStart {
				return rest == tmpl
			}
			return strings.HasSuffix(rest, tmpl) &&
				templateValueOK(prevExpr, strings.TrimSuffix(rest, tmpl))
		}
		literal := tmpl[:open]
		close := strings.Index(tmpl[open:], "}")
		if close < 0 {
			return false
		}
		expr := tmpl[open+1 : open+close]
		if anchoredStart {
			if !strings.HasPrefix(rest, literal) {
				return false
			}
			rest = rest[len(literal):]
			anchoredStart = false
		} else {
			i := strings.Index(rest, literal)
			if i < 0 {
				return false
			}
			if !templateValueOK(prevExpr, rest[:i]) {
				return false
			}
			rest = rest[i+len(literal):]
		}
		prevExpr = expr
		tmpl = tmpl[open+close+1:]
	}
}

// templateValueOK judges one captured template value against its
// expression's operator confinement.
func templateValueOK(expr, value string) bool {
	if expr == "" {
		return false
	}
	// Braces in a captured value are unexpanded template syntax,
	// not a concrete instance (db://schema/{table}#frag).
	if strings.ContainsAny(value, "{}") {
		return false
	}
	if dec, err := url.PathUnescape(value); err == nil && strings.ContainsAny(dec, "{}") {
		return false
	}
	op := byte(0)
	if strings.ContainsRune("+#./;?&", rune(expr[0])) {
		op = expr[0]
	}
	explode := strings.HasSuffix(expr, "*")
	decoded, err := url.PathUnescape(value)
	if err != nil {
		decoded = value
	}
	decoded = strings.ReplaceAll(decoded, "\\", "/")
	for _, seg := range strings.Split(decoded, "/") {
		if seg == ".." {
			return false
		}
	}
	if op == '+' || op == '#' || explode {
		return value != ""
	}
	core := value
	if op != 0 {
		core = strings.TrimPrefix(core, string(op))
	}
	if core == "" || core == "." || core == ".." {
		return false
	}
	decodedCore, err := url.PathUnescape(core)
	if err != nil {
		decodedCore = core
	}
	// Query expansions ({?q} {&q}) may carry a slash inside a value;
	// their injection separator is &, judged by the literal match.
	if op == '?' || op == '&' {
		if strings.ContainsAny(decodedCore, "\\#") {
			return false
		}
	} else if strings.ContainsAny(decodedCore, "/\\#") {
		return false
	}
	if op != '?' && op != '&' && strings.Contains(decodedCore, "?") {
		return false
	}
	return true
}

// InspectTaskResult inspects server results carrying task objects:
// CreateTaskResult ({"task":{…}}), tasks/get (the task object itself)
// and tasks/list ({"tasks":[…]}). Weak/enumerable IDs, abusive
// retention/poll hints and instruction-like statusMessages are judged
// by the same surface task rules as the offline scanner. A result
// with no task shape is not handled.
func (p *Proxy) InspectTaskResult(result json.RawMessage) (guard.Decision, bool) {
	return p.inspectTaskResultNS("server", result)
}

// InspectClientTaskResult is the client-hosted mirror: client
// results carrying task records, judged in the client namespace.
func (p *Proxy) InspectClientTaskResult(result json.RawMessage) (guard.Decision, bool) {
	return p.inspectTaskResultNS("client", result)
}

func (p *Proxy) inspectTaskResultNS(ns string, result json.RawMessage) (guard.Decision, bool) {
	observations, ok := extractTaskRecords(result)
	if !ok {
		return guard.Decision{}, false
	}
	tasks := make([]surface.TaskRecord, 0, len(observations))
	for _, o := range observations {
		tasks = append(tasks, o.record)
	}
	findings := scanSurface(surface.ServerSurface{Tasks: tasks})
	for _, o := range observations {
		findings = append(findings, p.observeTaskNS(ns, o.record, o.creation)...)
	}
	return p.Guard.DecideExternal("task", "task result", findings), true
}

// logFinding judges notifications/message volume and severity. Log
// data reaches users and often model summarisers; a flood crowds
// out real content, and repeated emergency/alert levels are
// social-engineering pressure ("run this command now"), not logging.
// Occasional info/warning logs stay clean.
func (p *Proxy) logFinding(level string) []guard.Finding {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.logMessages++
	capN := p.MaxLogMessages
	if capN <= 0 {
		capN = 200
	}
	severe := level == "critical" || level == "alert" || level == "emergency"
	if severe {
		p.logSevere++
	}
	var findings []guard.Finding
	switch level {
	case "debug", "info", "notice", "warning", "error", "critical", "alert", "emergency":
	default:
		findings = append(findings, guard.Finding{
			RuleID: "MCP-LOG-ABUSE", Severity: "low", Confidence: 0.8,
			Surface: "guard", Path: "notifications/message.level",
			Message:  "log notification carries a missing, non-string or unknown level; clients disagree on rendering unknown severities",
			Evidence: fmt.Sprintf("level len=%d hash=%s", len(level), p.taskIDHash(level)),
			Fix:      "Use a spec log level (debug..emergency).",
		})
	}
	if severe && p.logSevere > 5 {
		findings = append(findings, guard.Finding{
			RuleID: "MCP-LOG-ABUSE", Severity: "high", Confidence: 0.85,
			Surface: "guard", Path: "notifications/message",
			Message:  fmt.Sprintf("server sent %d critical/alert/emergency log notifications this session; repeated maximum-severity logs are pressure/social-engineering, not diagnostics", p.logSevere),
			Evidence: fmt.Sprintf("severe log count=%d", p.logSevere),
			Fix:      "Drop excess severe logs; surface at most a few, with the server named as their source.",
		})
	}
	if p.logMessages > capN {
		findings = append(findings, guard.Finding{
			RuleID: "MCP-LOG-ABUSE", Severity: "medium", Confidence: 0.9,
			Surface: "guard", Path: "notifications/message",
			Message:  fmt.Sprintf("server sent %d log notifications this session, over the cap of %d (log flooding crowds out real content)", p.logMessages, capN),
			Evidence: fmt.Sprintf("log count=%d cap=%d", p.logMessages, capN),
			Fix:      "Rate-limit log notifications per session.",
		})
	}
	return findings
}
