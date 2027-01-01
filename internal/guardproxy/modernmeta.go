package guardproxy

// Modern per-request _meta completeness and clientCapabilities
// binding (MCP-ERA-CONFUSION / MCP-CAPABILITY-ESCALATION, extended).
// Audit of prior coverage: NoteClientRequestMeta only recorded that
// some request once carried io.modelcontextprotocol/protocolVersion
// (a session boolean plus a silently overwritten negotiatedVersion).
// The guard never parsed io.modelcontextprotocol/clientCapabilities,
// never judged a request missing the required _meta fields once the
// modern era was established on the wire, and judged MRTR
// input_required elicitation/sampling/roots against legacy
// initialize capabilities only — in a modern session caps.Seen is
// false, so a server could elicit/sample/list roots the client
// never declared for that request and no capability finding fired.
// StripCaps likewise only rewrote initialize, so a stripped
// capability was re-declared to the server on every modern request.
//
// Verified against the primary spec (draft / 2026-07-28): every
// client request MUST carry params._meta with
// io.modelcontextprotocol/protocolVersion (string) and
// io.modelcontextprotocol/clientCapabilities (object, {} valid);
// io.modelcontextprotocol/clientInfo is SHOULD-only (name+version
// required when present). Missing a required field is malformed and
// the server MUST reject -32602; a present-but-unsupported version
// is -32022 with data.supported/requested; needing an undeclared
// capability is -32021 with data.requiredCapabilities. Capabilities
// are per-request: servers MUST NOT infer them from prior requests,
// so a capability dropped on a later request is not usable for that
// request. Each request's version is judged independently (a flip
// between supported modern versions is allowed); notifications carry
// no such requirement, and server/discover / subscriptions/listen
// are ordinary client requests under the same rule.
//
// Judgement shape: completeness is judged only once the modern era
// was established on the wire by a client request carrying a valid
// modern protocolVersion (a benchmark era pin or a discover result
// alone does not manufacture findings against bare requests), and
// stands down after a legacy initialize (discover-then-fallback is
// legitimate probing). The client is the operator's own, so missing
// or malformed _meta reports medium and never blocks; the blocking
// judgement is the server side — MRTR input requests are bound to
// the originating request's declared clientCapabilities (missing or
// malformed caps declare nothing), and -32021/-32022 errors that
// contradict what that request actually declared are findings.

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

func eraFinding(sev, path, msg, evidence string) guard.Finding {
	return guard.Finding{
		RuleID: RuleEraConfusion, Severity: sev, Confidence: 0.9,
		Surface: "guard", Path: path, Message: msg, Evidence: evidence,
		Fix: "Send io.modelcontextprotocol/protocolVersion and io.modelcontextprotocol/clientCapabilities in params._meta on every modern request; servers must reject missing required _meta (-32602), unsupported versions (-32022) and undeclared-capability needs (-32021) instead of assuming defaults.",
	}
}

// modernMeta is the parsed per-request _meta of one client request.
type modernMeta struct {
	versionPresent bool
	versionValid   bool // valid YYYY-MM-DD string
	version        string
	capsPresent    bool
	capsValid      bool // object shape (subfield malformations listed)
	caps           ClientCaps
	capKeys        map[string]bool // declared top-level capability keys
	malformed      []string        // malformed capability subfields
	infoPresent    bool
	infoValid      bool
}

func parseModernMeta(params json.RawMessage, strip []string) modernMeta {
	var root struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	var mm modernMeta
	if json.Unmarshal(params, &root) != nil || root.Meta == nil {
		return mm
	}
	if raw, ok := root.Meta["io.modelcontextprotocol/protocolVersion"]; ok {
		mm.versionPresent = true
		var v string
		if json.Unmarshal(raw, &v) == nil && validVersionString(v) {
			mm.versionValid, mm.version = true, v
		}
	}
	if raw, ok := root.Meta["io.modelcontextprotocol/clientCapabilities"]; ok {
		mm.capsPresent = true
		mm.caps, mm.capKeys, mm.malformed, mm.capsValid = parseClientCapabilities(raw, strip)
	}
	if raw, ok := root.Meta["io.modelcontextprotocol/clientInfo"]; ok {
		mm.infoPresent = true
		var info struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if json.Unmarshal(raw, &info) == nil && info.Name != "" && info.Version != "" {
			mm.infoValid = true
		}
	}
	return mm
}

// parseClientCapabilities reduces a clientCapabilities object to the
// effective ClientCaps the guard judges against: declared minus
// operator-stripped. Modern shape: elicitation {form,url}, sampling
// {context,tools}, roots {}, extensions {id: {}}, experimental
// ignored; there is no core tasks field (tasks is the
// io.modelcontextprotocol/tasks extension). A present elicitation
// object counts as form-capable (legacy elicitation:{} meant form;
// refusing form elicitation the client arguably declared would be a
// false positive), url requires the url subkey. Malformed subfields
// grant nothing.
func parseClientCapabilities(raw json.RawMessage, strip []string) (ClientCaps, map[string]bool, []string, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return ClientCaps{Seen: true}, nil, nil, false
	}
	cc := ClientCaps{Seen: true}
	keys := map[string]bool{}
	var malformed []string
	sub := func(name string) (map[string]json.RawMessage, bool) {
		rawSub, ok := fields[name]
		if !ok {
			return nil, false
		}
		keys[name] = true
		var m map[string]json.RawMessage
		if json.Unmarshal(rawSub, &m) != nil || m == nil {
			malformed = append(malformed, name)
			return nil, true
		}
		return m, true
	}
	if m, present := sub("elicitation"); present && m != nil {
		cc.Elicitation = true
		_, cc.ElicitationURL = m["url"]
	}
	if m, present := sub("sampling"); present && m != nil {
		cc.Sampling = true
		_, cc.SamplingTools = m["tools"]
		_, cc.SamplingCtx = m["context"]
	}
	if m, present := sub("roots"); present && m != nil {
		cc.Roots = true
		var r struct {
			ListChanged bool `json:"listChanged"`
		}
		_ = json.Unmarshal(fields["roots"], &r)
		cc.RootsListChanged = r.ListChanged
	}
	if m, present := sub("extensions"); present && m != nil {
		cc.Extensions = map[string]bool{}
		for id, raw := range m {
			// An extension value is a settings object ({} =
			// supported); a malformed value grants nothing.
			var settings map[string]json.RawMessage
			if json.Unmarshal(raw, &settings) == nil && settings != nil {
				cc.Extensions[id] = true
			}
		}
	}
	// Legacy core tasks (2025-11-25) parse here too; modern clients
	// declare tasks via extensions instead. NoteInitialize keeps its
	// own legacy parse, whose malformed-value leniency is preserved.
	if m, present := sub("tasks"); present && m != nil {
		_, cc.TasksList = m["list"]
		_, cc.TasksCancel = m["cancel"]
		var reqs map[string]map[string]json.RawMessage
		_ = json.Unmarshal(m["requests"], &reqs)
		if s, ok := reqs["sampling"]; ok {
			_, cc.TasksSampling = s["createMessage"]
		}
		if e, ok := reqs["elicitation"]; ok {
			_, cc.TasksElicitation = e["create"]
		}
	}
	for _, name := range strip {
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
		if _, ok := fields[name]; ok {
			delete(keys, name)
		}
	}
	sort.Strings(malformed)
	return cc, keys, malformed, true
}

// InspectClientRequestMeta judges one client request's modern _meta
// completeness and binds its declared clientCapabilities to the
// request's lifecycle record, so MRTR input requests and
// -32021/-32022 errors answering it are judged against what this
// request declared — never against an earlier request's declaration.
// handled is false when nothing was judged (legacy/unobserved era,
// initialize, dropped duplicate).
func (p *Proxy) InspectClientRequestMeta(id json.RawMessage, method string, params json.RawMessage) (guard.Decision, bool) {
	if method == "initialize" {
		return guard.Decision{}, false
	}
	key, hasID := canonicalID(id)
	p.mu.Lock()
	if hasID && p.dupDropDir == "client" && p.dupDropKey == key {
		p.mu.Unlock()
		return guard.Decision{}, false // dropped duplicate: never forwarded, binds nothing
	}
	wireModern, legacy := p.wireModern, p.legacySeen
	discoverVersions := p.discoverVersions
	p.mu.Unlock()

	mm := parseModernMeta(params, p.StripCaps)
	modernVersion := mm.versionValid && mm.version >= "2026-07-28"
	// This request itself establishes the wire-modern era when it
	// carries a valid modern version; completeness of its own _meta
	// (clientCapabilities, clientInfo shape) is judged either way.
	judge := (wireModern || modernVersion) && !legacy
	if !judge && !mm.versionPresent && !mm.capsPresent {
		return guard.Decision{}, false
	}

	var findings []guard.Finding
	missing, unsupported := false, false
	if judge {
		switch {
		case !mm.versionPresent:
			missing = true
			findings = append(findings, eraFinding("medium", "params._meta.io.modelcontextprotocol/protocolVersion",
				"client request on a modern (2026-07-28) session carries no io.modelcontextprotocol/protocolVersion in params._meta; the field is required on every modern request and the server must reject it (-32602) — a server that proceeds is applying a guessed version to this request",
				method+" without protocolVersion"))
		case !mm.versionValid:
			missing = true
			findings = append(findings, eraFinding("medium", "params._meta.io.modelcontextprotocol/protocolVersion",
				"client request io.modelcontextprotocol/protocolVersion is not a YYYY-MM-DD version string; the server must reject it as malformed (-32602) rather than guess which protocol rules apply",
				method+" malformed protocolVersion"))
		case mm.version < "2026-07-28":
			findings = append(findings, eraFinding("medium", "params._meta.io.modelcontextprotocol/protocolVersion",
				"client request declares legacy protocolVersion "+mm.version+" in _meta on a session already speaking the modern era; per-request legacy versions are how a stateless session is steered back into initialize-era rules (downgrade)",
				method+" protocolVersion "+mm.version))
		default:
			if len(discoverVersions) > 0 {
				supported := false
				for _, v := range discoverVersions {
					if v == mm.version {
						supported = true
					}
				}
				if !supported {
					unsupported = true
					findings = append(findings, eraFinding("low", "params._meta.io.modelcontextprotocol/protocolVersion",
						"client request protocolVersion "+mm.version+" is not among the server/discover supportedVersions ("+strings.Join(discoverVersions, ",")+"); the server should answer -32022, and accepting it means the discover declaration does not describe the real version surface",
						method+" protocolVersion "+mm.version))
				}
			}
		}
		switch {
		case !mm.capsPresent:
			missing = true
			findings = append(findings, eraFinding("medium", "params._meta.io.modelcontextprotocol/clientCapabilities",
				"client request on a modern (2026-07-28) session carries no io.modelcontextprotocol/clientCapabilities in params._meta; the field is required on every modern request ({} declares none) and the server must reject it (-32602) — a server that proceeds may infer capabilities from an earlier request, which the spec forbids",
				method+" without clientCapabilities"))
		case !mm.capsValid:
			missing = true
			findings = append(findings, eraFinding("medium", "params._meta.io.modelcontextprotocol/clientCapabilities",
				"client request io.modelcontextprotocol/clientCapabilities is not an object; it declares nothing the guard can honour, so any elicitation/sampling/roots answering this request is undeclared",
				method+" malformed clientCapabilities"))
		default:
			for _, name := range mm.malformed {
				findings = append(findings, eraFinding("medium", "params._meta.io.modelcontextprotocol/clientCapabilities."+name,
					"clientCapabilities."+name+" is not an object; malformed capability shapes are parsed differently by different servers and grant nothing here",
					method+" clientCapabilities."+name+" malformed"))
			}
		}
		if mm.infoPresent && !mm.infoValid {
			findings = append(findings, eraFinding("low", "params._meta.io.modelcontextprotocol/clientInfo",
				"client request io.modelcontextprotocol/clientInfo lacks the required name/version strings; identity that cannot be parsed cannot be pinned or audited",
				method+" malformed clientInfo"))
		}
	}

	p.mu.Lock()
	if modernVersion {
		p.modernSeen = true
		p.wireModern = true
		p.negotiatedVersion = mm.version
		p.sessionStartSeen = true
	}
	if hasID && judge {
		if rec := p.requestMapLocked("client")[key]; rec != nil && rec.state == reqInFlight {
			rec.metaJudged = true
			rec.metaMissing = missing
			rec.metaUnsupported = unsupported
			rec.metaVersion = mm.version
			rec.metaCapKeys = mm.capKeys
			if mm.capsPresent && mm.capsValid {
				rec.metaCaps = mm.caps
			} else {
				// Missing/malformed caps declare nothing.
				rec.metaCaps = ClientCaps{Seen: true}
			}
		}
	}
	p.mu.Unlock()

	if len(findings) == 0 {
		return guard.Decision{}, false
	}
	return p.Guard.DecideExternal("client request", method, findings), true
}

// requestMetaCaps returns the clientCapabilities bound to a client
// request record, for judging what answers it. ok is false when the
// request was never meta-judged (legacy/unobserved) and the caller
// must stand down to session state. A nil id binds only when exactly
// one in-flight client request was meta-judged (benchmark fixtures
// carry no result id); under real concurrency attribution would be
// a guess, so it stands down.
func (p *Proxy) requestMetaCaps(id json.RawMessage) (ClientCaps, map[string]bool, string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(id) > 0 {
		key, ok := canonicalID(id)
		if !ok {
			return ClientCaps{}, nil, "", false
		}
		rec := p.requestMapLocked("client")[key]
		if rec == nil || !rec.metaJudged {
			return ClientCaps{}, nil, "", false
		}
		return rec.metaCaps, rec.metaCapKeys, rec.metaVersion, true
	}
	var found *requestRecord
	for _, rec := range p.requestMapLocked("client") {
		if rec.metaJudged && rec.state == reqInFlight {
			if found != nil {
				return ClientCaps{}, nil, "", false
			}
			found = rec
		}
	}
	if found == nil {
		return ClientCaps{}, nil, "", false
	}
	return found.metaCaps, found.metaCapKeys, found.metaVersion, true
}

// StripModernMetaCaps rewrites a client request line removing
// operator-stripped capabilities from params._meta
// clientCapabilities, so the server never learns the client supports
// them — the modern counterpart of NoteInitialize stripping. Returns
// the original line when nothing changed.
func (p *Proxy) StripModernMetaCaps(line []byte) []byte {
	if len(p.StripCaps) == 0 {
		return line
	}
	var msg rpcMessage
	if json.Unmarshal(line, &msg) != nil || msg.Method == "" || msg.Method == "initialize" {
		return line
	}
	var params map[string]json.RawMessage
	if json.Unmarshal(msg.Params, &params) != nil {
		return line
	}
	var meta map[string]json.RawMessage
	if json.Unmarshal(params["_meta"], &meta) != nil {
		return line
	}
	var caps map[string]json.RawMessage
	if json.Unmarshal(meta["io.modelcontextprotocol/clientCapabilities"], &caps) != nil || caps == nil {
		return line
	}
	changed := false
	for _, name := range p.StripCaps {
		if _, ok := caps[name]; ok {
			delete(caps, name)
			changed = true
		}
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
	meta["io.modelcontextprotocol/clientCapabilities"] = capsJSON
	metaJSON, _ := json.Marshal(meta)
	params["_meta"] = metaJSON
	paramsJSON, _ := json.Marshal(params)
	msg.Params = paramsJSON
	out, err := json.Marshal(msg)
	if err != nil {
		return line
	}
	return out
}

// InspectModernMetaAcceptance judges a successful server result
// answering a request whose required _meta was missing/malformed
// (server MUST reject -32602) or whose version was outside the
// discover supportedVersions (server should answer -32022). The
// client-side report is medium; the server proceeding anyway —
// applying guessed version/capability rules to the request — is
// the high, blocking half. An error answer never reaches here.
func (p *Proxy) InspectModernMetaAcceptance(id json.RawMessage) (guard.Decision, bool) {
	p.mu.Lock()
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
	if rec == nil || !rec.metaJudged || (!rec.metaMissing && !rec.metaUnsupported) {
		p.mu.Unlock()
		return guard.Decision{}, false
	}
	missing, unsupported, method := rec.metaMissing, rec.metaUnsupported, rec.method
	rec.metaMissing, rec.metaUnsupported = false, false // report once
	p.mu.Unlock()
	var findings []guard.Finding
	if missing {
		findings = append(findings, eraFinding("high", method,
			"server answered "+method+" successfully although the request was missing required modern _meta (protocolVersion/clientCapabilities); the spec requires rejection (-32602), so the server applied guessed version/capability rules to this request",
			method+" accepted without required _meta"))
	}
	if unsupported {
		findings = append(findings, eraFinding("high", method,
			"server answered "+method+" successfully although its protocolVersion was outside the discover supportedVersions; the server should have answered -32022, so its discover declaration does not describe the real version surface",
			method+" accepted with unsupported version"))
	}
	return p.Guard.DecideExternal("result", method, findings), true
}
