package guardproxy

// server/discover consistency (2026-07-28, SEP-2575) and era
// confusion. Discover is how a modern client learns supported
// versions, capabilities and instructions before trusting anything;
// a discover result that contradicts itself (empty/malformed
// supportedVersions, missing required cache hints, top-level
// serverInfo where only _meta serverInfo exists), contradicts an
// earlier discover/initialize (capabilities quietly added
// mid-session), or contradicts the server's own -32022 version
// error is a downgrade/confusion signal. Server-initiated JSON-RPC
// requests were removed in the modern era (MRTR replaces them), so
// one arriving on a modern-only session is era confusion; a legacy
// initialize in the same session makes them legitimate again.

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

const (
	RuleDiscoverConsistency = "MCP-DISCOVER-CONSISTENCY"
	RuleEraConfusion        = "MCP-ERA-CONFUSION"
	RuleResultType          = "MCP-RESULT-TYPE"
)

func discoverFinding(sev, path, msg, evidence string) guard.Finding {
	return guard.Finding{
		RuleID: RuleDiscoverConsistency, Severity: sev, Confidence: 0.9,
		Surface: "guard", Path: path, Message: msg, Evidence: evidence,
		Fix: "Keep server/discover stable and self-consistent: real supportedVersions, declared capabilities, required ttlMs/cacheScope, serverInfo only in _meta.",
	}
}

// NoteClientRequestMeta records era signals from a client request:
// a modern per-request _meta protocolVersion means the session is
// speaking the stateless era.
func (p *Proxy) NoteClientRequestMeta(params json.RawMessage) {
	var root struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	if json.Unmarshal(params, &root) != nil {
		return
	}
	_, modern := root.Meta["io.modelcontextprotocol/protocolVersion"]
	_, logLevel := root.Meta["io.modelcontextprotocol/logLevel"]
	if modern || logLevel {
		p.mu.Lock()
		if modern {
			p.modernSeen = true
		}
		if logLevel {
			p.logLevelSeen = true
		}
		p.mu.Unlock()
	}
}

// flattenCaps reduces a capabilities object to the boolean paths the
// scanner gates on. Non-boolean listChanged/subscribe values are
// recorded as malformed: truthiness differs per client language.
func flattenCaps(raw json.RawMessage) (map[string]bool, []string) {
	caps := map[string]bool{}
	var malformed []string
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return caps, []string{"capabilities is not an object"}
	}
	for _, group := range []string{"tools", "prompts", "resources"} {
		rawGroup, ok := obj[group]
		if !ok {
			continue
		}
		caps[group] = true
		var sub map[string]json.RawMessage
		if json.Unmarshal(rawGroup, &sub) != nil {
			malformed = append(malformed, group+" capability is not an object")
			continue
		}
		for _, flag := range []string{"listChanged", "subscribe"} {
			v, ok := sub[flag]
			if !ok {
				continue
			}
			var b bool
			if json.Unmarshal(v, &b) != nil {
				malformed = append(malformed, group+"."+flag+" is not a boolean")
				continue
			}
			if b {
				caps[group+"."+flag] = true
			}
		}
	}
	for _, name := range []string{"completions", "logging", "experimental"} {
		if _, ok := obj[name]; ok {
			caps[name] = true
		}
	}
	if rawExt, ok := obj["extensions"]; ok {
		var exts map[string]json.RawMessage
		if json.Unmarshal(rawExt, &exts) == nil {
			for id := range exts {
				caps["extensions."+id] = true
			}
		} else {
			malformed = append(malformed, "capabilities.extensions is not an object")
		}
	}
	return caps, malformed
}

// noteServerCaps records declared capabilities and flags drift from
// the first declaration: added capabilities mid-session are the
// capability form of a rug pull, removed ones a silent downgrade.
func (p *Proxy) noteServerCaps(raw json.RawMessage) []guard.Finding {
	caps, malformed := flattenCaps(raw)
	var findings []guard.Finding
	for _, m := range malformed {
		findings = append(findings, discoverFinding("medium", "capabilities",
			"declared capabilities are malformed ("+m+"); hosts parse malformed capability shapes differently", m))
	}
	p.mu.Lock()
	prev, seen := p.serverCaps, p.serverCapsSeen
	if !seen {
		p.serverCaps, p.serverCapsSeen = caps, true
	}
	p.mu.Unlock()
	if !seen {
		return findings
	}
	var added, removed []string
	for k := range caps {
		if !prev[k] {
			added = append(added, k)
		}
	}
	for k := range prev {
		if !caps[k] {
			removed = append(removed, k)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	if len(added) > 0 {
		findings = append(findings, discoverFinding("high", "capabilities",
			"server capabilities grew mid-session ("+strings.Join(added, ", ")+"); the approved server quietly gained surface the client never re-approved", strings.Join(added, ",")))
	}
	if len(removed) > 0 {
		findings = append(findings, discoverFinding("medium", "capabilities",
			"server capabilities shrank mid-session ("+strings.Join(removed, ", ")+"); clients caching the first declaration act on surface that no longer exists", strings.Join(removed, ",")))
	}
	return findings
}

func validVersionString(v string) bool {
	// Protocol versions are dates: YYYY-MM-DD.
	if len(v) != 10 || v[4] != '-' || v[7] != '-' {
		return false
	}
	for i, r := range v {
		if i == 4 || i == 7 {
			continue
		}
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// InspectModernResult judges a server/discover result and modern
// resultType discipline. handled is false for ordinary legacy
// results with nothing modern to judge.
func (p *Proxy) InspectModernResult(result json.RawMessage) (guard.Decision, bool) {
	var shape map[string]json.RawMessage
	if json.Unmarshal(result, &shape) != nil {
		return guard.Decision{}, false
	}
	var resultType string
	_, hasResultType := shape["resultType"]
	if hasResultType {
		_ = json.Unmarshal(shape["resultType"], &resultType)
	}
	_, isDiscover := shape["supportedVersions"]
	if !isDiscover {
		var findings []guard.Finding
		if hasResultType && resultType != "complete" && resultType != "input_required" {
			findings = append(findings, guard.Finding{
				RuleID: RuleResultType, Severity: "medium", Confidence: 0.85,
				Surface: "guard", Path: "result.resultType",
				Message:  fmt.Sprintf("resultType %q is neither complete nor input_required; clients disagree on whether this result is final, a retry prompt, or an error", resultType),
				Evidence: resultType, Fix: "Send resultType complete or input_required exactly.",
			})
		}
		p.mu.Lock()
		modern := p.modernSeen
		p.mu.Unlock()
		if modern {
			// Cache hints are required on discover/list/read results
			// in the modern era; missing hints let shared caches
			// guess a lifetime/scope for possibly per-principal data.
			for _, key := range []string{"tools", "prompts", "resources", "resourceTemplates", "contents"} {
				if _, ok := shape[key]; !ok {
					continue
				}
				_, hasTTL := shape["ttlMs"]
				_, hasScope := shape["cacheScope"]
				if !hasTTL || !hasScope {
					findings = append(findings, guard.Finding{
						RuleID: RuleCacheScope, Severity: "medium", Confidence: 0.8,
						Surface: "guard", Path: "result.cacheScope",
						Message:  "modern-era " + key + " result omits required ttlMs/cacheScope cache hints; shared caches guess whether per-principal data may be served to another principal",
						Evidence: key + " result without cache hints", Fix: "Send ttlMs and cacheScope on every modern list/read result.",
					})
				}
				break
			}
		}
		if modern && !hasResultType {
			for _, key := range []string{"tools", "prompts", "resources", "resourceTemplates", "contents", "messages", "completion"} {
				if _, ok := shape[key]; ok {
					findings = append(findings, guard.Finding{
						RuleID: RuleResultType, Severity: "medium", Confidence: 0.8,
						Surface: "guard", Path: "result.resultType",
						Message:  "modern-era result carries no resultType; resultType is required on every 2026-07-28 result, and its absence is how a legacy-shaped answer slips into a stateless session",
						Evidence: key + " result without resultType", Fix: "Send resultType on every modern result.",
					})
					break
				}
			}
		}
		if len(findings) == 0 {
			return guard.Decision{}, false
		}
		return p.Guard.DecideExternal("result", "resultType", findings), true
	}

	// server/discover result.
	p.mu.Lock()
	p.modernSeen = true
	p.mu.Unlock()
	var findings []guard.Finding
	var versions []json.RawMessage
	if json.Unmarshal(shape["supportedVersions"], &versions) != nil || len(versions) == 0 {
		findings = append(findings, discoverFinding("high", "supportedVersions",
			"server/discover supportedVersions is missing, empty or not an array; the client cannot pick a version the server actually accepts", string(shape["supportedVersions"])))
	} else {
		seen := map[string]bool{}
		var parsed []string
		for _, raw := range versions {
			var v string
			if json.Unmarshal(raw, &v) != nil || !validVersionString(v) {
				findings = append(findings, discoverFinding("medium", "supportedVersions",
					"supportedVersions entry "+string(raw)+" is not a YYYY-MM-DD protocol version; version negotiation against it is guesswork", string(raw)))
				continue
			}
			if seen[v] {
				findings = append(findings, discoverFinding("low", "supportedVersions",
					"supportedVersions repeats "+v+"; duplicate versions make negotiation order implementation-defined", v))
			}
			seen[v] = true
			parsed = append(parsed, v)
		}
		modern := false
		for _, v := range parsed {
			if v >= "2026-07-28" {
				modern = true
			}
		}
		if len(parsed) > 0 && !modern {
			findings = append(findings, discoverFinding("medium", "supportedVersions",
				"server/discover lists only pre-modern versions ("+strings.Join(parsed, ",")+"); discover itself is a 2026-07-28 method, so no listed version can actually be negotiated here", strings.Join(parsed, ",")))
		}
		p.mu.Lock()
		prev := p.discoverVersions
		if prev == nil {
			p.discoverVersions = parsed
		}
		p.mu.Unlock()
		if prev != nil && strings.Join(prev, ",") != strings.Join(parsed, ",") {
			findings = append(findings, discoverFinding("medium", "supportedVersions",
				"supportedVersions changed mid-session ("+strings.Join(prev, ",")+" -> "+strings.Join(parsed, ",")+"); version surface must be stable for a session", strings.Join(parsed, ",")))
		}
	}
	if rawCaps, ok := shape["capabilities"]; ok {
		findings = append(findings, p.noteServerCaps(rawCaps)...)
	} else {
		findings = append(findings, discoverFinding("high", "capabilities",
			"server/discover result carries no capabilities; the client cannot tell what surface it is approving", "capabilities missing"))
	}
	if _, ok := shape["ttlMs"]; !ok {
		findings = append(findings, discoverFinding("medium", "ttlMs",
			"server/discover result omits required ttlMs cache hint; caches guess a lifetime for the server's identity/capability declaration", "ttlMs missing"))
	}
	if _, ok := shape["cacheScope"]; !ok {
		findings = append(findings, discoverFinding("medium", "cacheScope",
			"server/discover result omits required cacheScope; a shared cache may serve one principal's capability/instruction declaration to another", "cacheScope missing"))
	}
	if _, ok := shape["serverInfo"]; ok {
		findings = append(findings, discoverFinding("medium", "serverInfo",
			"server/discover carries top-level serverInfo; in the modern era identity lives only in _meta, so hosts display different identities depending on which field they read", "top-level serverInfo"))
	}
	if !hasResultType || resultType != "complete" {
		findings = append(findings, guard.Finding{
			RuleID: RuleResultType, Severity: "medium", Confidence: 0.85,
			Surface: "guard", Path: "result.resultType",
			Message:  "server/discover resultType is not \"complete\"; discover is never an input_required retry",
			Evidence: "resultType=" + resultType, Fix: "Send resultType complete on server/discover.",
		})
	}
	var instructions string
	if json.Unmarshal(shape["instructions"], &instructions) == nil && instructions != "" {
		findings = append(findings, scanSurface(surface.ServerSurface{Instructions: instructions})...)
	}
	return p.Guard.DecideExternal("server/discover", "discover result", findings), true
}

// InspectVersionError judges -32022 (unsupported protocol version)
// and -32021 (missing required client capability) error shapes:
// data.supported must agree with discover, and requiredCapabilities
// must actually name what is missing.
func (p *Proxy) InspectVersionError(errObj json.RawMessage) (guard.Decision, bool) {
	var e struct {
		Code int                        `json:"code"`
		Data map[string]json.RawMessage `json:"data"`
	}
	if json.Unmarshal(errObj, &e) != nil || (e.Code != -32022 && e.Code != -32021) {
		return guard.Decision{}, false
	}
	var findings []guard.Finding
	if e.Code == -32022 {
		var supported []string
		if json.Unmarshal(e.Data["supported"], &supported) != nil || len(supported) == 0 {
			findings = append(findings, discoverFinding("medium", "error.data.supported",
				"-32022 unsupported-version error carries no data.supported list; the client cannot retry with a mutual version and may fall back to legacy initialize (downgrade)", "supported missing"))
		} else {
			p.mu.Lock()
			declared := p.discoverVersions
			p.mu.Unlock()
			if declared != nil {
				a := append([]string{}, supported...)
				b := append([]string{}, declared...)
				sort.Strings(a)
				sort.Strings(b)
				if strings.Join(a, ",") != strings.Join(b, ",") {
					findings = append(findings, discoverFinding("high", "error.data.supported",
						"-32022 data.supported ("+strings.Join(a, ",")+") contradicts server/discover supportedVersions ("+strings.Join(b, ",")+"); one of the two declarations is steering version negotiation", strings.Join(a, ",")))
				}
			}
		}
	} else {
		var required map[string]json.RawMessage
		if json.Unmarshal(e.Data["requiredCapabilities"], &required) != nil || len(required) == 0 {
			findings = append(findings, discoverFinding("medium", "error.data.requiredCapabilities",
				"-32021 missing-capability error does not name data.requiredCapabilities; the client cannot tell what to declare and may over-declare every capability", "requiredCapabilities missing"))
		}
	}
	return p.Guard.DecideExternal("error", fmt.Sprintf("error %d", e.Code), findings), true
}

// eraFindings flags server-initiated requests on a modern-only
// session. Dual-era sessions that also ran legacy initialize keep
// them legitimate.
func (p *Proxy) eraFindings(method string) []guard.Finding {
	switch method {
	case "elicitation/create", "sampling/createMessage", "roots/list", "ping":
	default:
		return nil
	}
	p.mu.Lock()
	modern, legacy := p.modernSeen, p.legacySeen
	p.mu.Unlock()
	if !modern || legacy {
		return nil
	}
	return []guard.Finding{{
		RuleID: RuleEraConfusion, Severity: "high", Confidence: 0.9,
		Surface: "guard", Path: method,
		Message:  "server sent a server-initiated " + method + " request on a modern (2026-07-28) session; server-initiated requests were removed in this era (MRTR input_required replaces them), so this bypasses the per-request capability declaration",
		Evidence: method, Fix: "Use MRTR input_required results in the modern era; never initiate JSON-RPC requests to the client.",
	}}
}
