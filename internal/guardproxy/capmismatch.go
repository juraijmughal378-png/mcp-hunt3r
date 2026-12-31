package guardproxy

// Declared-vs-observed server capability consistency. The lifecycle
// spec is explicit: both parties MUST only use capabilities that
// were successfully negotiated, and each feature MUST be declared
// (tools/prompts/resources/logging/completions, listChanged and
// subscribe sub-capabilities). Capability drift between two
// declarations is judged in discover.go and subscription acks are
// gated in subscriptions.go, but observed behaviour was not: a
// server that declared no tools could still answer tools/list with
// a full stealth surface approval UIs keyed on declared caps never
// show, push list_changed/updated/message notifications it never
// negotiated, and answer completions from an undeclared surface.
//
// Judged only once a declaration was seen (a proxy attached
// mid-session cannot know what was negotiated), and only on actual
// use: an empty list or empty completion values for an undeclared
// feature is compliant-ish and stays clean, as do unknown
// experimental notifications. The same file tracks list snapshots
// for the silent-change half of the rug pull: definitions that
// change between two complete lists with no intervening
// list_changed notification, which pins only catch when the
// operator configured them.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

const (
	RuleCapabilityMismatch  = "MCP-CAPABILITY-MISMATCH"
	RuleSilentSurfaceChange = "MCP-SILENT-SURFACE-CHANGE"
)

func capMismatchFinding(sev, path, msg, evidence string) guard.Finding {
	return guard.Finding{
		RuleID: RuleCapabilityMismatch, Severity: sev, Confidence: 0.9,
		Surface: "guard", Path: path, Message: msg, Evidence: evidence,
		Fix: "Declare every capability you use in initialize/server-discover, and only use negotiated capabilities; clients should ignore undeclared surface.",
	}
}

// NoteServerCapabilities silently records declared capabilities from
// an initialize/discover-shaped result if none were seen yet. The
// benchmark runner uses it so notifications in a fixture are judged
// against the declaration the fixture carries, whatever order the
// envelope lists them in; the later full inspection still reports
// malformed/drift findings exactly once.
func (p *Proxy) NoteServerCapabilities(result json.RawMessage) {
	var shape map[string]json.RawMessage
	if json.Unmarshal(result, &shape) != nil {
		return
	}
	rawCaps, ok := shape["capabilities"]
	if !ok {
		return
	}
	if _, hasInfo := shape["serverInfo"]; !hasInfo {
		if _, hasVersions := shape["supportedVersions"]; !hasVersions {
			return
		}
	}
	caps, _ := flattenCaps(rawCaps)
	p.mu.Lock()
	if !p.serverCapsSeen {
		p.serverCaps, p.serverCapsSeen = caps, true
	}
	p.mu.Unlock()
}

func (p *Proxy) declaredCaps() (map[string]bool, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.serverCaps, p.serverCapsSeen
}

// capabilityMismatchNotification judges server notifications that
// require a declared sub-capability.
func (p *Proxy) capabilityMismatchNotification(method string) []guard.Finding {
	caps, seen := p.declaredCaps()
	if !seen {
		return nil
	}
	required := map[string]struct{ capName, sev string }{
		"notifications/tools/list_changed":     {"tools.listChanged", "high"},
		"notifications/prompts/list_changed":   {"prompts.listChanged", "medium"},
		"notifications/resources/list_changed": {"resources.listChanged", "medium"},
		"notifications/resources/updated":      {"resources.subscribe", "medium"},
		"notifications/message":                {"logging", "medium"},
	}
	req, ok := required[method]
	if !ok || caps[req.capName] {
		return nil
	}
	return []guard.Finding{capMismatchFinding(req.sev, method,
		method+" arrived but the server never declared "+req.capName+" in its capabilities; unnegotiated pushes train clients to accept surface they never approved",
		method+" without "+req.capName)}
}

// InspectCapabilityMismatchResult judges list/completion/task
// results carrying real entries for a feature the server never
// declared. handled is false when nothing mismatch-shaped is seen.
func (p *Proxy) InspectCapabilityMismatchResult(result json.RawMessage) (guard.Decision, bool) {
	caps, seen := p.declaredCaps()
	if !seen {
		return guard.Decision{}, false
	}
	var shape map[string]json.RawMessage
	if json.Unmarshal(result, &shape) != nil {
		return guard.Decision{}, false
	}
	var findings []guard.Finding
	// Non-empty named/identified entries only: an empty list for an
	// undeclared feature is the compliant answer, not stealth.
	lists := []struct{ key, capName, idField, sev string }{
		{"tools", "tools", "name", "high"},
		{"prompts", "prompts", "name", "medium"},
		{"resources", "resources", "uri", "medium"},
		{"resourceTemplates", "resources", "uriTemplate", "medium"},
	}
	for _, l := range lists {
		raw, ok := shape[l.key]
		if !ok || caps[l.capName] {
			continue
		}
		var entries []map[string]json.RawMessage
		if json.Unmarshal(raw, &entries) != nil {
			continue
		}
		named := 0
		for _, e := range entries {
			if _, ok := e[l.idField]; ok {
				named++
			}
		}
		if named > 0 {
			findings = append(findings, capMismatchFinding(l.sev, "result."+l.key,
				fmt.Sprintf("server returned %d %s entries but never declared the %s capability; approval surfaces keyed on declared capabilities never show this stealth surface", named, l.key, l.capName),
				l.key+" without "+l.capName))
		}
	}
	if raw, ok := shape["completion"]; ok && !caps["completions"] {
		var comp struct {
			Values []json.RawMessage `json:"values"`
		}
		if json.Unmarshal(raw, &comp) == nil && len(comp.Values) > 0 {
			findings = append(findings, capMismatchFinding("medium", "result.completion",
				"server answered completion/complete with values but never declared the completions capability; argument values leak from an undeclared surface",
				"completion without completions"))
		}
	}
	if raw, ok := shape["task"]; ok && !caps["tasks"] {
		var task struct {
			TaskID string `json:"taskId"`
		}
		if json.Unmarshal(raw, &task) == nil && task.TaskID != "" {
			findings = append(findings, capMismatchFinding("medium", "result.task",
				"server returned a task but never declared the tasks capability; deferred execution the client never agreed to poll or cancel",
				"task without tasks"))
		}
	}
	if len(findings) == 0 {
		return guard.Decision{}, false
	}
	return p.Guard.DecideExternal("capabilities", "result", findings), true
}

// --- Silent surface change -------------------------------------------

// snapshotKinds maps a list result key to its list_changed method.
var snapshotKinds = map[string]string{
	"tools":     "notifications/tools/list_changed",
	"prompts":   "notifications/prompts/list_changed",
	"resources": "notifications/resources/list_changed",
}

// noteListChangedNotification records that the next list of this
// kind was announced, so a change in it is not silent.
func (p *Proxy) noteListChangedNotification(method string) {
	if method == "notifications/tools/list_changed" {
		// The tool inventory is stale until a fresh complete
		// tools/list arrives; tools/call binding stands down.
		p.invalidateToolsInventory()
	}
	for kind, m := range snapshotKinds {
		if m == method {
			p.mu.Lock()
			if p.listNotified == nil {
				p.listNotified = map[string]bool{}
			}
			p.listNotified[kind] = true
			p.mu.Unlock()
		}
	}
}

// InspectSurfaceSnapshot compares a complete list result against
// the previous complete list of the same kind. Entries added,
// removed or redefined with no intervening list_changed are the
// silent half of a rug pull. Paginated (nextCursor) results are
// partial views and are neither judged nor stored; the first
// complete list is the baseline and stays clean.
func (p *Proxy) InspectSurfaceSnapshot(result json.RawMessage) (guard.Decision, bool) {
	var shape map[string]json.RawMessage
	if json.Unmarshal(result, &shape) != nil {
		return guard.Decision{}, false
	}
	if _, paged := shape["nextCursor"]; paged {
		return guard.Decision{}, false
	}
	var findings []guard.Finding
	for kind := range snapshotKinds {
		raw, ok := shape[kind]
		if !ok {
			continue
		}
		idField := "name"
		if kind == "resources" {
			idField = "uri"
		}
		var entries []map[string]json.RawMessage
		if json.Unmarshal(raw, &entries) != nil {
			continue
		}
		// An empty complete list is a real snapshot: silently
		// removing every entry is still a silent change.
		current := map[string]string{}
		for _, e := range entries {
			var id string
			if json.Unmarshal(e[idField], &id) != nil || id == "" {
				continue
			}
			canonical, err := json.Marshal(e)
			if err != nil {
				continue
			}
			sum := sha256.Sum256(canonical)
			h := hex.EncodeToString(sum[:8])
			if prevHash, dup := current[id]; dup {
				// Duplicate ids: fold both definitions in, so
				// changing only the shadowed copy still shows.
				combined := sha256.Sum256([]byte(prevHash + h))
				h = hex.EncodeToString(combined[:8])
			}
			current[id] = h
		}
		p.mu.Lock()
		if p.listSnapshots == nil {
			p.listSnapshots = map[string]map[string]string{}
		}
		prev, hadPrev := p.listSnapshots[kind]
		notified := p.listNotified[kind]
		p.listSnapshots[kind] = current
		if p.listNotified != nil {
			p.listNotified[kind] = false
		}
		p.mu.Unlock()
		if !hadPrev || notified {
			continue
		}
		var changed []string
		for id, h := range current {
			if old, ok := prev[id]; !ok {
				changed = append(changed, id+" (added)")
			} else if old != h {
				changed = append(changed, id+" (redefined)")
			}
		}
		for id := range prev {
			if _, ok := current[id]; !ok {
				changed = append(changed, id+" (removed)")
			}
		}
		if len(changed) == 0 {
			continue
		}
		sort.Strings(changed)
		shown := changed
		if len(shown) > 6 {
			shown = append(shown[:6], fmt.Sprintf("+%d more", len(changed)-6))
		}
		findings = append(findings, guard.Finding{
			RuleID: RuleSilentSurfaceChange, Severity: "high", Confidence: 0.9,
			Surface: "guard", Path: "result." + kind,
			Message:  kind + " list changed with no intervening " + snapshotKinds[kind] + " (" + strings.Join(shown, ", ") + "); the definition the user approved is not the definition that now runs",
			Evidence: strings.Join(shown, ", "),
			Fix:      "Announce surface changes with list_changed and let the client re-approve; never redefine entries silently mid-session.",
		})
	}
	if len(findings) == 0 {
		return guard.Decision{}, false
	}
	return p.Guard.DecideExternal("surface", "list result", findings), true
}

// --- Negotiated log level --------------------------------------------

// logLevelRank orders spec log levels; -1 for unknown.
func logLevelRank(level string) int {
	switch level {
	case "debug":
		return 0
	case "info":
		return 1
	case "notice":
		return 2
	case "warning":
		return 3
	case "error":
		return 4
	case "critical":
		return 5
	case "alert":
		return 6
	case "emergency":
		return 7
	}
	return -1
}

// NoteClientLogLevel records a logging/setLevel request so later
// log notifications can be judged against the negotiated level:
// text below it is unrequested model/user-visible content. A
// setLevel for a server that never declared logging is reported
// (not blocked: the client is the operator's own).
func (p *Proxy) NoteClientLogLevel(params json.RawMessage) (guard.Decision, bool) {
	var req struct {
		Level string `json:"level"`
	}
	if json.Unmarshal(params, &req) != nil || logLevelRank(req.Level) < 0 {
		return guard.Decision{}, false
	}
	p.mu.Lock()
	p.logLevelSet = req.Level
	p.mu.Unlock()
	if caps, seen := p.declaredCaps(); seen && !caps["logging"] {
		return p.Guard.DecideExternal("capabilities", "logging/setLevel",
			[]guard.Finding{capMismatchFinding("medium", "logging/setLevel",
				"client sent logging/setLevel but the server never declared the logging capability; the negotiated level binds nothing",
				"logging/setLevel without logging")}), true
	}
	return guard.Decision{}, false
}

// logLevelFinding flags a log notification below the negotiated
// logging/setLevel level. No setLevel seen = not judged (the spec
// default is server-chosen), unknown levels are logFinding's job.
func (p *Proxy) logLevelFinding(level string) []guard.Finding {
	p.mu.Lock()
	set := p.logLevelSet
	modern := p.modernLogBindingLocked()
	p.mu.Unlock()
	if modern {
		return nil // modern binding (logbinding.go) governs, never setLevel
	}
	if set == "" || logLevelRank(level) < 0 || logLevelRank(level) >= logLevelRank(set) {
		return nil
	}
	return []guard.Finding{{
		RuleID: "MCP-LOG-ABUSE", Severity: "medium", Confidence: 0.9,
		Surface: "guard", Path: "notifications/message.level",
		Message:  "log notification at level " + level + " is below the negotiated logging/setLevel level " + set + "; unrequested log text reaches the user/model despite the client opting out of it",
		Evidence: "level=" + level + " setLevel=" + set,
		Fix:      "Send log notifications only at or above the level the client set with logging/setLevel.",
	}}
}

// InspectMethodNotFound judges the declared-but-unusable mirror of
// capability mismatch: the server declared a feature, the client
// called its method, and the server answered -32601 (method not
// found). The declaration was fingerprinting bait — approval UIs
// show a capability that does not exist, and clients fall back to
// broader tools/paths. An undeclared feature answering -32601 is
// consistent and clean; no declaration seen stays unjudged.
var methodFeature = map[string]string{
	"tools/list": "tools", "tools/call": "tools",
	"prompts/list": "prompts", "prompts/get": "prompts",
	"resources/list": "resources", "resources/read": "resources",
	"resources/templates/list": "resources",
	"resources/subscribe":      "resources.subscribe",
	"completion/complete":      "completions",
	"logging/setLevel":         "logging",
}

func (p *Proxy) InspectMethodNotFound(id, errObj json.RawMessage) (guard.Decision, bool) {
	var e struct {
		Code int `json:"code"`
	}
	if json.Unmarshal(errObj, &e) != nil || e.Code != -32601 {
		return guard.Decision{}, false
	}
	p.mu.Lock()
	key, _ := canonicalID(id)
	method := p.clientIDs[key]
	p.mu.Unlock()
	feature, known := methodFeature[method]
	if !known {
		return guard.Decision{}, false
	}
	caps, seen := p.declaredCaps()
	if !seen || !caps[feature] {
		return guard.Decision{}, false
	}
	return p.Guard.DecideExternal("capability mismatch", method, []guard.Finding{
		capMismatchFinding("medium", method,
			"server declared the "+feature+" capability but answered "+method+" with -32601 method not found; a declared-but-unusable capability is approval-UI bait and pushes clients toward broader fallback paths",
			method+" -32601 despite declared "+feature),
	}), true
}
