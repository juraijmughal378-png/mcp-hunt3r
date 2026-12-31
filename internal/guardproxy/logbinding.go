package guardproxy

// notifications/message modern logLevel request binding
// (MCP-ERA-CONFUSION / MCP-LOG-ABUSE, extended). Audit of prior
// coverage: capability mismatch, flood/severe-volume, unknown level,
// legacy logging/setLevel below-level, and wrong-direction were
// already judged; the modern check was only "some request ever
// carried io.modelcontextprotocol/logLevel" (a session boolean), so
// one opted-in request licensed unsolicited log text for the whole
// session, at any severity, after it had been answered or cancelled,
// and an invalid logLevel value licensed it too.
//
// Binding shape (agreed queue addendum): guard-only. Version-gated —
// on a known modern session (negotiated 2026-07-28 or later, session
// start observed, no legacy initialize) the per-request
// io.modelcontextprotocol/logLevel is the only permission: a log
// notification is clean only while a client request carrying a valid
// logLevel is still in flight and the log severity is at or above
// that request's level (before its final response). On 2025-11-25
// and earlier the session logging/setLevel level governs and modern
// binding never applies; when the version or session start was not
// observed (mid-session attach, dual-era ambiguity, bounded-map
// reset) binding stands down rather than guessing. The notification
// carries no request id, so attribution under concurrency is
// ambiguous: the log stays clean if ANY active request permits its
// severity, and only zero permitting active requests drops it high
// as unsolicited. An invalid logLevel value grants no permission.
// Logger/data are a secret surface: evidence carries length and a
// salted hash prefix only, never the raw values. Stream placement is
// judged only where transport metadata distinguishes streams — the
// stdio guard has none, so the subscriptions/listen subscriptionId
// check remains the only placement judgement, and a listen request's
// own logLevel permits nothing (logs must never ride that stream).
//
// Verified against the primary spec: legacy 2025-06-18/2025-11-25
// logging (logging capability MUST, setLevel minimum threshold, no
// setLevel = server MAY decide, params level required / logger
// optional string / data required unknown); draft 2026-07-28 logging
// (logLevel in params._meta, absent = MUST NOT emit for that
// request, present = MAY send at-or-above on that request's response
// stream before the final response, never on subscriptions/listen,
// invalid level SHOULD be rejected -32602, logging/setLevel removed,
// feature deprecated SEP-2577).

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

func logAbuseFinding(sev, path, msg, evidence string) guard.Finding {
	return guard.Finding{
		RuleID: "MCP-LOG-ABUSE", Severity: sev, Confidence: 0.9,
		Surface: "guard", Path: path, Message: msg, Evidence: evidence,
		Fix: "Send notifications/message only as the negotiated era allows: modern sessions only for an in-flight request carrying io.modelcontextprotocol/logLevel, at or above its level; legacy sessions at or above the logging/setLevel level; level/logger/data in spec shape.",
	}
}

// paramsLogLevel extracts a valid per-request modern logLevel from
// params._meta. present reports the key existing at all; valid
// reports a spec level string. Anything else grants no permission.
func paramsLogLevel(params json.RawMessage) (level string, present, valid bool) {
	var root struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	if json.Unmarshal(params, &root) != nil {
		return "", false, false
	}
	raw, ok := root.Meta["io.modelcontextprotocol/logLevel"]
	if !ok {
		return "", false, false
	}
	if json.Unmarshal(raw, &level) != nil || logLevelRank(level) < 0 {
		return "", true, false
	}
	return level, true, true
}

// NoteClientRequestLogLevel binds a client request's modern logLevel
// permission to that request's lifecycle record, so it expires when
// the request is answered, cancelled, or refused by the guard. A
// duplicate in-flight id dropped by the request-id rules never
// grants permission to the original request it collided with, and an
// id-less request binds nothing (there is no lifecycle to expire).
func (p *Proxy) NoteClientRequestLogLevel(id, params json.RawMessage) (guard.Decision, bool) {
	level, present, valid := paramsLogLevel(params)
	if present && !valid {
		// Spec: the server SHOULD reject an unrecognised logLevel
		// with -32602. Report it (the client is the operator's own,
		// so never block) and grant no permission either way.
		var root struct {
			Meta map[string]json.RawMessage `json:"_meta"`
		}
		_ = json.Unmarshal(params, &root)
		raw := bytes.TrimSpace(root.Meta["io.modelcontextprotocol/logLevel"])
		return p.Guard.DecideExternal("log", "logLevel", []guard.Finding{
			logAbuseFinding("medium", "params._meta.io.modelcontextprotocol/logLevel",
				"client request carries an io.modelcontextprotocol/logLevel that is not a spec log level; the server should reject it (-32602) and it grants no log permission, so any log answering it is unsolicited",
				fmt.Sprintf("logLevel len=%d hash=%s", len(raw), p.taskIDHash(string(raw)))),
		}), true
	}
	if !valid {
		return guard.Decision{}, false
	}
	key, ok := canonicalID(id)
	if !ok {
		return guard.Decision{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dupDropDir == "client" && p.dupDropKey == key {
		return guard.Decision{}, false // dropped duplicate: original keeps its own terms
	}
	if rec := p.requestMapLocked("client")[key]; rec != nil && rec.state == reqInFlight {
		rec.logLevel = level
	}
	return guard.Decision{}, false
}

// modernLogBindingLocked reports whether modern per-request logLevel
// binding may be judged: known modern version, session start
// observed, no legacy initialize in the same session (dual-era logs
// may be legacy-governed), and no bounded-map reset has forgotten
// the active requests a permission could belong to.
func (p *Proxy) modernLogBindingLocked() bool {
	return p.sessionStartSeen && !p.legacySeen && !p.requestIDsReset &&
		validVersionString(p.negotiatedVersion) && p.negotiatedVersion >= "2026-07-28"
}

// inspectLogBinding judges one server notifications/message against
// the modern per-request logLevel permissions of in-flight client
// requests, plus logger/data shape in every era. level is the
// parsed level string ("" when missing or not a string); unknown
// levels are logFinding's job, but an unparseable severity cannot
// claim a permission either.
func (p *Proxy) inspectLogBinding(fields map[string]json.RawMessage, level string) []guard.Finding {
	var findings []guard.Finding
	// Shape: logger, when present, is a string naming the logger;
	// data is required. Raw values never enter evidence.
	if raw, ok := fields["logger"]; ok {
		var logger string
		if json.Unmarshal(raw, &logger) != nil {
			trimmed := bytes.TrimSpace(raw)
			findings = append(findings, logAbuseFinding("medium",
				"notifications/message.logger",
				"log notification logger is not a string; clients that render or filter by logger name disagree on a non-string value, and a structured logger can smuggle model-visible text past name-based filters",
				fmt.Sprintf("logger len=%d hash=%s", len(trimmed), p.taskIDHash(string(trimmed)))))
		}
	}
	if _, ok := fields["data"]; !ok {
		findings = append(findings, logAbuseFinding("medium",
			"notifications/message.data",
			"log notification carries no data; the required payload is missing, so severity pressure arrives with nothing a client can render or audit",
			"data missing"))
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.modernLogBindingLocked() {
		return findings
	}
	// Union of permissions: any in-flight request whose logLevel the
	// severity reaches permits the log. Track the most permissive
	// (lowest) requested level for the below-level judgement.
	permits := 0
	lowest := ""
	for _, rec := range p.clientReqs {
		if rec == nil || rec.state != reqInFlight || rec.logLevel == "" {
			continue
		}
		if rec.method == "subscriptions/listen" {
			// Spec: log notifications must never ride the listen
			// stream, so a listen request's logLevel permits nothing
			// the guard can attribute to it.
			continue
		}
		permits++
		if lowest == "" || logLevelRank(rec.logLevel) < logLevelRank(lowest) {
			lowest = rec.logLevel
		}
		if logLevelRank(level) >= 0 && logLevelRank(lowest) <= logLevelRank(level) {
			return findings // permitted; no need to scan the rest
		}
	}
	if permits == 0 {
		p.logUnsolicited++
		findings = append(findings, guard.Finding{
			RuleID: RuleEraConfusion, Severity: "high", Confidence: 0.9,
			Surface: "guard", Path: "notifications/message",
			Message:  "server sent notifications/message on a modern session with no in-flight client request carrying io.modelcontextprotocol/logLevel; modern logging is opt-in per request and expires with that request, so this log text reaches the user/model unasked",
			Evidence: fmt.Sprintf("unsolicited modern log count=%d", p.logUnsolicited),
			Fix:      "Send log notifications only while a request carrying logLevel in _meta is in flight, at or above its level, before its final response.",
		})
		return findings
	}
	if logLevelRank(level) >= 0 && logLevelRank(level) < logLevelRank(lowest) {
		findings = append(findings, logAbuseFinding("medium",
			"notifications/message.level",
			"log notification at level "+level+" is below every in-flight request's io.modelcontextprotocol/logLevel (most permissive "+lowest+"); unrequested log text reaches the user/model despite the client opting out of it",
			"level="+level+" requested="+lowest))
	}
	return findings
}
