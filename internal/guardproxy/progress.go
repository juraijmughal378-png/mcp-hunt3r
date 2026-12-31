package guardproxy

// Progress-token lifecycle binding (MCP-PROGRESS-ABUSE, extended).
// Verified against the primary spec (2025-06-18, 2025-11-25,
// 2026-07-28/draft): the requestor opts in with _meta.progressToken
// (string or integer, unique across active requests); progress MUST
// strictly increase per token, MUST only reference tokens from an
// active request, and MUST stop after completion. In 2025-11-25 a
// task-augmented request's token continues throughout the task
// lifetime, even after CreateTaskResult, until terminal status.
// Not spec violations, and not judged as such: total changing
// between notifications, and progress past total (the latter stays
// a low anomaly report only). No numeric rate is specified; the
// per-token/session bounds here are generous local anti-flooding
// policy under the spec's rate-limiting SHOULD.
//
// Judging shape (agreed queue addendum): each direction tracked
// separately (typed tokens distinct, evidence hash prefix only).
// Where the guard observed the session from initialize, progress
// whose token was never issued for an active request drops and
// reports high; mid-session attach keeps unknown tokens report-only
// (low, and only once that direction has issued tokens). Equal or
// regressing progress drops and reports and never lowers the
// watermark, so it cannot reset a timeout. First post-terminal
// progress is report-only (cancellation/completion races are real);
// repeated post-terminal progress drops and is surfaced with a
// count. Token reuse by a genuinely new request after completion
// stays clean. Bounded-map overflow stands judging down.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

const (
	// Generous local bounds: a long operation may legitimately
	// report often, but unbounded progress keeps timeouts alive
	// and crowds out real content.
	maxProgressPerToken      = 1000
	maxUnknownProgressStates = 1024
)

type progressState struct {
	last    float64
	hasLast bool
	count   int
}

func progressFinding(sev string, conf float64, msg, evidence string) guard.Finding {
	return guard.Finding{
		RuleID: RuleProgressAbuse, Severity: sev, Confidence: conf,
		Surface: "guard", Path: "notifications/progress",
		Message: msg, Evidence: evidence,
		Fix: "Send progress only for tokens issued by an active request, strictly increasing, at a bounded rate, and stop on completion or cancellation.",
	}
}

// tokenHash is a salted hash prefix for evidence: progress tokens
// are peer-chosen and may carry secrets, so evidence never carries
// the raw token.
func (p *Proxy) tokenHash(pk string) string {
	return p.taskIDHash(pk)
}

func tokenHashOf(s string) string {
	sum := sha256.Sum256([]byte("mcp-hunt3r-progress\x00" + s))
	return hex.EncodeToString(sum[:4])
}

// NoteClientRequest records a progressToken the client issued, so
// server progress can be bound to a real request.
func (p *Proxy) NoteClientRequest(params json.RawMessage) {
	p.NoteClientRequestProgress(nil, params)
}

// NoteClientRequestProgress is NoteClientRequest bound to the
// issuing request id, so progress can be attributed to that
// request's lifecycle (cancelled/completed/task). Duplicate active
// tokens are flagged at issuance and on progress; token reuse after
// completion/cancellation rebinds cleanly.
func (p *Proxy) NoteClientRequestProgress(id json.RawMessage, params json.RawMessage) {
	token, ok := paramsProgressToken(params)
	if !ok {
		return
	}
	key, _ := canonicalID(id)
	p.mu.Lock()
	defer p.mu.Unlock()
	if rec := p.requestMapLocked("client")[key]; rec != nil && key != "" {
		rec.progressToken = token
	}
	p.noteProgressOwnerLocked("client", key, token)
}

// inspectProgress judges one notifications/progress from sender
// ("server" progress answers client-issued tokens, "client"
// progress answers server-issued tokens).
func (p *Proxy) inspectProgress(sender string, params json.RawMessage) []guard.Finding {
	requestor := "client"
	if sender == "client" {
		requestor = "server"
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(params, &fields)
	rawToken := fields["progressToken"]

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.progressCounts == nil {
		p.progressCounts = map[string]int{}
	}
	p.progressCounts[sender]++
	count := p.progressCounts[sender]

	var findings []guard.Finding
	evidence := "progressToken " + p.tokenHash(progressKey(requestor, string(bytes.TrimSpace(rawToken))))
	add := func(sev string, conf float64, msg string) {
		findings = append(findings, progressFinding(sev, conf, msg, evidence))
	}
	if count > maxProgressNotifications {
		add("medium", 0.9, fmt.Sprintf("%s sent %d progress notifications this session; progress flooding keeps timeouts alive and crowds out real content", sender, count))
	}
	if sender == "client" && validVersionString(p.negotiatedVersion) && p.negotiatedVersion >= "2026-07-28" {
		add("medium", 0.85, "client sent notifications/progress on a modern (2026-07-28) session; the modern progress utility is server-to-client only, so this progress binds to no request the server issued")
	}
	if len(rawToken) == 0 || string(bytes.TrimSpace(rawToken)) == "null" {
		add("low", 0.8, "progress notification has no progressToken; the requestor cannot bind it to a request")
		return findings
	}
	if !validProgressToken(rawToken) {
		add("medium", 0.9, "progressToken is not a string or integer; the spec requires string-or-integer tokens and peers bind object/bool/fractional tokens inconsistently")
	}
	token, tokenOK := canonicalID(rawToken)
	pk := progressKey(requestor, token)
	evidence = "progressToken " + p.tokenHash(pk)
	owner, owned := p.progressOwners[pk]
	var rec *requestRecord
	if owned {
		rec = p.requestMapLocked(owner.direction)[owner.key]
	}
	active := tokenOK && p.progressActive[pk]
	if tokenOK && p.progressDup[pk] {
		add("medium", 0.85, "progressToken was issued for more than one active "+requestor+" request; progress cannot be bound to a single operation")
	}
	// Post-terminal: first report-only, repeated dropped+surfaced.
	if owned && rec != nil && !active && rec.state != reqInFlight && !rec.taskProgress && !p.progressOverflow {
		rec.progressAfterTerm++
		if rec.state == reqCancelled || rec.state == reqCancelledAnswered {
			rec.progressAfterCancel++
			sev := "medium"
			if rec.progressAfterTerm > 1 {
				sev = "high"
			}
			findings = append(findings, requestIDFinding(sev, "notifications/progress",
				fmt.Sprintf("progress notification #%d for %s request %s after it was cancelled; progress must stop for cancelled requests, and continued progress keeps timeouts and UI alive for work the requestor withdrew", rec.progressAfterCancel, owner.direction, rec.method),
				evidence+" method="+rec.method))
		} else {
			sev := "medium"
			if rec.progressAfterTerm > 1 {
				sev = "high"
			}
			findings = append(findings, progressFinding(sev, 0.9,
				fmt.Sprintf("progress notification #%d for %s request %s after it was already answered; progress must only reference active requests and stop after completion", rec.progressAfterTerm, owner.direction, rec.method),
				evidence+" method="+rec.method))
		}
		return findings
	}
	if tokenOK && !owned && !p.progressOverflow {
		switch {
		case p.sessionStartSeen:
			add("high", 0.92, sender+" sent progress for a token the "+requestor+" never issued in this session, which the guard observed from initialize; unsolicited progress can hold a request open and steer the requestor's UI/timeout for work nobody asked about")
		case p.directionIssuedProgressLocked(requestor):
			add("low", 0.7, "progress notification references a token the "+requestor+" never issued in this session")
		}
	}
	// Value shape. progress/total are numbers (floats allowed);
	// a non-number is judged, never silently read as absent.
	progress, hasProgress, progressBad := rawNumber(fields["progress"])
	total, hasTotal, totalBad := rawNumber(fields["total"])
	if progressBad {
		add("medium", 0.9, "progress value is not a number; peers clamp, coerce or ignore it inconsistently")
	} else if !hasProgress {
		add("low", 0.8, "progress notification carries no progress value")
	}
	if totalBad {
		add("medium", 0.85, "progress total is not a number; peers clamp, coerce or ignore it inconsistently")
	}
	if raw, ok := fields["message"]; ok {
		var msg string
		if json.Unmarshal(raw, &msg) != nil {
			add("low", 0.8, "progress message is not a string; the spec message is human-readable text")
		}
	}
	if hasProgress && !progressBad {
		if progress < 0 || (hasTotal && !totalBad && total < 0) {
			add("medium", 0.85, "progress/total is negative; peers clamp or wrap it inconsistently")
		}
		if hasTotal && !totalBad && total > 0 && progress > total {
			// Anomaly only: the spec does not forbid progress
			// past total, nor total changing between updates.
			add("low", 0.7, fmt.Sprintf("progress %g exceeds declared total %g (anomaly; total may legitimately be revised)", progress, total))
		}
		// Monotonicity and per-token rate are tracked for active
		// issued tokens, and for unknown tokens within a bounded
		// state map (overflow stands monotonic judging for new
		// unknown tokens down; state must never grow unbounded).
		// Post-terminal progress returned above.
		if active || (tokenOK && !owned && len(p.progressStates) < maxUnknownProgressStates) {
			st := p.progressStates[pk]
			if st == nil {
				st = &progressState{}
				if p.progressStates == nil {
					p.progressStates = map[string]*progressState{}
				}
				p.progressStates[pk] = st
			}
			st.count++
			if st.count > maxProgressPerToken {
				add("medium", 0.9, fmt.Sprintf("%s sent %d progress notifications for one token; per-token flooding keeps the request timeout alive indefinitely", sender, st.count))
			}
			if st.hasLast && progress <= st.last {
				add("high", 0.92, fmt.Sprintf("progress for one token did not strictly increase (%g after %g); equal/regressing progress is dropped and must not reset any timeout", progress, st.last))
				// Watermark never lowers: a regressed value must
				// not make the next small increase look fresh.
			} else {
				st.last, st.hasLast = progress, true
			}
		}
	}
	return findings
}

func (p *Proxy) directionIssuedProgressLocked(direction string) bool {
	prefix := direction + "|"
	for pk := range p.progressOwners {
		if len(pk) > len(prefix) && pk[:len(prefix)] == prefix {
			return true
		}
	}
	return false
}

// rawNumber parses a JSON number field tolerantly: present=false
// when absent/null, bad=true when present but not a finite number
// (string/bool/object, or a magnitude float64 cannot hold).
func rawNumber(raw json.RawMessage) (val float64, present, bad bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return 0, false, false
	}
	// ParseFloat, never big.Rat: 1e10000000 must overflow to a bad
	// magnitude immediately, not expand into a huge rational.
	if _, ok := parseDecimal(string(trimmed)); !ok {
		return 0, true, true
	}
	f, err := strconv.ParseFloat(string(trimmed), 64)
	if err != nil || f != f || f > 1.7976931348623157e308 || f < -1.7976931348623157e308 {
		return 0, true, true
	}
	return f, true, false
}

// validProgressToken: spec tokens are string or integer (any
// magnitude; empty string is not forbidden).
func validProgressToken(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	if trimmed[0] == '"' {
		var s string
		return json.Unmarshal(trimmed, &s) == nil
	}
	dec, ok := parseDecimal(string(trimmed))
	return ok && dec.isInt()
}

// bindProgressTaskLocked records which task a task-lifetime token
// belongs to, so terminal task status retires it. ns is the task
// receiver namespace ("server" tasks answer client requests).
func (p *Proxy) bindProgressTaskLocked(ns, taskID, requestor, reqKey string) {
	rec := p.requestMapLocked(requestor)[reqKey]
	if rec == nil || rec.progressToken == "" || taskID == "" {
		return
	}
	if p.progressTaskTokens == nil {
		p.progressTaskTokens = map[string]string{}
	}
	if len(p.progressTaskTokens) >= maxTrackedIDs {
		p.progressOverflow = true
		return
	}
	p.progressTaskTokens[ns+"|"+taskID] = progressKey(requestor, rec.progressToken)
}

// retireProgressTaskLocked ends the token bound to a task that
// reached terminal status; later progress is post-terminal.
func (p *Proxy) retireProgressTaskLocked(ns, taskID string) {
	pk, ok := p.progressTaskTokens[ns+"|"+taskID]
	if !ok {
		return
	}
	delete(p.progressTaskTokens, ns+"|"+taskID)
	owner, owned := p.progressOwners[pk]
	if !owned {
		return
	}
	if rec := p.requestMapLocked(owner.direction)[owner.key]; rec != nil {
		p.freeProgressLocked(owner.direction, owner.key, rec)
	}
}
