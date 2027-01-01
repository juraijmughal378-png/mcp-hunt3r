package guardproxy

// Guard request-ID lifecycle memory. Each direction is its own ID
// namespace (the uniqueness rule binds the requestor): client id 1
// and server id 1 never collide, and 1 and "1" are distinct ids.
// A second request reusing an id still in flight in the same
// direction blocks high in every revision — two outstanding calls
// share one answer slot, so whichever response arrives can be
// bound to either call. Reuse after the id was answered or
// cancelled is version-dependent: 2025-11-25 and earlier forbid
// reuse within the session (reported), the 2026-07-28 stateless
// era only forbids in-flight collision (clean), and when the
// negotiated version or the session start was never observed
// (mid-session attach) post-completion reuse stays clean rather
// than guessed. A result or progress notification for a cancelled
// id is report-only, never blocked: cancellation races completion
// legitimately, but repeated post-cancellation progress is
// surfaced each time. Unknown cancelled ids stay clean (receivers
// may ignore them). Bounded maps: a reset stands lifecycle
// judging down instead of manufacturing findings from eviction.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

const RuleRequestID = "MCP-GUARD-REQUEST-ID"

type requestState int

const (
	reqInFlight requestState = iota
	reqAnswered
	reqCancelled
	reqCancelledAnswered // answered after cancellation was observed
)

type requestRecord struct {
	method              string
	state               requestState
	augmented           bool // task-augmented: cancel via tasks/cancel
	progressToken       string
	progressAfterCancel int
	progressAfterTerm   int
	taskProgress        bool   // token lives for the task, past CreateTaskResult
	logLevel            string // valid modern io.modelcontextprotocol/logLevel permission
	metaJudged          bool   // modern _meta completeness judged for this request
	metaVersion         string // declared io.modelcontextprotocol/protocolVersion
	metaCaps            ClientCaps
	metaCapKeys         map[string]bool
	metaMissing         bool // required _meta field missing/malformed
	metaUnsupported     bool // version outside discover supportedVersions
}

type progressOwner struct {
	direction string // "client" or "server" (the requestor)
	key       string // canonical request id
}

func requestIDFinding(sev, path, msg, evidence string) guard.Finding {
	return guard.Finding{
		RuleID: RuleRequestID, Severity: sev, Confidence: 0.92,
		Surface: "guard", Path: path, Message: msg, Evidence: evidence,
		Fix: "Use a fresh request id per request (never reuse an in-flight id; on 2025-11-25 and earlier never reuse within the session), cancel only your own in-flight requests, and stop sending results/progress for cancelled ids.",
	}
}

// canonicalID keys an id by type and value: 1, 1.0 and 1e2 are the
// same numeric id, "1" is a different string id, and an escaped
// string id keys identically to its plain form. ok=false for
// null/bool/object/array ids, which the envelope rules judge and
// the lifecycle memory does not track.
func canonicalID(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", false
	}
	if trimmed[0] == '"' {
		var s string
		if json.Unmarshal(trimmed, &s) != nil {
			return "", false
		}
		enc, _ := json.Marshal(s)
		return "s:" + string(enc), true
	}
	dec, ok := parseDecimal(string(trimmed))
	if !ok {
		return "", false
	}
	return "n:" + dec.canonical(), true
}

// decimal is a JSON number normalised as sign * digits * 10^exp,
// digits without leading/trailing zeros (empty means zero). The
// exponent stays a big.Int: a peer id like 1e10000000 is eleven
// bytes on the wire but a ten-million-digit integer if expanded,
// and canonicalising it through big.Rat turned that into a
// memory/time denial of service in the guard itself (found by
// FuzzRequestIDSequence). String normalisation is O(input length)
// and exact: 1, 1.0, 1e2/100 and 100e-2 all canonicalise alike.
type decimal struct {
	neg    bool
	digits string
	exp    *big.Int
}

func (d decimal) canonical() string {
	if d.digits == "" {
		return "0"
	}
	sign := ""
	if d.neg {
		sign = "-"
	}
	return sign + d.digits + "e" + d.exp.String()
}

func (d decimal) isInt() bool {
	return d.digits == "" || d.exp.Sign() >= 0
}

// parseDecimal parses strict JSON number grammar only; anything
// else (hex, fractions, bare words) is not a JSON number token.
func parseDecimal(s string) (decimal, bool) {
	i := 0
	neg := false
	if i < len(s) && s[i] == '-' {
		neg = true
		i++
	}
	start := i
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	intPart := s[start:i]
	if intPart == "" || (len(intPart) > 1 && intPart[0] == '0') {
		return decimal{}, false
	}
	fracPart := ""
	if i < len(s) && s[i] == '.' {
		i++
		start = i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		fracPart = s[start:i]
		if fracPart == "" {
			return decimal{}, false
		}
	}
	exp := new(big.Int)
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		expStart := i
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		digitsStart := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if digitsStart == i {
			return decimal{}, false
		}
		if _, ok := exp.SetString(s[expStart:i], 10); !ok {
			return decimal{}, false
		}
	}
	if i != len(s) {
		return decimal{}, false
	}
	digits := intPart + fracPart
	exp.Sub(exp, big.NewInt(int64(len(fracPart))))
	digits = trimLeftZeros(digits)
	for len(digits) > 0 && digits[len(digits)-1] == '0' {
		digits = digits[:len(digits)-1]
		exp.Add(exp, big.NewInt(1))
	}
	if digits == "" {
		return decimal{exp: new(big.Int)}, true
	}
	return decimal{neg: neg, digits: digits, exp: exp}, true
}

func trimLeftZeros(s string) string {
	for len(s) > 0 && s[0] == '0' {
		s = s[1:]
	}
	return s
}

// legacyVersion reports whether the negotiated version is known to
// be 2025-11-25 or earlier (session-lifetime id uniqueness).
func (p *Proxy) legacyVersionLocked() bool {
	v := p.negotiatedVersion
	return p.sessionStartSeen && validVersionString(v) && v <= "2025-11-25"
}

// NoteNegotiatedVersion records the protocol version the session
// negotiated (initialize result, or a modern per-request _meta
// version). The benchmark runner uses it to pin a fixture's era.
func (p *Proxy) NoteNegotiatedVersion(v string) {
	if !validVersionString(v) {
		return
	}
	p.mu.Lock()
	p.negotiatedVersion = v
	p.sessionStartSeen = true
	p.mu.Unlock()
}

func (p *Proxy) requestMapLocked(direction string) map[string]*requestRecord {
	if direction == "client" {
		if p.clientReqs == nil {
			p.clientReqs = map[string]*requestRecord{}
		}
		return p.clientReqs
	}
	if p.serverReqs == nil {
		p.serverReqs = map[string]*requestRecord{}
	}
	return p.serverReqs
}

// resetRequestIDsLocked clears every id map and stands lifecycle
// judging down: eviction must not manufacture reuse/cancellation
// findings for ids the proxy merely forgot.
func (p *Proxy) resetRequestIDsLocked() {
	p.clientReqs = map[string]*requestRecord{}
	p.serverReqs = map[string]*requestRecord{}
	p.clientIDs = map[string]string{}
	p.serverIDs = map[string]bool{}
	p.answeredClientIDs = map[string]bool{}
	p.answeredServerIDs = map[string]bool{}
	p.progressOwners = map[string]progressOwner{}
	p.progressActive = map[string]bool{}
	p.progressStates = map[string]*progressState{}
	p.progressDup = map[string]bool{}
	p.progressTaskTokens = map[string]string{}
	p.progressOverflow = true
	p.idsReset = true
	p.requestIDsReset = true
}

func paramsAugmented(params json.RawMessage) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(params, &fields) != nil {
		return false
	}
	raw, ok := fields["task"]
	return ok && string(bytes.TrimSpace(raw)) != "null"
}

func paramsProgressToken(params json.RawMessage) (string, bool) {
	var req struct {
		Meta struct {
			ProgressToken json.RawMessage `json:"progressToken"`
		} `json:"_meta"`
	}
	if json.Unmarshal(params, &req) != nil || len(req.Meta.ProgressToken) == 0 {
		return "", false
	}
	return canonicalID(req.Meta.ProgressToken)
}

func paramsProgressTokenRaw(params json.RawMessage) (json.RawMessage, bool) {
	var req struct {
		Meta struct {
			ProgressToken json.RawMessage `json:"progressToken"`
		} `json:"_meta"`
	}
	if json.Unmarshal(params, &req) != nil || len(req.Meta.ProgressToken) == 0 {
		return nil, false
	}
	return req.Meta.ProgressToken, true
}

// inspectRequestID judges and records one issued request. A blocked
// in-flight duplicate does not overwrite the original record: the
// first request still owns the answer slot.
func (p *Proxy) inspectRequestID(direction string, id json.RawMessage, method string, params json.RawMessage) (guard.Decision, bool) {
	key, ok := canonicalID(id)
	if !ok {
		return guard.Decision{}, false
	}
	p.mu.Lock()
	reqs := p.requestMapLocked(direction)
	if _, exists := reqs[key]; !exists && len(reqs) >= maxTrackedIDs {
		p.resetRequestIDsLocked()
		reqs = p.requestMapLocked(direction)
	}
	prev, exists := reqs[key]
	var findings []guard.Finding
	blocked := false
	if exists && !p.requestIDsReset {
		switch prev.state {
		case reqInFlight:
			blocked = true
			findings = append(findings, requestIDFinding("high", "id",
				fmt.Sprintf("%s issued a second %s request reusing id %s, which is still in flight for %s; two outstanding calls share one answer slot, so either response can be bound to the wrong call and a clean answer can be swapped for the other call's result", direction, method, string(bytes.TrimSpace(id)), prev.method),
				"id="+string(bytes.TrimSpace(id))+" first="+prev.method+" second="+method))
		case reqAnswered, reqCancelled, reqCancelledAnswered:
			if direction == "client" && isMRTRRetry(params) {
				// Modern era: an MRTR retry MUST use a different
				// JSON-RPC id from the initial request, even though
				// ordinary post-completion reuse is allowed.
				findings = append(findings, requestIDFinding("medium", "id",
					fmt.Sprintf("client MRTR retry reuses request id %s from the initial %s; retries must carry a fresh id so the input_required round and the retry round cannot be confused", string(bytes.TrimSpace(id)), prev.method),
					"id="+string(bytes.TrimSpace(id))+" method="+method))
			} else if p.legacyVersionLocked() {
				how := "answered"
				if prev.state != reqAnswered {
					how = "cancelled"
				}
				findings = append(findings, requestIDFinding("medium", "id",
					fmt.Sprintf("%s reused request id %s after it was %s, on negotiated protocol %s; 2025-11-25 and earlier forbid reusing an id within the session, so a late or replayed response for the first %s can be bound to this %s", direction, string(bytes.TrimSpace(id)), how, p.negotiatedVersion, prev.method, method),
					"id="+string(bytes.TrimSpace(id))+" first="+prev.method+" second="+method))
			}
		}
	}
	if blocked {
		p.dupDropKey, p.dupDropDir = key, direction
		p.mu.Unlock()
		return p.Guard.DecideExternal("request id", method, findings), true
	}
	if p.dupDropDir == direction && p.dupDropKey == key {
		// A fresh issuance of this id supersedes an earlier dropped
		// duplicate (benchmark order has no Forward wrapper to clear
		// it); the dropped duplicate itself returned above.
		p.dupDropKey, p.dupDropDir = "", ""
	}
	token, hasToken := paramsProgressToken(params)
	if raw, present := paramsProgressTokenRaw(params); present && !validProgressToken(raw) {
		findings = append(findings, progressFinding("medium", 0.9,
			direction+" request "+method+" carries a progressToken that is not a string or integer; the spec requires string-or-integer tokens, and receivers bind object/bool/fractional tokens inconsistently",
			"progressToken "+tokenHashOf(string(raw))))
	}
	rec := &requestRecord{method: method, state: reqInFlight, augmented: paramsAugmented(params)}
	if hasToken {
		rec.progressToken = token
	}
	reqs[key] = rec
	// Keep the legacy id maps in step (cancellation direction and
	// response binding read them), keyed canonically.
	if direction == "client" {
		if p.clientIDs == nil {
			p.clientIDs = map[string]string{}
		}
		p.clientIDs[key] = method
		delete(p.answeredClientIDs, key)
	} else {
		if p.serverIDs == nil {
			p.serverIDs = map[string]bool{}
		}
		p.serverIDs[key] = true
		delete(p.answeredServerIDs, key)
	}
	if hasToken && p.noteProgressOwnerLocked(direction, key, token) {
		findings = append(findings, progressFinding("medium", 0.9,
			direction+" request "+method+" reuses a progressToken still active for another "+direction+" request; tokens must be unique across active requests, so progress cannot be bound to a single operation",
			"progressToken "+p.tokenHash(progressKey(direction, token))+" method="+method))
	}
	p.mu.Unlock()
	if len(findings) == 0 {
		return guard.Decision{}, false
	}
	return p.Guard.DecideExternal("request id", method, findings), true
}

// InspectClientRequestID judges/records one client->server request id.
func (p *Proxy) InspectClientRequestID(id json.RawMessage, method string, params json.RawMessage) (guard.Decision, bool) {
	return p.inspectRequestID("client", id, method, params)
}

// InspectServerRequestID judges/records one server->client request id.
func (p *Proxy) InspectServerRequestID(id json.RawMessage, method string, params json.RawMessage) (guard.Decision, bool) {
	return p.inspectRequestID("server", id, method, params)
}

// progressKey namespaces a token by the requestor direction: the
// same token string issued by client and server is two tokens, and
// progress in one direction must never bind to the other.
func progressKey(direction, token string) string { return direction + "|" + token }

// noteProgressOwnerLocked binds a progress token to its request.
// Returns true when the token is already active for a different
// request in the same direction (duplicate active token): the first
// owner keeps the binding, so the duplicate cannot steal progress
// attribution or free the token by answering. Token reuse after the
// owning request completed or was cancelled is legal and rebinds
// cleanly with a fresh monotonic state. Bounded: overflow clears
// the maps and stands unknown-token judging down rather than
// manufacturing findings from eviction.
func (p *Proxy) noteProgressOwnerLocked(direction, key, token string) bool {
	pk := progressKey(direction, token)
	if p.progressOwners == nil {
		p.progressOwners = map[string]progressOwner{}
	}
	if prev, exists := p.progressOwners[pk]; exists {
		if key != "" && prev.direction == direction && prev.key == key {
			return false // same request noted twice (inspect + note)
		}
		if rec := p.requestMapLocked(prev.direction)[prev.key]; prev.key == "" ||
			(rec != nil && (rec.state == reqInFlight || rec.taskProgress)) {
			if p.progressDup == nil {
				p.progressDup = map[string]bool{}
			}
			p.progressDup[pk] = true
			return true
		}
		// Previous owner terminal: legal reuse, rebind below.
	} else if len(p.progressOwners) >= maxTrackedIDs {
		p.progressOwners = map[string]progressOwner{}
		p.progressActive = map[string]bool{}
		p.progressStates = map[string]*progressState{}
		p.progressDup = map[string]bool{}
		p.progressTaskTokens = map[string]string{}
		p.progressOverflow = true
		p.requestIDsReset = true
	}
	p.progressOwners[pk] = progressOwner{direction: direction, key: key}
	if p.progressActive == nil {
		p.progressActive = map[string]bool{}
	}
	p.progressActive[pk] = true
	if p.progressStates == nil {
		p.progressStates = map[string]*progressState{}
	}
	p.progressStates[pk] = &progressState{}
	delete(p.progressDup, pk)
	return false
}

// freeProgressLocked releases a request's token from the active set
// on answer/cancel, but only when that request still owns the
// binding (a duplicate-token request answering must not free the
// first owner's token). The owner binding is retained so progress
// for a cancelled (or completed) request can still be attributed.
func (p *Proxy) freeProgressLocked(direction, key string, rec *requestRecord) {
	if rec == nil || rec.progressToken == "" {
		return
	}
	pk := progressKey(direction, rec.progressToken)
	if owner, ok := p.progressOwners[pk]; ok && owner.direction == direction && owner.key == key {
		delete(p.progressActive, pk)
		delete(p.progressStates, pk)
	}
	rec.taskProgress = false
}

// retireProgressForRequestLocked ends any task-lifetime token bound
// to one request (error answer, ordinary result for an augmented
// request, or terminal task observation via the task binding).
func (p *Proxy) retireProgressForRequestLocked(direction, key string) {
	if rec := p.requestMapLocked(direction)[key]; rec != nil {
		p.freeProgressLocked(direction, key, rec)
	}
}

// markRequestAnsweredLocked transitions an in-flight/cancelled
// request to answered and returns a post-cancellation finding when
// the answer follows an observed cancellation (report-only).
func (p *Proxy) markRequestAnsweredLocked(direction, key string, id json.RawMessage) []guard.Finding {
	rec := p.requestMapLocked(direction)[key]
	if rec == nil {
		// An answer for an id never issued here still occupies the
		// id for reuse purposes when the era is known.
		p.requestMapLocked(direction)[key] = &requestRecord{state: reqAnswered}
		return nil
	}
	var findings []guard.Finding
	if rec.state == reqCancelled && !p.requestIDsReset {
		answerer := "server"
		if direction == "server" {
			answerer = "client"
		}
		findings = append(findings, requestIDFinding("medium", "id",
			fmt.Sprintf("%s sent a response for %s request id %s (%s) after that request was cancelled; receivers should stop and not respond, and a post-cancellation result is content the requestor already withdrew consent/waiting for", answerer, direction, string(bytes.TrimSpace(id)), rec.method),
			"id="+string(bytes.TrimSpace(id))+" method="+rec.method))
		rec.state = reqCancelledAnswered
	} else if rec.state == reqInFlight {
		rec.state = reqAnswered
		if rec.augmented && rec.progressToken != "" {
			// 2025-11-25: a task-augmented request's token MUST
			// continue throughout the task lifetime, even after
			// CreateTaskResult, until terminal task status. Keep
			// it active; the task binding retires it. An error or
			// ordinary (non-task) result retires it instead.
			rec.taskProgress = true
			return findings
		}
	}
	p.freeProgressLocked(direction, key, rec)
	return findings
}

// MarkClientRequestAnswered records that the guard itself answered
// a blocked client request, so the id is answered, not in flight.
func (p *Proxy) MarkClientRequestAnswered(id json.RawMessage) {
	p.markAnswered("client", id)
}

// MarkServerRequestAnswered is the mirror for a refused server request.
func (p *Proxy) MarkServerRequestAnswered(id json.RawMessage) {
	p.markAnswered("server", id)
}

func (p *Proxy) markAnswered(direction string, id json.RawMessage) {
	key, ok := canonicalID(id)
	if !ok {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if direction == "client" {
		if rec := p.requestMapLocked(direction)[key]; rec == nil || rec.method == "subscriptions/listen" {
			p.markSubscriptionEndedLocked(id)
		}
	}
	if rec := p.requestMapLocked(direction)[key]; rec != nil && rec.state == reqInFlight {
		rec.state = reqAnswered
		p.freeProgressLocked(direction, key, rec)
	}
	if direction == "client" {
		if p.answeredClientIDs == nil {
			p.answeredClientIDs = map[string]bool{}
		}
		p.answeredClientIDs[key] = true
	} else {
		if p.answeredServerIDs == nil {
			p.answeredServerIDs = map[string]bool{}
		}
		p.answeredServerIDs[key] = true
	}
}

// inspectCancellation judges one notifications/cancelled from the
// given sender direction and applies the state transition for a
// legitimate own-request cancellation. handled=false means clean
// with nothing to report (own in-flight, unknown, or already
// completed id — receivers may ignore the last two).
func (p *Proxy) inspectCancellation(sender string, params json.RawMessage) (guard.Decision, bool) {
	var n struct {
		RequestID json.RawMessage `json:"requestId"`
		Reason    string          `json:"reason"`
	}
	_ = json.Unmarshal(params, &n)
	var findings []guard.Finding
	key, keyOK := canonicalID(n.RequestID)
	if !keyOK {
		findings = append(findings, requestIDFinding("medium", "notifications/cancelled",
			"notifications/cancelled carries no valid string/integer requestId; receivers cannot bind it to a request and parsers that coerce it may cancel a different call",
			"requestId="+string(bytes.TrimSpace(n.RequestID))))
	} else {
		other := "server"
		if sender == "server" {
			other = "client"
		}
		p.mu.Lock()
		own := p.requestMapLocked(sender)[key]
		otherRec := p.requestMapLocked(other)[key]
		reset := p.requestIDsReset
		modern := validVersionString(p.negotiatedVersion) && p.negotiatedVersion >= "2026-07-28"
		switch {
		case sender == "server" && modern && otherRec != nil &&
			otherRec.method == "subscriptions/listen" && otherRec.state == reqInFlight:
			// Modern era exception: the server tears down a
			// subscriptions/listen stream by cancelling the
			// client's listen request id. Legitimate, and the
			// one server cancellation the modern spec allows.
			otherRec.state = reqCancelled
			p.freeProgressLocked(other, key, otherRec)
		case sender == "server" && modern && own == nil &&
			(otherRec == nil || otherRec.method != "subscriptions/listen"):
			// Modern servers must not send notifications/cancelled
			// for any other purpose.
			findings = append(findings, guard.Finding{
				RuleID: RuleEraConfusion, Severity: "medium", Confidence: 0.9,
				Surface: "guard", Path: "notifications/cancelled",
				Message:  "server sent notifications/cancelled on a modern (2026-07-28) session for a request that is not a subscriptions/listen stream; modern servers may only cancel to tear down a listen stream",
				Evidence: "requestId=" + string(bytes.TrimSpace(n.RequestID)),
				Fix:      "Use stream close / listen teardown only; never cancel other requests in the modern era.",
			})
		case own != nil && own.method == "initialize":
			findings = append(findings, guard.Finding{
				RuleID: RuleWrongDirection, Severity: "high", Confidence: 0.95,
				Surface: "guard", Path: "notifications/cancelled",
				Message:  sender + " cancelled the initialize request, which must never be cancelled",
				Evidence: "requestId=" + string(bytes.TrimSpace(n.RequestID)),
				Fix:      "Never cancel initialize; abandon the connection instead.",
			})
		case own != nil && own.state == reqInFlight:
			if own.augmented && !reset {
				findings = append(findings, requestIDFinding("medium", "notifications/cancelled",
					sender+" cancelled task-augmented "+own.method+" with notifications/cancelled; task-augmented requests must be cancelled with tasks/cancel, so the task may keep running while the requestor believes it stopped",
					"requestId="+string(bytes.TrimSpace(n.RequestID))+" method="+own.method))
			}
			own.state = reqCancelled
			p.freeProgressLocked(sender, key, own)
		case own != nil:
			// Already answered/cancelled: cancellation races
			// completion and receivers may ignore it. Clean.
		case otherRec != nil:
			msg := sender + " cancelled the " + other + "'s " + otherRec.method + " request; cancellation may only reference requests issued in the same direction"
			if otherRec.method == "initialize" {
				msg = sender + " cancelled the initialize request, which must never be cancelled"
			}
			findings = append(findings, guard.Finding{
				RuleID: RuleWrongDirection, Severity: "high", Confidence: 0.95,
				Surface: "guard", Path: "notifications/cancelled", Message: msg,
				Evidence: "requestId=" + string(bytes.TrimSpace(n.RequestID)),
				Fix:      "Cancel only your own requests; peers must ignore cancellations of their requests by the other side.",
			})
		default:
			// Unknown id: mid-session attach or already forgotten.
			// Spec lets receivers ignore it; stay clean.
		}
		// A subscriptions/listen stream ends by cancellation from
		// either side (client closes it, or the modern server
		// teardown): its subscription permission dies here.
		p.markSubscriptionEndedLocked(n.RequestID)
		p.mu.Unlock()
	}
	if n.Reason != "" {
		findings = append(findings, p.Guard.InspectResult("notifications/cancelled", n.Reason).Findings...)
	}
	if len(findings) == 0 {
		return guard.Decision{}, false
	}
	return p.Guard.DecideExternal("notification", "notifications/cancelled", findings), true
}

// duplicateIDDropped reports (and clears) whether the last blocked
// request in this direction was a duplicate in-flight id dropped
// without an answer, so the Forward wrappers do not mark the
// original request answered.
func (p *Proxy) duplicateIDDropped(id json.RawMessage, direction string) bool {
	key, ok := canonicalID(id)
	if !ok {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dupDropKey == key && p.dupDropDir == direction {
		p.dupDropKey, p.dupDropDir = "", ""
		return true
	}
	return false
}

func isMRTRRetry(params json.RawMessage) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(params, &fields) != nil {
		return false
	}
	_, state := fields["requestState"]
	_, responses := fields["inputResponses"]
	return state || responses
}
