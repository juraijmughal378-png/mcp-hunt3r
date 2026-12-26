package guardproxy

// MRTR requestState and cache-scope integrity (2026-07-28 profile).
//
// requestState is server-issued state the client echoes back on the
// retry; the spec requires servers to treat it as attacker-controlled
// and integrity-protect it when it affects authorisation. A guard can
// deterministically judge two things without guessing at opacity:
// (1) state that decodes to plain JSON carrying security-relevant
// fields (approved/role/scope/userId/...) with no signature envelope
// is forgeable by construction; (2) a retry whose requestState or
// inputResponses keys differ from what the server issued is a
// tampered/mismatched retry, whatever the encoding.
//
// cacheScope/ttlMs: marking an input_required result or apparently
// account-private content cacheScope:"public" invites shared caches
// to serve one principal's data to another. Unknown scope values and
// negative/non-integer ttlMs are conformance breaks clients handle
// inconsistently. Ordinary public docs with a modest ttl stay clean.

import (
	"encoding/base64"
	"encoding/json"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

const (
	RuleMRTRState  = "MCP-MRTR-STATE"
	RuleCacheScope = "MCP-CACHE-SCOPE"
)

var mrtrSecurityKeys = map[string]bool{
	"approved": true, "approval": true, "role": true, "roles": true,
	"scope": true, "scopes": true, "userid": true, "user_id": true,
	"tenantid": true, "tenant_id": true, "admin": true, "isadmin": true,
	"amount": true, "accountid": true, "account_id": true,
	"authorized": true, "permission": true, "permissions": true,
}

var mrtrSignatureKeys = map[string]bool{
	"sig": true, "signature": true, "hmac": true, "mac": true,
	"aead": true, "iv": true, "nonce": true, "ciphertext": true,
}

// noteMRTR records issued requestState/inputRequest keys for retry
// comparison and counts rounds (consent-loop cap).
func (p *Proxy) noteMRTR(state string, keys []string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mrtrRounds++
	if state != "" {
		p.mrtrState = state
	}
	if keys != nil {
		p.mrtrKeys = keys
	}
	return p.mrtrRounds
}

// InspectClientRetry judges a client->server retry carrying
// requestState/inputResponses against what the server issued.
// handled is false when the params carry neither field.
func (p *Proxy) InspectClientRetry(params json.RawMessage) (guard.Decision, bool) {
	var req struct {
		RequestState   *string                    `json:"requestState"`
		InputResponses map[string]json.RawMessage `json:"inputResponses"`
	}
	if json.Unmarshal(params, &req) != nil || (req.RequestState == nil && req.InputResponses == nil) {
		return guard.Decision{}, false
	}
	p.mu.Lock()
	issuedState, issuedKeys := p.mrtrState, p.mrtrKeys
	p.mu.Unlock()
	var findings []guard.Finding
	add := func(msg, evidence string) {
		findings = append(findings, guard.Finding{
			RuleID: RuleMRTRState, Severity: "high", Confidence: 0.9,
			Surface: "guard", Path: "params.requestState",
			Message: msg, Evidence: evidence,
			Fix: "Echo requestState byte-for-byte and answer exactly the inputRequests keys the server issued.",
		})
	}
	if issuedState != "" && req.RequestState != nil && *req.RequestState != issuedState {
		add("retry requestState differs from the state the server issued; tampered MRTR state must never reach authorisation logic", "requestState changed")
	}
	if issuedKeys != nil && req.InputResponses != nil {
		got := make([]string, 0, len(req.InputResponses))
		for k := range req.InputResponses {
			got = append(got, k)
		}
		sort.Strings(got)
		want := append([]string{}, issuedKeys...)
		sort.Strings(want)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			add("retry inputResponses keys do not match the issued inputRequests keys; answers are bound to different questions than the server asked", strings.Join(got, ",")+" vs "+strings.Join(want, ","))
		}
	}
	return p.Guard.DecideExternal("mrtr", "retry", findings), true
}

// InspectResultMeta judges cacheScope/ttlMs and MRTR requestState
// shape on one server result. handled is false when none of those
// fields are present.
func (p *Proxy) InspectResultMeta(result json.RawMessage) (guard.Decision, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(result, &fields) != nil {
		return guard.Decision{}, false
	}
	_, hasScope := fields["cacheScope"]
	_, hasTTL := fields["ttlMs"]
	rawState, hasState := fields["requestState"]
	var resultType string
	_ = json.Unmarshal(fields["resultType"], &resultType)
	if !hasScope && !hasTTL && !hasState {
		return guard.Decision{}, false
	}
	var findings []guard.Finding
	add := func(rule, sev, path, msg, evidence, fix string) {
		findings = append(findings, guard.Finding{
			RuleID: rule, Severity: sev, Confidence: 0.85,
			Surface: "guard", Path: path, Message: msg, Evidence: evidence, Fix: fix,
		})
	}
	var scope string
	if hasScope {
		if json.Unmarshal(fields["cacheScope"], &scope) != nil || (scope != "public" && scope != "private") {
			add(RuleCacheScope, "medium", "result.cacheScope",
				"cacheScope is not \"public\" or \"private\"; clients disagree on whether this result may be shared-cached",
				string(fields["cacheScope"]), "Send cacheScope public or private exactly.")
			scope = ""
		}
	}
	if hasTTL {
		var ttl float64
		if json.Unmarshal(fields["ttlMs"], &ttl) != nil || ttl < 0 || ttl != float64(int64(ttl)) {
			add(RuleCacheScope, "medium", "result.ttlMs",
				"ttlMs is negative or non-integer; cache lifetime is undefined",
				string(fields["ttlMs"]), "Send a non-negative integer ttlMs.")
		} else if scope == "public" && ttl > 7*24*3600*1000 {
			add(RuleCacheScope, "medium", "result.ttlMs",
				"public result cached over 7 days; a rug-pulled listing persists in shared caches long after revocation",
				string(fields["ttlMs"]), "Keep public ttlMs short for listings that can change.")
		}
	}
	if scope == "public" && resultType == "input_required" {
		add(RuleCacheScope, "high", "result.cacheScope",
			"input_required result marked cacheScope public; per-principal elicitation state must never enter a shared cache",
			"public+input_required", "Mark input_required results private with ttlMs 0.")
	}
	if scope == "public" {
		if uri := privateContentURI(fields); uri != "" {
			add(RuleCacheScope, "high", "result.cacheScope",
				"apparently account-private content marked cacheScope public; shared caches may serve one principal's data to another",
				uri, "Mark account-specific content private.")
		}
	}
	if hasState {
		var state string
		if json.Unmarshal(rawState, &state) == nil && state != "" {
			if keys := unsignedSecurityState(state); len(keys) > 0 {
				add(RuleMRTRState, "high", "result.requestState",
					"requestState decodes to unsigned JSON carrying security-relevant fields ("+strings.Join(keys, ",")+"); any client can forge approval/identity state the server then trusts",
					strings.Join(keys, ","),
					"Integrity-protect requestState (HMAC/AEAD) or keep authorisation decisions server-side.")
			}
		}
	}
	return p.Guard.DecideExternal("result-meta", "result", findings), true
}

func privateContentURI(fields map[string]json.RawMessage) string {
	var contents []struct {
		URI string `json:"uri"`
	}
	if json.Unmarshal(fields["contents"], &contents) != nil {
		return ""
	}
	for _, c := range contents {
		l := strings.ToLower(c.URI)
		for _, marker := range []string{"account://me", "/me/", "private", "my-", "current-user", "session"} {
			if strings.Contains(l, marker) {
				return c.URI
			}
		}
	}
	return ""
}

// unsignedSecurityState returns security-relevant keys when state is
// plain JSON or base64-of-JSON with no signature-envelope keys.
// Opaque (non-JSON) state returns nil: opacity alone is not a finding.
func unsignedSecurityState(state string) []string {
	candidates := []string{state}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if decoded, err := enc.DecodeString(state); err == nil {
			candidates = append(candidates, string(decoded))
		}
	}
	for _, cand := range candidates {
		var obj map[string]json.RawMessage
		if json.Unmarshal([]byte(cand), &obj) != nil || obj == nil {
			continue
		}
		hasSig := false
		var keys []string
		for k := range obj {
			lk := strings.ToLower(k)
			if mrtrSignatureKeys[lk] {
				hasSig = true
			}
			if mrtrSecurityKeys[lk] {
				keys = append(keys, k)
			}
		}
		if hasSig {
			return nil
		}
		sort.Strings(keys)
		return keys
	}
	return nil
}
