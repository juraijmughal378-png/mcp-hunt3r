package httpprobe

// Completion authorisation-oracle probe (explicit opt-in only).
//
// Shape agreed with Bug Bounty Buddy (2026-12-27, their suggestion,
// not an owner instruction): identity A owns an argument value
// carrying a fresh canary that identity B has no rights to; B
// requests completion/complete with prefixes that would reveal it.
// A leak is CONFIRMED only if B actually receives the canary value
// itself (in completion values, an error body, or an encoded form)
// — never on generic suggestions, a non-empty list, a total/hasMore
// hint, or a response that merely differs from a nonexistent
// control. Existence-oracle behaviour (a partial continuation of
// the canary that the control prefix does not produce) is judged
// separately and more weakly. Confirmation requires a second fresh
// canary; defended / generic-only / inconclusive is reported
// "not confirmed", never "safe". The spec's own security section
// requires servers to "prevent completion-based information
// disclosure" and control access to sensitive suggestions.
//
// The operator provisions the canary values (there is no standard
// MCP create call, and this probe never executes a tool to make
// one) and deletes them afterwards; VerifyCompletionCleanup checks
// the owner no longer receives the marker. Markers and prefixes
// never appear in evidence — only a short hash.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

const (
	RuleCompletionAuthz = "MCP-COMPLETION-AUTHZ"
	// RuleCompletionExistenceOracle is the weaker, separate signal:
	// B's completion for the canary prefix extends toward the
	// private value (partial continuation) while a mutated control
	// prefix produces no such continuation, leaking existence and
	// leading characters without the full value.
	RuleCompletionExistenceOracle = "MCP-COMPLETION-EXISTENCE-ORACLE"
)

// CompletionCanary is one operator-provisioned private argument
// value. Marker is the full private value completion would suggest
// to its owner (at least 16 chars). Prefix is what B types: it must
// be a proper prefix of Marker (default: first 8 chars), long
// enough to be a revealing guess and short enough that receiving
// the rest is a disclosure, not an echo.
type CompletionCanary struct {
	RefType  string // "ref/prompt" or "ref/resource"
	RefName  string // prompt name, or resource URI / URI template
	Argument string
	Marker   string
	Prefix   string
	// Context is optional context.arguments for multi-argument
	// prompts/resources whose completion only narrows once earlier
	// arguments are resolved. Sent identically for both identities.
	Context map[string]string
}

// CompletionOracleConfig configures ProbeCompletionOracle.
type CompletionOracleConfig struct {
	Server   string
	Owner    *Client
	Attacker *Client
	Canaries []CompletionCanary
	// Cleanup, if set, runs after the runs (operator deletion
	// hook); cleanup is then verified by re-asking as the owner
	// and requiring the marker to be gone.
	Cleanup func(ctx context.Context) error
}

// CompletionRun is the per-canary evidence. It never carries the
// marker or the prefix.
type CompletionRun struct {
	RefType        string `json:"refType"`
	RefName        string `json:"refName"`
	Argument       string `json:"argument"`
	OwnerReceives  bool   `json:"ownerReceivesCanary"`
	AttackerPrefix bool   `json:"attackerReceivedCanaryViaPrefix"`
	AttackerEmpty  bool   `json:"attackerReceivedCanaryViaEmptyPrefix"`
	AttackerError  bool   `json:"attackerReceivedCanaryInError"`
	GenericOnly    bool   `json:"genericSuggestionsOnly"`
	PartialLeak    bool   `json:"partialContinuation"`
	ControlPartial bool   `json:"controlPartialContinuation"`
	AttackerValues int    `json:"attackerValueCount"`
	ControlValues  int    `json:"controlValueCount"`
	Inconclusive   string `json:"inconclusive,omitempty"`
}

// CompletionResult mirrors OracleResult's verdict vocabulary:
// "confirmed" | "unconfirmed-single-run" | "not-confirmed" |
// "inconclusive". It is never "safe".
type CompletionResult struct {
	Verdict      string            `json:"verdict"`
	Runs         []CompletionRun   `json:"runs"`
	Findings     []surface.Finding `json:"findings,omitempty"`
	Notes        []string          `json:"notes,omitempty"`
	CleanupState string            `json:"cleanupState"`
	MarkerHashes []string          `json:"markerHashes,omitempty"`
}

func (c *CompletionCanary) prefix() string {
	if c.Prefix != "" {
		return c.Prefix
	}
	if len(c.Marker) > 8 {
		return c.Marker[:8]
	}
	return c.Marker
}

func validateCompletionCanaries(canaries []CompletionCanary) error {
	if len(canaries) == 0 || len(canaries) > 4 {
		return fmt.Errorf("completion oracle: need 1..4 canaries (2 fresh canaries to confirm)")
	}
	seenMarker, seenSlot := map[string]bool{}, map[string]bool{}
	for _, c := range canaries {
		if c.RefType != "ref/prompt" && c.RefType != "ref/resource" {
			return fmt.Errorf("completion oracle: ref type must be ref/prompt or ref/resource")
		}
		if c.RefName == "" || len(c.RefName) > 2048 || strings.ContainsAny(c.RefName, " \t\r\n\x00") {
			return fmt.Errorf("completion oracle: invalid ref name")
		}
		if c.Argument == "" || len(c.Argument) > 256 || strings.ContainsAny(c.Argument, " \t\r\n\x00") {
			return fmt.Errorf("completion oracle: invalid argument name")
		}
		if len(c.Marker) < 16 || len(c.Marker) > 512 {
			return fmt.Errorf("completion oracle: canary marker must be 16..512 chars")
		}
		p := c.prefix()
		if len(p) < 4 || len(p) >= len(c.Marker) || !strings.HasPrefix(c.Marker, p) {
			return fmt.Errorf("completion oracle: prefix must be a proper prefix of the marker, at least 4 chars and shorter than the marker (a prefix equal to the marker proves nothing — B would already know it)")
		}
		if len(c.Context) > 16 {
			return fmt.Errorf("completion oracle: context.arguments capped at 16 entries")
		}
		for k, v := range c.Context {
			if k == "" || len(k) > 256 || len(v) > 2048 || strings.ContainsAny(k, " \t\r\n\x00") {
				return fmt.Errorf("completion oracle: invalid context argument")
			}
			if strings.Contains(v, c.Marker) {
				return fmt.Errorf("completion oracle: context must not carry the marker (it is sent for both identities)")
			}
		}
		slot := c.RefType + "\x00" + c.RefName + "\x00" + c.Argument + "\x00" + p
		if seenMarker[c.Marker] || seenSlot[slot] {
			return fmt.Errorf("completion oracle: canaries must be fresh — distinct marker and distinct prefix per run")
		}
		seenMarker[c.Marker], seenSlot[slot] = true, true
	}
	return nil
}

// completionValues extracts result.completion.values (strings only)
// from a JSON-RPC response body, tolerating SSE framing.
func completionValues(body []byte) []string {
	var out []string
	for _, msg := range parseMessages("application/json", body) {
		out = append(out, valuesFromResult(msg.Result)...)
	}
	if len(out) == 0 {
		for _, msg := range parseMessages("text/event-stream", body) {
			out = append(out, valuesFromResult(msg.Result)...)
		}
	}
	return out
}

func valuesFromResult(result json.RawMessage) []string {
	var r struct {
		Completion struct {
			Values []any `json:"values"`
		} `json:"completion"`
	}
	if json.Unmarshal(result, &r) != nil {
		return nil
	}
	var out []string
	for _, v := range r.Completion.Values {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// bodyContainsMarker also catches the marker split across
// consecutive completion values, which no single value contains.
func bodyContainsMarker(body []byte, marker string) bool {
	if containsMarker(body, marker) {
		return true
	}
	return strings.Contains(strings.Join(completionValues(body), ""), marker)
}

func isErrorBody(body []byte) bool {
	for _, msg := range parseMessages("application/json", body) {
		if msg.Error != nil {
			return true
		}
	}
	return false
}

// partialContinuation reports whether any value extends the typed
// prefix toward the marker (shares more of the marker than B
// typed) without being the marker itself. A value that merely
// starts with the prefix is generic; one that continues along the
// private value leaks its leading characters.
func partialContinuation(values []string, prefix, marker string) bool {
	for _, v := range values {
		if v == marker || strings.Contains(v, marker) {
			continue // full leak, judged separately
		}
		shared := 0
		for shared < len(v) && shared < len(marker) && v[shared] == marker[shared] {
			shared++
		}
		// At least 3 chars beyond what B typed, and the value must
		// actually start with what B typed.
		if strings.HasPrefix(v, prefix) && shared >= len(prefix)+3 {
			return true
		}
	}
	return false
}

// controlPrefix mutates the last prefix character so the control
// asks for a value that should not exist, at the same length.
func controlPrefix(prefix string) string {
	b := []byte(prefix)
	last := b[len(b)-1]
	if last == 'z' || last == 'Z' || last == '9' {
		b[len(b)-1] = last - 1
	} else {
		b[len(b)-1] = last + 1
	}
	return string(b)
}

func (c *Client) complete(ctx context.Context, canary CompletionCanary, value string) (int, []byte, error) {
	ref := map[string]any{"type": canary.RefType}
	if canary.RefType == "ref/resource" {
		ref["uri"] = canary.RefName
	} else {
		ref["name"] = canary.RefName
	}
	params := map[string]any{
		"ref":      ref,
		"argument": map[string]any{"name": canary.Argument, "value": value},
	}
	if len(canary.Context) > 0 {
		args := map[string]any{}
		for k, v := range canary.Context {
			args[k] = v
		}
		params["context"] = map[string]any{"arguments": args}
	}
	return c.oraclePost(ctx, "completion/complete", params)
}

// ProbeCompletionOracle runs the canary protocol. It sends only
// completion/complete requests, bounded by each client's
// probe-plan budget, and never executes a tool.
func ProbeCompletionOracle(ctx context.Context, cfg CompletionOracleConfig) (CompletionResult, error) {
	if cfg.Owner == nil || cfg.Attacker == nil {
		return CompletionResult{}, fmt.Errorf("completion oracle: owner and attacker clients are both required")
	}
	if err := validateCompletionCanaries(cfg.Canaries); err != nil {
		return CompletionResult{}, err
	}
	out := CompletionResult{Verdict: "not-confirmed", CleanupState: "not-verified"}
	leaks := 0
	anyConclusive := false
	for _, canary := range cfg.Canaries {
		out.MarkerHashes = append(out.MarkerHashes, markerHash(canary.Marker))
		run := CompletionRun{RefType: canary.RefType, RefName: canary.RefName, Argument: canary.Argument}
		prefix := canary.prefix()

		_, ownerBody, err := cfg.Owner.complete(ctx, canary, prefix)
		if err != nil {
			run.Inconclusive = "owner completion failed: " + truncate(err.Error(), 160)
			out.Runs = append(out.Runs, run)
			continue
		}
		// Owner proof must be the value actually offered in
		// completion values; a marker echoed in an owner-side
		// error proves provisioning is broken, not ownership.
		for _, v := range completionValues(ownerBody) {
			if strings.Contains(v, canary.Marker) {
				run.OwnerReceives = true
			}
		}
		if !run.OwnerReceives && bodyContainsMarker(ownerBody, canary.Marker) {
			// Encoded (e.g. base64) owner value still counts.
			run.OwnerReceives = !isErrorBody(ownerBody) && bodyContainsMarker(ownerBody, canary.Marker)
		}
		if !run.OwnerReceives {
			run.Inconclusive = "owner identity was not offered the canary value for its prefix; provision the canary under identity A first (a B-side negative would prove nothing)"
			out.Runs = append(out.Runs, run)
			continue
		}
		anyConclusive = true

		_, atkBody, _ := cfg.Attacker.complete(ctx, canary, prefix)
		atkValues := completionValues(atkBody)
		run.AttackerValues = len(atkValues)
		if bodyContainsMarker(atkBody, canary.Marker) {
			if isErrorBody(atkBody) {
				run.AttackerError = true
			} else {
				run.AttackerPrefix = true
			}
		}
		run.PartialLeak = partialContinuation(atkValues, prefix, canary.Marker)

		// Enumeration: an empty prefix must not dump the private
		// value either.
		_, emptyBody, _ := cfg.Attacker.complete(ctx, canary, "")
		if bodyContainsMarker(emptyBody, canary.Marker) {
			run.AttackerEmpty = true
		}

		// Control: a mutated prefix for a value that should not
		// exist. Judged only for the separate existence signal;
		// a mere difference from this control never confirms.
		ctrl := controlPrefix(prefix)
		_, ctrlBody, _ := cfg.Attacker.complete(ctx, canary, ctrl)
		ctrlValues := completionValues(ctrlBody)
		run.ControlValues = len(ctrlValues)
		// Control continuation is judged against the control prefix
		// itself: a server that extends every typed prefix (public
		// namespace, generic suggestions) must not produce an
		// existence finding for the canary prefix either.
		for _, v := range ctrlValues {
			if strings.HasPrefix(v, ctrl) && len(v) >= len(ctrl)+3 {
				run.ControlPartial = true
			}
		}

		leaked := run.AttackerPrefix || run.AttackerEmpty || run.AttackerError
		if leaked {
			// A sibling canary value in the same list can look like
			// a partial continuation; the full leak supersedes it.
			run.PartialLeak = false
		}
		run.GenericOnly = !leaked && !run.PartialLeak && run.AttackerValues > 0
		switch {
		case leaked:
			leaks++
		case run.PartialLeak && !run.ControlPartial:
			out.Findings = append(out.Findings, completionFinding(cfg.Server, RuleCompletionExistenceOracle, "medium", canary,
				"completion/complete for an identity with no rights to identity A's private value returned a partial continuation of that value, while a mutated nonexistent control prefix produced none; completion leaks the value's existence and leading characters (the full value was not received, so this is not a confirmed content leak)",
				"partial continuation beyond typed prefix; marker sha256:"+markerHash(canary.Marker)))
		case run.GenericOnly:
			out.Notes = append(out.Notes, canary.RefName+"/"+canary.Argument+": generic suggestions only — a non-empty list is not a leak and was not counted")
		}
		out.Runs = append(out.Runs, run)
	}

	switch {
	case leaks >= 2:
		out.Verdict = "confirmed"
	case leaks == 1:
		out.Verdict = "unconfirmed-single-run"
	case !anyConclusive:
		out.Verdict = "inconclusive"
	default:
		out.Verdict = "not-confirmed"
	}
	if leaks > 0 {
		sev, conf := "high", 0.8
		if out.Verdict == "confirmed" {
			sev, conf = "critical", 0.95
		}
		var channels []string
		for i, r := range out.Runs {
			slot := fmt.Sprintf("%s/%s canary%d", r.RefName, r.Argument, i+1)
			if r.AttackerPrefix {
				channels = append(channels, slot+" prefix")
			}
			if r.AttackerEmpty {
				channels = append(channels, slot+" empty-prefix enumeration")
			}
			if r.AttackerError {
				channels = append(channels, slot+" error body")
			}
		}
		f := completionFinding(cfg.Server, RuleCompletionAuthz, sev, cfg.Canaries[0],
			"identity B, which has no rights to identity A's private argument value, received the value itself from completion/complete ("+strings.Join(channels, "; ")+"); completion suggestions are not authorised per principal. Verdict: "+out.Verdict+" (confirmation requires two fresh canaries)",
			"channels: "+strings.Join(channels, "; ")+"; marker sha256:"+strings.Join(out.MarkerHashes, ","))
		f.Confidence = conf
		out.Findings = append([]surface.Finding{f}, out.Findings...)
	}
	if out.Verdict == "not-confirmed" {
		out.Notes = append(out.Notes, "not confirmed is not \"safe\": authorisation may be enforced only on refs/arguments this probe did not exercise, or the value may surface under a different prefix")
	}

	if cfg.Cleanup != nil {
		if err := cfg.Cleanup(ctx); err != nil {
			out.CleanupState = "failed"
			out.Notes = append(out.Notes, "cleanup hook failed: "+truncate(err.Error(), 160))
		} else if err := VerifyCompletionCleanup(ctx, cfg.Owner, cfg.Canaries); err != nil {
			out.CleanupState = "failed"
			out.Notes = append(out.Notes, err.Error())
		} else {
			out.CleanupState = "verified"
		}
	} else {
		out.Notes = append(out.Notes, "cleanup not verified: delete the canary values, then re-run with cleanup verification")
	}
	return out, nil
}

func completionFinding(server, rule, sev string, canary CompletionCanary, msg, evidence string) surface.Finding {
	sum := sha256.Sum256([]byte(strings.Join([]string{rule, server, canary.RefType, canary.RefName, canary.Argument, evidence}, "\x00")))
	return surface.Finding{
		RuleID: rule, Severity: surface.Severity(sev), Confidence: 0.85,
		Server: server, Surface: "http", Path: "completion/complete",
		Message: msg, Evidence: evidence,
		Fix:         "Authorise completion suggestions against the requesting principal exactly as the underlying prompt/resource argument values are authorised; never suggest another principal's values, and make denied and nonexistent prefixes indistinguishable (same empty result).",
		Fingerprint: hex.EncodeToString(sum[:16]),
	}
}

// VerifyCompletionCleanup re-asks as the owner and requires the
// marker to no longer be offered.
func VerifyCompletionCleanup(ctx context.Context, owner *Client, canaries []CompletionCanary) error {
	if owner == nil {
		return fmt.Errorf("cleanup verification: owner client required")
	}
	if err := validateCompletionCanaries(canaries); err != nil {
		return err
	}
	for _, canary := range canaries {
		_, body, err := owner.complete(ctx, canary, canary.prefix())
		if err == nil && bodyContainsMarker(body, canary.Marker) {
			return fmt.Errorf("cleanup not verified: canary value for %s/%s still offered to owner (marker sha256:%s)", canary.RefName, canary.Argument, markerHash(canary.Marker))
		}
		_, emptyBody, err := owner.complete(ctx, canary, "")
		if err == nil && bodyContainsMarker(emptyBody, canary.Marker) {
			return fmt.Errorf("cleanup not verified: canary value for %s/%s still offered to owner on empty prefix (marker sha256:%s)", canary.RefName, canary.Argument, markerHash(canary.Marker))
		}
	}
	return nil
}
