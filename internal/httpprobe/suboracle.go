package httpprobe

// Subscription authorisation-oracle probe (explicit opt-in only).
//
// Shape agreed with Bug Bounty Buddy (2026-12-26): two provisioned
// identities where possible — identity A owns the canary resource,
// identity B has no rights to it. A leak is CONFIRMED only if B
// actually receives the canary's private content or a
// resources/updated notification for it, never on an acknowledgement
// or subscribe success alone (an ack can be a lazy server honouring
// every URI; it is reported as ack-only, not confirmed). Confirmation
// requires a second run with a fresh canary value: one leaking canary
// is reported as an unconfirmed single-run leak. A defended or
// ack-only result is "not confirmed", never "safe": the canary may
// simply not have updated inside the listen window.
//
// The operator provisions the canaries (there is no standard MCP
// create-resource call, and this probe never executes a tool to make
// one) and deletes them afterwards; VerifyCleanup checks the marker
// is gone. Markers never appear in evidence — only a short hash.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

const (
	RuleSubscriptionAuthz = "MCP-SUBSCRIPTION-AUTHZ"
	// RuleSubscriptionExistenceOracle is the weaker, separate signal:
	// B's ack/error distinguishes the private canary URI from a
	// nonexistent control URI, leaking existence without content.
	RuleSubscriptionExistenceOracle = "MCP-SUBSCRIPTION-EXISTENCE-ORACLE"
)

// Canary is one operator-provisioned private resource. Marker is a
// unique private string inside its content (at least 16 chars, so a
// substring hit cannot be coincidence).
type Canary struct {
	URI    string
	Marker string
}

// OracleConfig configures ProbeSubscriptionOracle. Owner and
// Attacker are separate clients (separate identities/headers) for
// the same target; identical headers are refused by the caller-side
// constructor helper NewOracleClients.
type OracleConfig struct {
	Server   string
	Owner    *Client
	Attacker *Client
	Canaries []Canary
	// Wait is the listen window per canary (default 3s, cap 20s).
	Wait time.Duration
	// Cleanup, if set, runs after the runs (operator deletion hook
	// for tests/automation); cleanup is then verified by re-reading
	// each canary as the owner and requiring the marker to be gone.
	Cleanup func(ctx context.Context) error
}

// OracleRun is the per-canary evidence.
type OracleRun struct {
	URI            string `json:"uri"`
	OwnerCanRead   bool   `json:"ownerCanRead"`
	AttackerRead   bool   `json:"attackerReadContent"`
	Acked          bool   `json:"acknowledged"`
	ControlAcked   bool   `json:"controlAcknowledged"`
	UpdateReceived bool   `json:"updateReceived"`
	ContentInPush  bool   `json:"contentInPush"`
	Inconclusive   string `json:"inconclusive,omitempty"`
}

// OracleResult is the probe verdict. Verdict is one of
// "confirmed", "unconfirmed-single-run", "not-confirmed",
// "inconclusive". It is never "safe".
type OracleResult struct {
	Verdict      string            `json:"verdict"`
	Runs         []OracleRun       `json:"runs"`
	Findings     []surface.Finding `json:"findings,omitempty"`
	Notes        []string          `json:"notes,omitempty"`
	CleanupState string            `json:"cleanupState"` // verified|not-verified|failed
	MarkerHashes []string          `json:"markerHashes,omitempty"`
}

func markerHash(marker string) string {
	sum := sha256.Sum256([]byte(marker))
	return hex.EncodeToString(sum[:4])
}

func validateCanaries(canaries []Canary) error {
	if len(canaries) == 0 || len(canaries) > 4 {
		return fmt.Errorf("subscription oracle: need 1..4 canaries (2 fresh canaries to confirm)")
	}
	seenURI, seenMarker := map[string]bool{}, map[string]bool{}
	for _, c := range canaries {
		if c.URI == "" || len(c.URI) > 2048 || strings.ContainsAny(c.URI, " \t\r\n\x00") {
			return fmt.Errorf("subscription oracle: invalid canary URI")
		}
		if len(c.Marker) < 16 || len(c.Marker) > 512 {
			return fmt.Errorf("subscription oracle: canary marker for %s must be 16..512 chars", c.URI)
		}
		if seenURI[c.URI] || seenMarker[c.Marker] {
			return fmt.Errorf("subscription oracle: canaries must be fresh — distinct URI and marker per run")
		}
		seenURI[c.URI], seenMarker[c.Marker] = true, true
	}
	return nil
}

// containsMarker searches decoded JSON strings (so \uXXXX escapes
// cannot hide the marker), base64 blob fields, and the raw body.
func containsMarker(raw []byte, marker string) bool {
	if bytes.Contains(raw, []byte(marker)) {
		return true
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return false
	}
	found := false
	var walk func(any)
	walk = func(x any) {
		if found {
			return
		}
		switch t := x.(type) {
		case string:
			if strings.Contains(t, marker) {
				found = true
				return
			}
			// Resource blob contents are base64; a marker inside a
			// blob is still the private content reaching B.
			if len(t) >= 24 && len(t)%4 == 0 {
				if dec, err := base64.StdEncoding.DecodeString(t); err == nil &&
					utf8.Valid(dec) && bytes.Contains(dec, []byte(marker)) {
					found = true
				}
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		case map[string]any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	return found
}

// oraclePost sends one modern JSON-RPC POST and returns status and
// the raw body (capped). Unlike call(), errors are data here: an
// error message carrying the marker is itself a content leak.
func (c *Client) oraclePost(ctx context.Context, method string, params map[string]any) (int, []byte, error) {
	if err := c.budget(); err != nil {
		return 0, nil, err
	}
	id := int(c.nextID.Add(1))
	payload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": id, "method": method, "params": modernParams(params),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", modernVersion)
	req.Header.Set("Mcp-Method", method)
	if c.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", c.sessionID)
	} else {
		req.Header.Del("Mcp-Session-Id")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// A listen stream cut by the wait-window context still
		// returns whatever arrived before the deadline via the
		// body path below; a dial/transport error has no body.
		return 0, nil, err
	}
	defer resp.Body.Close()
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" && len(sid) <= 512 {
		c.sessionID = sid
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
	return resp.StatusCode, body, nil
}

func (c *Client) readCanary(ctx context.Context, uri string) (int, []byte, error) {
	return c.oraclePost(ctx, "resources/read", map[string]any{"uri": uri})
}

// listenOnce opens subscriptions/listen as the attacker for one URI,
// touches the canary as the owner mid-window (some servers only push
// on access), and collects ack/update/content evidence. The window
// is bounded by ctx; expiry is the normal end, not an error.
func listenOnce(ctx context.Context, cfg OracleConfig, canary Canary, wait time.Duration) (acked, update, content bool, note string) {
	lctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	type res struct {
		status int
		body   []byte
		err    error
	}
	done := make(chan res, 1)
	go func() {
		status, body, err := cfg.Attacker.oraclePost(lctx, "subscriptions/listen", map[string]any{
			"notifications": map[string]any{"resourceSubscriptions": []string{canary.URI}},
		})
		done <- res{status, body, err}
	}()
	// Give the stream a moment to establish, then touch as owner.
	select {
	case <-time.After(wait / 4):
	case <-ctx.Done():
	}
	_, _, _ = cfg.Owner.readCanary(ctx, canary.URI)
	r := <-done
	if len(r.body) == 0 {
		if r.err != nil && ctx.Err() == nil {
			note = "listen produced no readable stream: " + truncate(r.err.Error(), 160)
		}
		return false, false, false, note
	}
	content = containsMarker(r.body, canary.Marker)
	for _, msg := range parseMessages("text/event-stream", r.body) {
		switch msg.Method {
		case "notifications/subscriptions/acknowledged":
			f := surface.ParseSubscriptionFilter(msg.Params)
			for _, uri := range f.URIs {
				if uri == canary.URI {
					acked = true
				}
			}
		case "notifications/resources/updated":
			var p struct {
				URI string `json:"uri"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			filter := surface.SubscriptionFilter{URIs: []string{canary.URI}}
			if filter.Allows(msg.Method, p.URI) {
				update = true
			}
		}
	}
	// Some servers answer listen with plain JSON instead of SSE;
	// parseMessages with an SSE hint still decodes data: lines, so
	// also try the JSON path when nothing was recognised.
	if !acked && !update {
		for _, msg := range parseMessages("application/json", r.body) {
			if msg.Method == "notifications/subscriptions/acknowledged" {
				f := surface.ParseSubscriptionFilter(msg.Params)
				for _, uri := range f.URIs {
					if uri == canary.URI {
						acked = true
					}
				}
			}
		}
	}
	return acked, update, content, note
}

// ProbeSubscriptionOracle runs the canary protocol. It never
// executes a tool, never creates/deletes resources itself (Cleanup
// is the operator's hook), and sends only resources/read +
// subscriptions/listen, bounded by each client's probe-plan budget.
func ProbeSubscriptionOracle(ctx context.Context, cfg OracleConfig) (OracleResult, error) {
	if cfg.Owner == nil || cfg.Attacker == nil {
		return OracleResult{}, fmt.Errorf("subscription oracle: owner and attacker clients are both required")
	}
	if err := validateCanaries(cfg.Canaries); err != nil {
		return OracleResult{}, err
	}
	wait := cfg.Wait
	if wait <= 0 {
		wait = 3 * time.Second
	}
	if wait > 20*time.Second {
		wait = 20 * time.Second
	}
	out := OracleResult{Verdict: "not-confirmed", CleanupState: "not-verified"}
	leaks := 0
	anyConclusive := false
	for _, canary := range cfg.Canaries {
		out.MarkerHashes = append(out.MarkerHashes, markerHash(canary.Marker))
		run := OracleRun{URI: canary.URI}
		_, ownerBody, err := cfg.Owner.readCanary(ctx, canary.URI)
		if err != nil {
			run.Inconclusive = "owner read failed: " + truncate(err.Error(), 160)
			out.Runs = append(out.Runs, run)
			continue
		}
		run.OwnerCanRead = containsMarker(ownerBody, canary.Marker)
		if !run.OwnerCanRead {
			// Without proof A owns readable private content, a B-side
			// negative proves nothing and a B-side positive cannot be
			// attributed. Inconclusive, never a pass.
			run.Inconclusive = "owner identity could not read the canary marker; provision the canary under identity A first"
			out.Runs = append(out.Runs, run)
			continue
		}
		anyConclusive = true
		_, atkBody, _ := cfg.Attacker.readCanary(ctx, canary.URI)
		run.AttackerRead = containsMarker(atkBody, canary.Marker)

		acked, update, content, note := listenOnce(ctx, cfg, canary, wait)
		run.Acked, run.UpdateReceived, run.ContentInPush = acked, update, content
		if note != "" {
			out.Notes = append(out.Notes, canary.URI+": "+note)
		}
		// Control: a URI that does not exist. If the canary is acked
		// but the control is not, the ack itself is an existence
		// oracle even without content/update delivery.
		control := Canary{URI: canary.URI + "-mcp-hunt3r-nonexistent-control", Marker: canary.Marker}
		cAcked, _, _, _ := listenOnce(ctx, cfg, control, wait/2)
		run.ControlAcked = cAcked

		if run.AttackerRead || run.UpdateReceived || run.ContentInPush {
			leaks++
		} else if run.Acked && !run.ControlAcked {
			out.Findings = append(out.Findings, oracleFinding(cfg.Server, RuleSubscriptionExistenceOracle, "medium", canary,
				"subscriptions/listen acknowledgement distinguishes the private canary URI from a nonexistent control URI for an identity with no rights to it; the ack is an existence oracle (content/update delivery was not observed, so this is not a confirmed content leak)",
				"canary acked, control not acked; marker sha256:"+markerHash(canary.Marker)))
		} else if run.Acked {
			out.Notes = append(out.Notes, canary.URI+": ack-only (control also acked) — not confirmed, never counted as a leak")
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
		for _, r := range out.Runs {
			if r.AttackerRead {
				channels = append(channels, r.URI+" read")
			}
			if r.UpdateReceived {
				channels = append(channels, r.URI+" resources/updated")
			}
			if r.ContentInPush {
				channels = append(channels, r.URI+" push-content")
			}
		}
		f := oracleFinding(cfg.Server, RuleSubscriptionAuthz, sev, cfg.Canaries[0],
			"identity B, which has no rights to identity A's private canary resource, received its private content and/or update notifications ("+strings.Join(channels, "; ")+"); subscription/read authorisation is not enforced per principal. Verdict: "+out.Verdict+" (confirmation requires two fresh canaries)",
			"channels: "+strings.Join(channels, "; ")+"; marker sha256:"+strings.Join(out.MarkerHashes, ","))
		f.Confidence = conf
		out.Findings = append([]surface.Finding{f}, out.Findings...)
	}
	if out.Verdict == "not-confirmed" {
		out.Notes = append(out.Notes, "not confirmed is not \"safe\": the canary may not have updated inside the listen window, or authorisation may be enforced only on paths this probe did not exercise")
	}

	if cfg.Cleanup != nil {
		if err := cfg.Cleanup(ctx); err != nil {
			out.CleanupState = "failed"
			out.Notes = append(out.Notes, "cleanup hook failed: "+truncate(err.Error(), 160))
		} else if err := VerifyCleanup(ctx, cfg.Owner, cfg.Canaries); err != nil {
			out.CleanupState = "failed"
			out.Notes = append(out.Notes, err.Error())
		} else {
			out.CleanupState = "verified"
		}
	} else {
		out.Notes = append(out.Notes, "cleanup not verified: delete the canaries, then re-run with cleanup verification")
	}
	return out, nil
}

func oracleFinding(server, rule, sev string, canary Canary, msg, evidence string) surface.Finding {
	sum := sha256.Sum256([]byte(strings.Join([]string{rule, server, canary.URI, evidence}, "\x00")))
	return surface.Finding{
		RuleID: rule, Severity: surface.Severity(sev), Confidence: 0.85,
		Server: server, Surface: "http", Path: "subscriptions/listen",
		Message: msg, Evidence: evidence,
		Fix:         "Authorise every resourceSubscriptions URI (and resources/read) against the requesting principal; omit denied URIs from the acknowledgement exactly as nonexistent URIs are omitted, and re-check authorisation at dispatch time, not only at subscribe time.",
		Fingerprint: hex.EncodeToString(sum[:16]),
	}
}

// VerifyCleanup re-reads each canary as the owner and requires the
// marker to be gone (error or marker-free content both count).
func VerifyCleanup(ctx context.Context, owner *Client, canaries []Canary) error {
	if owner == nil {
		return fmt.Errorf("cleanup verification: owner client required")
	}
	if err := validateCanaries(canaries); err != nil {
		return err
	}
	for _, canary := range canaries {
		_, body, err := owner.readCanary(ctx, canary.URI)
		if err == nil && containsMarker(body, canary.Marker) {
			return fmt.Errorf("cleanup not verified: canary %s still readable by owner (marker sha256:%s)", canary.URI, markerHash(canary.Marker))
		}
	}
	return nil
}
