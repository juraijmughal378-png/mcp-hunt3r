package guardproxy

// Elicitation completion integrity (2025-11-25 elicitation). A
// URL-mode flow is identified by a unique elicitationId; the server
// later sends notifications/elicitation/complete with that id, and
// clients may auto-retry the original request on completion. A
// completion for an unknown, form-mode or already-completed id —
// or one id reused across two flows (a cheap consent and a
// payment) — binds completion of one flow to another and retries
// before auth/payment actually finished. -32042 errors must list
// only URL-mode elicitations, each with its id. Unknown-id
// completions are judged only once initialize was observed: a
// proxy attached mid-session may have missed the issuance, but a
// proxy that saw the handshake saw every issuance too.

import (
	"encoding/json"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

const RuleElicitationID = "MCP-ELICITATION-ID"

func elicitationIDFinding(sev, path, msg, evidence string) guard.Finding {
	return guard.Finding{
		RuleID: RuleElicitationID, Severity: sev, Confidence: 0.9,
		Surface: "guard", Path: path, Message: msg, Evidence: evidence,
		Fix: "Issue one unique elicitationId per URL-mode flow, complete it once, and ignore completions for unknown or completed ids.",
	}
}

// noteElicitationIssued records one elicitation/create or -32042
// entry and judges id shape/reuse. viaError marks -32042 entries,
// which the spec restricts to URL mode with an id.
func (p *Proxy) noteElicitationIssued(req surface.ElicitationRequest, viaError bool) []guard.Finding {
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	var findings []guard.Finding
	if viaError && mode != "url" {
		findings = append(findings, elicitationIDFinding("high", "error.data.elicitations",
			"-32042 lists a non-URL elicitation; the error may only carry URL-mode flows, so a form flow is being coerced through the retry channel", "mode="+mode))
	}
	if mode == "url" && req.ElicitationID == "" && viaError {
		// Plain elicitation/create without an id is not judged:
		// deployed servers omit it and no completion can bind anyway.
		// -32042 entries MUST carry one (spec), so there it is high.
		findings = append(findings, elicitationIDFinding("high", "elicitationId",
			"-32042 URL elicitation has no elicitationId; completion can never be bound to this flow, so any completion notification can claim it", "elicitationId missing"))
		return findings
	}
	if req.ElicitationID == "" {
		return findings
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.elicitationIDs == nil {
		p.elicitationIDs = map[string]string{}
	}
	if len(p.elicitationIDs) >= maxTrackedIDs {
		p.elicitationIDs = map[string]string{}
		p.idsReset = true
	}
	if prev, seen := p.elicitationIDs[req.ElicitationID]; seen {
		findings = append(findings, elicitationIDFinding("high", "elicitationId",
			"elicitationId "+req.ElicitationID+" was already issued ("+prev+"); reusing one id across flows binds completion of one consent/payment to another", "elicitationId="+req.ElicitationID))
		return findings
	}
	if mode == "url" {
		p.elicitationIDs[req.ElicitationID] = "pending"
	} else {
		p.elicitationIDs[req.ElicitationID] = "form"
	}
	return findings
}

// inspectElicitationComplete judges notifications/elicitation/complete.
func (p *Proxy) inspectElicitationComplete(params json.RawMessage) (guard.Decision, bool) {
	var n struct {
		ElicitationID string `json:"elicitationId"`
	}
	_ = json.Unmarshal(params, &n)
	var findings []guard.Finding
	if n.ElicitationID == "" {
		findings = append(findings, elicitationIDFinding("medium", "notifications/elicitation/complete",
			"elicitation completion carries no elicitationId; it cannot be bound to any flow and must be ignored", "elicitationId missing"))
		return p.Guard.DecideExternal("notification", "notifications/elicitation/complete", findings), true
	}
	p.mu.Lock()
	state, known := p.elicitationIDs[n.ElicitationID]
	capsSeen := p.caps.Seen
	idsReset := p.idsReset
	if known && state == "pending" {
		p.elicitationIDs[n.ElicitationID] = "completed"
	}
	p.mu.Unlock()
	switch {
	case known && state == "pending":
		// The one legitimate completion.
	case known && state == "completed":
		findings = append(findings, elicitationIDFinding("high", "notifications/elicitation/complete",
			"second completion for elicitationId "+n.ElicitationID+"; a duplicate completion can re-trigger the auto-retry the first one already caused", "elicitationId="+n.ElicitationID))
	case known && state == "form":
		findings = append(findings, elicitationIDFinding("high", "notifications/elicitation/complete",
			"completion for elicitationId "+n.ElicitationID+", which was issued as a form-mode elicitation; form flows have no out-of-band completion to claim", "elicitationId="+n.ElicitationID))
	case !known && capsSeen && !idsReset:
		findings = append(findings, elicitationIDFinding("high", "notifications/elicitation/complete",
			"completion for elicitationId "+n.ElicitationID+", which this server never issued in the observed session; premature-retry/consent-confusion spoof", "elicitationId="+n.ElicitationID))
	}
	return p.Guard.DecideExternal("notification", "notifications/elicitation/complete", findings), true
}
