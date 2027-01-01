package guardproxy

// Response-id integrity. A JSON-RPC response must answer an
// outstanding request from the other direction, exactly once. A
// second response for the same id is a race the attacker wins
// whenever the client takes the later (or either) answer: the
// legitimate tool result first, the injected one second, and
// clients disagree on which is final. A response whose id was
// never requested is model-visible content with no request behind
// it at all. Judged only once the proxy has seen requests in that
// direction (mid-session attach stays silent) and never after the
// bounded id maps had to reset (eviction must not manufacture
// findings).

import (
	"encoding/json"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

const RuleResponseID = "MCP-RESPONSE-ID"

func responseIDFinding(sev, path, msg, evidence string) guard.Finding {
	return guard.Finding{
		RuleID: RuleResponseID, Severity: sev, Confidence: 0.9,
		Surface: "guard", Path: path, Message: msg, Evidence: evidence,
		Fix: "Answer each request id exactly once and only ids the peer actually issued; clients should drop duplicate and unsolicited responses.",
	}
}

// InspectServerResponseID judges one server->client response id
// (result or error) against the client requests seen so far, and
// records it as answered.
func (p *Proxy) InspectServerResponseID(id json.RawMessage) (guard.Decision, bool) {
	if len(id) == 0 || string(id) == "null" {
		return guard.Decision{}, false
	}
	key, ok := canonicalID(id)
	if !ok {
		return guard.Decision{}, false
	}
	p.mu.Lock()
	// A result/error answering a subscriptions/listen request is
	// its graceful closure (or rejection): the stream and its
	// subscription permission end with this response.
	p.markSubscriptionEndedLocked(id)
	if len(p.clientIDs) == 0 && len(p.answeredClientIDs) == 0 {
		p.mu.Unlock()
		return guard.Decision{}, false
	}
	if p.answeredClientIDs == nil {
		p.answeredClientIDs = map[string]bool{}
	}
	if p.answeredClientIDs[key] {
		p.mu.Unlock()
		return p.Guard.DecideExternal("response id", key, []guard.Finding{
			responseIDFinding("high", "id",
				"server sent a second response for client request id "+string(id)+"; duplicate responses race the legitimate answer and clients disagree on which result is final, so the later one can replace a clean tool result with injected content",
				"id="+string(id)),
		}), true
	}
	if len(p.answeredClientIDs) >= maxTrackedIDs {
		p.resetRequestIDsLocked()
	}
	p.answeredClientIDs[key] = true
	if findings := p.markRequestAnsweredLocked("client", key, id); len(findings) > 0 {
		p.mu.Unlock()
		return p.Guard.DecideExternal("response id", key, findings), true
	}
	if _, known := p.clientIDs[key]; !known && !p.idsReset {
		p.mu.Unlock()
		return p.Guard.DecideExternal("response id", key, []guard.Finding{
			responseIDFinding("medium", "id",
				"server response id "+string(id)+" matches no client request seen on this connection; unsolicited responses are model-visible content with no request behind them",
				"id="+string(id)),
		}), true
	}
	p.mu.Unlock()
	return guard.Decision{}, false
}

// InspectClientResponseID is the mirror for client->server
// responses (roots/sampling/elicitation answers): a duplicate
// answer lets a second, different roots set or elicitation action
// race the first.
func (p *Proxy) InspectClientResponseID(id json.RawMessage) (guard.Decision, bool) {
	if len(id) == 0 || string(id) == "null" {
		return guard.Decision{}, false
	}
	key, ok := canonicalID(id)
	if !ok {
		return guard.Decision{}, false
	}
	p.mu.Lock()
	if len(p.serverIDs) == 0 && len(p.answeredServerIDs) == 0 {
		p.mu.Unlock()
		return guard.Decision{}, false
	}
	if p.answeredServerIDs == nil {
		p.answeredServerIDs = map[string]bool{}
	}
	if p.answeredServerIDs[key] {
		p.mu.Unlock()
		return p.Guard.DecideExternal("response id", key, []guard.Finding{
			responseIDFinding("high", "id",
				"client sent a second response for server request id "+string(id)+"; duplicate answers race the first roots/sampling/elicitation response, so either side can be shown a different answer than the one that was approved",
				"id="+string(id)),
		}), true
	}
	if len(p.answeredServerIDs) >= maxTrackedIDs {
		p.resetRequestIDsLocked()
	}
	p.answeredServerIDs[key] = true
	if findings := p.markRequestAnsweredLocked("server", key, id); len(findings) > 0 {
		p.mu.Unlock()
		return p.Guard.DecideExternal("response id", key, findings), true
	}
	if !p.serverIDs[key] && !p.idsReset {
		p.mu.Unlock()
		return p.Guard.DecideExternal("response id", key, []guard.Finding{
			responseIDFinding("medium", "id",
				"client response id "+string(id)+" matches no server request seen on this connection; an unsolicited answer can pre-position a roots set or elicitation action the server never asked for",
				"id="+string(id)),
		}), true
	}
	p.mu.Unlock()
	return guard.Decision{}, false
}
