package guardproxy

// Modern-era client request set (MCP-ERA-CONFUSION, extended).
// Audit of prior coverage: direction was judged (client sending
// elicitation/create etc. is wrong-direction; server sending
// client-only methods likewise, lifecycle.go), server-initiated
// ping/elicitation/sampling/roots on a modern session already
// block high (eraFindings, discover.go), per-request _meta
// completeness is judged once modern is established
// (modernmeta.go), and capability/permission bindings govern
// logging/setLevel (server logging cap), resources/subscribe
// (URI boundary + subscription state) and subscriptions/listen
// (filter shape). What was NOT judged is the closed client
// request set per era: on an established modern session the
// client could still send ping, logging/setLevel or
// resources/subscribe|unsubscribe — all removed in 2026-07-28
// (per-request logLevel and subscriptions/listen replace them) —
// reopening legacy session state beside the stateless era; and
// on an established legacy session it could send the modern-only
// server/discover or subscriptions/listen with no modern _meta
// declaration, steering a legacy peer into a mechanism it never
// negotiated.
//
// Verified against the primary spec (draft / 2026-07-28, SEP-2575
// changelog): initialize/notifications/initialized removed,
// server/discover mandatory and new, subscriptions/listen replaces
// resources/subscribe|unsubscribe, ping and logging/setLevel
// removed (log level per request via
// io.modelcontextprotocol/logLevel). Legacy 2025-11-25 defines
// ping, logging/setLevel and resources/subscribe|unsubscribe and
// has no server/discover or subscriptions/listen. Both-era
// methods (tools/*, prompts/*, resources/list|read|templates,
// completion/complete) are untouched.
//
// Judgement shape (report medium, never block — the peer may be
// probing fallback, and the client is the operator's own):
// cross-era client requests are judged only once an era is
// positively established on the wire before this request, or
// when this request itself declares the modern era in _meta
// while using a legacy-only method (self-contradictory).
// initialize after modern stands down: discover-then-fallback is
// legitimate probing. A modern-only method carrying modern _meta
// on a legacy session is likewise dual-era probing and stands
// down — unless a server/discover result already advertised
// supportedVersions with no modern version in it, in which case
// subscriptions/listen positively contradicts the advertisement
// (clean when a modern version was offered, stand down when no
// discover was observed; re-running server/discover itself is
// how the client re-checks, so it stays clean). Dual-era and
// unobserved (mid-session attach) stand down. Vendor-namespaced
// methods stay clean even when they resemble core names:
// matching is exact, extensions legitimately define their own.
// Evidence names method + era + missing permission only, never
// params content. Request-ID lifecycle and _meta completeness
// keep governing their own surfaces; nothing is duplicated here.

import (
	"encoding/json"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

// legacyOnlyClientRequests were removed in the modern era.
var legacyOnlyClientRequests = map[string]string{
	"ping":                  "ping was removed; modern requests stand alone and need no liveness probe",
	"logging/setLevel":      "logging/setLevel was removed; log level is per-request io.modelcontextprotocol/logLevel",
	"resources/subscribe":   "resources/subscribe was replaced by subscriptions/listen",
	"resources/unsubscribe": "resources/unsubscribe was replaced by subscriptions/listen teardown",
}

// modernOnlyClientRequests do not exist in the legacy era.
var modernOnlyClientRequests = map[string]bool{
	"server/discover":      true,
	"subscriptions/listen": true,
}

func reqSetFinding(method, msg, evidence string) guard.Finding {
	return guard.Finding{
		RuleID: RuleEraConfusion, Severity: "medium", Confidence: 0.9,
		Surface: "guard", Path: method, Message: msg, Evidence: evidence,
		Fix: "Send only the client requests the established era defines: no ping/logging/setLevel/resources/subscribe on modern sessions, no server/discover/subscriptions/listen on legacy sessions without a modern _meta declaration; initialize remains the fallback probe.",
	}
}

// InspectClientRequestSet judges one client request against the
// established era's closed request set. It must run before
// InspectClientRequestMeta, which records this request's own
// modern declaration into the session era state; era here is the
// state established by earlier traffic plus this request's own
// declared version. handled is false when nothing was judged.
// The finding is medium (report, not block) by design; callers
// must not block on this decision.
func (p *Proxy) InspectClientRequestSet(id json.RawMessage, method string, params json.RawMessage) (guard.Decision, bool) {
	legacyWhy, isLegacyOnly := legacyOnlyClientRequests[method]
	isModernOnly := modernOnlyClientRequests[method]
	if !isLegacyOnly && !isModernOnly {
		return guard.Decision{}, false // both-era, vendor, initialize: clean
	}
	// A dropped duplicate id is never forwarded; it binds and
	// reports nothing (same rule as _meta judging).
	key, hasID := canonicalID(id)
	p.mu.Lock()
	if hasID && p.dupDropDir == "client" && p.dupDropKey == key {
		p.mu.Unlock()
		return guard.Decision{}, false
	}
	wireModern, legacySeen := p.wireModern, p.legacySeen
	discoverVersions := p.discoverVersions
	// A negotiated-version pin (benchmark fixtures) never
	// manufactures a finding, but a modern pin does stand the
	// legacy judgement down: fixture capabilities shorthand for
	// an already-modern session is not a legacy handshake.
	pinnedModern := p.negotiatedVersion >= "2026-07-28"
	p.mu.Unlock()

	mm := parseModernMeta(params, nil)
	ownModern := mm.versionValid && mm.version >= "2026-07-28"

	var findings []guard.Finding
	switch {
	case isLegacyOnly && ((wireModern && !legacySeen) || (ownModern && !legacySeen)):
		// Established modern, or this very request declares
		// modern while using a removed method. Legacy-seen +
		// own-modern is dual-era probing: stand down.
		findings = append(findings, reqSetFinding(method,
			"client sent "+method+" on a modern (2026-07-28) session; it is a legacy-only request ("+legacyWhy+"), so a peer honouring it keeps legacy session state alive beside the stateless era — downgrade/confusion surface",
			method+" in modern era"))
	case isModernOnly && legacySeen && !wireModern && !ownModern && !pinnedModern:
		findings = append(findings, reqSetFinding(method,
			"client sent "+method+" on a legacy session with no modern _meta declaration; it is a modern-only (2026-07-28) request the legacy peer never negotiated, so honouring it opens a mechanism outside the initialize handshake",
			method+" in legacy era"))
	case method == "subscriptions/listen" && len(discoverVersions) > 0:
		// Bind to the advertisement: clean when a modern version
		// was offered, report when positively not offered.
		offered := false
		for _, v := range discoverVersions {
			if v >= "2026-07-28" {
				offered = true
			}
		}
		if !offered {
			findings = append(findings, reqSetFinding(method,
				"client sent subscriptions/listen after server/discover advertised only pre-modern supportedVersions ("+strings.Join(discoverVersions, ",")+"); the modern mechanism was positively not offered, so proceeding ignores the server's own version declaration",
				method+" not in discover supportedVersions"))
		}
	}
	if len(findings) == 0 {
		return guard.Decision{}, false
	}
	return p.Guard.DecideExternal("client request set", method, findings), true
}
