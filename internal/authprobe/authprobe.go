// Package authprobe analyses authentication and transport observations
// collected from an MCP server, and validates probe plans before any
// active probing happens.
//
// Safety contract: this package performs no network access. Active
// probing is explicit-only and authorized-target only, enforced by
// ValidateProbePlan: no authorization, no probe; caps on requests and
// timeout are mandatory; only allowlisted check names may run. The
// collector that fills Observation is the caller's explicit step.
package authprobe

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Observation is what a collector learned about one server's transport
// and auth posture. Pointer booleans distinguish "checked, false" from
// "not checked", so coverage stays honest: unknown is never reported as
// safe or unsafe.
type Observation struct {
	Server    string `json:"server"`
	URL       string `json:"url,omitempty"`
	Transport string `json:"transport"` // streamable-http|sse|stdio
	Bind      string `json:"bind,omitempty"`

	AuthRequired    *bool    `json:"authRequired,omitempty"`
	WWWAuthenticate string   `json:"wwwAuthenticate,omitempty"`
	ResourceMetaURL string   `json:"resourceMetadataUrl,omitempty"`
	AuthServers     []string `json:"authorizationServers,omitempty"`
	PKCEMethods     []string `json:"pkceMethods,omitempty"`
	Scopes          []string `json:"scopes,omitempty"`
	RedirectURIs    []string `json:"redirectUris,omitempty"`

	TokenAudienceValidated *bool `json:"tokenAudienceValidated,omitempty"`
	TokenPassthrough       *bool `json:"tokenPassthrough,omitempty"`

	// Confused-deputy shape for OAuth proxy servers.
	DynamicClientRegistration bool  `json:"dynamicClientRegistration,omitempty"`
	StaticUpstreamClientID    bool  `json:"staticUpstreamClientId,omitempty"`
	PerClientConsent          *bool `json:"perClientConsent,omitempty"`

	SessionPredictable *bool `json:"sessionPredictable,omitempty"`
	SessionBoundToUser *bool `json:"sessionBoundToUser,omitempty"`
	SessionUsedAsAuth  *bool `json:"sessionUsedAsAuth,omitempty"`
	OriginValidated    *bool `json:"originValidated,omitempty"`
	HostValidated      *bool `json:"hostValidated,omitempty"`
}

// Finding mirrors the MCP-HUNT3R finding shape.
type Finding struct {
	RuleID      string  `json:"ruleId"`
	Severity    string  `json:"severity"`
	Confidence  float64 `json:"confidence"`
	Server      string  `json:"server"`
	Surface     string  `json:"surface"`
	Path        string  `json:"path"`
	Message     string  `json:"message"`
	Evidence    string  `json:"evidence,omitempty"`
	Fix         string  `json:"fix"`
	Fingerprint string  `json:"fingerprint"`
}

const (
	RulePlainHTTP        = "MCP-HTTP"
	RuleNoAuth           = "MCP-NO-AUTH"
	RuleBindAll          = "MCP-BIND-ALL"
	RuleOAuthSSRF        = "MCP-OAUTH-SSRF"
	RulePKCE             = "MCP-PKCE"
	RuleTokenPassthrough = "MCP-TOKEN-PASSTHROUGH"
	RuleAudience         = "MCP-TOKEN-AUDIENCE"
	RuleConfusedDeputy   = "MCP-CONFUSED-DEPUTY"
	RuleScopeCreep       = "MCP-SCOPE-CREEP"
	RuleSession          = "MCP-SESSION"
	RuleDNSRebinding     = "MCP-DNS-REBINDING"
	RuleRedirectURI      = "MCP-REDIRECT-URI"
)

// Result carries findings plus what was not checked.
type Result struct {
	Findings   []Finding `json:"findings"`
	NotChecked []string  `json:"notChecked,omitempty"`
}

func boolVal(p *bool) (bool, bool) {
	if p == nil {
		return false, false
	}
	return *p, true
}

// Check analyses one observation.
func Check(o Observation) Result {
	var res Result
	add := func(f Finding) {
		f.Server = o.Server
		f.Surface = "transport"
		sum := sha256.Sum256([]byte(strings.Join(
			[]string{f.RuleID, f.Server, f.Path, f.Evidence}, "\x00")))
		f.Fingerprint = hex.EncodeToString(sum[:16])
		res.Findings = append(res.Findings, f)
	}
	notChecked := func(name string, p *bool) {
		if p == nil {
			res.NotChecked = append(res.NotChecked, name)
		}
	}
	notChecked("authRequired", o.AuthRequired)
	notChecked("tokenAudienceValidated", o.TokenAudienceValidated)
	notChecked("tokenPassthrough", o.TokenPassthrough)
	notChecked("perClientConsent", o.PerClientConsent)
	notChecked("sessionBoundToUser", o.SessionBoundToUser)
	notChecked("originValidated", o.OriginValidated)
	notChecked("hostValidated", o.HostValidated)

	remote := o.Transport == "streamable-http" || o.Transport == "sse"
	u, _ := url.Parse(o.URL)
	loopback := u != nil && isLoopbackHost(u.Hostname())

	if remote && u != nil && u.Scheme == "http" && !loopback {
		add(Finding{RuleID: RulePlainHTTP, Severity: "critical", Confidence: 0.95,
			Path: "url", Message: "remote MCP server over plain HTTP; tokens and tool data are exposed in transit",
			Evidence: o.URL, Fix: "Serve over HTTPS with a valid certificate."})
	}
	if o.Bind == "0.0.0.0" || o.Bind == "[::]" || o.Bind == "::" {
		add(Finding{RuleID: RuleBindAll, Severity: "high", Confidence: 0.9,
			Path: "bind", Message: "server binds all interfaces",
			Evidence: o.Bind, Fix: "Bind loopback unless remote access is intended and authenticated."})
	}
	if remote && !loopback {
		if v, ok := boolVal(o.AuthRequired); ok && !v {
			add(Finding{RuleID: RuleNoAuth, Severity: "critical", Confidence: 0.95,
				Path: "auth", Message: "remote MCP server does not require authentication",
				Evidence: o.URL, Fix: "Require OAuth bearer tokens validated for this server as audience."})
		}
	}
	// DNS rebinding: local HTTP servers reachable from a browser need
	// Origin and Host validation.
	if remote && loopback {
		origin, originOK := boolVal(o.OriginValidated)
		host, hostOK := boolVal(o.HostValidated)
		if (originOK && !origin) || (hostOK && !host) {
			add(Finding{RuleID: RuleDNSRebinding, Severity: "high", Confidence: 0.85,
				Path: "headers", Message: "local HTTP server does not validate Origin/Host; a web page can reach it via DNS rebinding",
				Evidence: o.URL, Fix: "Validate Origin and Host headers on every request, and require auth even on loopback."})
		}
	}

	// OAuth discovery SSRF: metadata URLs handed to clients must be
	// https and must not point at private or metadata addresses.
	discovery := append([]string{}, o.AuthServers...)
	if o.ResourceMetaURL != "" {
		discovery = append(discovery, o.ResourceMetaURL)
	}
	for _, raw := range discovery {
		du, err := url.Parse(raw)
		if err != nil || du.Host == "" {
			add(Finding{RuleID: RuleOAuthSSRF, Severity: "high", Confidence: 0.8,
				Path: "oauth.discovery", Message: "OAuth discovery URL is malformed",
				Evidence: raw, Fix: "Publish well-formed https discovery URLs."})
			continue
		}
		if du.Scheme != "https" && !isLoopbackHost(du.Hostname()) {
			add(Finding{RuleID: RuleOAuthSSRF, Severity: "high", Confidence: 0.9,
				Path: "oauth.discovery", Message: "OAuth discovery URL is not https; clients fetching it can be redirected or intercepted",
				Evidence: raw, Fix: "Require https for all OAuth discovery and authorization URLs."})
		}
		if isPrivateOrMetadataHost(du.Hostname()) {
			add(Finding{RuleID: RuleOAuthSSRF, Severity: "critical", Confidence: 0.95,
				Path: "oauth.discovery", Message: "OAuth discovery URL points at a private or cloud-metadata address; clients fetching it are SSRF'd",
				Evidence: raw, Fix: "Never publish internal or metadata addresses in discovery metadata."})
		}
	}

	if len(o.AuthServers) > 0 || o.ResourceMetaURL != "" {
		hasS256 := false
		for _, m := range o.PKCEMethods {
			if strings.EqualFold(m, "S256") {
				hasS256 = true
			}
			if strings.EqualFold(m, "plain") {
				add(Finding{RuleID: RulePKCE, Severity: "high", Confidence: 0.9,
					Path: "oauth.pkce", Message: "PKCE plain method offered; it provides no protection",
					Evidence: m, Fix: "Offer and require S256 only."})
			}
		}
		if !hasS256 {
			add(Finding{RuleID: RulePKCE, Severity: "high", Confidence: 0.85,
				Path: "oauth.pkce", Message: "authorization server does not advertise PKCE S256",
				Evidence: strings.Join(o.PKCEMethods, ","),
				Fix:      "Support and require PKCE with S256 for public clients."})
		}
	}

	if v, ok := boolVal(o.TokenPassthrough); ok && v {
		add(Finding{RuleID: RuleTokenPassthrough, Severity: "critical", Confidence: 0.95,
			Path: "auth.token", Message: "server passes client tokens through to downstream APIs; tokens not issued for this server must never be accepted or forwarded",
			Evidence: "tokenPassthrough=true",
			Fix:      "Validate audience for this server and mint separate downstream credentials."})
	}
	if v, ok := boolVal(o.TokenAudienceValidated); ok && !v {
		add(Finding{RuleID: RuleAudience, Severity: "high", Confidence: 0.9,
			Path: "auth.token", Message: "bearer tokens are accepted without audience validation",
			Evidence: "tokenAudienceValidated=false",
			Fix:      "Reject tokens whose audience is not this MCP server."})
	}

	// Confused deputy: dynamic registration + static upstream client +
	// no per-client consent is the exploitable combination.
	if o.DynamicClientRegistration && o.StaticUpstreamClientID {
		if v, ok := boolVal(o.PerClientConsent); ok && !v {
			add(Finding{RuleID: RuleConfusedDeputy, Severity: "critical", Confidence: 0.9,
				Path: "oauth.proxy", Message: "OAuth proxy allows dynamic client registration with a static upstream client ID and no per-client consent; consent cookies can be abused to obtain codes without user approval",
				Evidence: "dynamicClientRegistration=true staticUpstreamClientId=true perClientConsent=false",
				Fix:      "Implement per-client consent with a registry of approved client IDs before forwarding to the upstream authorization server."})
		}
	}

	for _, scope := range o.Scopes {
		ls := strings.ToLower(scope)
		if ls == "*" || strings.Contains(ls, "admin") || strings.HasSuffix(ls, ":write") && strings.Contains(ls, "all") ||
			ls == "read_write" || ls == "full_access" {
			add(Finding{RuleID: RuleScopeCreep, Severity: "medium", Confidence: 0.75,
				Path: "oauth.scopes", Message: "over-broad OAuth scope requested",
				Evidence: scope, Fix: "Request the narrowest scopes the tools need, per tool where possible."})
		}
	}
	if len(o.Scopes) > 12 {
		add(Finding{RuleID: RuleScopeCreep, Severity: "low", Confidence: 0.6,
			Path: "oauth.scopes", Message: fmt.Sprintf("%d scopes requested; broad scope sets invite privilege creep", len(o.Scopes)),
			Evidence: strings.Join(o.Scopes, " "), Fix: "Trim scopes to what the tools actually use."})
	}

	if v, ok := boolVal(o.SessionUsedAsAuth); ok && v {
		add(Finding{RuleID: RuleSession, Severity: "critical", Confidence: 0.95,
			Path: "session", Message: "session/state handle possession is treated as authentication",
			Evidence: "sessionUsedAsAuth=true",
			Fix:      "Verify authentication on every request; bind handles to the authenticated user with a bounded lifetime."})
	}
	if v, ok := boolVal(o.SessionPredictable); ok && v {
		add(Finding{RuleID: RuleSession, Severity: "high", Confidence: 0.9,
			Path: "session", Message: "session/state handles are predictable",
			Evidence: "sessionPredictable=true",
			Fix:      "Mint handles with a secure RNG (UUIDv4 or better), never sequentially."})
	}
	if v, ok := boolVal(o.SessionBoundToUser); ok && !v {
		add(Finding{RuleID: RuleSession, Severity: "medium", Confidence: 0.75,
			Path: "session", Message: "session/state handles are not bound to the authenticated user",
			Evidence: "sessionBoundToUser=false",
			Fix:      "Bind handles to the user and expire them."})
	}

	for _, raw := range o.RedirectURIs {
		ru, err := url.Parse(raw)
		if err != nil {
			continue
		}
		switch {
		case strings.Contains(raw, "*"):
			add(Finding{RuleID: RuleRedirectURI, Severity: "high", Confidence: 0.9,
				Path: "oauth.redirectUris", Message: "wildcard redirect URI",
				Evidence: raw, Fix: "Register exact redirect URIs only."})
		case ru.Scheme == "http" && !isLoopbackHost(ru.Hostname()):
			add(Finding{RuleID: RuleRedirectURI, Severity: "high", Confidence: 0.9,
				Path: "oauth.redirectUris", Message: "redirect URI over plain HTTP to a non-loopback host",
				Evidence: raw, Fix: "Require https redirect URIs except loopback for native clients."})
		case ru.Fragment != "":
			add(Finding{RuleID: RuleRedirectURI, Severity: "medium", Confidence: 0.8,
				Path: "oauth.redirectUris", Message: "redirect URI contains a fragment",
				Evidence: raw, Fix: "Remove fragments from registered redirect URIs."})
		}
	}

	sort.Slice(res.Findings, func(i, j int) bool {
		if res.Findings[i].Severity != res.Findings[j].Severity {
			return severityRank(res.Findings[i].Severity) < severityRank(res.Findings[j].Severity)
		}
		return res.Findings[i].RuleID < res.Findings[j].RuleID
	})
	if res.Findings == nil {
		res.Findings = []Finding{}
	}
	sort.Strings(res.NotChecked)
	return res
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	default:
		return 3
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.IsLoopback()
	}
	return false
}

// isPrivateOrMetadataHost reports whether a host is a private, loopback,
// link-local (including the 169.254.169.254 cloud metadata address) or
// otherwise non-public IP literal. Hostnames are not resolved here:
// resolution belongs to the explicit probe step, with DNS pinning.
func isPrivateOrMetadataHost(host string) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.IsPrivate() || addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsUnspecified()
}

// --- probe plan validation -------------------------------------------------

// AllowedChecks is the allowlist of active probe checks. Anything else
// is refused, so the prober cannot be turned into a general scanner.
var AllowedChecks = map[string]bool{
	"initialize":          true,
	"tools-list":          true,
	"prompts-list":        true,
	"resources-list":      true,
	"oauth-discovery":     true,
	"auth-required":       true,
	"origin-host-headers": true,
}

// ProbePlan describes an intended active probe.
type ProbePlan struct {
	Target      string        `json:"target"`
	Authorized  bool          `json:"authorized"` // operator confirms they may test this target
	Checks      []string      `json:"checks"`
	MaxRequests int           `json:"maxRequests"`
	Timeout     time.Duration `json:"timeout"`
}

// ValidateProbePlan enforces explicit-only, authorized-target probing
// with hard caps. It returns an error describing the first violation.
func ValidateProbePlan(p ProbePlan) error {
	if !p.Authorized {
		return fmt.Errorf("probe refused: target authorization not confirmed")
	}
	u, err := url.Parse(p.Target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("probe refused: target must be an http(s) URL")
	}
	if len(p.Checks) == 0 {
		return fmt.Errorf("probe refused: no checks specified")
	}
	for _, c := range p.Checks {
		if !AllowedChecks[c] {
			return fmt.Errorf("probe refused: check %q is not allowlisted", c)
		}
	}
	if p.MaxRequests <= 0 || p.MaxRequests > 50 {
		return fmt.Errorf("probe refused: maxRequests must be within 1..50")
	}
	if p.Timeout <= 0 || p.Timeout > 30*time.Second {
		return fmt.Errorf("probe refused: timeout must be within 1..30s")
	}
	return nil
}
