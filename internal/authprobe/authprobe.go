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
	"strconv"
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

	transport := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(o.Transport)), "_", "-")
	remote := transport == "streamable-http" || transport == "sse" ||
		transport == "http" || transport == "https" ||
		transport == "websocket" || transport == "ws" || transport == "wss"
	u, _ := url.Parse(o.URL)
	loopback := u != nil && isLoopbackHost(u.Hostname())

	if remote && u != nil && u.Scheme == "http" && !loopback {
		add(Finding{RuleID: RulePlainHTTP, Severity: "critical", Confidence: 0.95,
			Path: "url", Message: "remote MCP server over plain HTTP; tokens and tool data are exposed in transit",
			Evidence: o.URL, Fix: "Serve over HTTPS with a valid certificate."})
	}
	if isBindAllValue(o.Bind) {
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
		if isPrivateOrMetadataHost(du.Hostname()) &&
			!(isLoopbackHost(du.Hostname()) && loopback) {
			add(Finding{RuleID: RuleOAuthSSRF, Severity: "critical", Confidence: 0.95,
				Path: "oauth.discovery", Message: "OAuth discovery URL points at a private or cloud-metadata address; clients fetching it are SSRF'd",
				Evidence: raw, Fix: "Never publish internal or metadata addresses in discovery metadata."})
		} else if _, _, encoded := classifyHost(du.Hostname()); encoded {
			add(Finding{RuleID: RuleOAuthSSRF, Severity: "high", Confidence: 0.85,
				Path: "oauth.discovery", Message: "OAuth discovery URL host is an obfuscated IP encoding; clients parse these inconsistently",
				Evidence: raw, Fix: "Publish discovery URLs with ordinary hostnames."})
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
		if isBroadScope(scope) {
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
		case strings.HasPrefix(raw, "//"):
			add(Finding{RuleID: RuleRedirectURI, Severity: "high", Confidence: 0.9,
				Path: "oauth.redirectUris", Message: "scheme-relative redirect URI",
				Evidence: raw, Fix: "Register exact absolute redirect URIs only."})
		case isDangerousRedirectScheme(ru.Scheme):
			add(Finding{RuleID: RuleRedirectURI, Severity: "high", Confidence: 0.9,
				Path: "oauth.redirectUris", Message: "redirect URI uses a dangerous non-http(s) scheme",
				Evidence: raw, Fix: "Use https redirect URIs, loopback http for native clients, or a private-use scheme."})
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

// isBindAllValue reports whether a bind/listen value binds every
// interface: bare wildcards, host:port forms, and the port-only form
// (":8080") that Go-style servers treat as all interfaces.
func isBindAllValue(bind string) bool {
	v := strings.TrimSpace(bind)
	switch v {
	case "0.0.0.0", "[::]", "::", "*":
		return true
	}
	if strings.HasPrefix(v, "0.0.0.0:") || strings.HasPrefix(v, "[::]:") {
		return true
	}
	if len(v) > 1 && v[0] == ':' {
		_, err := strconv.Atoi(v[1:])
		return err == nil
	}
	return false
}

// isBroadScope matches over-broad OAuth scopes by segment, not
// substring: "admin-notes:read", "recall:read" and "small:write" are
// narrow, while "admin", "admin:write", "write:all", "full-access"
// and "*" are not.
func isBroadScope(scope string) bool {
	ls := strings.ToLower(strings.TrimSpace(scope))
	switch ls {
	case "*", "all", "full_access", "full-access", "read_write", "read-write",
		"superuser", "root", "owner":
		return true
	}
	segs := strings.FieldsFunc(ls, func(r rune) bool {
		return r == ':' || r == '/' || r == '_' || r == '-' || r == '.' || r == ' '
	})
	has := func(w string) bool {
		for _, seg := range segs {
			if seg == w {
				return true
			}
		}
		return false
	}
	if has("*") {
		return true
	}
	if has("all") && (has("write") || len(segs) == 1) {
		return true
	}
	if has("admin") && (len(segs) == 1 || has("write") || has("all")) {
		return true
	}
	return false
}

// isDangerousRedirectScheme lists schemes that must never receive an
// authorization response. Private-use schemes (com.example.app:) stay
// allowed for native clients per RFC 8252.
func isDangerousRedirectScheme(scheme string) bool {
	switch strings.ToLower(scheme) {
	case "javascript", "data", "file", "vbscript", "blob", "about":
		return true
	}
	return false
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, isIP, _ := classifyHost(host)
	return isIP && addr.IsLoopback()
}

// metadataHostnames are well-known cloud metadata names that are not
// IP literals but resolve to link-local metadata services.
var metadataHostnames = map[string]bool{
	"metadata.google.internal": true,
	"metadata":                 true,
	"instance-data":            true,
}

// isPrivateOrMetadataHost reports whether a host is a private, loopback,
// link-local (including the 169.254.169.254 cloud metadata address) or
// otherwise non-public address, in any encoding a client might parse:
// standard IP literals, inet_aton forms (decimal/hex/octal integers,
// short dotted forms), wildcard-DNS hostnames embedding a private IP
// (169-254-169-254.nip.io), and known metadata hostnames. Ordinary
// hostnames are not resolved here: resolution belongs to the explicit
// probe step, with DNS pinning.
func isPrivateOrMetadataHost(host string) bool {
	if metadataHostnames[strings.ToLower(strings.TrimSuffix(host, "."))] {
		return true
	}
	addr, isIP, _ := classifyHost(host)
	if isIP {
		if addr.IsPrivate() || addr.IsLoopback() ||
			addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
			addr.IsUnspecified() {
			return true
		}
		// Embedded-IPv4 IPv6 forms a fetch guard that only checks
		// the outer address misses (Inspector GHSA-2qr3-gwqx-23xc /
		// GHSA-v2gx-m79c-pvxj class): NAT64 well-known prefix
		// 64:ff9b::/96, SIIT ::ffff:0:0/96, 6to4 2002::/16 and
		// IPv4-compatible ::/96 all carry an IPv4 destination a
		// translator/relay will deliver to, metadata included.
		if embedded, ok := embeddedIPv4InIPv6(addr); ok {
			return embedded.IsPrivate() || embedded.IsLoopback() ||
				embedded.IsLinkLocalUnicast() || embedded.IsUnspecified()
		}
		return false
	}
	if embedded, ok := embeddedIPv4(host); ok {
		return embedded.IsPrivate() || embedded.IsLoopback() ||
			embedded.IsLinkLocalUnicast() || embedded.IsUnspecified()
	}
	return false
}

// classifyHost parses IP-literal hosts including inet_aton encodings
// that netip rejects but browsers and HTTP clients accept:
// "2852039166", "0xa9fea9fe", "0251.0376.0251.0376", "127.1".
// encoded reports a non-standard encoding, which callers treat as
// obfuscation even when the address itself is public.
func classifyHost(host string) (addr netip.Addr, isIP, encoded bool) {
	h := strings.TrimSuffix(strings.TrimSpace(host), ".")
	if i := strings.Index(h, "%"); i >= 0 { // zone id
		h = h[:i]
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Unmap(), true, false
	}
	parts := strings.Split(h, ".")
	vals := make([]uint64, 0, len(parts))
	for _, part := range parts {
		v, ok := parseAtonPart(part)
		if !ok {
			return netip.Addr{}, false, false
		}
		vals = append(vals, v)
	}
	// All-numeric host: inet_aton semantics. The last part fills the
	// remaining bytes.
	if len(vals) > 4 {
		return netip.Addr{}, false, true
	}
	var b [4]byte
	for i, v := range vals[:len(vals)-1] {
		if v > 255 {
			return netip.Addr{}, false, true
		}
		b[i] = byte(v)
	}
	last := vals[len(vals)-1]
	remaining := 4 - (len(vals) - 1)
	if last >= uint64(1)<<(8*remaining) {
		return netip.Addr{}, false, true
	}
	for i := 0; i < remaining; i++ {
		b[3-i] = byte(last >> (8 * i))
	}
	return netip.AddrFrom4(b), true, true
}

func parseAtonPart(part string) (uint64, bool) {
	if part == "" {
		return 0, false
	}
	base := 10
	digits := part
	if len(part) > 2 && (part[:2] == "0x" || part[:2] == "0X") {
		base, digits = 16, part[2:]
	} else if len(part) > 1 && part[0] == '0' {
		base, digits = 8, part[1:]
	}
	v, err := strconv.ParseUint(digits, base, 32)
	if err != nil {
		return 0, false
	}
	return v, true
}

// embeddedIPv4 finds a dotted/dashed IPv4 quad embedded in a hostname,
// as wildcard-DNS services publish (169.254.169.254.nip.io,
// 10-0-0-5.sslip.io).
func embeddedIPv4(host string) (netip.Addr, bool) {
	labels := strings.FieldsFunc(strings.ToLower(host), func(r rune) bool {
		return r == '.' || r == '-'
	})
	for i := 0; i+4 <= len(labels); i++ {
		var b [4]byte
		ok := true
		for j := 0; j < 4; j++ {
			v, err := strconv.ParseUint(labels[i+j], 10, 8)
			if err != nil {
				ok = false
				break
			}
			b[j] = byte(v)
		}
		if ok {
			return netip.AddrFrom4(b), true
		}
	}
	return netip.Addr{}, false
}

// --- probe plan validation -------------------------------------------------

// AllowedChecks is the allowlist of active probe checks. Anything else
// is refused, so the prober cannot be turned into a general scanner.
var AllowedChecks = map[string]bool{
	"initialize":                true,
	"tools-list":                true,
	"prompts-list":              true,
	"resources-list":            true,
	"oauth-discovery":           true,
	"auth-required":             true,
	"origin-host-headers":       true,
	"header-routing":            true,
	"subscription-authz-oracle": true,
	"completion-authz-oracle":   true,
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

// IsPrivateOrMetadataHost is the exported form for the runtime guard:
// a resources/read or URL argument aimed at a private, loopback,
// link-local or cloud-metadata host, in any IP encoding.
func IsPrivateOrMetadataHost(host string) bool {
	return isPrivateOrMetadataHost(host)
}

// embeddedIPv4InIPv6 decodes the IPv4 destination carried by NAT64
// (64:ff9b::/96), SIIT IPv4-translated (::ffff:0:0/96), 6to4
// (2002::/16) and IPv4-compatible (::/96) addresses.
func embeddedIPv4InIPv6(addr netip.Addr) (netip.Addr, bool) {
	if !addr.Is6() || addr.Is4In6() {
		return netip.Addr{}, false
	}
	b := addr.As16()
	switch {
	case b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b &&
		b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
		b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0:
		// NAT64 well-known prefix: IPv4 in the last 32 bits.
	case b[0] == 0x20 && b[1] == 0x02:
		// 6to4: IPv4 in bits 16-48.
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	case isZero(b[:10]) && b[10] == 0xff && b[11] == 0xff:
		// ::ffff:0:0/96 SIIT is b[10..11]=ffff with b[12..13]=0;
		// the plain 4-in-6 mapped form is handled by Unmap.
		return netip.Addr{}, false
	case isZero(b[:10]) && b[10] == 0 && b[11] == 0:
		// IPv4-compatible ::/96 (excluding :: and ::1, already
		// caught as unspecified/loopback).
	default:
		// SIIT: ::ffff:0:a.b.c.d — bytes 8-9 = ffff, 10-11 = 0.
		if isZero(b[:8]) && b[8] == 0xff && b[9] == 0xff && b[10] == 0 && b[11] == 0 {
			break
		}
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
}

func isZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
