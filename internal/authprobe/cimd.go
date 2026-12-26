package authprobe

// Discovery-consistency and Client ID Metadata Document (CIMD,
// SEP-991) checks. Discovery documents are claims a client acts on
// before any trust exists: a protected-resource document naming a
// different resource than the server being connected to, or an
// authorization-server document whose issuer is not the issuer the
// PRM advertised, redirects token issuance to the wrong party.
// A CIMD document is a public client registration fetched from its
// client_id URL: the inner client_id must byte-match that URL, it
// must never publish a client_secret, and its redirect URIs are
// judged like any registered client's. Offline only: documents are
// supplied by the caller, nothing is fetched.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

const (
	RuleDiscoveryMismatch = "MCP-OAUTH-DISCOVERY-MISMATCH"
	RuleClientMetadata    = "MCP-CLIENT-METADATA"
)

func discoveryFinding(server, rule, sev, path, msg, evidence, fix string) Finding {
	sum := sha256.Sum256([]byte(strings.Join([]string{rule, server, path, evidence}, "\x00")))
	return Finding{
		RuleID: rule, Severity: sev, Confidence: 0.9, Server: server,
		Surface: "transport", Path: path, Message: msg, Evidence: evidence,
		Fix: fix, Fingerprint: hex.EncodeToString(sum[:16]),
	}
}

// CheckDiscovery judges consistency between the resource URL the
// client connected to, the PRM document, and the AS document.
func CheckDiscovery(server, resourceURL string, pr ProtectedResource, as *AuthServer) Result {
	var res Result
	add := func(f Finding) { res.Findings = append(res.Findings, f) }
	if pr.Resource != "" && resourceURL != "" && !sameResource(pr.Resource, resourceURL) {
		add(discoveryFinding(server, RuleDiscoveryMismatch, "high", "resource",
			fmt.Sprintf("protected-resource metadata names resource %q, not the server %q being connected to; tokens would be audience-bound to a different resource", pr.Resource, resourceURL),
			pr.Resource+" vs "+resourceURL,
			"Publish PRM whose resource exactly matches the canonical MCP server URI."))
	}
	if pr.Resource == "" {
		add(discoveryFinding(server, RuleDiscoveryMismatch, "medium", "resource",
			"protected-resource metadata has no resource identifier; clients cannot audience-bind tokens",
			"resource", "Set resource to the canonical MCP server URI."))
	}
	if as != nil && as.Issuer != "" && len(pr.AuthorizationServers) > 0 {
		found := false
		for _, advertised := range pr.AuthorizationServers {
			if strings.TrimSuffix(advertised, "/") == strings.TrimSuffix(as.Issuer, "/") {
				found = true
			}
		}
		if !found {
			add(discoveryFinding(server, RuleDiscoveryMismatch, "high", "issuer",
				fmt.Sprintf("authorization-server issuer %q is not among the authorization_servers the PRM advertised; discovery substituted a different issuer", as.Issuer),
				as.Issuer,
				"Serve AS metadata whose issuer exactly matches an advertised authorization server."))
		}
	}
	if res.Findings == nil {
		res.Findings = []Finding{}
	}
	return res
}

func sameResource(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	if errA != nil || errB != nil || ua.Host == "" || ub.Host == "" {
		return strings.TrimSuffix(a, "/") == strings.TrimSuffix(b, "/")
	}
	if !strings.EqualFold(ua.Scheme, ub.Scheme) || !strings.EqualFold(ua.Host, ub.Host) {
		return false
	}
	// An origin-level resource identifier (no path) for a server
	// under a path is legitimate RFC 9728 usage; a different
	// non-root path names a different resource.
	pa := strings.TrimSuffix(ua.Path, "/")
	pb := strings.TrimSuffix(ub.Path, "/")
	return pa == "" || pb == "" || pa == pb ||
		strings.HasPrefix(pb, pa+"/") || strings.HasPrefix(pa, pb+"/")
}

// ClientMetadata is a CIMD document, trimmed to judged fields. The
// raw map is kept so a published client_secret is detected even
// though no typed field should ever carry one.
type ClientMetadata struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
}

// ScanClientMetadata judges one CIMD document fetched from docURL.
func ScanClientMetadata(server, docURL string, data []byte) (Result, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return Result{}, fmt.Errorf("client metadata: %w", err)
	}
	var doc ClientMetadata
	if err := json.Unmarshal(data, &doc); err != nil {
		return Result{}, fmt.Errorf("client metadata: %w", err)
	}
	var res Result
	add := func(sev, path, msg, evidence, fix string) {
		res.Findings = append(res.Findings,
			discoveryFinding(server, RuleClientMetadata, sev, path, msg, evidence, fix))
	}
	u, err := url.Parse(docURL)
	switch {
	case err != nil || u.Host == "":
		add("high", "client_id", "CIMD document URL is not an absolute URL", docURL,
			"Host the document at an https URL that is the client_id.")
	case u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname())):
		add("high", "client_id", "CIMD document is not served over https; a network observer rewrites the client registration", docURL,
			"Serve CIMD over https.")
	case u.Fragment != "" || u.User != nil || u.Path == "" || u.Path == "/":
		add("medium", "client_id", "CIMD client_id URL carries a fragment/userinfo or has no path; identity binding is ambiguous", docURL,
			"Use a plain https URL with a path as client_id.")
	}
	if doc.ClientID != docURL {
		add("critical", "client_id",
			fmt.Sprintf("CIMD inner client_id %q does not byte-match the document URL %q; anyone can publish a document claiming another client's identity", doc.ClientID, docURL),
			doc.ClientID,
			"Set client_id exactly to the https URL the document is served from.")
	}
	if _, ok := raw["client_secret"]; ok {
		add("critical", "client_secret",
			"CIMD document publishes a client_secret in a public document; every fetcher receives the credential",
			"client_secret",
			"Remove the secret and rotate it; CIMD clients use PKCE with token_endpoint_auth_method none or private_key_jwt.")
	}
	if strings.HasPrefix(strings.ToLower(doc.TokenEndpointAuthMethod), "client_secret") {
		add("high", "token_endpoint_auth_method",
			"CIMD client uses shared-secret token endpoint auth ("+doc.TokenEndpointAuthMethod+"); a public metadata document cannot hold a secret",
			doc.TokenEndpointAuthMethod,
			"Use none (PKCE) or private_key_jwt.")
	}
	if doc.ClientName == "" {
		add("medium", "client_name", "CIMD document has no client_name; consent screens cannot name the client", "client_name",
			"Set client_name.")
	}
	if len(doc.RedirectURIs) == 0 {
		add("medium", "redirect_uris", "CIMD document lists no redirect_uris; authorization responses have nowhere vetted to land", "redirect_uris",
			"List exact redirect URIs.")
	}
	for i, redirect := range doc.RedirectURIs {
		path := fmt.Sprintf("redirect_uris[%d]", i)
		ru, err := url.Parse(redirect)
		switch {
		case err != nil || ru.Host == "" && !strings.Contains(redirect, "://"):
			add("high", path, "redirect URI is not an absolute URI", redirect, "Use exact absolute redirect URIs.")
		case strings.Contains(ru.Host, "*"):
			add("high", path, "redirect URI host is a wildcard; authorization codes can be delivered to any subdomain", redirect,
				"List exact redirect hosts, never wildcards.")
		case ru.Fragment != "":
			add("high", path, "redirect URI carries a fragment; codes leak into fragment handling", redirect,
				"Remove the fragment.")
		case ru.Scheme == "http" && !isLoopbackHost(ru.Hostname()):
			add("high", path, "redirect URI is plain HTTP on a non-loopback host; authorization codes cross the network in clear text", redirect,
				"Use https redirect URIs (loopback http only for native clients).")
		case isDangerousRedirectScheme(ru.Scheme):
			add("critical", path, "redirect URI uses a dangerous scheme ("+ru.Scheme+")", redirect,
				"Use https or a vetted native-app scheme.")
		}
	}
	if res.Findings == nil {
		res.Findings = []Finding{}
	}
	return res, nil
}
