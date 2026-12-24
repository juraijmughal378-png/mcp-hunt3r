package authprobe

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// Discovery parsing for live OAuth observations. These functions only
// parse documents the caller already fetched under a validated probe
// plan; they perform no network access. URLs pointing at private,
// link-local or cloud-metadata hosts are rejected before any fetch
// decision is made from them (OAuth discovery SSRF).

// ProtectedResource is RFC 9728 protected-resource metadata, trimmed
// to the fields the checks need.
type ProtectedResource struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
	ScopesSupported      []string `json:"scopes_supported"`
}

// AuthServer is RFC 8414 authorization-server metadata, trimmed.
type AuthServer struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	RegistrationEndpoint              string   `json:"registration_endpoint"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	ScopesSupported                   []string `json:"scopes_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
}

// SafeDiscoveryURL reports whether a discovery URL may be fetched:
// https only (http allowed for loopback development), and never a
// private/link-local/metadata host.
func SafeDiscoveryURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid discovery URL %q", raw)
	}
	host := u.Hostname()
	if _, _, encoded := classifyHost(host); encoded {
		return fmt.Errorf("discovery URL host %q is an obfuscated IP encoding; refusing", host)
	}
	if isPrivateOrMetadataHost(host) && !isLoopbackHost(host) {
		return fmt.Errorf("discovery URL host %q is private or metadata; refusing", host)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(host)) {
		return fmt.Errorf("discovery URL must be https: %q", raw)
	}
	return nil
}

// ParseProtectedResource parses RFC 9728 metadata and validates every
// authorization-server URL it advertises.
func ParseProtectedResource(data []byte) (ProtectedResource, error) {
	var pr ProtectedResource
	if err := json.Unmarshal(data, &pr); err != nil {
		return pr, fmt.Errorf("protected-resource metadata: %w", err)
	}
	for _, as := range pr.AuthorizationServers {
		if err := SafeDiscoveryURL(as); err != nil {
			return pr, err
		}
		if err := checkLoopbackContext(pr.Resource, as); err != nil {
			return pr, err
		}
	}
	return pr, nil
}

// ParseAuthServer parses RFC 8414 metadata and validates endpoints.
func ParseAuthServer(data []byte) (AuthServer, error) {
	var as AuthServer
	if err := json.Unmarshal(data, &as); err != nil {
		return as, fmt.Errorf("authorization-server metadata: %w", err)
	}
	for _, ep := range []string{as.Issuer, as.AuthorizationEndpoint, as.TokenEndpoint, as.RegistrationEndpoint} {
		if ep == "" {
			continue
		}
		if err := SafeDiscoveryURL(ep); err != nil {
			return as, err
		}
		if err := checkLoopbackContext(as.Issuer, ep); err != nil {
			return as, err
		}
	}
	return as, nil
}

// ObserveDiscovery folds fetched discovery documents into an
// Observation ready for Check. Dynamic registration is recorded from
// the presence of a registration endpoint; consent/audience posture
// stays unknown (nil) rather than being assumed.
func ObserveDiscovery(server, resourceURL string, pr ProtectedResource, as *AuthServer) Observation {
	obs := Observation{
		Server: server, URL: resourceURL, Transport: "streamable-http",
		AuthServers: pr.AuthorizationServers, Scopes: pr.ScopesSupported,
	}
	if len(pr.AuthorizationServers) > 0 {
		yes := true
		obs.AuthRequired = &yes
	}
	if as != nil {
		obs.PKCEMethods = as.CodeChallengeMethodsSupported
		if len(obs.Scopes) == 0 {
			obs.Scopes = as.ScopesSupported
		}
		obs.DynamicClientRegistration = strings.TrimSpace(as.RegistrationEndpoint) != ""
	}
	return obs
}

// checkLoopbackContext refuses a loopback URL advertised by a
// non-loopback document: a remote server must not send clients to
// authorization endpoints on their own machine. A loopback document
// advertising loopback endpoints is ordinary local development.
func checkLoopbackContext(documentURL, advertised string) error {
	du, err := url.Parse(documentURL)
	if err != nil || du.Host == "" || isLoopbackHost(du.Hostname()) {
		return nil
	}
	au, err := url.Parse(advertised)
	if err == nil && isLoopbackHost(au.Hostname()) {
		return fmt.Errorf("discovery URL %q is loopback but advertised by non-loopback %q; refusing", advertised, documentURL)
	}
	return nil
}
