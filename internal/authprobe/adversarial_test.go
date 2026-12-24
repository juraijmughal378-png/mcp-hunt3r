package authprobe

import "testing"

// Adversarial cases from the 2026-12-24 benchmark-corpus session:
// encodings and spellings that used to slip past Check and, worse,
// past SafeDiscoveryURL (the live probe would have fetched them).

func TestEncodedMetadataHostsRefused(t *testing.T) {
	for _, raw := range []string{
		"https://2852039166/",          // 169.254.169.254 decimal
		"https://0xa9fea9fe/",          // hex
		"https://0251.0376.0251.0376/", // octal dotted
		"https://169.254.43518/",       // short dotted (inet_aton)
		"https://2130706433/",          // 127.0.0.1 decimal
		"https://metadata.google.internal/",
		"https://169-254-169-254.nip.io/", // wildcard DNS embedding
		"https://169.254.169.254.nip.io/",
		"https://10.0.0.5/",
		"https://[::ffff:169.254.169.254]/", // IPv4-mapped IPv6
		"https://134744072/",                // public but obfuscated (8.8.8.8)
	} {
		if err := SafeDiscoveryURL(raw); err == nil {
			t.Errorf("SafeDiscoveryURL(%q) accepted, want refusal", raw)
		}
	}
	for _, raw := range []string{
		"https://auth.example.com",
		"http://127.0.0.1:8080/.well-known/oauth-authorization-server",
		"http://localhost:8080/",
	} {
		if err := SafeDiscoveryURL(raw); err != nil {
			t.Errorf("SafeDiscoveryURL(%q) refused: %v", raw, err)
		}
	}
}

func TestRemoteDocumentCannotAdvertiseLoopback(t *testing.T) {
	if _, err := ParseProtectedResource([]byte(
		`{"resource":"https://mcp.example.com","authorization_servers":["https://127.0.0.1:9000"]}`)); err == nil {
		t.Fatal("remote resource advertising loopback AS must be refused")
	}
	if _, err := ParseAuthServer([]byte(
		`{"issuer":"https://auth.example.com","token_endpoint":"http://127.0.0.1:9000/token"}`)); err == nil {
		t.Fatal("remote issuer advertising loopback token endpoint must be refused")
	}
	// Local development: loopback document, loopback endpoints.
	if _, err := ParseAuthServer([]byte(
		`{"issuer":"http://127.0.0.1:8080","token_endpoint":"http://127.0.0.1:8080/token"}`)); err != nil {
		t.Fatalf("loopback dev metadata refused: %v", err)
	}
}

func TestBindAllForms(t *testing.T) {
	for _, bind := range []string{"0.0.0.0", "0.0.0.0:8080", "[::]", "[::]:8080", "::", "*", ":8080"} {
		r := Check(Observation{Server: "s", Transport: "streamable-http",
			URL: "https://mcp.example.com/mcp", Bind: bind, AuthRequired: bp(true)})
		if !hasRule(r, RuleBindAll) {
			t.Errorf("bind %q not flagged", bind)
		}
	}
	for _, bind := range []string{"127.0.0.1", "127.0.0.1:3000", "192.168.1.10:8080", "[::1]:3000", ""} {
		r := Check(Observation{Server: "s", Transport: "streamable-http",
			URL: "https://mcp.example.com/mcp", Bind: bind, AuthRequired: bp(true)})
		if hasRule(r, RuleBindAll) {
			t.Errorf("bind %q wrongly flagged", bind)
		}
	}
}

func TestBroadScopeSpellings(t *testing.T) {
	for _, scope := range []string{"*", "all", "write:all", "all:write", "admin",
		"admin:write", "full-access", "full_access", "read_write", "files:*"} {
		if !isBroadScope(scope) {
			t.Errorf("scope %q should be broad", scope)
		}
	}
	for _, scope := range []string{"notes:read", "admin-notes:read", "recall:read",
		"small:write", "calendar:write", "admin:read"} {
		if isBroadScope(scope) {
			t.Errorf("scope %q should be narrow", scope)
		}
	}
}

func TestRedirectSchemeShapes(t *testing.T) {
	base := Observation{Server: "s", Transport: "streamable-http",
		URL: "https://mcp.example.com/mcp", AuthRequired: bp(true)}
	for _, uri := range []string{"//evil.example.com/cb", "javascript:alert(1)",
		"data:text/html,x", "file:///etc/passwd"} {
		o := base
		o.RedirectURIs = []string{uri}
		if !hasRule(Check(o), RuleRedirectURI) {
			t.Errorf("redirect %q not flagged", uri)
		}
	}
	for _, uri := range []string{"https://app.example.com/cb",
		"http://localhost:49152/cb", "com.example.app:/oauth2redirect"} {
		o := base
		o.RedirectURIs = []string{uri}
		if hasRule(Check(o), RuleRedirectURI) {
			t.Errorf("redirect %q wrongly flagged", uri)
		}
	}
}

func TestTransportCaseAndLocalAS(t *testing.T) {
	r := Check(Observation{Server: "s", Transport: "Streamable-HTTP",
		URL: "http://mcp.example.com/mcp", AuthRequired: bp(false)})
	if !hasRule(r, RulePlainHTTP) || !hasRule(r, RuleNoAuth) {
		t.Fatalf("transport case disabled remote checks: %+v", r.Findings)
	}
	// Local server + local AS is dev, not SSRF; remote + loopback AS is.
	local := Check(Observation{Server: "s", Transport: "streamable-http",
		URL: "http://127.0.0.1:3000/mcp", AuthRequired: bp(true),
		AuthServers: []string{"http://127.0.0.1:8080"}, PKCEMethods: []string{"S256"},
		OriginValidated: bp(true), HostValidated: bp(true)})
	if hasRule(local, RuleOAuthSSRF) {
		t.Fatalf("local dev AS flagged as SSRF: %+v", local.Findings)
	}
	remote := Check(Observation{Server: "s", Transport: "streamable-http",
		URL: "https://mcp.example.com/mcp", AuthRequired: bp(true),
		AuthServers: []string{"https://127.0.0.1:9000"}, PKCEMethods: []string{"S256"}})
	if !hasRule(remote, RuleOAuthSSRF) {
		t.Fatal("remote server publishing loopback AS not flagged")
	}
}
