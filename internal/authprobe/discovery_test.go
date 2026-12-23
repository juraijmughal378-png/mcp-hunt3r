package authprobe

import "testing"

func TestDiscoveryParsingAndSSRFGuard(t *testing.T) {
	pr, err := ParseProtectedResource([]byte(
		`{"resource":"https://mcp.example.com","authorization_servers":["https://auth.example.com"],"scopes_supported":["mcp:read"]}`))
	if err != nil {
		t.Fatal(err)
	}
	as, err := ParseAuthServer([]byte(
		`{"issuer":"https://auth.example.com","authorization_endpoint":"https://auth.example.com/authorize","token_endpoint":"https://auth.example.com/token","registration_endpoint":"https://auth.example.com/register","code_challenge_methods_supported":["S256"]}`))
	if err != nil {
		t.Fatal(err)
	}
	obs := ObserveDiscovery("remote", "https://mcp.example.com", pr, &as)
	if obs.AuthRequired == nil || !*obs.AuthRequired || !obs.DynamicClientRegistration {
		t.Fatalf("obs=%+v", obs)
	}
	if _, err := ParseProtectedResource([]byte(
		`{"resource":"https://x","authorization_servers":["http://169.254.169.254/latest/meta-data"]}`)); err == nil {
		t.Fatal("metadata discovery URL must be refused")
	}
	if err := SafeDiscoveryURL("http://auth.example.com"); err == nil {
		t.Fatal("plain http discovery must be refused")
	}
	if err := SafeDiscoveryURL("http://127.0.0.1:8080/.well-known/oauth-authorization-server"); err != nil {
		t.Fatalf("loopback dev discovery should pass: %v", err)
	}
}
