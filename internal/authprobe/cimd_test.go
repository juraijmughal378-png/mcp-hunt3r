package authprobe

import "testing"

func TestCheckDiscoveryMismatch(t *testing.T) {
	pr := ProtectedResource{
		Resource:             "https://other.example/mcp",
		AuthorizationServers: []string{"https://auth.example.com"},
	}
	as := &AuthServer{Issuer: "https://evil.example.com"}
	res := CheckDiscovery("s", "https://mcp.example.com/mcp", pr, as)
	if len(res.Findings) != 2 {
		t.Fatalf("want resource+issuer mismatch: %+v", res.Findings)
	}
	// Matching (trailing slash / host case) stays clean.
	pr.Resource = "https://MCP.example.com/mcp/"
	as.Issuer = "https://auth.example.com/"
	res = CheckDiscovery("s", "https://mcp.example.com/mcp", pr, as)
	if len(res.Findings) != 0 {
		t.Fatalf("clean discovery flagged: %+v", res.Findings)
	}
}

func TestScanClientMetadata(t *testing.T) {
	bad := []byte(`{"client_id":"https://victim.example/client.json","client_name":"X",
		"redirect_uris":["https://*.example.com/cb#frag","http://app.example.com/cb"],
		"client_secret":"hunter2","token_endpoint_auth_method":"client_secret_basic"}`)
	res, err := ScanClientMetadata("s", "https://client.example/oauth/client.json", bad)
	if err != nil {
		t.Fatal(err)
	}
	// id mismatch, secret, secret-auth, wildcard redirect, http redirect.
	if len(res.Findings) != 5 {
		t.Fatalf("want 5 findings: %+v", res.Findings)
	}
	for _, f := range res.Findings {
		if f.Evidence == "hunter2" {
			t.Fatalf("secret leaked in evidence: %+v", f)
		}
	}
	clean := []byte(`{"client_id":"https://client.example/oauth/client.json","client_name":"Example",
		"redirect_uris":["https://client.example/callback","http://127.0.0.1:8765/callback"],
		"token_endpoint_auth_method":"none"}`)
	res, err = ScanClientMetadata("s", "https://client.example/oauth/client.json", clean)
	if err != nil || len(res.Findings) != 0 {
		t.Fatalf("clean CIMD flagged: %v %+v", err, res.Findings)
	}
}
