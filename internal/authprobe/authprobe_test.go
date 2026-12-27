package authprobe

import (
	"testing"
	"time"
)

func bp(b bool) *bool { return &b }

func hasRule(r Result, rule string) bool {
	for _, f := range r.Findings {
		if f.RuleID == rule {
			return true
		}
	}
	return false
}

func TestInsecureRemoteServer(t *testing.T) {
	r := Check(Observation{
		Server: "s", URL: "http://203.0.113.10:8080/mcp", Transport: "streamable-http",
		Bind: "0.0.0.0", AuthRequired: bp(false),
		AuthServers:            []string{"http://169.254.169.254/latest/meta-data/"},
		PKCEMethods:            []string{"plain"},
		Scopes:                 []string{"*", "admin:write"},
		RedirectURIs:           []string{"https://*.example.com/cb", "http://evil.example.com/cb"},
		TokenPassthrough:       bp(true),
		TokenAudienceValidated: bp(false),
		SessionUsedAsAuth:      bp(true),
		SessionPredictable:     bp(true),
	})
	for _, rule := range []string{
		RulePlainHTTP, RuleBindAll, RuleNoAuth, RuleOAuthSSRF, RulePKCE,
		RuleScopeCreep, RuleRedirectURI, RuleTokenPassthrough, RuleAudience, RuleSession,
	} {
		if !hasRule(r, rule) {
			t.Errorf("expected %s, got %+v", rule, r.Findings)
		}
	}
}

func TestConfusedDeputyShape(t *testing.T) {
	r := Check(Observation{
		Server: "proxy", URL: "https://mcp.example.com/mcp", Transport: "streamable-http",
		AuthRequired: bp(true), AuthServers: []string{"https://auth.example.com"},
		PKCEMethods:               []string{"S256"},
		DynamicClientRegistration: true,
		StaticUpstreamClientID:    true,
		PerClientConsent:          bp(false),
	})
	if !hasRule(r, RuleConfusedDeputy) {
		t.Fatalf("expected confused deputy finding, got %+v", r.Findings)
	}
	// With per-client consent, the shape is safe.
	r = Check(Observation{
		Server: "proxy", URL: "https://mcp.example.com/mcp", Transport: "streamable-http",
		AuthRequired: bp(true), AuthServers: []string{"https://auth.example.com"},
		PKCEMethods:               []string{"S256"},
		DynamicClientRegistration: true,
		StaticUpstreamClientID:    true,
		PerClientConsent:          bp(true),
	})
	if hasRule(r, RuleConfusedDeputy) {
		t.Fatalf("consent should clear the finding: %+v", r.Findings)
	}
}

func TestSecureServerAndHonestCoverage(t *testing.T) {
	r := Check(Observation{
		Server: "s", URL: "https://mcp.example.com/mcp", Transport: "streamable-http",
		AuthRequired: bp(true), AuthServers: []string{"https://auth.example.com"},
		PKCEMethods:            []string{"S256"},
		Scopes:                 []string{"notes:read"},
		RedirectURIs:           []string{"https://app.example.com/cb"},
		TokenAudienceValidated: bp(true),
		TokenPassthrough:       bp(false),
		SessionBoundToUser:     bp(true),
		OriginValidated:        bp(true),
		HostValidated:          bp(true),
		PerClientConsent:       bp(true),
	})
	if len(r.Findings) != 0 {
		t.Fatalf("secure server produced findings: %+v", r.Findings)
	}
	if len(r.NotChecked) != 0 {
		t.Fatalf("everything was checked: %v", r.NotChecked)
	}

	// Unknown is reported as not checked, never as safe or unsafe.
	r = Check(Observation{Server: "s", URL: "https://mcp.example.com/mcp", Transport: "streamable-http"})
	if len(r.NotChecked) == 0 {
		t.Fatal("unchecked items must be reported")
	}
	if hasRule(r, RuleNoAuth) {
		t.Fatal("unknown auth posture must not be reported as no-auth")
	}
}

func TestLocalDNSRebinding(t *testing.T) {
	r := Check(Observation{
		Server: "local", URL: "http://127.0.0.1:3000/mcp", Transport: "streamable-http",
		OriginValidated: bp(false), HostValidated: bp(true),
	})
	if !hasRule(r, RuleDNSRebinding) {
		t.Fatalf("expected DNS rebinding finding, got %+v", r.Findings)
	}
	if hasRule(r, RulePlainHTTP) {
		t.Fatal("loopback http alone is not the plain-http finding")
	}
}

func TestProbePlanValidation(t *testing.T) {
	good := ProbePlan{Target: "https://mcp.example.com/mcp", Authorized: true,
		Checks: []string{"initialize", "tools-list"}, MaxRequests: 10, Timeout: 5 * time.Second}
	if err := ValidateProbePlan(good); err != nil {
		t.Fatalf("good plan refused: %v", err)
	}
	for _, bad := range []ProbePlan{
		{Target: good.Target, Authorized: false, Checks: good.Checks, MaxRequests: 10, Timeout: time.Second},
		{Target: "ftp://x", Authorized: true, Checks: good.Checks, MaxRequests: 10, Timeout: time.Second},
		{Target: good.Target, Authorized: true, Checks: []string{"port-scan"}, MaxRequests: 10, Timeout: time.Second},
		{Target: good.Target, Authorized: true, Checks: good.Checks, MaxRequests: 10000, Timeout: time.Second},
		{Target: good.Target, Authorized: true, Checks: good.Checks, MaxRequests: 10, Timeout: time.Hour},
		{Target: good.Target, Authorized: true, Checks: nil, MaxRequests: 10, Timeout: time.Second},
	} {
		if err := ValidateProbePlan(bad); err == nil {
			t.Errorf("bad plan accepted: %+v", bad)
		}
	}
}

func TestEmbeddedIPv4InIPv6Hosts(t *testing.T) {
	for _, host := range []string{
		"64:ff9b::a9fe:a9fe", "::ffff:0:a9fe:a9fe", "2002:a9fe:a9fe::",
		"::a9fe:a9fe", "64:ff9b::a00:5", "2002:7f00:1::",
	} {
		if !IsPrivateOrMetadataHost(host) {
			t.Errorf("embedded private/metadata host %s not flagged", host)
		}
	}
	for _, host := range []string{
		"64:ff9b::808:808", "2002:808:808::", "2606:4700:4700::1111",
		"example.com",
	} {
		if IsPrivateOrMetadataHost(host) {
			t.Errorf("public host %s flagged", host)
		}
	}
}
