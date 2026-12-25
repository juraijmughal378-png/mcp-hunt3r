package supplychain

import "testing"

// Advisory matching near-misses: spelling must not evade a known
// vulnerable range, and the fixed version must stay clean.
func TestAdvisoryMatchingNearMisses(t *testing.T) {
	vuln := []Package{
		{Server: "s", Ecosystem: "npm", Name: "mcp-remote", Version: "0.1.15"},
		{Server: "s", Ecosystem: "NPM", Name: "MCP-Remote", Version: "v0.1.15"},
		{Server: "s", Ecosystem: "npm", Name: "mcp-remote", Version: "0.1.16-beta.1"},
		{Server: "s", Ecosystem: "npm", Name: "@modelcontextprotocol/inspector", Version: "0.14.0"},
		{Server: "s", Ecosystem: "npm", Name: "postmark-mcp", Version: "1.0.16"},
	}
	for _, pkg := range vuln {
		if findings := Check([]Package{pkg}, nil, Options{}); !hasRule(findings, RuleKnownVuln) {
			t.Errorf("%s@%s should be known-vulnerable, got %+v", pkg.Name, pkg.Version, findings)
		}
	}
	clean := []Package{
		{Server: "s", Ecosystem: "npm", Name: "mcp-remote", Version: "0.1.16"},
		{Server: "s", Ecosystem: "npm", Name: "mcp-remote", Version: "0.2.0"},
		{Server: "s", Ecosystem: "npm", Name: "@modelcontextprotocol/inspector", Version: "0.14.1"},
		{Server: "s", Ecosystem: "npm", Name: "postmark-mcp", Version: "1.0.15"},
		{Server: "s", Ecosystem: "pypi", Name: "mcp-remote", Version: "0.1.15"},
		{Server: "s", Ecosystem: "npm", Name: "mcp-remote", Version: "latest"},
	}
	for _, pkg := range clean {
		if findings := Check([]Package{pkg}, nil, Options{}); hasRule(findings, RuleKnownVuln) {
			t.Errorf("%s@%s must not be known-vulnerable, got %+v", pkg.Name, pkg.Version, findings)
		}
	}
}
