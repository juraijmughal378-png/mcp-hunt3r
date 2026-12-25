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

// Primary-GHSA second pass (2026-12-25): mcp-atlassian union range
// and server-everything disjoint semver/date lines. The gap between
// the everything lines (2.0.1 .. 2025.9.23) must stay clean, and a
// date build must not be flagged by the semver range or vice versa.
func TestAdvisoriesSecondPass(t *testing.T) {
	cases := []struct {
		eco, name, version string
		want               bool
	}{
		{"pypi", "mcp-atlassian", "0.23.0", true},
		{"pypi", "mcp_atlassian", "0.24.0", true}, // PEP 503 spelling
		{"pypi", "mcp-atlassian", "0.24.1", false},
		{"pypi", "mcp-atlassian", "0.25.0", false},
		{"npm", "mcp-atlassian", "0.23.0", false}, // wrong ecosystem
		{"npm", "@modelcontextprotocol/server-everything", "1.0.0", true},
		{"npm", "@modelcontextprotocol/server-everything", "2.0.0", true},
		{"npm", "@modelcontextprotocol/server-everything", "2.0.1", false},
		{"npm", "@modelcontextprotocol/server-everything", "2025.9.23", false},
		{"npm", "@modelcontextprotocol/server-everything", "2025.9.24", true},
		{"npm", "@modelcontextprotocol/server-everything", "2026.8.31", true},
		{"npm", "@modelcontextprotocol/server-everything", "2026.9.1", false},
	}
	for _, c := range cases {
		var got []Finding
		checkAdvisories(Package{Ecosystem: c.eco, Name: c.name, Version: c.version},
			"test", func(f Finding) { got = append(got, f) })
		if (len(got) > 0) != c.want {
			t.Errorf("%s %s@%s: flagged=%v want %v", c.eco, c.name, c.version, len(got) > 0, c.want)
		}
	}
}
