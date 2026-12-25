package supplychain

import (
	"encoding/json"
	"strings"
	"testing"
)

func hasRule(findings []Finding, rule string) bool {
	for _, f := range findings {
		if f.RuleID == rule {
			return true
		}
	}
	return false
}

func TestTyposquatVariants(t *testing.T) {
	for _, name := range []string{
		"@modelcontextprotocol/server-filesystern", // rn/m homoglyph
		"@modelcontextprotocol/server-filesytem",   // deletion
		"server-filesystem",                        // scope stripped
		"mcp-server-fetc",                          // near mcp-server-fetch
	} {
		findings := Check([]Package{{Server: "s", Ecosystem: "npm", Name: name, Version: "1.0.0", Integrity: "sha256:abc"}}, nil, Options{})
		if !hasRule(findings, RuleTyposquat) {
			t.Errorf("%q should be flagged as typosquat, got %+v", name, findings)
		}
	}
	// The real package is not a squat.
	findings := Check([]Package{{Server: "s", Ecosystem: "npm",
		Name: "@modelcontextprotocol/server-filesystem", Version: "1.0.0", Integrity: "sha256:abc"}}, nil, Options{})
	if hasRule(findings, RuleTyposquat) {
		t.Errorf("real package flagged: %+v", findings)
	}
	// An unrelated package is not a squat.
	findings = Check([]Package{{Server: "s", Ecosystem: "npm",
		Name: "my-own-notes-server", Version: "1.0.0", Integrity: "sha256:abc"}}, nil, Options{})
	if hasRule(findings, RuleTyposquat) {
		t.Errorf("unrelated package flagged: %+v", findings)
	}
}

func TestPinningAndMutableSources(t *testing.T) {
	cases := []struct {
		pkg  Package
		rule string
	}{
		{Package{Server: "s", Ecosystem: "npm", Name: "x", Version: "latest"}, RuleUnpinned},
		{Package{Server: "s", Ecosystem: "npm", Name: "x", Version: "^1.2.0"}, RuleUnpinned},
		{Package{Server: "s", Ecosystem: "pypi", Name: "x", Version: ">=1.0"}, RuleUnpinned},
		{Package{Server: "s", Ecosystem: "git", Name: "x", Source: "https://github.com/a/b", Version: "main"}, RuleMutableSource},
		{Package{Server: "s", Ecosystem: "docker", Name: "img", Version: "latest"}, RuleMutableSource},
		{Package{Server: "s", Ecosystem: "url", Name: "x", Source: "https://example.invalid/s.tgz"}, RuleMutableSource},
	}
	for _, tc := range cases {
		if findings := Check([]Package{tc.pkg}, nil, Options{}); !hasRule(findings, tc.rule) {
			t.Errorf("%+v should produce %s, got %+v", tc.pkg, tc.rule, findings)
		}
	}
	pinned := []Package{
		{Server: "s", Ecosystem: "npm", Name: "x", Version: "1.2.3", Integrity: "sha256:abc"},
		{Server: "s", Ecosystem: "git", Name: "x", Source: "https://github.com/a/b", Version: "49cd61d1ca050276afe319a0a9f2c349b488e5e8"},
		{Server: "s", Ecosystem: "docker", Name: "img@sha256:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", Version: "1.0"},
	}
	if findings := Check(pinned, nil, Options{}); len(findings) != 0 {
		t.Errorf("pinned packages should be clean, got %+v", findings)
	}
}

func TestRegistryMismatch(t *testing.T) {
	pkgs := []Package{{Server: "s", Ecosystem: "npm", Name: "x", Version: "1.0.0",
		Integrity: "sha256:aaa", Publisher: "alice"}}
	meta := map[string]RegistryMeta{"x": {Name: "x", Publisher: "mallory", Integrity: "sha256:bbb"}}
	findings := Check(pkgs, meta, Options{})
	if !hasRule(findings, RuleRegistryMismatch) {
		t.Fatalf("expected registry mismatch, got %+v", findings)
	}
}

func TestPinFixSuggestionUsesRegistryLatest(t *testing.T) {
	pkgs := []Package{{Server: "s", Ecosystem: "npm", Name: "x", Version: "latest", Integrity: "sha256:aaa"}}
	meta := map[string]RegistryMeta{"x": {Name: "x", LatestVersion: "2.3.4"}}
	findings := Check(pkgs, meta, Options{})
	for _, f := range findings {
		if f.RuleID == RuleUnpinned && strings.Contains(f.Fix, "x@2.3.4") {
			return
		}
	}
	t.Fatalf("fix should suggest the exact latest version: %+v", findings)
}

func TestSBOMAndInventoryHash(t *testing.T) {
	pkgs := []Package{
		{Server: "fs", Ecosystem: "npm", Name: "@modelcontextprotocol/server-filesystem",
			Version: "1.0.0", Integrity: "sha256:abc", Provenance: true},
		{Server: "git", Ecosystem: "pypi", Name: "mcp-server-git", Version: "0.5.0"},
	}
	out, err := SBOM(pkgs, "0.4.0", true)
	if err != nil {
		t.Fatal(err)
	}
	var bom struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Purl       string `json:"purl"`
			Properties []struct {
				Name string `json:"name"`
			} `json:"properties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(out, &bom); err != nil {
		t.Fatal(err)
	}
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.5" || len(bom.Components) != 2 {
		t.Fatalf("bad SBOM: %s", out)
	}
	if len(bom.Components[0].Properties) == 0 {
		t.Fatal("AIBOM components should carry MCP properties")
	}
	if InventoryHash(pkgs) != InventoryHash([]Package{pkgs[1], pkgs[0]}) {
		t.Fatal("inventory hash must be order-independent")
	}
}

func TestKnownVulnerableVersions(t *testing.T) {
	vuln := []Package{
		{Server: "r", Ecosystem: "npm", Name: "mcp-remote", Version: "0.1.15", Integrity: "sha512-x"},
		{Server: "i", Ecosystem: "npm", Name: "@modelcontextprotocol/inspector", Version: "0.13.0", Integrity: "sha512-x"},
		{Server: "f", Ecosystem: "npm", Name: "@modelcontextprotocol/server-filesystem", Version: "2025.3.28", Integrity: "sha512-x"},
		{Server: "f", Ecosystem: "npm", Name: "@modelcontextprotocol/server-filesystem", Version: "0.6.2", Integrity: "sha512-x"},
	}
	for _, pkg := range vuln {
		found := false
		for _, f := range Check([]Package{pkg}, nil, Options{}) {
			if f.RuleID == RuleKnownVuln {
				found = true
			}
		}
		if !found {
			t.Errorf("%s@%s must flag %s", pkg.Name, pkg.Version, RuleKnownVuln)
		}
	}
	clean := []Package{
		{Server: "r", Ecosystem: "npm", Name: "mcp-remote", Version: "0.1.16", Integrity: "sha512-x"},
		{Server: "i", Ecosystem: "npm", Name: "@modelcontextprotocol/inspector", Version: "0.14.1", Integrity: "sha512-x"},
		{Server: "f", Ecosystem: "npm", Name: "@modelcontextprotocol/server-filesystem", Version: "2025.8.21", Integrity: "sha512-x"},
		// Later 2.x line must not be caught by the 2025.x range.
		{Server: "f", Ecosystem: "npm", Name: "@modelcontextprotocol/server-filesystem", Version: "2.4.1", Integrity: "sha512-x"},
		{Server: "f", Ecosystem: "npm", Name: "@modelcontextprotocol/server-filesystem", Version: "0.6.3", Integrity: "sha512-x"},
		// Unpinned is MCP-UNPINNED's job, not an advisory guess.
		{Server: "r", Ecosystem: "npm", Name: "mcp-remote", Version: "latest", Integrity: "sha512-x"},
	}
	for _, pkg := range clean {
		for _, f := range Check([]Package{pkg}, nil, Options{}) {
			if f.RuleID == RuleKnownVuln {
				t.Errorf("%s@%s must not flag %s", pkg.Name, pkg.Version, RuleKnownVuln)
			}
		}
	}
}
