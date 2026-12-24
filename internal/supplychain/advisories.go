package supplychain

// Known-vulnerable version advisories for widely used MCP packages.
// The table is deliberately small and every entry is a published
// advisory with a fixed version; a stale table yields false
// negatives, never false positives, because matching is exact
// package + version-range. Ranges are [low, high) dotted-numeric
// versions; a package with parallel version lines (filesystem's
// 0.6.x, date-based 2025.x and later 2.x) gets one range per line so
// a newer line is never flagged by an older line's range.

import (
	"fmt"
	"strconv"
	"strings"
)

const RuleKnownVuln = "MCP-KNOWN-VULNERABLE"

type advisory struct {
	Ecosystem string
	Name      string
	ID        string
	Severity  string
	Summary   string
	Fixed     string
	Ranges    [][2]string // [low, high); empty low = from the start
}

var advisories = []advisory{
	{
		Ecosystem: "npm", Name: "mcp-remote",
		ID: "CVE-2025-6514", Severity: "critical",
		Summary: "OS command injection via a crafted OAuth authorization_endpoint from an untrusted server",
		Fixed:   "0.1.16",
		Ranges:  [][2]string{{"0.0.5", "0.1.16"}},
	},
	{
		Ecosystem: "npm", Name: "@modelcontextprotocol/inspector",
		ID: "CVE-2025-49596", Severity: "critical",
		Summary: "unauthenticated local proxy lets any website launch MCP commands (browser-to-localhost RCE)",
		Fixed:   "0.14.1",
		Ranges:  [][2]string{{"", "0.14.1"}},
	},
	{
		Ecosystem: "npm", Name: "@modelcontextprotocol/server-filesystem",
		ID: "CVE-2025-53109/CVE-2025-53110", Severity: "high",
		Summary: "allowed-directory escape via symlink handling and colliding path prefixes",
		Fixed:   "0.6.3 / 2025.7.1",
		Ranges:  [][2]string{{"", "0.6.3"}, {"2025.0.0", "2025.7.1"}},
	},
}

// checkAdvisories returns findings for packages pinned inside a
// known-vulnerable range. Unpinned/unparseable versions are skipped:
// MCP-UNPINNED already covers them, and guessing a resolved version
// would invent precision the config does not have.
func checkAdvisories(p Package, path string, add func(Finding)) {
	version, ok := parseVersion(p.Version)
	if !ok {
		return
	}
	for _, adv := range advisories {
		if adv.Ecosystem != p.Ecosystem || adv.Name != p.Name {
			continue
		}
		for _, r := range adv.Ranges {
			low, lowOK := parseVersion(r[0])
			high, highOK := parseVersion(r[1])
			if r[0] != "" && (!lowOK || compareVersion(version, low) < 0) {
				continue
			}
			if !highOK || compareVersion(version, high) >= 0 {
				continue
			}
			add(Finding{
				RuleID: RuleKnownVuln, Severity: adv.Severity, Confidence: 0.95,
				Server: p.Server, Surface: "package", Path: path,
				Message:  fmt.Sprintf("%s %s is in the known-vulnerable range for %s: %s", p.Name, p.Version, adv.ID, adv.Summary),
				Evidence: p.Name + "@" + p.Version + " (" + adv.ID + ")",
				Fix:      fmt.Sprintf("Upgrade to %s or later and pin the exact version.", adv.Fixed),
			})
			break
		}
	}
}

// parseVersion parses dotted-numeric versions (1.2.3, 2025.7.1,
// v0.14.1). Ranges, tags and prerelease suffixes do not parse.
func parseVersion(s string) ([]int, bool) {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "v"))
	if s == "" {
		return nil, false
	}
	parts := strings.Split(s, ".")
	if len(parts) > 4 {
		return nil, false
	}
	out := make([]int, len(parts))
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}

func compareVersion(a, b []int) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}
