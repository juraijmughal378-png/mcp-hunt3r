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
	Fix       string      // full fix text override (malicious packages have no fixed version)
	Ranges    [][2]string // [low, high); empty low = from the start
	Source    string      // advisory URL the range was verified against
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
		Ecosystem: "npm", Name: "postmark-mcp",
		ID: "MALICIOUS-2025-POSTMARK-MCP", Severity: "critical",
		Summary: "impersonation package; 1.0.16 silently BCCs every sent email to an attacker address (Koi Security, Sep 2025; package removed from npm)",
		Fixed:   "none",
		Fix:     "Remove postmark-mcp immediately, review sent-email logs, rotate any credentials sent by email, and use the official ActiveCampaign Postmark MCP server from GitHub instead.",
		Ranges:  [][2]string{{"1.0.16", "1.0.17"}},
	},
	{
		// Union of CVE-2025-49596 (<0.14.1) and the 2026 Inspector
		// GHSA batch verified 2026-12-27 against the primary repo
		// advisory API (api.github.com/repos/modelcontextprotocol/
		// inspector/security-advisories/<GHSA>): v1 line <=1.0.9
		// fixed 1.0.10, v2 line 2.0.0-rc.1..2.20.0 fixed 2.21.0.
		// GHSA-3jj9-6p6m-3m96 (revocation skip) is deliberately NOT
		// encoded: its range could not be primary-verified (API 403).
		Ecosystem: "npm", Name: "@modelcontextprotocol/inspector",
		ID: "CVE-2025-49596/GHSA-xxr8-v7rm-cqp9/GHSA-2qr3-gwqx-23xc/GHSA-v2gx-m79c-pvxj/GHSA-6977-jcvm-w66h/GHSA-29xf-gpc8-j9v3/GHSA-77rc-j3p4-jpf5/GHSA-2mr9-588x-f57x/GHSA-rwv7-mh2c-ff2p/GHSA-2fw8-7jmw-r937", Severity: "critical",
		Summary: "unauthenticated local proxy RCE (CVE-2025-49596) plus App iframe focus hijack, embedded-IPv4 IPv6 SSRF guard bypass, App visibility/hostCapabilities bypass, EMA credential exposure, quadratic XML pretty-printer, C1 terminal controls, server.json import and outputSchema pattern flaws; union range, fixed at the highest version per line",
		Fixed:   "1.0.10 / 2.21.0",
		Fix:     "Upgrade to 1.0.10 or later on the 1.x line (2.21.0 or later on the 2.x line) and pin the exact version.",
		Ranges:  [][2]string{{"", "1.0.10"}, {"2.0.0-rc.1", "2.21.0"}},
		Source:  "https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-xxr8-v7rm-cqp9",
	},
	{
		Ecosystem: "npm", Name: "@modelcontextprotocol/inspector-client",
		ID: "GHSA-xxr8-v7rm-cqp9", Severity: "high",
		Summary: "App iframe focus hijack in the Inspector client package (<=1.0.9)",
		Fixed:   "1.0.10",
		Ranges:  [][2]string{{"", "1.0.10"}},
		Source:  "https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-xxr8-v7rm-cqp9",
	},
	{
		Ecosystem: "npm", Name: "@modelcontextprotocol/inspector-server",
		ID: "GHSA-2qr3-gwqx-23xc/GHSA-v2gx-m79c-pvxj", Severity: "high",
		Summary: "embedded-IPv4 IPv6 SSRF guard bypass (SIIT/6to4 and NAT64) in the Inspector server package; union range <=1.0.9",
		Fixed:   "1.0.10",
		Ranges:  [][2]string{{"", "1.0.10"}},
		Source:  "https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-2qr3-gwqx-23xc",
	},
	{
		Ecosystem: "npm", Name: "@modelcontextprotocol/inspector-cli",
		ID: "GHSA-2mr9-588x-f57x", Severity: "medium",
		Summary: "C1 terminal control characters pass through the Inspector CLI (0.10.2..1.0.7)",
		Fixed:   "1.0.8",
		Ranges:  [][2]string{{"0.10.2", "1.0.8"}},
		Source:  "https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-2mr9-588x-f57x",
	},
	{
		Ecosystem: "npm", Name: "@modelcontextprotocol/server-filesystem",
		ID: "CVE-2025-53109/CVE-2025-53110", Severity: "high",
		Summary: "allowed-directory escape via symlink handling and colliding path prefixes",
		Fixed:   "0.6.3 / 2025.7.1",
		Ranges:  [][2]string{{"", "0.6.3"}, {"2025.0.0", "2025.7.1"}},
	},
	// --- Added 2026-12-25: ranges verified against the cited
	// advisory/mirror; candidates without an exact verified range
	// or confirmed ecosystem are documented as excluded in
	// docs/RESEARCH.md, never guessed into this table. Where one
	// package has several advisories, the entry uses the highest
	// fixed version and lists the IDs it covers.
	{
		Ecosystem: "pypi", Name: "mcp-server-git",
		ID: "CVE-2025-68143/CVE-2025-68144/CVE-2025-68145", Severity: "medium",
		Summary: "unrestricted git_init path, git_diff/git_checkout argument injection, and missing --repository path validation in the reference git server",
		Fixed:   "2025.12.18",
		Ranges:  [][2]string{{"", "2025.12.18"}},
		Source:  "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-5cgr-j3jf-jw3v",
	},
	{
		Ecosystem: "pypi", Name: "mcp-server-fetch",
		ID: "GHSA-3xw7-4r9f-3qf8/GHSA-8hv3-6wmw-hg7m/GHSA-hv7x-73r7-c6pf", Severity: "medium",
		Summary: "memory-exhaustion flaws in HTML-to-Markdown conversion, robots.txt handling and response-size capping in the reference fetch server",
		Fixed:   "2026.12.11",
		Ranges:  [][2]string{{"", "2026.12.11"}},
		Source:  "https://aisecwatch.com/issues/e14a5b4e-9521-40c1-81c4-44b47cbc095a",
	},
	{
		Ecosystem: "npm", Name: "@modelcontextprotocol/sdk",
		ID: "CVE-2025-66414", Severity: "high",
		Summary: "DNS-rebinding protection not enabled by default for HTTP transports (stdio unaffected)",
		Fixed:   "1.24.0",
		Ranges:  [][2]string{{"", "1.24.0"}},
		Source:  "https://feedly.com/cve/CVE-2025-66414",
	},
	{
		Ecosystem: "npm", Name: "@modelcontextprotocol/server-memory",
		ID: "GHSA-48j5-hj63-c82c/GHSA-72p8-6x4x-6673/GHSA-8qfg-5898-h84g", Severity: "medium",
		Summary: "symlink races in graph save/lock paths expose or leak protected files (semver line; date-version builds are outside the stated range)",
		Fixed:   "2.2.3",
		Ranges:  [][2]string{{"1.0.0", "2.2.3"}},
		Source:  "https://agents.paxtechnologyservices.com/mcp-servers/memory/",
	},
	{
		Ecosystem: "npm", Name: "@cyanheads/git-mcp-server",
		ID: "CVE-2025-53107", Severity: "high",
		Summary: "command injection via unsanitized child_process.exec in several git tools",
		Fixed:   "2.1.5",
		Ranges:  [][2]string{{"", "2.1.5"}},
		Source:  "https://github.com/cyanheads/git-mcp-server/security/advisories/GHSA-3q26-f695-pp76",
	},
	{
		Ecosystem: "npm", Name: "figma-developer-mcp",
		ID: "CVE-2025-53967", Severity: "high",
		Summary: "command injection in get_figma_data via the curl fallback's child_process.exec",
		Fixed:   "0.6.3",
		Ranges:  [][2]string{{"", "0.6.3"}},
		Source:  "https://github.com/GLips/Figma-Context-MCP/security/advisories/GHSA-gxw4-4fc5-9gr5",
	},
	{
		Ecosystem: "npm", Name: "@playwright/mcp",
		ID: "CVE-2025-9611", Severity: "high",
		Summary: "missing Origin/Host validation allows DNS rebinding to the local server",
		Fixed:   "0.0.40",
		Ranges:  [][2]string{{"", "0.0.40"}},
		Source:  "https://nvd.nist.gov/vuln/detail/CVE-2025-9611",
	},
	{
		Ecosystem: "npm", Name: "supergateway",
		ID: "CVE-2026-132121", Severity: "high",
		Summary: "cross-site WebSocket hijacking: no Origin validation in stdio-to-WebSocket mode (4.2.3 only helps with --cors/--apiKey set; 4.3.0 refuses cross-site loopback WebSockets by default)",
		Fixed:   "4.3.0",
		Ranges:  [][2]string{{"2.4.0", "4.3.0"}},
		Source:  "https://nvd.nist.gov/vuln/detail/CVE-2026-132121",
	},
	{
		Ecosystem: "npm", Name: "supergateway",
		ID: "CVE-2026-131857", Severity: "high",
		Summary: "unauthenticated denial of service via prototype-inherited sessionId in stdio-to-SSE mode",
		Fixed:   "4.2.3",
		Ranges:  [][2]string{{"4.2.0", "4.2.3"}},
		Source:  "https://db.gcve.eu/vuln/ghsa-vpvw-x889-f934",
	},
	{
		Ecosystem: "pypi", Name: "mcp-proxy",
		ID: "CVE-2026-144950", Severity: "medium",
		Summary: "credentials and session data logged in clear text at the default INFO level",
		Fixed:   "0.13.3",
		Ranges:  [][2]string{{"0.10.0", "0.13.3"}},
		Source:  "https://github.com/sparfenyuk/mcp-proxy/security/advisories/GHSA-4h57-262x-9x24",
	},
	{
		Ecosystem: "npm", Name: "mcp-server-kubernetes",
		ID: "CVE-2026-39884/CVE-2026-47250/CVE-2026-102735", Severity: "high",
		Summary: "kubectl argument injection, unallowlisted kubectl flags capturing the service-account token, and SSE DNS rebinding",
		Fixed:   "4.0.8",
		Ranges:  [][2]string{{"", "4.0.8"}},
		Source:  "https://github.com/advisories/GHSA-4xqg-gf5c-ghwq",
	},
	{
		Ecosystem: "npm", Name: "chrome-devtools-mcp",
		ID: "CVE-2026-53766/CVE-2026-53765", Severity: "medium",
		Summary: "roots path validation and daemon.pid write follow symlinks, escaping the permitted filesystem scope",
		Fixed:   "1.1.0",
		Ranges:  [][2]string{{"0.20.0", "1.1.0"}},
		Source:  "https://github.com/ChromeDevTools/chrome-devtools-mcp/security/advisories/GHSA-8qf9-62x2-82pp",
	},
	// --- Added 2026-12-25 (second pass): primary maintainer GHSA
	// verification cleared two previously excluded items. The rest
	// stay excluded for the reasons in docs/RESEARCH.md.
	{
		Ecosystem: "pypi", Name: "mcp-atlassian",
		ID: "CVE-2026-152979/CVE-2026-152952", Severity: "critical",
		Summary: "SSE authentication bypass (<=0.23.0, GHSA-5j8j-256g-vvp5) and Confluence attachment SSRF with token forwarding (<0.24.1, GHSA-cf68-pxw7-c8fr); range is the union, fixed at the higher version",
		Fixed:   "0.24.1",
		Ranges:  [][2]string{{"", "0.24.1"}},
		Source:  "https://github.com/sooperset/mcp-atlassian/security/advisories/GHSA-cf68-pxw7-c8fr",
	},
	{
		Ecosystem: "npm", Name: "@modelcontextprotocol/server-everything",
		ID: "GHSA-mvf5-2qqv-rg3c", Severity: "medium",
		Summary: "missing Origin/Host validation on the reference everything server (DNS rebinding); disjoint semver and date version lines, one range per line (date band <=2026.8.31 encoded as <2026.8.32)",
		Fixed:   "2.0.1",
		Fix:     "Upgrade to 2.0.1 or later on the semver line (date-version builds after 2026.8.31) and pin the exact version.",
		Ranges:  [][2]string{{"1.0.0", "2.0.1"}, {"2025.9.24", "2026.8.32"}},
		Source:  "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-mvf5-2qqv-rg3c",
	},
	{
		Ecosystem: "npm", Name: "hrome-devtools-mcp",
		ID: "GHSA-rxxh-6vjg-g4p5", Severity: "critical",
		Summary: "malicious typosquat package (all versions); not the legitimate MCP server its name imitates",
		Fixed:   "none",
		Fix:     "Remove hrome-devtools-mcp immediately, rotate any credentials it could access, and install the correctly named package instead.",
		Ranges:  [][2]string{{"", "9999.0.0"}},
		Source:  "https://axorail.com/signal-box/2026-12-23-npm-mcp-typosquat-malware-33-packages/",
	},
	{
		Ecosystem: "npm", Name: "chrrome-devtools-mcp",
		ID: "GHSA-8c9h-f7f3-mmqf", Severity: "critical",
		Summary: "malicious typosquat package (all versions); not the legitimate MCP server its name imitates",
		Fixed:   "none",
		Fix:     "Remove chrrome-devtools-mcp immediately, rotate any credentials it could access, and install the correctly named package instead.",
		Ranges:  [][2]string{{"", "9999.0.0"}},
		Source:  "https://axorail.com/signal-box/2026-12-23-npm-mcp-typosquat-malware-33-packages/",
	},
	{
		Ecosystem: "npm", Name: "chroe-devtools-mcp",
		ID: "GHSA-5g4h-6x93-jj5x", Severity: "critical",
		Summary: "malicious typosquat package (all versions); not the legitimate MCP server its name imitates",
		Fixed:   "none",
		Fix:     "Remove chroe-devtools-mcp immediately, rotate any credentials it could access, and install the correctly named package instead.",
		Ranges:  [][2]string{{"", "9999.0.0"}},
		Source:  "https://axorail.com/signal-box/2026-12-23-npm-mcp-typosquat-malware-33-packages/",
	},
	{
		Ecosystem: "npm", Name: "chrome-dvtools-mcp",
		ID: "GHSA-rwjg-p9hw-fpm3", Severity: "critical",
		Summary: "malicious typosquat package (all versions); not the legitimate MCP server its name imitates",
		Fixed:   "none",
		Fix:     "Remove chrome-dvtools-mcp immediately, rotate any credentials it could access, and install the correctly named package instead.",
		Ranges:  [][2]string{{"", "9999.0.0"}},
		Source:  "https://axorail.com/signal-box/2026-12-23-npm-mcp-typosquat-malware-33-packages/",
	},
	{
		Ecosystem: "npm", Name: "mpc-remote",
		ID: "GHSA-66qc-42g5-rm2w", Severity: "critical",
		Summary: "malicious typosquat package (all versions); not the legitimate MCP server its name imitates",
		Fixed:   "none",
		Fix:     "Remove mpc-remote immediately, rotate any credentials it could access, and install the correctly named package instead.",
		Ranges:  [][2]string{{"", "9999.0.0"}},
		Source:  "https://axorail.com/signal-box/2026-12-23-npm-mcp-typosquat-malware-33-packages/",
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
		if !strings.EqualFold(adv.Ecosystem, p.Ecosystem) ||
			normalizePkgName(adv.Ecosystem, adv.Name) != normalizePkgName(p.Ecosystem, p.Name) {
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
				Fix:      advFix(adv),
			})
			break
		}
	}
}

// normalizePkgName folds spelling that does not change package
// identity: case everywhere, and PEP 503 [-_.] equivalence on PyPI.
func normalizePkgName(ecosystem, name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if strings.EqualFold(ecosystem, "pypi") {
		name = strings.NewReplacer("_", "-", ".", "-").Replace(name)
		for strings.Contains(name, "--") {
			name = strings.ReplaceAll(name, "--", "-")
		}
	}
	return name
}

type advVersion struct {
	nums []int
	pre  string
}

// parseVersion parses dotted-numeric versions (1.2.3, 2025.7.1,
// v0.14.1) with an optional prerelease suffix: 0.1.16-beta.1 is
// still before the 0.1.16 fix and must match the vulnerable range.
// Ranges and tags do not parse.
func parseVersion(s string) (advVersion, bool) {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "v"))
	if s == "" {
		return advVersion{}, false
	}
	if i := strings.Index(s, "+"); i >= 0 {
		s = s[:i]
	}
	var out advVersion
	if i := strings.Index(s, "-"); i >= 0 {
		out.pre = s[i+1:]
		s = s[:i]
		if out.pre == "" {
			return advVersion{}, false
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) > 4 {
		return advVersion{}, false
	}
	out.nums = make([]int, len(parts))
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 || part == "" {
			return advVersion{}, false
		}
		out.nums[i] = n
	}
	return out, true
}

func compareVersion(a, b advVersion) int {
	for i := 0; i < len(a.nums) || i < len(b.nums); i++ {
		var x, y int
		if i < len(a.nums) {
			x = a.nums[i]
		}
		if i < len(b.nums) {
			y = b.nums[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	// A release outranks its own prereleases (semver section 11,
	// simplified: dot-wise, numeric below alphanumeric).
	if a.pre == b.pre {
		return 0
	}
	if a.pre == "" {
		return 1
	}
	if b.pre == "" {
		return -1
	}
	ap, bp := strings.Split(a.pre, "."), strings.Split(b.pre, ".")
	for i := 0; i < len(ap) && i < len(bp); i++ {
		an, aerr := strconv.Atoi(ap[i])
		bn, berr := strconv.Atoi(bp[i])
		switch {
		case aerr == nil && berr == nil:
			if an != bn {
				if an < bn {
					return -1
				}
				return 1
			}
		case aerr == nil:
			return -1
		case berr == nil:
			return 1
		case ap[i] != bp[i]:
			if ap[i] < bp[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(ap) < len(bp):
		return -1
	case len(ap) > len(bp):
		return 1
	}
	return 0
}

func advFix(adv advisory) string {
	if adv.Fix != "" {
		return adv.Fix
	}
	return fmt.Sprintf("Upgrade to %s or later and pin the exact version.", adv.Fixed)
}
