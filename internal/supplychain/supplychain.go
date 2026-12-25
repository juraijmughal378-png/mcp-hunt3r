// Package supplychain checks how MCP servers are obtained: typosquat
// look-alikes of known packages, unpinned versions, missing integrity or
// provenance, git/URL sources without immutable refs, and mismatches
// between a package and its registry metadata.
//
// Registry metadata is treated as a claim to verify, not proof: this
// package compares what the config asks for against metadata the caller
// fetched, and reports disagreement. It performs no network access;
// fetching registry data is the caller's explicit, separate step, so
// scan stays offline.
package supplychain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Package is one server package reference from a config.
type Package struct {
	Server     string `json:"server"`
	Ecosystem  string `json:"ecosystem"` // npm|pypi|go|docker|git|url
	Name       string `json:"name"`
	Version    string `json:"version,omitempty"`
	Source     string `json:"source,omitempty"` // registry URL, git URL, image ref
	Integrity  string `json:"integrity,omitempty"`
	Provenance bool   `json:"provenance,omitempty"` // attestation present
	Publisher  string `json:"publisher,omitempty"`
}

// RegistryMeta is metadata the caller fetched from a registry.
type RegistryMeta struct {
	Name          string `json:"name"`
	LatestVersion string `json:"latestVersion,omitempty"`
	Publisher     string `json:"publisher,omitempty"`
	Integrity     string `json:"integrity,omitempty"`
	Repository    string `json:"repository,omitempty"`
}

// Finding mirrors the MCP-HUNT3R finding shape.
type Finding struct {
	RuleID      string  `json:"ruleId"`
	Severity    string  `json:"severity"`
	Confidence  float64 `json:"confidence"`
	Server      string  `json:"server"`
	Surface     string  `json:"surface"`
	Path        string  `json:"path"`
	Message     string  `json:"message"`
	Evidence    string  `json:"evidence,omitempty"`
	Fix         string  `json:"fix"`
	Fingerprint string  `json:"fingerprint"`
}

const (
	RuleTyposquat        = "MCP-TYPOSQUAT"
	RuleUnpinned         = "MCP-UNPINNED"
	RuleNoIntegrity      = "MCP-NO-INTEGRITY"
	RuleNoProvenance     = "MCP-NO-PROVENANCE"
	RuleRegistryMismatch = "MCP-REGISTRY-MISMATCH"
	RuleMutableSource    = "MCP-MUTABLE-SOURCE"
)

// KnownPackages are widely used MCP server packages that typosquats
// imitate. Callers can extend the list via Options.
var KnownPackages = []string{
	"@modelcontextprotocol/server-filesystem",
	"@modelcontextprotocol/server-github",
	"@modelcontextprotocol/server-postgres",
	"@modelcontextprotocol/server-sqlite",
	"@modelcontextprotocol/server-memory",
	"@modelcontextprotocol/server-puppeteer",
	"@modelcontextprotocol/server-brave-search",
	"@modelcontextprotocol/server-google-maps",
	"@modelcontextprotocol/server-slack",
	"@modelcontextprotocol/server-everything",
	"mcp-server-fetch",
	"mcp-server-git",
	"mcp-server-time",
	"@modelcontextprotocol/inspector",
	"mcp-remote",
	"supergateway",
	"chrome-devtools-mcp",
	"@playwright/mcp",
	"figma-developer-mcp",
	"mcp-atlassian",
}

// Options tunes the checks.
type Options struct {
	ExtraKnownPackages []string
	RequireProvenance  bool // default false: provenance is reported medium only when required
}

// Check analyses package references. meta is keyed by package name for
// registry verification; packages without metadata simply skip that
// check, which callers should surface in coverage.
func Check(pkgs []Package, meta map[string]RegistryMeta, opts Options) []Finding {
	known := append(append([]string{}, KnownPackages...), opts.ExtraKnownPackages...)
	var findings []Finding
	add := func(f Finding) {
		sum := sha256.Sum256([]byte(strings.Join(
			[]string{f.RuleID, f.Server, f.Path, f.Evidence}, "\x00")))
		f.Fingerprint = hex.EncodeToString(sum[:16])
		findings = append(findings, f)
	}

	for _, p := range pkgs {
		path := fmt.Sprintf("%s:%s", p.Ecosystem, p.Name)

		if look, why := typosquatOf(p.Name, known); look != "" {
			add(Finding{
				RuleID: RuleTyposquat, Severity: "critical", Confidence: 0.85,
				Server: p.Server, Surface: "package", Path: path,
				Message:  fmt.Sprintf("package name looks like a typosquat of %q (%s)", look, why),
				Evidence: p.Name,
				Fix:      fmt.Sprintf("Verify the publisher and use the real package %q if that is what you intended.", look),
			})
		}

		checkAdvisories(p, path, add)

		if !isPinned(p) {
			fix := "Pin an exact version so the server cannot change under you."
			if m, ok := meta[p.Name]; ok && m.LatestVersion != "" {
				fix = fmt.Sprintf("Pin the exact version, for example %s@%s, after reviewing it.", p.Name, m.LatestVersion)
			}
			add(Finding{
				RuleID: RuleUnpinned, Severity: "high", Confidence: 0.95,
				Server: p.Server, Surface: "package", Path: path,
				Message:  "package is not pinned to an exact immutable version",
				Evidence: strings.TrimSpace(p.Name + "@" + p.Version),
				Fix:      fix,
			})
		}

		switch p.Ecosystem {
		case "npm", "pypi", "go":
			if p.Integrity == "" {
				add(Finding{
					RuleID: RuleNoIntegrity, Severity: "medium", Confidence: 0.8,
					Server: p.Server, Surface: "package", Path: path,
					Message:  "no integrity hash recorded for this package",
					Evidence: p.Name + "@" + p.Version,
					Fix:      "Record the registry integrity hash in the lockfile and verify it on install.",
				})
			}
			if opts.RequireProvenance && !p.Provenance {
				add(Finding{
					RuleID: RuleNoProvenance, Severity: "medium", Confidence: 0.8,
					Server: p.Server, Surface: "package", Path: path,
					Message:  "no provenance attestation for this package",
					Evidence: p.Name + "@" + p.Version,
					Fix:      "Prefer packages with build provenance, or vendor and review the source.",
				})
			}
		case "git":
			if !regexp.MustCompile(`[0-9a-f]{40}`).MatchString(p.Version + p.Source) {
				add(Finding{
					RuleID: RuleMutableSource, Severity: "high", Confidence: 0.9,
					Server: p.Server, Surface: "package", Path: path,
					Message:  "git source is not pinned to a full commit SHA; branches and tags can move",
					Evidence: strings.TrimSpace(p.Source + " " + p.Version),
					Fix:      "Pin the full 40-character commit SHA you reviewed.",
				})
			}
		case "docker":
			if !(hasValidDigest(p.Source) || hasValidDigest(p.Name)) {
				add(Finding{
					RuleID: RuleMutableSource, Severity: "high", Confidence: 0.9,
					Server: p.Server, Surface: "package", Path: path,
					Message:  "container image is not pinned by digest; tags can be repointed",
					Evidence: strings.TrimSpace(p.Name + ":" + p.Version),
					Fix:      "Pin the image by sha256 digest.",
				})
			}
		case "url":
			add(Finding{
				RuleID: RuleMutableSource, Severity: "high", Confidence: 0.85,
				Server: p.Server, Surface: "package", Path: path,
				Message:  "server is fetched from a bare URL with no registry integrity or provenance",
				Evidence: p.Source,
				Fix:      "Use a registry package with integrity checking, or vendor the artifact and hash it.",
			})
		}

		if m, ok := meta[p.Name]; ok {
			if m.Publisher != "" && p.Publisher != "" && !strings.EqualFold(m.Publisher, p.Publisher) {
				add(Finding{
					RuleID: RuleRegistryMismatch, Severity: "critical", Confidence: 0.9,
					Server: p.Server, Surface: "package", Path: path,
					Message:  fmt.Sprintf("publisher mismatch: config expects %q, registry says %q", p.Publisher, m.Publisher),
					Evidence: p.Name,
					Fix:      "Stop and verify ownership; a publisher change can mean a hijacked or squatted package.",
				})
			}
			if m.Integrity != "" && p.Integrity != "" && m.Integrity != p.Integrity {
				add(Finding{
					RuleID: RuleRegistryMismatch, Severity: "critical", Confidence: 0.95,
					Server: p.Server, Surface: "package", Path: path,
					Message:  "integrity hash does not match registry metadata for this version",
					Evidence: p.Name + "@" + p.Version,
					Fix:      "Do not install; investigate whether the artifact or the metadata was tampered with.",
				})
			}
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Severity != findings[j].Severity {
			return severityRank(findings[i].Severity) < severityRank(findings[j].Severity)
		}
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		return findings[i].Path < findings[j].Path
	})
	if findings == nil {
		findings = []Finding{}
	}
	return findings
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	default:
		return 3
	}
}

// hasValidDigest requires a full 64-hex sha256 digest; a truncated
// "@sha256:abc" is not an immutable pin, it is a mutable tag in a
// digest costume.
var digestRe = regexp.MustCompile(`@sha256:[0-9a-fA-F]{64}($|[^0-9a-fA-F])`)

func hasValidDigest(s string) bool { return digestRe.MatchString(s) }

var exactVersionRe = regexp.MustCompile(`^v?\d+\.\d+\.\d+([-.+][0-9A-Za-z.-]+)?$`)

func isPinned(p Package) bool {
	switch p.Ecosystem {
	case "git":
		return regexp.MustCompile(`[0-9a-f]{40}`).MatchString(p.Version + p.Source)
	case "docker":
		return hasValidDigest(p.Source) || hasValidDigest(p.Name)
	case "url":
		return false
	default:
		return exactVersionRe.MatchString(strings.TrimSpace(p.Version))
	}
}

// typosquatOf reports whether name imitates a known package: edit
// distance 1-2, homoglyph-normalized equality, scope stripping, or
// separator swaps. Exact matches are the real package, not squats.
func typosquatOf(name string, known []string) (string, string) {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, k := range known {
		kl := strings.ToLower(k)
		if lower == kl {
			return "", ""
		}
	}
	for _, k := range known {
		kl := strings.ToLower(k)
		if normalizeName(lower) == normalizeName(kl) {
			return k, "homoglyph or separator look-alike"
		}
		if unscoped(lower) == unscoped(kl) && lower != kl {
			return k, "scope stripped or changed"
		}
		if d := levenshtein(lower, kl); d >= 1 && d <= 2 && len(kl) >= 8 {
			return k, fmt.Sprintf("edit distance %d", d)
		}
	}
	return "", ""
}

func unscoped(name string) string {
	if i := strings.LastIndex(name, "/"); i >= 0 {
		return name[i+1:]
	}
	return name
}

// normalizeName folds common homoglyphs and separators so look-alikes
// compare equal: 0/o, 1/l/i, rn/m, and - _ . removed.
func normalizeName(name string) string {
	r := strings.NewReplacer(
		"0", "o", "1", "l", "i", "l", "rn", "m",
		"-", "", "_", "", ".", "", "@", "", "/", "",
	)
	return r.Replace(strings.ToLower(name))
}

func levenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur := make([]int, len(rb)+1)
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min3(cur[j-1]+1, prev[j]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(rb)]
}

func min3(a, b, c int) int {
	if a < b {
		if a < c {
			return a
		}
		return c
	}
	if b < c {
		return b
	}
	return c
}

// --- SBOM / AIBOM ----------------------------------------------------------

type cyclonedx struct {
	BOMFormat   string           `json:"bomFormat"`
	SpecVersion string           `json:"specVersion"`
	Version     int              `json:"version"`
	Metadata    map[string]any   `json:"metadata"`
	Components  []map[string]any `json:"components"`
}

// SBOM renders packages as a CycloneDX 1.5 SBOM. With aiBOM true, each
// component carries MCP properties (server name, ecosystem, provenance),
// making it an AIBOM-style inventory of the AI tool supply chain.
func SBOM(pkgs []Package, toolVersion string, aiBOM bool) ([]byte, error) {
	components := []map[string]any{}
	for _, p := range pkgs {
		comp := map[string]any{
			"type":    "application",
			"name":    p.Name,
			"version": p.Version,
			"purl":    packageURL(p),
		}
		if p.Integrity != "" {
			comp["hashes"] = []map[string]any{
				{"alg": "SHA-256", "content": strings.TrimPrefix(p.Integrity, "sha256:")},
			}
		}
		if aiBOM {
			comp["properties"] = []map[string]any{
				{"name": "mcp:server", "value": p.Server},
				{"name": "mcp:ecosystem", "value": p.Ecosystem},
				{"name": "mcp:provenance", "value": fmt.Sprint(p.Provenance)},
				{"name": "mcp:pinned", "value": fmt.Sprint(isPinned(p))},
			}
		}
		components = append(components, comp)
	}
	sort.Slice(components, func(i, j int) bool {
		return components[i]["purl"].(string) < components[j]["purl"].(string)
	})
	bom := cyclonedx{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Metadata: map[string]any{
			"tools": []map[string]any{
				{"vendor": "MCP-HUNT3R", "name": "mcp-hunt3r", "version": toolVersion},
			},
			"properties": []map[string]any{
				{"name": "mcp:aibom", "value": fmt.Sprint(aiBOM)},
			},
		},
		Components: components,
	}
	return json.MarshalIndent(bom, "", "  ")
}

func packageURL(p Package) string {
	eco := p.Ecosystem
	switch eco {
	case "npm", "pypi", "go", "docker":
		// purl types match these ecosystem names.
	default:
		eco = "generic"
	}
	purl := fmt.Sprintf("pkg:%s/%s", eco, p.Name)
	if p.Version != "" {
		purl += "@" + p.Version
	}
	return purl
}

// InventoryHash is the canonical hash of a package inventory, for the
// tool bill of materials. Signing this hash needs a key-management
// story (who signs, where the key lives, how verification fails) and is
// deliberately not faked here.
func InventoryHash(pkgs []Package) string {
	sorted := append([]Package{}, pkgs...)
	sort.Slice(sorted, func(i, j int) bool {
		return packageURL(sorted[i]) < packageURL(sorted[j])
	})
	var b strings.Builder
	for _, p := range sorted {
		fmt.Fprintf(&b, "%s|%s|%s|%t\n", packageURL(p), p.Integrity, p.Publisher, p.Provenance)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}
