// Package ci is the CI layer for MCP-HUNT3R: baseline/suppression files,
// policy configuration, SARIF 2.1.0 output and exit-code mapping.
//
// It is deliberately pure and offline. Callers read files and pass bytes
// in; this package validates, applies and renders. Findings are keyed by
// the stable fingerprint from the surface scanner, so baselines survive
// wording and ordering changes in reports.
package ci

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Finding mirrors the surface scanner's finding shape (JSON-compatible),
// so findings from any MCP-HUNT3R scanner can flow through this layer.
type Finding struct {
	RuleID      string  `json:"ruleId"`
	Severity    string  `json:"severity"` // critical|high|medium|low
	Confidence  float64 `json:"confidence"`
	Server      string  `json:"server"`
	Surface     string  `json:"surface"`
	Path        string  `json:"path"`
	Message     string  `json:"message"`
	Evidence    string  `json:"evidence,omitempty"`
	Fix         string  `json:"fix"`
	Fingerprint string  `json:"fingerprint"`
}

func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	default:
		return 4
	}
}

func validSeverity(s string) bool { return severityRank(s) < 4 }

// --- baseline / suppression ------------------------------------------------

// BaselineEntry suppresses one known finding. Reason is required: a
// suppression without a justification is how real findings get buried.
// Expires is optional but recommended; expired entries stop suppressing
// and are reported back so they get reviewed instead of forgotten.
type BaselineEntry struct {
	Fingerprint string `json:"fingerprint"`
	RuleID      string `json:"ruleId,omitempty"`
	Path        string `json:"path,omitempty"`
	Reason      string `json:"reason"`
	Expires     string `json:"expires,omitempty"` // RFC 3339 or YYYY-MM-DD
}

// Baseline is the on-disk suppression file format.
type Baseline struct {
	Version int             `json:"version"`
	Entries []BaselineEntry `json:"entries"`
}

// ParseBaseline validates a baseline file. Unknown fields are rejected so
// typos fail loudly instead of silently not suppressing.
func ParseBaseline(data []byte) (Baseline, error) {
	var b Baseline
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return b, fmt.Errorf("baseline: %w", err)
	}
	if b.Version != 1 {
		return b, fmt.Errorf("baseline: unsupported version %d", b.Version)
	}
	seen := map[string]bool{}
	for i, e := range b.Entries {
		if e.Fingerprint == "" {
			return b, fmt.Errorf("baseline: entry %d has no fingerprint", i)
		}
		if strings.TrimSpace(e.Reason) == "" {
			return b, fmt.Errorf("baseline: entry %d (%s) has no reason", i, e.Fingerprint)
		}
		if seen[e.Fingerprint] {
			return b, fmt.Errorf("baseline: duplicate fingerprint %s", e.Fingerprint)
		}
		seen[e.Fingerprint] = true
		if e.Expires != "" {
			if _, err := parseExpiry(e.Expires); err != nil {
				return b, fmt.Errorf("baseline: entry %d: %w", i, err)
			}
		}
	}
	return b, nil
}

func parseExpiry(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.Add(24 * time.Hour), nil // expires at end of that day, UTC
	}
	return time.Time{}, fmt.Errorf("invalid expires %q, want RFC 3339 or YYYY-MM-DD", s)
}

// BaselineResult separates kept findings from suppressed ones and lists
// entries that expired or no longer match anything, so the baseline file
// shrinks over time instead of rotting.
type BaselineResult struct {
	Kept       []Finding
	Suppressed []Finding
	Expired    []BaselineEntry
	Unused     []BaselineEntry
}

// ApplyBaseline suppresses findings whose fingerprint has a live entry.
func ApplyBaseline(findings []Finding, b Baseline, now time.Time) BaselineResult {
	byFP := map[string]BaselineEntry{}
	for _, e := range b.Entries {
		byFP[e.Fingerprint] = e
	}
	used := map[string]bool{}
	var res BaselineResult
	for _, f := range findings {
		e, ok := byFP[f.Fingerprint]
		if !ok {
			res.Kept = append(res.Kept, f)
			continue
		}
		used[f.Fingerprint] = true
		if e.Expires != "" {
			exp, _ := parseExpiry(e.Expires)
			if !now.Before(exp) {
				res.Expired = append(res.Expired, e)
				res.Kept = append(res.Kept, f)
				continue
			}
		}
		res.Suppressed = append(res.Suppressed, f)
	}
	for _, e := range b.Entries {
		if !used[e.Fingerprint] {
			res.Unused = append(res.Unused, e)
		}
	}
	return res
}

// NewBaseline builds a baseline from current findings, for a
// --write-baseline flow. Every entry still needs a human reason before
// the file is committed; the placeholder makes that obvious in review.
func NewBaseline(findings []Finding) Baseline {
	b := Baseline{Version: 1}
	seen := map[string]bool{}
	for _, f := range findings {
		if seen[f.Fingerprint] {
			continue
		}
		seen[f.Fingerprint] = true
		b.Entries = append(b.Entries, BaselineEntry{
			Fingerprint: f.Fingerprint,
			RuleID:      f.RuleID,
			Path:        f.Path,
			Reason:      "TODO: explain why this finding is accepted",
		})
	}
	sort.Slice(b.Entries, func(i, j int) bool {
		return b.Entries[i].Fingerprint < b.Entries[j].Fingerprint
	})
	return b
}

// --- policy ----------------------------------------------------------------

// Policy is the allowlist/gate configuration for CI.
type Policy struct {
	Version           int               `json:"version"`
	FailOn            string            `json:"failOn,omitempty"` // severity at/above which CI fails hard
	DisabledRules     []string          `json:"disabledRules,omitempty"`
	SeverityOverrides map[string]string `json:"severityOverrides,omitempty"`
	MinConfidence     float64           `json:"minConfidence,omitempty"`
	AllowedServers    []string          `json:"allowedServers,omitempty"` // if set, other servers are findings for the caller, not dropped here
}

// ParsePolicy validates a policy file.
func ParsePolicy(data []byte) (Policy, error) {
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("policy: %w", err)
	}
	if p.Version != 1 {
		return p, fmt.Errorf("policy: unsupported version %d", p.Version)
	}
	if p.FailOn != "" && !validSeverity(p.FailOn) {
		return p, fmt.Errorf("policy: invalid failOn %q", p.FailOn)
	}
	for rule, sev := range p.SeverityOverrides {
		if !validSeverity(sev) {
			return p, fmt.Errorf("policy: invalid severity override %q for %s", sev, rule)
		}
	}
	if p.MinConfidence < 0 || p.MinConfidence > 1 {
		return p, fmt.Errorf("policy: minConfidence must be within [0,1]")
	}
	return p, nil
}

// PolicyResult records what policy changed, so reports can show it.
type PolicyResult struct {
	Kept    []Finding
	Dropped []Finding // disabled rule or below min confidence
}

// ApplyPolicy applies disabled rules, severity overrides and the
// confidence floor. It never invents or hides findings silently: dropped
// findings are returned for reporting.
func ApplyPolicy(findings []Finding, p Policy) PolicyResult {
	disabled := map[string]bool{}
	for _, r := range p.DisabledRules {
		disabled[r] = true
	}
	var res PolicyResult
	for _, f := range findings {
		if disabled[f.RuleID] || f.Confidence < p.MinConfidence {
			res.Dropped = append(res.Dropped, f)
			continue
		}
		if sev, ok := p.SeverityOverrides[f.RuleID]; ok {
			f.Severity = strings.ToLower(sev)
		}
		res.Kept = append(res.Kept, f)
	}
	return res
}

// ExitCode maps findings to the existing MCP-HUNT3R CI contract:
// 0 clean, 1 medium/low, 2 critical/high or at/above the policy failOn.
func ExitCode(findings []Finding, p Policy) int {
	failRank := severityRank("high")
	if p.FailOn != "" {
		failRank = severityRank(p.FailOn)
	}
	code := 0
	for _, f := range findings {
		r := severityRank(f.Severity)
		switch {
		case r <= failRank:
			return 2
		case r <= severityRank("low"):
			code = 1
		}
	}
	return code
}

// --- SARIF 2.1.0 -----------------------------------------------------------

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription sarifMessage   `json:"shortDescription"`
	FullDescription  sarifMessage   `json:"fullDescription,omitempty"`
	Help             sarifMessage   `json:"help,omitempty"`
	DefaultConfig    map[string]any `json:"defaultConfiguration,omitempty"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Suppressions        []map[string]any  `json:"suppressions,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical    `json:"physicalLocation"`
	LogicalLocations []map[string]any `json:"logicalLocations,omitempty"`
}

type sarifPhysical struct {
	ArtifactLocation map[string]any `json:"artifactLocation"`
	Region           map[string]any `json:"region,omitempty"`
}

func sarifLevel(severity string) string {
	switch severityRank(severity) {
	case 0, 1:
		return "error"
	case 2:
		return "warning"
	default:
		return "note"
	}
}

// SARIF renders findings (and baseline-suppressed findings, marked as
// accepted external suppressions) as a SARIF 2.1.0 log suitable for
// GitHub code scanning upload. Evidence is expected to already be
// redacted by the scanner; it is included as the region snippet.
func SARIF(findings, suppressed []Finding, toolVersion string) ([]byte, error) {
	ruleMeta := map[string]*sarifRule{}
	var results []sarifResult

	add := func(f Finding, isSuppressed bool) {
		if _, ok := ruleMeta[f.RuleID]; !ok {
			ruleMeta[f.RuleID] = &sarifRule{
				ID:               f.RuleID,
				Name:             f.RuleID,
				ShortDescription: sarifMessage{Text: f.RuleID},
				FullDescription:  sarifMessage{Text: f.Message},
				Help:             sarifMessage{Text: f.Fix},
				DefaultConfig:    map[string]any{"level": sarifLevel(f.Severity)},
				Properties:       map[string]any{"tags": []string{"security", "mcp"}},
			}
		}
		uri := "mcp-surface"
		if f.Server != "" {
			uri = "mcp-surface/" + f.Server
		}
		res := sarifResult{
			RuleID:  f.RuleID,
			Level:   sarifLevel(f.Severity),
			Message: sarifMessage{Text: f.Message},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysical{
					ArtifactLocation: map[string]any{"uri": uri},
					Region:           map[string]any{"snippet": map[string]any{"text": f.Evidence}},
				},
				LogicalLocations: []map[string]any{
					{"name": f.Path, "kind": f.Surface},
				},
			}},
			PartialFingerprints: map[string]string{
				"mcp-hunt3r/fingerprint/v1": f.Fingerprint,
			},
			Properties: map[string]any{
				"severity":   f.Severity,
				"confidence": f.Confidence,
				"surface":    f.Surface,
				"path":       f.Path,
				"fix":        f.Fix,
			},
		}
		if isSuppressed {
			res.Suppressions = []map[string]any{
				{"kind": "external", "status": "accepted"},
			}
		}
		results = append(results, res)
	}
	for _, f := range findings {
		add(f, false)
	}
	for _, f := range suppressed {
		add(f, true)
	}
	if results == nil {
		results = []sarifResult{}
	}

	rules := make([]sarifRule, 0, len(ruleMeta))
	for _, r := range ruleMeta {
		rules = append(rules, *r)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:    "MCP-HUNT3R",
				Version: toolVersion,
				Rules:   rules,
			}},
			Results: results,
		}},
	}
	return json.MarshalIndent(log, "", "  ")
}
