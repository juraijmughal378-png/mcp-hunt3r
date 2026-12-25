// Package integrate unifies findings from every MCP-HUNT3R analyser
// into the ci.Finding shape and renders one report (text/JSON/HTML)
// with coverage, suppressions and the preserved exit-code contract:
// 0 clean, 1 medium/low, 2 critical/high or at/above policy failOn.
package integrate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/authprobe"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/ci"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/inventory"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/registry"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/sourcescan"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/supplychain"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/termstyle"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/toxicflow"
)

// Fingerprint is the stable identity used by baselines and SARIF for
// findings that arrive without one (the original rules package).
func Fingerprint(ruleID, server, path, evidence string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{ruleID, server, path, evidence}, "\x00")))
	return hex.EncodeToString(sum[:])[:32]
}

func norm(f ci.Finding) ci.Finding {
	f.Severity = strings.ToLower(f.Severity)
	if f.Confidence == 0 {
		f.Confidence = 1
	}
	if f.Fingerprint == "" {
		f.Fingerprint = Fingerprint(f.RuleID, f.Server, f.Path, f.Evidence)
	}
	return f
}

// FromSurface converts surface findings.
func FromSurface(in []surface.Finding) []ci.Finding {
	out := make([]ci.Finding, 0, len(in))
	for _, f := range in {
		out = append(out, norm(ci.Finding{
			RuleID: f.RuleID, Severity: string(f.Severity), Confidence: f.Confidence,
			Server: f.Server, Surface: f.Surface, Path: f.Path, Message: f.Message,
			Evidence: f.Evidence, Fix: f.Fix, Fingerprint: f.Fingerprint,
		}))
	}
	return out
}

// FromToxicFlow converts toxic-flow findings, keeping the tool chain
// in the evidence trail.
func FromToxicFlow(in []toxicflow.Finding) []ci.Finding {
	out := make([]ci.Finding, 0, len(in))
	for _, f := range in {
		ev := f.Evidence
		if len(f.Tools) > 0 {
			ev = strings.TrimSpace(ev + " tools: " + strings.Join(f.Tools, " -> "))
		}
		out = append(out, norm(ci.Finding{
			RuleID: f.RuleID, Severity: f.Severity, Confidence: f.Confidence,
			Server: f.Server, Surface: f.Surface, Path: f.Path, Message: f.Message,
			Evidence: ev, Fix: f.Fix, Fingerprint: f.Fingerprint,
		}))
	}
	return out
}

// FromSupplyChain converts supply-chain findings.
func FromSupplyChain(in []supplychain.Finding) []ci.Finding {
	out := make([]ci.Finding, 0, len(in))
	for _, f := range in {
		out = append(out, norm(ci.Finding{
			RuleID: f.RuleID, Severity: f.Severity, Confidence: f.Confidence,
			Server: f.Server, Surface: f.Surface, Path: f.Path, Message: f.Message,
			Evidence: f.Evidence, Fix: f.Fix, Fingerprint: f.Fingerprint,
		}))
	}
	return out
}

// FromSourceScan converts source findings, folding the line into Path.
func FromSourceScan(in []sourcescan.Finding) []ci.Finding {
	out := make([]ci.Finding, 0, len(in))
	for _, f := range in {
		path := f.Path
		if f.Line > 0 {
			path = fmt.Sprintf("%s:%d", f.Path, f.Line)
		}
		out = append(out, norm(ci.Finding{
			RuleID: f.RuleID, Severity: f.Severity, Confidence: f.Confidence,
			Surface: f.Surface, Path: path, Message: f.Message,
			Evidence: f.Evidence, Fix: f.Fix, Fingerprint: f.Fingerprint,
		}))
	}
	return out
}

// FromAuthProbe converts auth/transport findings.
func FromAuthProbe(in []authprobe.Finding) []ci.Finding {
	out := make([]ci.Finding, 0, len(in))
	for _, f := range in {
		out = append(out, norm(ci.Finding{
			RuleID: f.RuleID, Severity: f.Severity, Confidence: f.Confidence,
			Server: f.Server, Surface: f.Surface, Path: f.Path, Message: f.Message,
			Evidence: f.Evidence, Fix: f.Fix, Fingerprint: f.Fingerprint,
		}))
	}
	return out
}

// FromGuard converts guard drift/inspection findings.
func FromGuard(in []guard.Finding) []ci.Finding {
	out := make([]ci.Finding, 0, len(in))
	for _, f := range in {
		out = append(out, norm(ci.Finding{
			RuleID: f.RuleID, Severity: f.Severity, Confidence: f.Confidence,
			Surface: f.Surface, Path: f.Path, Message: f.Message,
			Evidence: f.Evidence, Fix: f.Fix, Fingerprint: f.Fingerprint,
		}))
	}
	return out
}

// FromRegistry converts registry-dump findings.
func FromRegistry(in []registry.Finding) []ci.Finding {
	out := make([]ci.Finding, 0, len(in))
	for _, f := range in {
		out = append(out, norm(ci.Finding{
			RuleID: f.RuleID, Severity: f.Severity, Confidence: f.Confidence,
			Server: f.Server, Surface: f.Surface, Path: f.Path, Message: f.Message,
			Evidence: f.Evidence, Fix: f.Fix, Fingerprint: f.Fingerprint,
		}))
	}
	return out
}

// FromInventory converts shadow-server inventory findings.
func FromInventory(in []inventory.Finding) []ci.Finding {
	out := make([]ci.Finding, 0, len(in))
	for _, f := range in {
		out = append(out, norm(ci.Finding{
			RuleID: f.RuleID, Severity: f.Severity, Confidence: f.Confidence,
			Server: f.Server, Surface: f.Surface, Path: f.Path, Message: f.Message,
			Evidence: f.Evidence, Fix: f.Fix, Fingerprint: f.Fingerprint,
		}))
	}
	return out
}

// Dedupe drops exact fingerprint duplicates, keeping first occurrence.
// The same issue found by config rules and surface scan counts once.
func Dedupe(in []ci.Finding) []ci.Finding {
	seen := map[string]bool{}
	out := in[:0:0]
	for _, f := range in {
		if seen[f.Fingerprint] {
			continue
		}
		seen[f.Fingerprint] = true
		out = append(out, f)
	}
	return out
}

func rank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	}
	return 3
}

// Report is the unified scan report.
type Report struct {
	Files      []string       `json:"files"`
	Findings   []ci.Finding   `json:"findings"`
	Suppressed []ci.Finding   `json:"suppressed,omitempty"`
	Coverage   []string       `json:"coverage,omitempty"`
	NotChecked []string       `json:"notChecked,omitempty"`
	Summary    map[string]int `json:"summary"`
	policy     ci.Policy
}

// New builds a report, sorting findings by severity then rule.
func New(files []string, findings, suppressed []ci.Finding, coverage, notChecked []string, policy ci.Policy) *Report {
	sort.Slice(findings, func(i, j int) bool {
		if rank(findings[i].Severity) != rank(findings[j].Severity) {
			return rank(findings[i].Severity) < rank(findings[j].Severity)
		}
		return findings[i].RuleID < findings[j].RuleID
	})
	summary := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}
	for _, f := range findings {
		summary[strings.ToLower(f.Severity)]++
	}
	if findings == nil {
		findings = []ci.Finding{}
	}
	return &Report{Files: files, Findings: findings, Suppressed: suppressed,
		Coverage: coverage, NotChecked: notChecked, Summary: summary, policy: policy}
}

// ExitCode preserves the v0.2 contract via the ci policy layer.
func (r *Report) ExitCode() int { return ci.ExitCode(r.Findings, r.policy) }

// JSON renders the report as indented JSON.
func (r *Report) JSON() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

// Text renders the human report, coverage gaps included. Every
// server-supplied string is termstyle.Clean()ed so hostile names or
// evidence cannot inject terminal escapes into the output or log.
func (r *Report) Text() string { return r.text(false) }

// TextStyled is Text with bold/colour severity styling for a live
// terminal. Stripping the ANSI codes yields exactly Text().
func (r *Report) TextStyled() string { return r.text(true) }

func (r *Report) text(styled bool) string {
	wrap := func(code, s string) string { return termstyle.Wrap(styled, code, s) }
	var b strings.Builder
	header := fmt.Sprintf("MCP-HUNT3R scan: %d file(s), %d finding(s) [CRITICAL %d, HIGH %d, MEDIUM %d, LOW %d]",
		len(r.Files), len(r.Findings), r.Summary["critical"], r.Summary["high"], r.Summary["medium"], r.Summary["low"])
	b.WriteString(wrap(termstyle.Bold, header) + "\n")
	for _, c := range r.Coverage {
		fmt.Fprintf(&b, "coverage: %s\n", termstyle.Clean(c))
	}
	for _, n := range r.NotChecked {
		fmt.Fprintf(&b, "not checked: %s\n", termstyle.Clean(n))
	}
	for _, f := range r.Findings {
		sev := wrap(termstyle.SeverityCode(f.Severity), "["+strings.ToUpper(termstyle.Clean(f.Severity))+"]")
		fmt.Fprintf(&b, "\n%s %s (%s) server=%s path=%s confidence=%.2f fingerprint=%s\n  evidence: %s\n  fix: %s\n",
			sev, termstyle.Clean(f.Message), termstyle.Clean(f.RuleID), termstyle.Clean(f.Server),
			termstyle.Clean(f.Path), f.Confidence, termstyle.Clean(f.Fingerprint),
			termstyle.Clean(f.Evidence), termstyle.Clean(f.Fix))
	}
	if len(r.Suppressed) > 0 {
		fmt.Fprintf(&b, "\n%d finding(s) suppressed by baseline.\n", len(r.Suppressed))
	}
	if len(r.Findings) == 0 {
		b.WriteString("\n" + wrap(termstyle.Green, "No findings. Configs look clean.") + "\n")
	}
	return b.String()
}

// HTML renders a self-contained report; every server-supplied string
// is escaped.
func (r *Report) HTML() string {
	var b strings.Builder
	b.WriteString("<!doctype html><meta charset=utf-8><title>MCP-HUNT3R Report</title>")
	b.WriteString("<style>body{font-family:Arial;background:#0b0f17;color:#e6edf3;margin:40px}h1{color:#00ff9d}.card{background:#131a26;border:1px solid #26324a;border-radius:10px;padding:16px;margin:12px 0}.critical{border-left:6px solid #ff3860}.high{border-left:6px solid #ff9f43}.medium{border-left:6px solid #ffd32a}.low{border-left:6px solid #54a0ff}code{color:#ffd700}</style>")
	b.WriteString("<h1>🐉 MCP-HUNT3R Report</h1>")
	fmt.Fprintf(&b, "<p>%d file(s) scanned · <b>%d finding(s)</b> · CRITICAL %d · HIGH %d · MEDIUM %d · LOW %d</p>",
		len(r.Files), len(r.Findings), r.Summary["critical"], r.Summary["high"], r.Summary["medium"], r.Summary["low"])
	for _, c := range r.Coverage {
		fmt.Fprintf(&b, "<p>coverage: %s</p>", html.EscapeString(c))
	}
	for _, n := range r.NotChecked {
		fmt.Fprintf(&b, "<p>not checked: %s</p>", html.EscapeString(n))
	}
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "<div class='card %s'><b>[%s] %s</b> <code>%s</code><br>server: %s path: %s<br>evidence: <code>%s</code><br>fix: %s<br><small>fingerprint %s · confidence %.2f</small></div>",
			html.EscapeString(strings.ToLower(f.Severity)), html.EscapeString(strings.ToUpper(f.Severity)),
			html.EscapeString(f.Message), html.EscapeString(f.RuleID),
			html.EscapeString(f.Server), html.EscapeString(f.Path),
			html.EscapeString(f.Evidence), html.EscapeString(f.Fix),
			html.EscapeString(f.Fingerprint), f.Confidence)
	}
	if len(r.Findings) == 0 {
		b.WriteString("<div class='card'>No findings. Configs look clean. ✅</div>")
	}
	b.WriteString("<p><small>Verification-first: every finding carries evidence, a fix and a stable fingerprint.</small></p>")
	return b.String()
}
