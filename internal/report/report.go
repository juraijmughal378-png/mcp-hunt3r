package report

import (
	"encoding/json"
	"fmt"
	"html"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/rules"
)

type Result struct {
	Files    []string        `json:"files"`
	Findings []rules.Finding `json:"findings"`
	Summary  map[string]int  `json:"summary"`
}

func New(files []string, findings []rules.Finding) *Result {
	summary := map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
	for _, f := range findings {
		summary[string(f.Severity)]++
	}
	sort.Slice(findings, func(i, j int) bool {
		return rank(findings[i].Severity) < rank(findings[j].Severity)
	})
	return &Result{Files: files, Findings: findings, Summary: summary}
}

func rank(s rules.Severity) int {
	switch s {
	case rules.Critical:
		return 0
	case rules.High:
		return 1
	case rules.Medium:
		return 2
	}
	return 3
}

func (r *Result) JSON() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

func (r *Result) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "MCP-HUNT3R scan: %d file(s), %d finding(s) [CRITICAL %d, HIGH %d, MEDIUM %d, LOW %d]\n",
		len(r.Files), len(r.Findings), r.Summary["CRITICAL"], r.Summary["HIGH"], r.Summary["MEDIUM"], r.Summary["LOW"])
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "\n[%s] %s (%s) server=%s tool=%s\n  evidence: %s\n  fix: %s\n",
			f.Severity, f.Title, f.Rule, f.Server, f.Tool, f.Evidence, f.Fix)
	}
	if len(r.Findings) == 0 {
		b.WriteString("\nNo findings. Configs look clean.\n")
	}
	return b.String()
}

func (r *Result) HTML() string {
	var b strings.Builder
	b.WriteString("<!doctype html><meta charset=utf-8><title>MCP-HUNT3R Report</title>")
	b.WriteString("<style>body{font-family:Arial;background:#0b0f17;color:#e6edf3;margin:40px}h1{color:#00ff9d}.card{background:#131a26;border:1px solid #26324a;border-radius:10px;padding:16px;margin:12px 0}.CRITICAL{border-left:6px solid #ff3860}.HIGH{border-left:6px solid #ff9f43}.MEDIUM{border-left:6px solid #ffd32a}.LOW{border-left:6px solid #54a0ff}code{color:#ffd700}</style>")
	b.WriteString("<h1>🐉 MCP-HUNT3R Report</h1>")
	fmt.Fprintf(&b, "<p>%d file(s) scanned · <b>%d finding(s)</b> · CRITICAL %d · HIGH %d · MEDIUM %d · LOW %d</p>",
		len(r.Files), len(r.Findings), r.Summary["CRITICAL"], r.Summary["HIGH"], r.Summary["MEDIUM"], r.Summary["LOW"])
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "<div class='card %s'><b>[%s] %s</b> <code>%s</code><br>server: %s tool: %s<br>evidence: <code>%s</code><br>fix: %s<br><small>%s</small></div>",
			f.Severity, f.Severity, html.EscapeString(f.Title), f.Rule,
			html.EscapeString(f.Server), html.EscapeString(f.Tool),
			html.EscapeString(f.Evidence), html.EscapeString(f.Fix), html.EscapeString(f.OWASP))
	}
	if len(r.Findings) == 0 {
		b.WriteString("<div class='card'>No findings. Configs look clean. ✅</div>")
	}
	b.WriteString("<p><small>Verification-first: every finding carries evidence and a fix. MCP-HUNT3R by Juraij Sadaqat (Dr4g0n J)</small></p>")
	return b.String()
}

// ExitCode: 2 critical/high, 1 medium/low, 0 clean — CI friendly.
func (r *Result) ExitCode() int {
	if r.Summary["CRITICAL"]+r.Summary["HIGH"] > 0 {
		return 2
	}
	if len(r.Findings) > 0 {
		return 1
	}
	return 0
}
