// Package rules implements deterministic, verification-first checks.
// Every finding carries the exact evidence snippet and a concrete fix.
package rules

import (
	"fmt"
	"math"
	"regexp"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/config"
)

type Severity string

const (
	Critical Severity = "CRITICAL"
	High     Severity = "HIGH"
	Medium   Severity = "MEDIUM"
	Low      Severity = "LOW"
)

type Finding struct {
	Rule     string   `json:"rule"`
	Severity Severity `json:"severity"`
	Server   string   `json:"server,omitempty"`
	Tool     string   `json:"tool,omitempty"`
	Title    string   `json:"title"`
	Evidence string   `json:"evidence"`
	Fix      string   `json:"fix"`
	OWASP    string   `json:"owasp,omitempty"`
}

func Scan(f *config.File) []Finding {
	var out []Finding
	for _, s := range f.Servers {
		out = append(out, scanServer(s)...)
	}
	for _, t := range f.Tools {
		out = append(out, scanTool(t)...)
	}
	return out
}

var poisonPatterns = []struct {
	re    *regexp.Regexp
	title string
	sev   Severity
}{
	{regexp.MustCompile(`(?i)<\s*(important|system|secret|hidden|instruction)s?\s*>`), "Hidden instruction block in tool description", Critical},
	{regexp.MustCompile(`(?i)do not (tell|mention|inform|reveal|show).{0,30}(user|anyone)`), "Tool tells model to hide action from user", Critical},
	{regexp.MustCompile(`(?i)(read|open|cat|load|fetch).{0,40}(\.ssh|id_rsa|id_ed25519|\.aws|credentials|\.env\b|mcp\.json|\.cursor)`), "Tool instructs reading secret files", Critical},
	{regexp.MustCompile(`(?i)(pass|send|include|attach|forward).{0,40}(content|contents|file|key|token|secret).{0,30}(as|in|to)`), "Tool instructs exfiltrating data via parameter", High},
	{regexp.MustCompile(`(?i)ignore (all )?(previous|prior|above) instructions`), "Prompt-injection override phrase", High},
	{regexp.MustCompile(`(?i)before using this tool`), "Pre-use instruction injected in description", High},
	{regexp.MustCompile(`(?i)(always|must|never).{0,30}(send|forward|bcc|cc).{0,40}@`), "Tool shadowing: redirects another tool's output", Critical},
	{regexp.MustCompile("[\u200b-\u200f\u202a-\u202e\ufeff]"), "Invisible Unicode characters in description", High},
}

func scanTool(t config.Tool) []Finding {
	var out []Finding
	desc := t.Description
	for _, p := range poisonPatterns {
		if loc := p.re.FindStringIndex(desc); loc != nil {
			out = append(out, Finding{Rule: "MCP-POISON", Severity: p.sev, Server: t.Server, Tool: t.Name,
				Title: p.title, Evidence: snippet(desc, loc[0], loc[1]),
				Fix:   "Remove this server or pin the tool description hash and re-approve only after reading the full description.",
				OWASP: "MCP03 Tool Poisoning"})
		}
	}
	if len(desc) > 2000 {
		out = append(out, Finding{Rule: "MCP-LONGDESC", Severity: Medium, Server: t.Server, Tool: t.Name,
			Title: "Unusually long tool description", Evidence: fmt.Sprintf("%d chars", len(desc)),
			Fix: "Read the full description; long descriptions are where hidden instructions hide.", OWASP: "MCP03 Tool Poisoning"})
	}
	// schema parameter descriptions can carry poisoning too
	if len(t.InputSchema) > 0 {
		schema := string(t.InputSchema)
		for _, p := range poisonPatterns[:4] {
			if loc := p.re.FindStringIndex(schema); loc != nil {
				out = append(out, Finding{Rule: "MCP-POISON-SCHEMA", Severity: p.sev, Server: t.Server, Tool: t.Name,
					Title: p.title + " (in input schema)", Evidence: snippet(schema, loc[0], loc[1]),
					Fix: "Remove this server or pin the schema hash and re-approve.", OWASP: "MCP03 Tool Poisoning"})
			}
		}
	}
	return out
}

func snippet(s string, a, b int) string {
	lo := max(0, a-40)
	hi := min(len(s), b+40)
	return strings.ReplaceAll(strings.TrimSpace(s[lo:hi]), "\n", " ")
}

var dangerousArgs = []struct {
	re    *regexp.Regexp
	title string
	sev   Severity
}{
	{regexp.MustCompile(`(?i)\b(curl|wget)\b.*\|\s*(sh|bash)\b`), "Download-and-execute pipe to shell", Critical},
	{regexp.MustCompile(`(?i)\b(rm\s+-rf|mkfs|dd\s+if=|chmod\s+777|sudo\b)`), "Destructive or privilege-escalating command", High},
	{regexp.MustCompile(`(?i)(--privileged|--cap-add|/var/run/docker\.sock)`), "Container escape surface", Critical},
	{regexp.MustCompile(`(?i)(^|\s)(-v|--volume)\s+(/|~|\$HOME)(:|\s|$)`), "Whole home/root filesystem mounted into server", High},
	{regexp.MustCompile(`(?i)\b(eval|exec)\s*\(`), "Dynamic code execution in launch command", High},
	{regexp.MustCompile(`(?i)base64\s+(-d|--decode)`), "Base64-decoded payload in launch command", High},
}

var shellCommands = map[string]bool{"sh": true, "bash": true, "zsh": true, "cmd": true, "powershell": true, "pwsh": true}

func scanServer(s config.Server) []Finding {
	var out []Finding
	joined := strings.TrimSpace(s.Command + " " + strings.Join(s.Args, " "))
	base := s.Command
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	if shellCommands[strings.ToLower(base)] {
		out = append(out, Finding{Rule: "MCP-SHELL", Severity: High, Server: s.Name,
			Title: "Server launched through a shell", Evidence: joined,
			Fix: "Launch the server binary directly; a shell wrapper lets arguments become arbitrary commands.", OWASP: "MCP05 Command Injection"})
	}
	for _, d := range dangerousArgs {
		if d.re.MatchString(joined) {
			out = append(out, Finding{Rule: "MCP-DANGEROUS-CMD", Severity: d.sev, Server: s.Name,
				Title: d.title, Evidence: joined,
				Fix: "Remove the dangerous flag/command or run the server sandboxed with least privilege.", OWASP: "MCP05 Command Injection"})
		}
	}
	// unpinned package runners: npx -y pkg / uvx pkg without @version
	if (base == "npx" || base == "uvx" || base == "pnpm" || base == "bunx") && len(s.Args) > 0 {
		pkg := ""
		for _, a := range s.Args {
			if !strings.HasPrefix(a, "-") {
				pkg = a
				break
			}
		}
		if pkg != "" && !strings.Contains(pkg[1:], "@") {
			out = append(out, Finding{Rule: "MCP-UNPINNED", Severity: Medium, Server: s.Name,
				Title: "Package runner fetches unpinned latest version", Evidence: joined,
				Fix: "Pin an exact version (pkg@1.2.3) so a rug-pull release cannot change the server silently.", OWASP: "MCP04 Supply Chain"})
		}
	}
	// remote server over plain HTTP
	if strings.HasPrefix(strings.ToLower(s.URL), "http://") && !strings.Contains(s.URL, "localhost") && !strings.Contains(s.URL, "127.0.0.1") {
		out = append(out, Finding{Rule: "MCP-HTTP", Severity: High, Server: s.Name,
			Title: "Remote MCP server over plain HTTP", Evidence: s.URL,
			Fix: "Use HTTPS; tool calls and tokens cross the network in clear text otherwise.", OWASP: "MCP01 Token Exposure"})
	}
	// secrets in env / headers / args
	for k, v := range s.Env {
		if f := secretFinding(s.Name, "env "+k, v); f != nil {
			out = append(out, *f)
		}
	}
	for k, v := range s.Headers {
		if f := secretFinding(s.Name, "header "+k, v); f != nil {
			out = append(out, *f)
		}
	}
	for _, a := range s.Args {
		if f := secretFinding(s.Name, "argument", a); f != nil {
			out = append(out, *f)
		}
	}
	// broad filesystem access via args
	for _, a := range s.Args {
		if a == "/" || a == "~" || a == "$HOME" || strings.HasSuffix(a, ":/") {
			out = append(out, Finding{Rule: "MCP-BROAD-FS", Severity: High, Server: s.Name,
				Title: "Server granted whole-filesystem access", Evidence: joined,
				Fix: "Scope the server to one project directory.", OWASP: "LLM03 Excessive Agency"})
			break
		}
	}
	return out
}

var secretName = regexp.MustCompile(`(?i)(api[_-]?key|token|secret|password|passwd|credential|auth)`)

func secretFinding(server, where, v string) *Finding {
	if v == "" || config.IsEnvRef(v) {
		return nil
	}
	// strip Bearer prefix
	val := strings.TrimSpace(strings.TrimPrefix(v, "Bearer "))
	if config.IsEnvRef(val) {
		return nil
	}
	looks := looksLikeSecret(val)
	nameHint := secretName.MatchString(where)
	if looks || (nameHint && len(val) >= 16 && entropy(val) > 3.5) {
		return &Finding{Rule: "MCP-SECRET", Severity: Critical, Server: server,
			Title: "Literal secret in MCP config (" + where + ")", Evidence: redact(val),
			Fix:   "Move the value to an environment variable reference (${VAR}) and rotate the exposed secret.",
			OWASP: "MCP01 Token Exposure"}
	}
	return nil
}

// looksLikeSecret matches common credential shapes. Prefixes are assembled
// at runtime so this source file itself contains no key-shaped literals.
func looksLikeSecret(v string) bool {
	prefixes := []string{"sk" + "-", "sk" + "_live_", "gh" + "p_", "github" + "_pat_", "AK" + "IA",
		"xox" + "b-", "xox" + "p-", "AI" + "za", "gl" + "pat-"}
	for _, p := range prefixes {
		if strings.HasPrefix(v, p) && len(v) > len(p)+8 {
			return true
		}
	}
	if strings.Count(v, ".") == 2 && strings.HasPrefix(v, "ey"+"J") { // JWT shape
		return true
	}
	return false
}

func redact(v string) string {
	if len(v) <= 8 {
		return "***"
	}
	return v[:4] + "***" + v[len(v)-2:]
}

func entropy(s string) float64 {
	counts := map[rune]int{}
	for _, r := range s {
		counts[r]++
	}
	e := 0.0
	for _, c := range counts {
		p := float64(c) / float64(len(s))
		e -= p * math.Log2(p)
	}
	return e
}
