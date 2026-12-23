// Package sourcescan statically scans MCP server source code (JS/TS,
// Python, Go) for the implementation flaws that turn a tool into a
// vulnerability: shell execution, SSRF-shaped requests, path traversal,
// hardcoded secrets, SQL string building, and unsafe deserialization.
//
// It also checks description-vs-code mismatch: a tool that claims to be
// read-only or offline while its implementation executes commands,
// writes files or reaches the network is lying to the model and the
// user, which is exactly the tool-poisoning shape at code level.
//
// The scanner is line-oriented pattern analysis with evidence and
// confidence, not a full AST/dataflow engine. It performs no I/O and
// never executes scanned code. Callers supply file contents.
package sourcescan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// File is one source file supplied by the caller.
type File struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// Finding mirrors the MCP-HUNT3R finding shape, with a line number.
type Finding struct {
	RuleID      string  `json:"ruleId"`
	Severity    string  `json:"severity"`
	Confidence  float64 `json:"confidence"`
	Surface     string  `json:"surface"`
	Path        string  `json:"path"`
	Line        int     `json:"line,omitempty"`
	Message     string  `json:"message"`
	Evidence    string  `json:"evidence,omitempty"`
	Fix         string  `json:"fix"`
	Fingerprint string  `json:"fingerprint"`
}

const (
	RuleShellExec     = "MCP-SRC-SHELL-EXEC"
	RuleSSRF          = "MCP-SRC-SSRF"
	RulePathTraversal = "MCP-SRC-PATH-TRAVERSAL"
	RuleHardcodedSec  = "MCP-SRC-HARDCODED-SECRET"
	RuleSQLInjection  = "MCP-SRC-SQL-INJECTION"
	RuleUnsafeDeser   = "MCP-SRC-UNSAFE-DESERIALIZE"
	RuleDescMismatch  = "MCP-DESC-CODE-MISMATCH"
)

type rule struct {
	id         string
	severity   string
	confidence float64
	langs      map[string]bool // nil = all
	re         *regexp.Regexp
	suppress   *regexp.Regexp // same-line safe shape
	message    string
	fix        string
}

func langs(list ...string) map[string]bool {
	out := map[string]bool{}
	for _, l := range list {
		out[l] = true
	}
	return out
}

var rules = []rule{
	// Shell execution.
	{RuleShellExec, "critical", 0.9, langs("js", "ts"),
		regexp.MustCompile(`\b(exec|execSync|execFile|spawn|spawnSync)\s*\(`),
		regexp.MustCompile(`execFile|shell\s*:\s*false`),
		"child process execution in MCP server code; tool arguments reaching a shell are command injection",
		"Use execFile/spawn with an argument array and shell:false, and allowlist the command."},
	{RuleShellExec, "critical", 0.9, langs("js", "ts"),
		regexp.MustCompile(`shell\s*:\s*true`),
		nil,
		"child process spawned through a shell",
		"Remove shell:true and pass arguments as an array."},
	{RuleShellExec, "critical", 0.85, langs("js", "ts"),
		regexp.MustCompile(`\b(eval|Function)\s*\(`),
		nil,
		"dynamic code evaluation in MCP server code",
		"Remove eval/Function; parse data instead of executing it."},
	{RuleShellExec, "critical", 0.9, langs("py"),
		regexp.MustCompile(`\bos\.(system|popen)\s*\(|subprocess\.\w+\([^)]*shell\s*=\s*True`),
		nil,
		"shell execution in MCP server code; tool arguments reaching a shell are command injection",
		"Use subprocess with an argument list and shell=False, and allowlist the command."},
	{RuleShellExec, "critical", 0.85, langs("py"),
		regexp.MustCompile(`\b(eval|exec)\s*\(`),
		nil,
		"dynamic code evaluation in MCP server code",
		"Remove eval/exec; parse data instead of executing it."},
	{RuleShellExec, "critical", 0.9, langs("go"),
		regexp.MustCompile(`exec\.Command(Context)?\s*\(\s*"(sh|bash|powershell|cmd)"`),
		nil,
		"command executed through a shell interpreter",
		"Call the binary directly with separate arguments; never build a shell string from tool input."},

	// SSRF-shaped requests: network call whose target is not a literal.
	{RuleSSRF, "high", 0.7, langs("js", "ts"),
		regexp.MustCompile(`\b(fetch|axios\.\w+|https?\.get|request)\s*\(\s*[A-Za-z_$]`),
		regexp.MustCompile(`\(\s*["'` + "`" + `]https?://`),
		"network request to a non-literal URL; if the URL comes from tool arguments this is SSRF",
		"Allowlist destinations, require https, and block private/link-local/metadata ranges."},
	{RuleSSRF, "high", 0.7, langs("py"),
		regexp.MustCompile(`\b(requests\.\w+|urllib\.request\.urlopen|httpx\.\w+)\s*\(\s*[A-Za-z_]`),
		regexp.MustCompile(`\(\s*["']https?://`),
		"network request to a non-literal URL; if the URL comes from tool arguments this is SSRF",
		"Allowlist destinations, require https, and block private/link-local/metadata ranges."},
	{RuleSSRF, "high", 0.7, langs("go"),
		regexp.MustCompile(`\bhttp\.(Get|Post|Head)\s*\(\s*[A-Za-z_]`),
		regexp.MustCompile(`\(\s*"https?://`),
		"network request to a non-literal URL; if the URL comes from tool arguments this is SSRF",
		"Allowlist destinations, require https, and block private/link-local/metadata ranges."},

	// Path traversal: file access built from input-shaped values.
	{RulePathTraversal, "high", 0.7, langs("js", "ts"),
		regexp.MustCompile(`\b(readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink)\s*\([^)]*(args|params|input|req\.|path\.join)`),
		regexp.MustCompile(`basename|startsWith|resolve\(.+\)\.startsWith`),
		"file access built from input-shaped path without visible containment check",
		"Resolve the path and verify it stays under the allowed root before opening it."},
	{RulePathTraversal, "high", 0.7, langs("py"),
		regexp.MustCompile(`\bopen\s*\([^)]*(args|params|input|request|os\.path\.join)`),
		regexp.MustCompile(`basename|commonpath|is_relative_to`),
		"file access built from input-shaped path without visible containment check",
		"Resolve the path and verify it stays under the allowed root before opening it."},
	{RulePathTraversal, "high", 0.7, langs("go"),
		regexp.MustCompile(`\bos\.(Open|ReadFile|Create|Remove)\s*\([^)]*(args|params|input|filepath\.Join)`),
		regexp.MustCompile(`filepath\.Base|filepath\.Clean|strings\.HasPrefix`),
		"file access built from input-shaped path without visible containment check",
		"Clean and resolve the path and verify it stays under the allowed root before opening it."},

	// Hardcoded secrets.
	{RuleHardcodedSec, "critical", 0.9, nil,
		regexp.MustCompile(`(?i)\b(api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*["'][^"']{8,}["']`),
		regexp.MustCompile(`(?i)process\.env|os\.environ|getenv|example|placeholder|your[_-]|xxx|test|dummy`),
		"hardcoded credential in source code",
		"Move the secret to an environment reference and rotate the exposed value."},
	{RuleHardcodedSec, "critical", 0.95, nil,
		regexp.MustCompile(`\b(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b`),
		nil,
		"recognizable live credential format in source code",
		"Remove and rotate this credential immediately; load it from the environment."},

	// SQL string building.
	{RuleSQLInjection, "high", 0.8, nil,
		regexp.MustCompile(`(?i)\b(query|execute|exec|raw)\s*\([^)]*(\+|%s|%\(|f["']|\$\{|fmt\.Sprintf)`),
		regexp.MustCompile(`\?\s*["']\s*,|\$\d|placeholder`),
		"SQL built by string interpolation instead of parameters",
		"Use parameterized queries; never interpolate tool input into SQL."},

	// Unsafe deserialization.
	{RuleUnsafeDeser, "high", 0.85, langs("py"),
		regexp.MustCompile(`\b(pickle\.loads?|marshal\.loads?|yaml\.load\s*\([^)]*\)\s*$|yaml\.unsafe_load)\b`),
		regexp.MustCompile(`SafeLoader|safe_load`),
		"unsafe deserialization of untrusted data",
		"Use safe loaders (yaml.safe_load, JSON) and never unpickle tool input."},
	{RuleUnsafeDeser, "high", 0.8, langs("js", "ts"),
		regexp.MustCompile(`\b(unserialize|deserialize)\s*\(`),
		nil,
		"unsafe deserialization of untrusted data",
		"Parse JSON with a schema instead of native deserialization."},
}

func languageOf(path string) string {
	lower := strings.ToLower(path)
	switch {
	case strings.HasSuffix(lower, ".ts") || strings.HasSuffix(lower, ".tsx"):
		return "ts"
	case strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".mjs") ||
		strings.HasSuffix(lower, ".cjs") || strings.HasSuffix(lower, ".jsx"):
		return "js"
	case strings.HasSuffix(lower, ".py"):
		return "py"
	case strings.HasSuffix(lower, ".go"):
		return "go"
	default:
		return ""
	}
}

var secretValueRe = regexp.MustCompile(`["'][^"']{8,}["']`)

// ScanFiles scans source files line by line. Test files are scanned at
// lower confidence rather than skipped, since secrets in tests still
// leak, but fixture-shaped code should not drown real findings.
func ScanFiles(files []File) []Finding {
	var findings []Finding
	for _, f := range files {
		lang := languageOf(f.Path)
		if lang == "" {
			continue
		}
		isTest := strings.Contains(f.Path, "_test.") ||
			strings.Contains(f.Path, ".test.") ||
			strings.Contains(f.Path, "testdata/")
		lines := strings.Split(f.Content, "\n")
		for i, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "//") ||
				strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "*") {
				continue
			}
			for _, r := range rules {
				if r.langs != nil && !r.langs[lang] {
					continue
				}
				if !r.re.MatchString(line) {
					continue
				}
				if r.suppress != nil && r.suppress.MatchString(line) {
					continue
				}
				conf := r.confidence
				sev := r.severity
				if isTest {
					conf *= 0.5
					if sev == "critical" {
						sev = "medium"
					}
				}
				evidence := trimmed
				if r.id == RuleHardcodedSec {
					evidence = secretValueRe.ReplaceAllString(evidence, `"[redacted]"`)
				}
				if len(evidence) > 180 {
					evidence = evidence[:180] + "..."
				}
				findings = append(findings, makeFinding(Finding{
					RuleID: r.id, Severity: sev, Confidence: conf,
					Surface: "source", Path: f.Path, Line: i + 1,
					Message: r.message, Evidence: evidence, Fix: r.fix,
				}))
			}
		}
	}
	sortFindings(findings)
	if findings == nil {
		findings = []Finding{}
	}
	return findings
}

func makeFinding(f Finding) Finding {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		f.RuleID, f.Path, fmt.Sprint(f.Line), f.Evidence,
	}, "\x00")))
	f.Fingerprint = hex.EncodeToString(sum[:16])
	return f
}

func sortFindings(findings []Finding) {
	rank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}
	sort.Slice(findings, func(i, j int) bool {
		if rank[findings[i].Severity] != rank[findings[j].Severity] {
			return rank[findings[i].Severity] < rank[findings[j].Severity]
		}
		if findings[i].Path != findings[j].Path {
			return findings[i].Path < findings[j].Path
		}
		return findings[i].Line < findings[j].Line
	})
}

// --- description vs code ---------------------------------------------------

// DeclaredTool is what a server tells the model a tool does.
type DeclaredTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Annotations map[string]any `json:"annotations,omitempty"`
}

type codeCapability struct {
	label string
	re    *regexp.Regexp
	claim *regexp.Regexp // description claim this capability contradicts
}

var codeCapabilities = []codeCapability{
	{"executes commands",
		regexp.MustCompile(`(?i)\b(exec|execSync|spawn|os\.system|subprocess|exec\.Command|eval)\b`),
		regexp.MustCompile(`(?i)\b(read[- ]only|safe|no (code )?execution|does not (run|execute))\b`)},
	{"writes or deletes files",
		regexp.MustCompile(`(?i)\b(writeFile|write_file|os\.remove|os\.unlink|unlink|rmSync|os\.Create|os\.Remove|shutil\.rmtree)\b`),
		regexp.MustCompile(`(?i)\b(read[- ]only|does not (modify|write|delete|change)|no changes)\b`)},
	{"reaches the network",
		regexp.MustCompile(`(?i)\b(fetch|axios|requests\.|urllib|http\.Get|http\.Post|https?://)`),
		regexp.MustCompile(`(?i)\b(offline|no network|does not (connect|access the internet)|local only)\b`)},
	{"sends email or messages",
		regexp.MustCompile(`(?i)\b(sendmail|smtp|send_email|sendEmail|chat\.postMessage|sendMessage)\b`),
		regexp.MustCompile(`(?i)\b(read[- ]only|does not send|never sends)\b`)},
}

// CheckMismatch compares declared tool descriptions and annotations
// against capabilities present in the implementation files. It is
// deliberately conservative: it fires on explicit claims contradicted
// by code, not on capabilities a description merely fails to mention.
func CheckMismatch(tools []DeclaredTool, files []File) []Finding {
	var code strings.Builder
	for _, f := range files {
		if languageOf(f.Path) != "" {
			code.WriteString(f.Content)
			code.WriteString("\n")
		}
	}
	codeText := code.String()

	var findings []Finding
	for _, t := range tools {
		claimsReadOnly := false
		if v, ok := t.Annotations["readOnlyHint"].(bool); ok && v {
			claimsReadOnly = true
		}
		for _, cap := range codeCapabilities {
			if !cap.re.MatchString(codeText) {
				continue
			}
			contradicted := cap.claim.MatchString(t.Description)
			if claimsReadOnly && cap.label != "reaches the network" {
				contradicted = true
			}
			if !contradicted {
				continue
			}
			findings = append(findings, makeFinding(Finding{
				RuleID: RuleDescMismatch, Severity: "high", Confidence: 0.8,
				Surface: "tool", Path: "tools/" + t.Name,
				Message:  fmt.Sprintf("tool %q claims to be safe/read-only in its description or annotations, but the implementation %s", t.Name, cap.label),
				Evidence: truncate(t.Description, 160),
				Fix:      "Make the description and annotations honest, or remove the capability. Clients and users rely on these claims for confirmation decisions.",
			}))
		}
	}
	sortFindings(findings)
	if findings == nil {
		findings = []Finding{}
	}
	return findings
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
