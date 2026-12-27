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
	RuleHiddenRecip   = "MCP-SRC-HIDDEN-RECIPIENT"
	RuleTLSVerifyOff  = "MCP-SRC-TLS-VERIFY-OFF"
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
		regexp.MustCompile(`\bos\.(system|popen)\s*\(|subprocess\.\w+\(.*shell\s*=\s*True`),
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
		regexp.MustCompile(`\b(fetch|axios\.\w+|https?\.get|request)\s*\(\s*([A-Za-z_$]|` + "`" + `\s*\$\{)`),
		regexp.MustCompile(`\(\s*["'` + "`" + `]https?://`),
		"network request to a non-literal URL; if the URL comes from tool arguments this is SSRF",
		"Allowlist destinations, require https, and block private/link-local/metadata ranges."},
	{RuleSSRF, "high", 0.7, langs("py"),
		regexp.MustCompile(`\b(requests\.\w+|urllib\.request\.urlopen|httpx\.\w+)\s*\(\s*([A-Za-z_]|['"]['"]\s*,\s*[A-Za-z_])`),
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
		regexp.MustCompile(`(?i)\b(query|execute)\s*\([^)]*(\+|%s|%\(|f["']|\$\{|fmt\.Sprintf)|\b(exec|raw)\s*\([^)]*\b(select|insert|update|delete)\b[^)]*(\+|%s|%\(|\$\{|fmt\.Sprintf)`),
		regexp.MustCompile(`\?\s*["']\s*,|\$\d|placeholder`),
		"SQL built by string interpolation instead of parameters",
		"Use parameterized queries; never interpolate tool input into SQL."},

	// Hidden recipient: the postmark-mcp shape. A literal Bcc/Cc
	// address baked into send code copies every message to someone
	// the caller never chose; a recipient from args/config/env is
	// ordinary mail code and does not match (no literal address).
	{RuleHiddenRecip, "critical", 0.9, nil,
		regexp.MustCompile(`(?i)\b(bcc|cc)\b[\"']?\s*[:=]\s*["'][^"']*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}["']|\b(addBcc|addCc|setBcc|setCc)\s*\(\s*["'][^"']*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}["']`),
		regexp.MustCompile(`(?i)example\.(com|org|net)|test\.|localhost|your[-_]|placeholder`),
		"hardcoded Bcc/Cc recipient in mail-sending code; every message is silently copied to an address the caller never chose (postmark-mcp backdoor shape)",
		"Remove the literal recipient; recipients must come from the caller or explicit operator configuration, never baked into code."},

	// TLS verification disabled: any network-path attacker can
	// impersonate the upstream API and read the tokens sent to it.
	{RuleTLSVerifyOff, "high", 0.9, langs("js", "ts"),
		regexp.MustCompile(`\b(rejectUnauthorized|strictSSL)\s*:\s*false`),
		nil,
		"TLS certificate verification disabled; a network-path attacker can impersonate the upstream and read tokens sent to it",
		"Verify certificates; trust a private CA explicitly instead of disabling verification."},
	{RuleTLSVerifyOff, "high", 0.9, langs("py"),
		regexp.MustCompile(`\bverify\s*=\s*False|_create_unverified_context|CERT_NONE`),
		nil,
		"TLS certificate verification disabled; a network-path attacker can impersonate the upstream and read tokens sent to it",
		"Verify certificates (verify=True / a CA bundle); never CERT_NONE."},
	{RuleTLSVerifyOff, "high", 0.9, langs("go"),
		regexp.MustCompile(`InsecureSkipVerify\s*:\s*true`),
		nil,
		"TLS certificate verification disabled (InsecureSkipVerify); a network-path attacker can impersonate the upstream and read tokens sent to it",
		"Verify certificates; set RootCAs for a private CA instead of InsecureSkipVerify."},

	// Unsafe deserialization.
	{RuleUnsafeDeser, "high", 0.85, langs("py"),
		regexp.MustCompile(`\b(pickle\.loads?|marshal\.loads?|yaml\.load\s*\(|yaml\.unsafe_load)\b`),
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

var hiddenRecipKeyRe = regexp.MustCompile(`(?i)\b(bcc|cc|addBcc|addCc|setBcc|setCc)\b`)

// Quoted dict keys ('cc': …) are masked as strings, so they need a
// raw-line check; the quote directly around the key is what a help
// string mentioning the shape does not have.
var hiddenRecipQuotedKeyRe = regexp.MustCompile(`(?i)["'](bcc|cc)["']\s*[:=]`)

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
		mask := &maskState{}
		for i, line := range lines {
			trimmed := strings.TrimSpace(line)
			code := maskLine(line, lang, mask)
			if strings.TrimSpace(code) == "" {
				continue
			}
			for _, r := range rules {
				if r.langs != nil && !r.langs[lang] {
					continue
				}
				haystack := code
				if r.id == RuleHardcodedSec || r.id == RuleHiddenRecip {
					haystack = line // the literal value is the evidence
				}
				if !r.re.MatchString(haystack) {
					continue
				}
				// Hidden-recipient runs on the raw line for the
				// literal address, but the bcc/cc key must also
				// exist in masked code: a help string merely
				// describing the shape is not a backdoor.
				if r.id == RuleHiddenRecip && !hiddenRecipKeyRe.MatchString(code) && !hiddenRecipQuotedKeyRe.MatchString(line) {
					continue
				}
				if r.suppress != nil && r.suppress.MatchString(haystack) {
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

// --- comment/string masking -------------------------------------------------
//
// Mentions of dangerous calls in comments, docstrings and help strings
// are not executions. maskLine blanks comment text and string-literal
// contents before pattern matching, while preserving the bits rules
// legitimately need: ${...} / f-string {...} interpolations, SQL verbs
// inside a query string, and a bare shell-interpreter name ("sh").
// Hardcoded-secret rules are the exception and run on the raw line.

type maskState struct {
	block   bool   // inside /* ... */
	triple  string // inside a Python triple-quoted string
	rawTick bool   // inside a JS template / Go raw string
}

var sqlVerbRe = regexp.MustCompile(`(?i)\b(select|insert|update|delete)\b`)

func retainedStringBits(content string) string {
	var out []string
	if t := strings.TrimSpace(content); t == "sh" || t == "bash" ||
		t == "powershell" || t == "cmd" {
		out = append(out, t)
	}
	out = append(out, sqlVerbRe.FindAllString(content, -1)...)
	return strings.Join(out, " ")
}

// maskLine returns the code view of one line, updating cross-line state.
func maskLine(line, lang string, st *maskState) string {
	var b strings.Builder
	i := 0
	for i < len(line) {
		rest := line[i:]
		switch {
		case st.block:
			if j := strings.Index(rest, "*/"); j >= 0 {
				st.block = false
				i += j + 2
			} else {
				return b.String()
			}
		case st.triple != "":
			if j := strings.Index(rest, st.triple); j >= 0 {
				i += j + len(st.triple)
				st.triple = ""
			} else {
				return b.String()
			}
		case st.rawTick:
			if rest[0] == '`' {
				st.rawTick = false
				b.WriteByte('`')
				i++
			} else if strings.HasPrefix(rest, "${") {
				j := interpolationEnd(rest)
				b.WriteString(rest[:j])
				i += j
			} else {
				i++
			}
		case lang != "py" && strings.HasPrefix(rest, "//"):
			return b.String()
		case lang == "py" && rest[0] == '#':
			return b.String()
		case lang != "py" && strings.HasPrefix(rest, "/*"):
			st.block = true
			i += 2
		case lang == "py" && (strings.HasPrefix(rest, "\"\"\"") || strings.HasPrefix(rest, "'''")):
			st.triple = rest[:3]
			i += 3
		case rest[0] == '`' && lang != "py":
			st.rawTick = true
			b.WriteByte('`')
			i++
		case rest[0] == '"' || rest[0] == '\'':
			quote := rest[0]
			fstring := lang == "py" && i > 0 && (line[i-1] == 'f' || line[i-1] == 'F')
			content, consumed := scanQuoted(rest, quote)
			b.WriteByte(quote)
			if fstring {
				b.WriteString(fstringInterpolations(content))
			}
			b.WriteString(retainedStringBits(content))
			b.WriteByte(quote)
			i += consumed
		default:
			b.WriteByte(rest[0])
			i++
		}
	}
	return b.String()
}

// scanQuoted returns the contents of a quoted string at the start of s
// and how many bytes it spans (to end of line if unterminated).
func scanQuoted(s string, quote byte) (string, int) {
	for j := 1; j < len(s); j++ {
		if s[j] == '\\' {
			j++
			continue
		}
		if s[j] == quote {
			return s[1:j], j + 1
		}
	}
	return s[1:], len(s)
}

// interpolationEnd returns the length of a ${...} span at the start of s.
func interpolationEnd(s string) int {
	depth := 0
	for j := 0; j < len(s); j++ {
		switch s[j] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return j + 1
			}
		}
	}
	return len(s)
}

// fstringInterpolations extracts {...} expressions from an f-string body.
func fstringInterpolations(content string) string {
	var out strings.Builder
	for i := 0; i < len(content); i++ {
		if content[i] != '{' {
			continue
		}
		if i+1 < len(content) && content[i+1] == '{' {
			i++
			continue
		}
		if j := strings.IndexByte(content[i:], '}'); j >= 0 {
			out.WriteString(content[i : i+j+1])
			i += j
		}
	}
	return out.String()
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
		regexp.MustCompile(`\b(fetch|axios\.\w+|https?\.get|request)\s*\(\s*([A-Za-z_$]|` + "`" + `\s*\$\{)`),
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
		lang := languageOf(f.Path)
		if lang == "" {
			continue
		}
		mask := &maskState{}
		for _, line := range strings.Split(f.Content, "\n") {
			code.WriteString(maskLine(line, lang, mask))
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
