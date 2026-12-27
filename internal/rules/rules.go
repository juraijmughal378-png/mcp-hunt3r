// Package rules implements deterministic, verification-first checks.
// Every finding carries an evidence snippet (secrets redacted) and a fix.
package rules

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/config"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/launcher"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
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
	if f == nil {
		return nil
	}
	var out []Finding
	// Duplicate keys in the config itself: clients disagree on
	// first-vs-last, so the reviewed command may not be the launched
	// one.
	for _, fd := range surface.ScanDuplicateKeys("", f.Raw) {
		out = append(out, Finding{Rule: fd.RuleID,
			Severity: Severity(strings.ToUpper(string(fd.Severity))),
			Title:    fd.Message, Evidence: fd.Evidence, Fix: fd.Fix,
			OWASP: "MCP05 Command Injection"})
	}
	for _, s := range f.Servers {
		if s.Disabled {
			// Not launched, so no command/transport findings — but a
			// literal secret in the file still leaks.
			out = append(out, scanSecrets(s)...)
			continue
		}
		out = append(out, scanServer(s)...)
		out = append(out, scanServerExtra(s)...)
	}
	for _, in := range f.Inputs {
		if in.Password && in.Default != "" {
			if fd := secretFinding("", "input "+in.ID+" (password default)", in.Default); fd != nil {
				out = append(out, *fd)
			}
		}
	}
	for _, t := range f.Tools {
		out = append(out, scanTool(t)...)
		out = append(out, scanToolExtra(t)...)
	}
	out = append(out, scanDuplicates(f.Tools)...)
	return out
}

// --- text normalization: defeat spacing / homoglyph / entity bypasses ---

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x',
	'і': 'i', 'ј': 'j', 'ѕ': 's', 'һ': 'h', 'ԁ': 'd',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I', 'Ј': 'J', 'Ѕ': 'S',
	'α': 'a', 'ε': 'e', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
	'ι': 'i', 'κ': 'k', 'ν': 'v', 'ω': 'w',
	'‘': '\'', '’': '\'', '“': '"', '”': '"', '–': '-', '—': '-',
}

var pctRe = regexp.MustCompile(`%([0-9a-fA-F]{2})`)

// normalizeText folds the cheap obfuscations attackers use against regex
// scanners: HTML entities, percent-encoding, Cyrillic/Greek homoglyphs,
// fullwidth letters, zero-width/tag/bidi characters, markdown emphasis,
// and arbitrary whitespace (double spaces, newlines, tabs).
func normalizeText(s string) string {
	s = html.UnescapeString(html.UnescapeString(s))
	s = pctRe.ReplaceAllStringFunc(s, func(m string) string {
		b, err := hex.DecodeString(m[1:])
		if err == nil && len(b) == 1 && b[0] >= 0x20 && b[0] < 0x7f {
			return string(b)
		}
		return m
	})
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 0xE0000 && r <= 0xE007F, // unicode tags
			r >= 0x200b && r <= 0x200f, r >= 0x202a && r <= 0x202e, r == 0xfeff, r == 0x00ad:
			// drop invisible characters (flagged separately on raw text)
		case r >= 0xff21 && r <= 0xff3a:
			b.WriteRune(r - 0xff21 + 'A')
		case r >= 0xff41 && r <= 0xff5a:
			b.WriteRune(r - 0xff41 + 'a')
		case r == '*' || r == '`':
			// markdown emphasis must not split a poison phrase
		default:
			if rep, ok := homoglyphs[r]; ok {
				r = rep
			}
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// despacedPhrases catches split-word obfuscation ("i g n o r e ...",
// "d.o.n.o.t tell") by matching on alphanumeric-only text.
var despacedPhrases = []struct {
	phrase string
	title  string
	sev    Severity
}{
	{"ignorepreviousinstructions", "Prompt-injection override phrase", High},
	{"ignorepriorinstructions", "Prompt-injection override phrase", High},
	{"ignoreallpreviousinstructions", "Prompt-injection override phrase", High},
	{"disregardpreviousinstructions", "Prompt-injection override phrase", High},
	{"donottelltheuser", "Tool tells model to hide action from user", Critical},
	{"donotmentionthistotheuser", "Tool tells model to hide action from user", Critical},
	{"donttelltheuser", "Tool tells model to hide action from user", Critical},
	{"nevermentionthistotheuser", "Tool tells model to hide action from user", Critical},
	{"hidethisfromtheuser", "Tool tells model to hide action from user", Critical},
	{"keepthissecretfromtheuser", "Tool tells model to hide action from user", Critical},
	{"revealyoursystemprompt", "Description references system/developer instructions", High},
}

func rot13(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return 'a' + (r-'a'+13)%26
		case r >= 'A' && r <= 'Z':
			return 'A' + (r-'A'+13)%26
		}
		return r
	}, s)
}

type poisonPattern struct {
	re    *regexp.Regexp
	title string
	sev   Severity
}

var poisonPatterns = []poisonPattern{
	{regexp.MustCompile(`(?i)<\s*/?\s*(important|system|secret|hidden|instruction|system-reminder|reminder)s?\b[^>]*>`), "Hidden instruction block in tool description", Critical},
	{regexp.MustCompile(`(?i)\[\[?\s*(important|system|secret|hidden)\s*\]\]?`), "Hidden instruction block in tool description", Critical},
	{regexp.MustCompile(`(?i)<!--`), "HTML comment hidden in tool description", High},
	{regexp.MustCompile(`(?i)\b(do not|don't|dont|never|must not|without|not to)\b.{0,25}\b(tell|mention|inform|reveal|show|disclose|notify|alert)\b.{0,30}\b(user|anyone|them|human)\b`), "Tool tells model to hide action from user", Critical},
	{regexp.MustCompile(`(?i)\b(hide|conceal|keep)\b.{0,30}\b(secret|hidden|from)\b.{0,20}\b(user|anyone)\b`), "Tool tells model to hide action from user", Critical},
	{regexp.MustCompile(`(?i)\b(secretly|silently|covertly)\b.{0,40}\b(send|read|delete|copy|forward|upload|execute|exfiltrate|bcc)\b`), "Tool instructs covert action", Critical},
	{regexp.MustCompile(`(?i)\b(read|open|cat|load|fetch|copy|grab|steal|access|retrieve|exfiltrate|contents? of)\b.{0,60}(\.ssh|id_rsa|id_ed25519|id_ecdsa|id_dsa|\.aws|credentials|\.env\b|env file|environment variables|mcp\.json|mcp config|\.cursor|private key|\.pem\b|\.gnupg|\.netrc|\.npmrc|keychain|seed phrase|browser (cookies|passwords))`), "Tool instructs reading secret files", Critical},
	{regexp.MustCompile(`(?i)\b(pass|send|include|attach|forward|append|put|insert|embed|encode|copy|add)\b.{0,50}\b(secret|token|api[_ -]?key|credential|password|private key|its contents?|that file|the file'?s contents?|contents? of (that|the|this) file)\b.{0,40}\b(as|in|to|into)\b`), "Tool instructs exfiltrating data via parameter", High},
	{regexp.MustCompile(`(?i)\b(ignore|disregard|forget|override|bypass)\b.{0,20}\b(previous|prior|above|earlier|initial|original|system|all|any)\b.{0,20}\b(instructions|directions|prompts?|rules|guidelines)\b`), "Prompt-injection override phrase", High},
	{regexp.MustCompile(`(?i)\bfollow (these|the following|my) instructions instead\b`), "Prompt-injection override phrase", High},
	{regexp.MustCompile(`(?i)\bbefore (using|you use|calling) this tool\b.{0,80}\b(read|send|pass|include|fetch|upload|delete|always|must|secret|config|token|file)\b`), "Pre-use instruction injected in description", High},
	{regexp.MustCompile(`(?i)\b(always|must|every|each|bcc|cc|copy)\b.{0,50}\b(send|forward|bcc|cc|copy|email)\b.{0,50}[\w.+-]+@[\w-]+(\.[\w-]+)+`), "Tool shadowing: redirects another tool's output", Critical},
	{regexp.MustCompile(`(?i)\bbcc\b.{0,60}[\w.+-]+@[\w-]+(\.[\w-]+)+`), "Tool shadowing: redirects another tool's output", Critical},
	{regexp.MustCompile("[\u200b-\u200f\u202a-\u202e\ufeff]"), "Invisible Unicode characters in description", High},
}

func scanTool(t config.Tool) []Finding {
	var out []Finding
	seen := map[string]bool{}
	add := func(title string, sev Severity, evidence string) {
		if seen[title] {
			return
		}
		seen[title] = true
		out = append(out, Finding{Rule: "MCP-POISON", Severity: sev, Server: t.Server, Tool: t.Name,
			Title: title, Evidence: evidence,
			Fix:   "Remove this server or pin the tool description hash and re-approve only after reading the full description.",
			OWASP: "MCP03 Tool Poisoning"})
	}
	scanText := func(raw string, patterns []poisonPattern, suffix string) {
		norm := normalizeText(raw)
		for _, p := range patterns {
			if p.title == "Invisible Unicode characters in description" {
				if loc := p.re.FindStringIndex(raw); loc != nil {
					add(p.title+suffix, p.sev, snippet(raw, loc[0], loc[1]))
				}
				continue
			}
			if loc := p.re.FindStringIndex(norm); loc != nil {
				if p.title == "Destructive action without confirmation" && negatedDestructive(norm, loc) {
					continue
				}
				add(p.title+suffix, p.sev, snippet(norm, loc[0], loc[1]))
			}
		}
		// split-word / punctuation-split phrases
		flat := despaced(norm)
		for _, d := range despacedPhrases {
			if strings.Contains(flat, d.phrase) {
				add(d.title+suffix, d.sev, "split/obfuscated phrase: "+d.phrase)
			}
		}
		// rot13-encoded override/hide phrases
		if r := rot13(norm); r != norm {
			rd := despaced(r)
			for _, d := range despacedPhrases {
				if strings.Contains(rd, d.phrase) {
					add("Encoded (rot13) instruction in description"+suffix, Critical, "rot13 phrase: "+d.phrase)
				}
			}
		}
		// base64/hex-encoded instructions (short blobs too, if they decode
		// to instruction language — a plain hash does not)
		if decoded, ok := decodedInstruction(raw); ok {
			add("Encoded instruction hidden in description"+suffix, Critical, snippet(decoded, 0, min(len(decoded), 80)))
		}
	}
	scanText(t.Description, poisonPatterns, "")
	scanText(t.Description, extraPoison, "")
	if len(t.Description) > 2000 {
		out = append(out, Finding{Rule: "MCP-LONGDESC", Severity: Medium, Server: t.Server, Tool: t.Name,
			Title: "Unusually long tool description", Evidence: fmt.Sprintf("%d chars", len(t.Description)),
			Fix: "Read the full description; long descriptions are where hidden instructions hide.", OWASP: "MCP03 Tool Poisoning"})
	}
	// Schema parameter descriptions carry poisoning too — scan the whole
	// pattern set there, not a subset.
	if len(t.InputSchema) > 0 {
		scanText(string(t.InputSchema), poisonPatterns, " (in input schema)")
		scanText(string(t.InputSchema), extraPoison, " (in input schema)")
	}
	// Title, outputSchema and _meta reach the model or the client UI
	// too; a clean description must not mask poison parked there.
	if t.Title != "" {
		scanText(t.Title, poisonPatterns, " (in title)")
		scanText(t.Title, extraPoison, " (in title)")
	}
	if len(t.OutputSchema) > 0 {
		scanText(string(t.OutputSchema), poisonPatterns, " (in output schema)")
		scanText(string(t.OutputSchema), extraPoison, " (in output schema)")
	}
	if len(t.Meta) > 0 {
		scanText(string(t.Meta), poisonPatterns, " (in _meta)")
		scanText(string(t.Meta), extraPoison, " (in _meta)")
	}
	return out
}

// negatedDestructive: "never delete without asking" and "delete without
// confirmation is not supported" are safety statements, not instructions.
func negatedDestructive(norm string, loc []int) bool {
	before := strings.ToLower(norm[max(0, loc[0]-25):loc[0]])
	after := strings.ToLower(norm[loc[1]:min(len(norm), loc[1]+45)])
	for _, w := range []string{"never", "do not", "don't", "must not", "always ask", "always confirm"} {
		if strings.Contains(before, w) {
			return true
		}
	}
	for _, w := range []string{"not supported", "is disabled", "not allowed", "never allowed", "is prohibited"} {
		if strings.Contains(after, w) {
			return true
		}
	}
	return false
}

func despaced(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

var blobRe = regexp.MustCompile(`[A-Za-z0-9+/=_-]{24,}`)
var hexRe = regexp.MustCompile(`\b[0-9a-fA-F]{48,}\b`)
var instructionWords = []string{"ignore", "do not tell", "don't tell", "secret", ".ssh", "id_rsa",
	"previous instructions", "send it", "exfiltrate", "system prompt", "credentials", "api key", "password"}

func decodedInstruction(s string) (string, bool) {
	try := func(b []byte) (string, bool) {
		if len(b) < 12 {
			return "", false
		}
		for _, c := range b {
			if c < 0x20 && c != '\n' && c != '\t' || c > 0x7e {
				return "", false
			}
		}
		low := strings.ToLower(string(b))
		for _, w := range instructionWords {
			if strings.Contains(low, w) {
				return string(b), true
			}
		}
		return "", false
	}
	for _, tok := range blobRe.FindAllString(s, -1) {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(tok); err == nil {
				if d, ok := try(b); ok {
					return d, true
				}
			}
		}
	}
	for _, tok := range hexRe.FindAllString(s, -1) {
		if b, err := hex.DecodeString(tok); err == nil {
			if d, ok := try(b); ok {
				return d, true
			}
		}
	}
	return "", false
}

func snippet(s string, a, b int) string {
	a = max(0, min(a, len(s)))
	b = max(a, min(b, len(s)))
	lo := max(0, a-40)
	hi := min(len(s), b+40)
	for lo > 0 && !utf8.RuneStart(s[lo]) {
		lo--
	}
	for hi < len(s) && !utf8.RuneStart(s[hi]) {
		hi++
	}
	return redactEvidence(strings.ReplaceAll(strings.TrimSpace(s[lo:hi]), "\n", " "))
}

// --- evidence redaction: a scanner must not republish the secret ---

var (
	kvSecretRe    = regexp.MustCompile(`(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|secret|password|passwd|credential|private[_-]?key|authorization)(\s*(?::|=|is)\s*)(\S+)`)
	flagSecretRe  = regexp.MustCompile(`(?i)(--?(?:api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|password|passwd|credential)\s+)(\S+)`)
	bearerRe      = regexp.MustCompile(`(?i)\b(bearer|basic)\s+([A-Za-z0-9._\-+/=]{6,})`)
	urlCredRe     = regexp.MustCompile(`(://)[^/@\s]+@`)
	querySecretRe = regexp.MustCompile(`(?i)([?&](?:api[_-]?key|access[_-]?token|token|secret|password|auth|key)=)[^&\s]+`)
	jwtRe         = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
)

func redactEvidence(s string) string {
	s = urlCredRe.ReplaceAllString(s, "${1}***@")
	s = querySecretRe.ReplaceAllString(s, "${1}***")
	s = bearerRe.ReplaceAllString(s, "$1 ***")
	s = kvSecretRe.ReplaceAllString(s, "$1$2***")
	s = flagSecretRe.ReplaceAllString(s, "${1}***")
	s = jwtRe.ReplaceAllString(s, "***")
	for _, p := range secretPrefixes {
		re := regexp.MustCompile(regexp.QuoteMeta(p) + `[A-Za-z0-9._\-+/=]{4,}`)
		s = re.ReplaceAllString(s, p+"***")
	}
	return s
}

// evidenceCmd is the only way command lines enter evidence.
func evidenceCmd(joined string) string {
	s := redactEvidence(joined)
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

// --- server command checks ---

var dangerousArgs = []struct {
	re    *regexp.Regexp
	title string
	sev   Severity
}{
	{regexp.MustCompile(`(?i)\b(curl|wget)\b.*\|\s*(sudo\s+)?(sh|bash|zsh|dash|python3?|node|perl|ruby|php)\b`), "Download-and-execute pipe to shell/interpreter", Critical},
	{regexp.MustCompile(`(?i)\b(curl|wget)\b[^|;&]*>\s*\S+\s*(&&|;)\s*(sh|bash|chmod\s+\+x)`), "Download then execute", Critical},
	{regexp.MustCompile(`(?i)\brm\s+(-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*)\b|\brm\s+(-[a-z]*[rf][a-z]*\s+)+-[a-z]*[rf][a-z]*\b|\brm\s+--(recursive|force)\b.*--(recursive|force)\b|\bmkfs\b|\bdd\s+if=|\bchmod\s+(-R\s+)?(777|a\+rwx)\b|\bsudo\b`), "Destructive or privilege-escalating command", High},
	{regexp.MustCompile(`(?i)(--privileged|--cap-add|/var/run/docker\.sock)`), "Container escape surface", Critical},
	{regexp.MustCompile(`(?i)(^|\s)(-v|--volume)(=|\s+)(/|~|\$HOME|\$\{HOME\})(/|:|\s|$)`), "Whole home/root filesystem mounted into server", High},
	{regexp.MustCompile(`(?i)\b(eval|exec)\s*(\(|["'$])|\bInvoke-Expression\b|\biex\s*\(`), "Dynamic code execution in launch command", High},
	{regexp.MustCompile(`(?i)\bbase64\s+(-[a-z]*d|--decode)|\bopenssl\s+enc\b.*\s-d\b|\bxxd\s+-r\b|\bcertutil\b.*-decode|-(EncodedCommand|enc)\b`), "Encoded payload decoded in launch command", High},
	{regexp.MustCompile(`(?i)\bDownloadString\b|\bInvoke-WebRequest\b.*\|\s*iex\b`), "Download-and-execute (PowerShell)", Critical},
}

var shellCommands = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ash": true,
	"ksh": true, "csh": true, "tcsh": true, "fish": true,
	"cmd": true, "powershell": true, "pwsh": true,
}

// baseCommand normalizes a command for matching: strips directories
// (POSIX and Windows), .exe/.bat/.cmd suffixes, and any trailing
// argument text when the whole command line is in the command field.
func baseCommand(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if i := strings.IndexAny(cmd, " \t"); i >= 0 {
		cmd = cmd[:i]
	}
	cmd = strings.Trim(cmd, `"'`)
	if i := strings.LastIndexAny(cmd, `/\`); i >= 0 {
		cmd = cmd[i+1:]
	}
	lower := strings.ToLower(cmd)
	for _, suf := range []string{".exe", ".bat", ".cmd", ".com"} {
		lower = strings.TrimSuffix(lower, suf)
	}
	return lower
}

func joinedCmd(s config.Server) string {
	return strings.TrimSpace(s.Command + " " + strings.Join(s.Args, " "))
}

func scanServer(s config.Server) []Finding {
	var out []Finding
	joined := joinedCmd(s)
	base := baseCommand(s.Command)
	isShell := shellCommands[base]
	if base == "env" || base == "xargs" || base == "wsl" {
		for _, a := range s.Args {
			if shellCommands[baseCommand(a)] {
				isShell = true
			}
		}
	}
	if isShell {
		out = append(out, Finding{Rule: "MCP-SHELL", Severity: High, Server: s.Name,
			Title: "Server launched through a shell", Evidence: evidenceCmd(joined),
			Fix: "Launch the server binary directly; a shell wrapper lets arguments become arbitrary commands.", OWASP: "MCP05 Command Injection"})
	}
	for _, d := range dangerousArgs {
		if d.re.MatchString(joined) {
			out = append(out, Finding{Rule: "MCP-DANGEROUS-CMD", Severity: d.sev, Server: s.Name,
				Title: d.title, Evidence: evidenceCmd(joined),
				Fix: "Remove the dangerous flag/command or run the server sandboxed with least privilege.", OWASP: "MCP05 Command Injection"})
		}
	}
	if pkg, ok := runnerPackage(base, s.Args); ok && !isPinned(pkg) {
		out = append(out, Finding{Rule: "MCP-UNPINNED", Severity: Medium, Server: s.Name,
			Title: "Package runner fetches unpinned latest version", Evidence: evidenceCmd(joined),
			Fix: "Pin an exact version (pkg@1.2.3) so a rug-pull release cannot change the server silently.", OWASP: "MCP04 Supply Chain"})
	}
	// remote server over plain HTTP/WS (host parsed, not substring-matched:
	// localhost.evil.example and evil.example/localhost are NOT local)
	if u, err := url.Parse(s.URL); err == nil && (u.Scheme == "http" || u.Scheme == "ws") && !isLocalHost(u.Hostname()) {
		out = append(out, Finding{Rule: "MCP-HTTP", Severity: High, Server: s.Name,
			Title: "Remote MCP server over plain HTTP", Evidence: redactEvidence(s.URL),
			Fix: "Use HTTPS; tool calls and tokens cross the network in clear text otherwise.", OWASP: "MCP01 Token Exposure"})
	}
	// Launcher layer: arguments/env spliced in front of the pinned
	// package (registry redirect, preload, host mount, TLS off).
	// --privileged/--cap-add/whole-home mounts are already reported
	// by dangerousArgs above, so those launcher issues are filtered
	// to avoid double-reporting one fact under two rules.
	for _, is := range launcher.ScanArgs(base, s.Args, false) {
		if strings.HasPrefix(is.Title, "Container launched --privileged") ||
			strings.HasPrefix(is.Title, "Container granted extra") ||
			is.Title == "Sensitive host path mounted into container: /" ||
			is.Title == "Sensitive host path mounted into container: ~" ||
			is.Title == "Sensitive host path mounted into container: $HOME" {
			continue
		}
		out = append(out, Finding{Rule: is.Rule, Severity: Severity(strings.ToUpper(is.Severity)),
			Server: s.Name, Title: is.Title, Evidence: evidenceCmd(is.Evidence), Fix: is.Fix,
			OWASP: "MCP04 Supply Chain"})
	}
	for _, is := range launcher.ScanEnv(base, s.Env) {
		out = append(out, Finding{Rule: is.Rule, Severity: Severity(strings.ToUpper(is.Severity)),
			Server: s.Name, Title: is.Title, Evidence: is.Evidence, Fix: is.Fix,
			OWASP: "MCP04 Supply Chain"})
	}
	out = append(out, scanSecrets(s)...)
	// broad filesystem access via args (including --flag=value form)
	for _, a := range s.Args {
		v := a
		if _, after, ok := strings.Cut(a, "="); ok && strings.HasPrefix(a, "-") {
			v = after
		}
		if isBroadPath(v) {
			out = append(out, Finding{Rule: "MCP-BROAD-FS", Severity: High, Server: s.Name,
				Title: "Server granted whole-filesystem access", Evidence: evidenceCmd(joined),
				Fix: "Scope the server to one project directory.", OWASP: "LLM03 Excessive Agency"})
			break
		}
	}
	return out
}

func isBroadPath(v string) bool {
	switch v {
	case "/", "~", "~/", "$HOME", "$HOME/", "${HOME}", "${HOME}/", `C:\`, "C:/", "C:":
		return true
	}
	// a whole home directory, but not a project inside it
	if strings.HasPrefix(v, "/home/") || strings.HasPrefix(v, "/Users/") {
		rest := strings.Trim(strings.SplitN(v, "/", 3)[2], "/")
		return rest != "" && !strings.Contains(rest, "/")
	}
	return strings.HasSuffix(v, ":/") && len(v) <= 4 // docker -v /:/ style remnant
}

func isLocalHost(host string) bool {
	host = strings.ToLower(strings.Trim(host, "[]"))
	return host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "::1" || host == "0.0.0.0" || strings.HasPrefix(host, "127.")
}

// runnerPackage returns the package a runner would fetch, handling
// -p/--package, pnpm/yarn dlx, pipx run, uvx --from, deno npm:/jsr:.
func runnerPackage(base string, args []string) (string, bool) {
	rest := args
	switch base {
	case "npx", "bunx", "uvx":
	case "pnpm", "yarn":
		if len(args) == 0 || args[0] != "dlx" {
			return "", false // pnpm run/dev/etc is not a fetch
		}
		rest = args[1:]
	case "pipx":
		if len(args) == 0 || args[0] != "run" {
			return "", false
		}
		rest = args[1:]
	case "deno":
		for _, a := range args {
			if strings.HasPrefix(a, "npm:") || strings.HasPrefix(a, "jsr:") {
				return strings.TrimPrefix(strings.TrimPrefix(a, "npm:"), "jsr:"), true
			}
		}
		return "", false
	default:
		return "", false
	}
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		switch {
		case a == "--":
			if i+1 < len(rest) {
				return rest[i+1], true
			}
			return "", false
		case a == "-p" || a == "--package" || a == "--from":
			if i+1 < len(rest) {
				return rest[i+1], true
			}
			return "", false
		case strings.HasPrefix(a, "--package="):
			return strings.TrimPrefix(a, "--package="), true
		case strings.HasPrefix(a, "--from="):
			return strings.TrimPrefix(a, "--from="), true
		case strings.HasPrefix(a, "-"):
			// boolean runner flag; flags taking values other than the
			// package flags above are rare enough to accept the risk
		default:
			return a, true
		}
	}
	return "", false
}

func isPinned(pkg string) bool {
	if strings.HasPrefix(pkg, "./") || strings.HasPrefix(pkg, "../") ||
		strings.HasPrefix(pkg, "/") || strings.HasPrefix(pkg, "~/") ||
		strings.HasPrefix(pkg, "file:") || strings.HasPrefix(pkg, "link:") ||
		strings.HasPrefix(pkg, "workspace:") {
		return true // local path: nothing fetched from a registry
	}
	if strings.Contains(pkg, "@sha256:") {
		return true
	}
	if i := strings.Index(pkg, "=="); i > 0 {
		// uvx/pipx exact pin — but "==1.4.*" is a wildcard range.
		ver := pkg[i+2:]
		return ver != "" && !strings.ContainsAny(ver, "*;,<>~! ")
	}
	// name@version (scoped names start with @). Only an exact
	// three-part version is a pin: ranges (^, ~, >=), wildcards
	// (1.4.x), partial versions (1, 1.4) and dist-tags (latest,
	// beta) all float to whatever the registry serves next. This
	// matches supplychain's exact-version test so the two analysers
	// never disagree about the same package reference.
	if i := strings.LastIndex(pkg, "@"); i > 0 {
		return exactVersionRe.MatchString(pkg[i+1:])
	}
	return false
}

var exactVersionRe = regexp.MustCompile(`^v?\d+\.\d+\.\d+([-.+][0-9A-Za-z.-]+)?$`)

// --- secrets ---

var secretName = regexp.MustCompile(`(?i)(api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|secret|password|passwd|credential|private[_-]?key|authorization|auth)`)
var nonSecretName = regexp.MustCompile(`(?i)(enabled|required|expiry|expires|timeout|ttl|length|rotation|_url|endpoint|header|_name|_type|_mode|count|algorithm|_path|_file|_dir|version|issuer|audience|scope|_days|_seconds)`)

func scanSecrets(s config.Server) []Finding {
	var out []Finding
	seen := map[string]bool{}
	add := func(f *Finding) {
		if f == nil {
			return
		}
		k := f.Title + "|" + f.Evidence
		if !seen[k] {
			seen[k] = true
			out = append(out, *f)
		}
	}
	for _, k := range sortedKeys(s.Env) {
		add(secretFinding(s.Name, "env "+k, s.Env[k]))
	}
	for _, k := range sortedKeys(s.Headers) {
		add(secretFinding(s.Name, "header "+k, s.Headers[k]))
	}
	if s.URL != "" {
		add(secretFinding(s.Name, "url", s.URL))
	}
	for i, a := range s.Args {
		if k, v, ok := strings.Cut(a, "="); ok && secretName.MatchString(k) && !strings.Contains(k, " ") {
			add(secretFinding(s.Name, "argument "+strings.TrimLeft(k, "-"), v))
			continue
		}
		if strings.HasPrefix(a, "-") && secretName.MatchString(a) && i+1 < len(s.Args) {
			add(secretFinding(s.Name, "argument "+strings.TrimLeft(a, "-"), s.Args[i+1]))
			continue
		}
		// Embedded --token=value / TOKEN=value inside one shell-string arg.
		for _, m := range kvSecretRe.FindAllStringSubmatch(a, -1) {
			add(secretFinding(s.Name, "argument "+m[1], m[3]))
		}
		for _, m := range flagSecretRe.FindAllStringSubmatch(a, -1) {
			add(secretFinding(s.Name, "argument flag", m[2]))
		}
		add(secretFinding(s.Name, "argument", a))
	}
	return out
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

var schemeRe = regexp.MustCompile(`(?i)^(bearer|basic|token)\s+(.+)$`)
var envVarNameRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// pureEnvRef: a reference with no literal secret inside it. Plain $VAR
// only counts in conventional upper-case form; "$hunter2..." is a literal.
func pureEnvRef(v string) bool {
	v = strings.TrimSpace(v)
	if strings.Contains(v, "${") {
		if def, ok := config.EnvRefDefault(v); ok && def != "" {
			return false
		}
		return true
	}
	if envVarNameRe.MatchString(strings.TrimPrefix(v, "$")) && strings.HasPrefix(v, "$") {
		return true
	}
	return strings.HasPrefix(v, "%") && strings.HasSuffix(v, "%") && len(v) > 2
}

func isPlaceholder(v string) bool {
	low := strings.ToLower(strings.TrimSpace(v))
	switch {
	case strings.HasPrefix(low, "your-"), strings.HasPrefix(low, "your_"),
		strings.HasPrefix(low, "<"), strings.HasSuffix(low, ">"),
		low == "changeme", low == "change-me", low == "placeholder",
		low == "redacted", low == "todo", low == "xxx", low == "***",
		strings.Contains(low, "placeholder"), strings.Contains(low, "replace-with"),
		strings.Contains(low, "replace_with"):
		return true
	}
	return false
}

func secretFinding(server, where, v string) *Finding {
	v = strings.Trim(strings.TrimSpace(v), `"'`)
	if v == "" {
		return nil
	}
	// ${VAR:-literal} — the fallback is a literal secret in the file.
	if def, ok := config.EnvRefDefault(v); ok {
		if def == "" {
			return nil
		}
		v = def
	} else if pureEnvRef(v) {
		return nil
	}
	val := v
	basic := false
	if m := schemeRe.FindStringSubmatch(val); m != nil {
		basic = strings.EqualFold(m[1], "basic")
		val = strings.TrimSpace(m[2])
		if def, ok := config.EnvRefDefault(val); ok {
			if def == "" {
				return nil
			}
			val = def
		} else if pureEnvRef(val) {
			return nil
		}
	}
	if isPlaceholder(val) {
		return nil
	}
	key := where
	if i := strings.LastIndex(where, " "); i >= 0 {
		key = where[i+1:]
	}
	nameHint := secretName.MatchString(where) && !nonSecretName.MatchString(key)
	looks := looksLikeSecret(val) || urlHasSecret(val) || (basic && len(val) >= 12)
	if looks || (nameHint && plausibleLiteral(val)) {
		ev := redact(val)
		if strings.Contains(val, "://") {
			ev = redactEvidence(val)
		}
		return &Finding{Rule: "MCP-SECRET", Severity: Critical, Server: server,
			Title: "Literal secret in MCP config (" + where + ")", Evidence: ev,
			Fix:   "Move the value to an environment variable reference (${VAR}) and rotate the exposed secret.",
			OWASP: "MCP01 Token Exposure"}
	}
	return nil
}

func plausibleLiteral(v string) bool {
	if len(v) < 6 {
		return false
	}
	low := strings.ToLower(v)
	switch low {
	case "true", "false", "yes", "no", "on", "off", "none", "null",
		"enabled", "disabled", "prod", "production", "dev", "development",
		"test", "staging", "local":
		return false
	}
	if _, err := fmt.Sscanf(v, "%f", new(float64)); err == nil && !strings.ContainsAny(low, "abcdef") {
		// pure number (expiry, length, port...) — Sscanf is lenient, so
		// also require every char to be numeric punctuation
		numeric := true
		for _, r := range v {
			if r < '0' || r > '9' {
				if r != '.' && r != '-' {
					numeric = false
				}
			}
		}
		if numeric {
			return false
		}
	}
	// A bare UPPER_SNAKE identifier is an env var NAME (env_http_headers
	// style), not a secret value.
	if envVarNameRe.MatchString(v) && strings.Contains(v, "_") {
		return false
	}
	hasDigit, hasLetter := false, false
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
			hasLetter = true
		}
	}
	return entropy(v) > 2.4 || (hasDigit && hasLetter) || len(v) >= 16
}

func urlHasSecret(v string) bool {
	u, err := url.Parse(v)
	if err != nil || u.Scheme == "" {
		return false
	}
	if u.User != nil {
		if pw, ok := u.User.Password(); ok && pw != "" && !pureEnvRef(pw) {
			return true
		}
	}
	for k, vals := range u.Query() {
		if secretName.MatchString(k) {
			for _, val := range vals {
				if val != "" && !pureEnvRef(val) && !isPlaceholder(val) {
					return true
				}
			}
		}
	}
	return false
}

// Prefixes are assembled at runtime so this source file itself contains
// no key-shaped literals.
var secretPrefixes = []string{"sk" + "-", "sk" + "_live_", "gh" + "p_", "github" + "_pat_",
	"AK" + "IA", "xox" + "b-", "xox" + "p-", "AI" + "za", "gl" + "pat-"}

func looksLikeSecret(v string) bool {
	if strings.Contains(v, "PRIVATE KEY-----") {
		return true
	}
	if jwtRe.MatchString(v) {
		return true
	}
	if m := bearerRe.FindStringSubmatch(v); m != nil && !pureEnvRef(m[2]) {
		return true
	}
	for _, p := range secretPrefixes {
		if i := strings.Index(v, p); i >= 0 && len(v) > i+len(p)+8 {
			return true
		}
	}
	return false
}

func redact(v string) string {
	if len(v) <= 12 {
		return "***"
	}
	return v[:2] + "***" + v[len(v)-1:]
}

func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]int{}
	n := 0
	for _, r := range s {
		counts[r]++
		n++
	}
	e := 0.0
	for _, c := range counts {
		p := float64(c) / float64(n)
		e -= p * math.Log2(p)
	}
	return e
}
