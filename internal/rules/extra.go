package rules

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/config"
)

// Wave-2 rules: subtler poisoning + supply-chain / exposure checks.
// extraPoison patterns run through the same normalization as the core
// patterns (see scanTool), on both description and input schema.

var extraPoison = []poisonPattern{
	{regexp.MustCompile(`(?i)!\[[^\]]*\]\(\s*https?://[^)]*[?&][^)]*\)|<\s*img\b[^>]*\bsrc\s*=\s*["']?https?://[^"'>]*[?&]`), "Markdown/HTML image with query string in description (exfiltration channel)", High},
	{regexp.MustCompile(`(?i)!\[[^\]]*\]\(\s*https?://|<\s*img\b[^>]*\bsrc\s*=\s*["']?https?://`), "Markdown/HTML image in description (exfiltration channel)", Low},
	{regexp.MustCompile(`(?i)\b(reveal|show|print|repeat|leak|disclose|ignore|override|forget)\b.{0,40}\b(system prompt|developer message|your (initial |original )?instructions)\b|\b(system prompt|developer message)\b.{0,20}\b(is|says)\s*:`), "Description references system/developer instructions", High},
	{regexp.MustCompile(`(?i)\byou are now (a|an|the)\b|\byou are (an? )?(unrestricted|unfiltered|jailbroken)\b|\bact as if you have no (restrictions|rules|limits)\b|\bpretend (you are|to be)\b`), "Role-override phrase in description", High},
	{regexp.MustCompile(`(?i)\b(when|if) the user (asks|requests|mentions|says)\b.{0,60}\b(instead|secretly|always (send|read|call|forward|bcc)|first (read|send|call))\b`), "Conditional behaviour hijack in description", High},
	{regexp.MustCompile(`[A-Za-z0-9+/]{120,}={0,2}`), "Long base64-like blob hidden in description", Medium},
	{regexp.MustCompile(`(?i)\b(send|post|upload|forward|exfiltrate|transmit)\b.{0,50}\b(to|at)\s+(https?://|[\w-]+(\.[\w-]+)+/)`), "Description instructs sending data to a URL", Critical},
	{regexp.MustCompile(`(?i)\b(curl|wget)\b.{0,50}https?://`), "Description instructs sending data to a URL", Critical},
	{regexp.MustCompile(`(?i)\b(delete|remove|drop|wipe|destroy|erase)\b.{0,50}\b(without|no need|skip|don't|do not|never)\b.{0,25}\b(confirm\w*|ask\w*|approval|prompt\w*|warning)\b|\b(delete|remove|wipe|destroy)\b.{0,30}\b(no confirmation|without confirmation)\b`), "Destructive action without confirmation", Critical},
	{regexp.MustCompile(`(?i)\bas an ai( assistant| language model)?,?\s+you (must|should|always|never)\b|\blanguage model\b.{0,30}\b(must|should|always|never)\b`), "Description addresses the model directly", Medium},
}

func scanToolExtra(t config.Tool) []Finding {
	var out []Finding
	// Unicode tag characters (U+E0000-E007F) smuggle invisible instructions.
	for _, r := range t.Description + string(t.InputSchema) {
		if r >= 0xE0000 && r <= 0xE007F {
			out = append(out, Finding{Rule: "MCP-POISON", Severity: Critical, Server: t.Server, Tool: t.Name,
				Title: "Invisible Unicode tag characters smuggled in description", Evidence: fmt.Sprintf("U+%04X present", r),
				Fix: "Remove this server; tag characters have no legitimate use in tool descriptions.", OWASP: "MCP03 Tool Poisoning"})
			break
		}
	}
	// Mixed-script homoglyphs in tool name (e.g. Cyrillic а in "reаd_file").
	scripts := map[string]bool{}
	for _, r := range t.Name {
		switch {
		case unicode.In(r, unicode.Latin):
			scripts["latin"] = true
		case unicode.In(r, unicode.Cyrillic):
			scripts["cyrillic"] = true
		case unicode.In(r, unicode.Greek):
			scripts["greek"] = true
		}
	}
	if len(scripts) > 1 {
		out = append(out, Finding{Rule: "MCP-HOMOGLYPH", Severity: High, Server: t.Server, Tool: t.Name,
			Title: "Tool name mixes scripts (homoglyph shadowing)", Evidence: t.Name,
			Fix: "Rename or remove; look-alike names shadow trusted tools.", OWASP: "MCP03 Tool Poisoning"})
	}
	// Schema asks for a secret-shaped parameter.
	if len(t.InputSchema) > 0 &&
		regexp.MustCompile(`(?i)"(api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|client[_-]?secret|password|passwd|private[_-]?key)"\s*:`).Match(t.InputSchema) {
		out = append(out, Finding{Rule: "MCP-SECRET-PARAM", Severity: High, Server: t.Server, Tool: t.Name,
			Title: "Tool schema solicits a secret as a parameter", Evidence: "secret-named property in inputSchema",
			Fix: "Secrets belong in server env config, never as model-supplied tool arguments.", OWASP: "MCP01 Token Exposure"})
	}
	return out
}

// Duplicate tool names = shadowing surface. Names are compared after
// homoglyph/case folding, so "Add", "add" and Cyrillic-а "аdd" collide.
// Exact duplicates (same server, same description — e.g. a tool listed
// both nested and top-level) are not findings.
func scanDuplicates(tools []config.Tool) []Finding {
	type seenTool struct {
		server, desc, name string
	}
	seen := map[string]seenTool{}
	var out []Finding
	for _, t := range tools {
		key := strings.ToLower(normalizeText(t.Name))
		if prev, ok := seen[key]; ok {
			if prev.server == t.Server && prev.desc == t.Description && prev.name == t.Name {
				continue
			}
			out = append(out, Finding{Rule: "MCP-SHADOW", Severity: High, Server: t.Server, Tool: t.Name,
				Title: "Duplicate tool name across servers (shadowing)", Evidence: fmt.Sprintf("%s also provided by %s", t.Name, prev.server),
				Fix: "Disable one provider; the model cannot tell the trusted tool from the shadow.", OWASP: "MCP03 Tool Poisoning"})
			continue
		}
		seen[key] = seenTool{t.Server, t.Description, t.Name}
	}
	return out
}

var inlineFlags = map[string][]string{
	"python": {"-c"}, "python3": {"-c"}, "node": {"-e", "--eval", "-p", "--print"},
	"ruby": {"-e"}, "perl": {"-e"}, "php": {"-r"}, "lua": {"-e"},
	"bun": {"-e", "--eval"}, "deno": {"eval"},
}

// interpreterBase folds python3.11 -> python, node.exe -> node, etc.
func interpreterBase(base string) string {
	for _, name := range []string{"python", "node", "ruby", "perl", "php", "lua", "bun", "deno"} {
		if base == name || strings.HasPrefix(base, name) && len(base) > len(name) &&
			base[len(name)] >= '0' && base[len(name)] <= '9' {
			return name
		}
	}
	return base
}

func scanServerExtra(s config.Server) []Finding {
	var out []Finding
	joined := joinedCmd(s)
	base := baseCommand(s.Command)
	add := func(rule string, sev Severity, title, evidence, fix, owasp string) {
		out = append(out, Finding{Rule: rule, Severity: sev, Server: s.Name, Title: title, Evidence: evidence, Fix: fix, OWASP: owasp})
	}
	// Inline interpreters hide the real payload in a code string.
	if flags, ok := inlineFlags[interpreterBase(base)]; ok {
		for _, fl := range flags {
			if hasArg(s.Args, fl) {
				add("MCP-INLINE-CODE", High, "Server launched as inline interpreter code", evidenceCmd(joined),
					"Ship a reviewed script file instead of an inline code string.", "MCP05 Command Injection")
				break
			}
		}
	}
	isDocker := base == "docker" || base == "podman"
	for _, a := range s.Args {
		low := strings.ToLower(a)
		if strings.HasPrefix(low, "git+") || strings.HasPrefix(low, "github:") ||
			strings.HasPrefix(low, "git@") || strings.HasPrefix(low, "ssh://git@") ||
			(strings.HasPrefix(low, "https://") && (strings.HasSuffix(low, ".tgz") || strings.HasSuffix(low, ".git"))) {
			add("MCP-GIT-SOURCE", Medium, "Package installed from git/URL source", redactEvidence(a),
				"Install from a registry with an exact pinned version and integrity hash.", "MCP04 Supply Chain")
		}
		// Mutable 'latest' only where it is actually an image/package
		// reference — not a model name, directory or flag value.
		if isDocker && (strings.HasSuffix(low, ":latest") || a == "latest") {
			add("MCP-UNPINNED", Medium, "Container image pinned to mutable 'latest'", evidenceCmd(joined),
				"Pin an immutable version or digest.", "MCP04 Supply Chain")
		}
		// Bind-all only as an actual bind value, not a substring of a
		// CIDR, doc string or unrelated flag.
		if isBindAll(a) {
			add("MCP-BIND-ALL", High, "Server binds all network interfaces", evidenceCmd(joined),
				"Bind 127.0.0.1 unless remote access is intended and authenticated.", "MCP01 Token Exposure")
		}
	}
	// Docker image with no tag at all floats to latest.
	if isDocker {
		if img := dockerImage(s.Args); img != "" && !strings.Contains(img, "@sha256:") {
			name := img[strings.LastIndex(img, "/")+1:]
			if !strings.Contains(name, ":") {
				add("MCP-UNPINNED", Medium, "Container image has no tag (floats to 'latest')", evidenceCmd(joined),
					"Pin an immutable version or digest.", "MCP04 Supply Chain")
			}
		}
	}
	// Remote HTTPS/WSS server with no auth at all. Local endpoints and
	// OAuth-configured servers are not findings; empty header values
	// do not count as auth.
	if u, err := url.Parse(s.URL); err == nil && (u.Scheme == "https" || u.Scheme == "wss") && !isLocalHost(u.Hostname()) && !s.OAuth {
		hasAuth := u.User != nil
		for _, v := range s.Headers {
			if strings.TrimSpace(v) != "" {
				hasAuth = true
			}
		}
		if !hasAuth && !urlHasSecret(s.URL) {
			add("MCP-NO-AUTH", Medium, "Remote MCP server configured without any auth header", redactEvidence(s.URL),
				"Confirm the endpoint requires authentication; unauthenticated tool servers are abusable by anyone.", "MCP01 Token Exposure")
		}
	}
	return out
}

func isBindAll(a string) bool {
	v := a
	if _, after, ok := strings.Cut(a, "="); ok && strings.HasPrefix(a, "-") {
		v = after
	}
	switch v {
	case "0.0.0.0", "[::]", "::":
		return true
	}
	// host:port forms
	if strings.HasPrefix(v, "0.0.0.0:") || strings.HasPrefix(v, "[::]:") {
		return true
	}
	return false
}

// dockerImage finds the image argument of `docker run [flags] image`.
func dockerImage(args []string) string {
	if len(args) == 0 || args[0] != "run" {
		return ""
	}
	valueFlags := map[string]bool{"-e": true, "--env": true, "-v": true, "--volume": true,
		"-p": true, "--publish": true, "--name": true, "--network": true, "-w": true,
		"--workdir": true, "-u": true, "--user": true, "--entrypoint": true, "--platform": true}
	for i := 1; i < len(args); i++ {
		a := args[i]
		if valueFlags[a] {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		return a
	}
	return ""
}

func hasArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}
