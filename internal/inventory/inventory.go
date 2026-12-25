// Package inventory builds a cross-file inventory of every MCP
// server a machine is configured to run and flags shadow servers:
// the same server name resolving to different commands/URLs in
// different client configs (one client silently runs a different
// server than the user approved in another), the same server hiding
// under several names (allowlist bypass by alias), servers absent
// from an operator allowlist, tool names provided by multiple
// servers with different descriptions, and one literal secret shared
// across servers. It reads config files only; it never executes or
// connects to anything they describe.
package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/config"
)

// Rule IDs emitted by this package.
const (
	RuleShadowServer    = "MCP-SHADOW-SERVER"
	RuleServerAlias     = "MCP-SERVER-ALIAS"
	RuleUnapproved      = "MCP-UNAPPROVED-SERVER"
	RuleToolShadowing   = "MCP-TOOL-SHADOWING"
	RuleSecretReuse     = "MCP-SECRET-REUSE"
	RuleDisabledPresent = "MCP-DISABLED-SERVER"
)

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

// ServerRecord is one inventoried server occurrence.
type ServerRecord struct {
	Name     string `json:"name"`
	File     string `json:"file"`
	Identity string `json:"identity"` // normalized command+args or URL, secrets redacted
	Remote   bool   `json:"remote"`
	Disabled bool   `json:"disabled,omitempty"`
}

// Result is the inventory plus findings and coverage.
type Result struct {
	Servers    []ServerRecord `json:"servers"`
	Findings   []Finding      `json:"findings"`
	Files      int            `json:"files"`
	NotChecked []string       `json:"notChecked,omitempty"`
}

// Options tunes the inventory. Allowlist entries are server names or
// identity substrings the operator approved; when non-empty, any
// enabled server matching neither is MCP-UNAPPROVED-SERVER.
type Options struct {
	Allowlist []string
}

// Identity normalizes a server launch spec so the same server
// written differently across clients compares equal, while a
// different binary/package/endpoint does not. Env values and header
// values never enter the identity (they may be secrets); argument
// values that look like inline secrets are redacted.
func Identity(s config.Server) string {
	if s.URL != "" {
		if u, err := url.Parse(strings.TrimSpace(s.URL)); err == nil && u.Host != "" {
			u.User = nil
			u.RawQuery = ""
			u.Fragment = ""
			host := strings.ToLower(u.Host)
			// Default ports are spelling, not a different server.
			if strings.EqualFold(u.Scheme, "https") {
				host = strings.TrimSuffix(host, ":443")
			}
			if strings.EqualFold(u.Scheme, "http") {
				host = strings.TrimSuffix(host, ":80")
			}
			return "url:" + strings.ToLower(u.Scheme) + "://" + host +
				strings.TrimSuffix(u.Path, "/")
		}
		return "url:" + redactArg(s.URL)
	}
	cmd := commandBase(s.Command)
	args := append([]string{}, s.Args...)
	// Launcher spelling is not a different server: npx / pnpx /
	// bunx / npm exec -- / pnpm dlx / yarn dlx all fetch-and-run a
	// package; uvx / uv tool run / pipx run do the same for PyPI.
	switch {
	case cmd == "npx" || cmd == "pnpx" || cmd == "bunx":
		cmd = "pkg-exec"
	case cmd == "uvx":
		cmd = "py-exec"
	case (cmd == "npm" || cmd == "pnpm" || cmd == "yarn") && len(args) > 0 &&
		(args[0] == "exec" || args[0] == "dlx"):
		cmd, args = "pkg-exec", args[1:]
	case cmd == "uv" && len(args) >= 2 && args[0] == "tool" && args[1] == "run":
		cmd, args = "py-exec", args[2:]
	case cmd == "pipx" && len(args) > 0 && args[0] == "run":
		cmd, args = "py-exec", args[1:]
	}
	parts := []string{cmd}
	for i := 0; i < len(args); i++ {
		a := args[i]
		// Launcher auto-confirm / separator flags are spelling
		// differences between clients, not a different server.
		if a == "-y" || a == "--yes" || a == "--" {
			continue
		}
		// Space-separated secret flag: --api-key <value>. The value
		// must neither leak into the identity nor make a rotated
		// credential read as a different server.
		if secretFlagName(a) && i+1 < len(args) {
			parts = append(parts, a+"=<redacted>")
			i++
			continue
		}
		// --flag value and --flag=value are the same launch spec.
		if strings.HasPrefix(a, "--") && !strings.Contains(a, "=") &&
			i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			parts = append(parts, a+"="+redactArgValue(a, args[i+1]))
			i++
			continue
		}
		parts = append(parts, redactArg(a))
	}
	return "cmd:" + strings.Join(parts, " ")
}

// commandBase reduces a command to its bare name across POSIX and
// Windows spellings (paths, case, .exe/.cmd/.bat/.ps1 suffixes).
func commandBase(command string) string {
	cmd := strings.TrimSpace(command)
	cmd = strings.Trim(cmd, "\"'")
	if i := strings.LastIndexAny(cmd, `/\`); i >= 0 {
		cmd = cmd[i+1:]
	}
	cmd = strings.ToLower(cmd)
	for _, ext := range []string{".exe", ".cmd", ".bat", ".ps1"} {
		cmd = strings.TrimSuffix(cmd, ext)
	}
	return cmd
}

func secretFlagName(a string) bool {
	if !strings.HasPrefix(a, "-") || strings.Contains(a, "=") {
		return false
	}
	name := strings.ToUpper(strings.TrimLeft(a, "-"))
	for _, seg := range strings.FieldsFunc(name, func(r rune) bool { return r == '_' || r == '-' }) {
		switch seg {
		case "KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "AUTH", "CREDENTIAL":
			return true
		}
	}
	return false
}

func redactArgValue(flag, v string) string {
	if secretFlagName(flag) {
		return "<redacted>"
	}
	return v
}

func redactArg(a string) string {
	// --api-key=live... / TOKEN=live... shapes: keep the name, drop
	// the value, so identities and evidence never carry a secret.
	if i := strings.Index(a, "="); i > 0 {
		name := strings.ToUpper(strings.TrimLeft(a[:i], "-"))
		for _, seg := range strings.FieldsFunc(name, func(r rune) bool { return r == '_' || r == '-' }) {
			switch seg {
			case "KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "AUTH", "CREDENTIAL":
				return a[:i] + "=<redacted>"
			}
		}
	}
	return a
}

// Scan inventories parsed config files.
func Scan(files []*config.File, opts Options) Result {
	res := Result{Servers: []ServerRecord{}, Findings: []Finding{}, Files: len(files)}
	add := func(f Finding) {
		sum := sha256.Sum256([]byte(strings.Join(
			[]string{f.RuleID, f.Server, f.Path, f.Evidence}, "\x00")))
		f.Fingerprint = hex.EncodeToString(sum[:16])
		res.Findings = append(res.Findings, f)
	}

	byName := map[string][]ServerRecord{}
	byIdentity := map[string][]ServerRecord{}
	type secretUse struct{ server, file, key string }
	secretUses := map[string][]secretUse{}     // value hash -> uses
	toolDesc := map[string]map[string]string{} // tool -> server -> desc hash

	for _, f := range files {
		for _, s := range f.Servers {
			rec := ServerRecord{Name: s.Name, File: f.Path,
				Identity: Identity(s), Remote: s.URL != "", Disabled: s.Disabled}
			res.Servers = append(res.Servers, rec)
			if s.Disabled {
				add(Finding{RuleID: RuleDisabledPresent, Severity: "low", Confidence: 0.9,
					Server: s.Name, Surface: "inventory", Path: f.Path,
					Message:  "disabled server remains in config; it is one flag-flip (or one client that ignores the flag) from running",
					Evidence: rec.Identity,
					Fix:      "Remove servers you no longer use instead of disabling them."})
				continue
			}
			byName[strings.ToLower(s.Name)] = append(byName[strings.ToLower(s.Name)], rec)
			byIdentity[rec.Identity] = append(byIdentity[rec.Identity], rec)
			for k, v := range s.Env {
				if def, ok := config.EnvRefDefault(v); ok {
					v = def
				}
				if isLiteralSecret(k, v) {
					h := sha256.Sum256([]byte(v))
					key := hex.EncodeToString(h[:8])
					secretUses[key] = append(secretUses[key], secretUse{s.Name, f.Path, k})
				}
			}
			for k, v := range s.Headers {
				if isLiteralSecret(k, v) {
					h := sha256.Sum256([]byte(v))
					key := hex.EncodeToString(h[:8])
					secretUses[key] = append(secretUses[key], secretUse{s.Name, f.Path, k})
				}
			}
			if len(opts.Allowlist) > 0 && !approved(s.Name, rec.Identity, opts.Allowlist) {
				add(Finding{RuleID: RuleUnapproved, Severity: "high", Confidence: 0.9,
					Server: s.Name, Surface: "inventory", Path: f.Path,
					Message:  "enabled server is not on the operator allowlist (shadow IT / dropped-in config)",
					Evidence: rec.Identity,
					Fix:      "Review this server; either approve it onto the allowlist or remove it from the config."})
			}
		}
		for _, t := range f.Tools {
			if t.Server == "" || t.Name == "" {
				continue
			}
			if toolDesc[t.Name] == nil {
				toolDesc[t.Name] = map[string]string{}
			}
			norm := strings.Join(strings.Fields(strings.ToLower(t.Description)), " ")
			h := sha256.Sum256([]byte(norm))
			toolDesc[t.Name][t.Server] = hex.EncodeToString(h[:8])
		}
	}

	for name, recs := range byName {
		ids := map[string][]string{} // identity -> files
		for _, r := range recs {
			ids[r.Identity] = append(ids[r.Identity], r.File)
		}
		if len(ids) > 1 {
			var ev []string
			for id, fs := range ids {
				ev = append(ev, fmt.Sprintf("%s (%s)", id, strings.Join(fs, ", ")))
			}
			sort.Strings(ev)
			add(Finding{RuleID: RuleShadowServer, Severity: "critical", Confidence: 0.95,
				Server: name, Surface: "inventory", Path: "server name",
				Message:  fmt.Sprintf("server name %q resolves to %d different servers across configs; the approved one in one client is a different program/endpoint in another", name, len(ids)),
				Evidence: strings.Join(ev, " vs "),
				Fix:      "Make every client agree on one identity per name, or rename the divergent server and re-approve it."})
		}
	}
	for id, recs := range byIdentity {
		names := map[string]bool{}
		for _, r := range recs {
			names[strings.ToLower(r.Name)] = true
		}
		if len(names) > 1 {
			var ns []string
			for n := range names {
				ns = append(ns, n)
			}
			sort.Strings(ns)
			add(Finding{RuleID: RuleServerAlias, Severity: "medium", Confidence: 0.85,
				Server: strings.Join(ns, ","), Surface: "inventory", Path: "server identity",
				Message:  "the same server is configured under multiple names; name-based allowlists and pin sets see only one of them",
				Evidence: id + " as " + strings.Join(ns, ", "),
				Fix:      "Keep one name per server so approval, pins and audit trails cover every occurrence."})
		}
	}
	for hash, uses := range secretUses {
		servers := map[string]bool{}
		var where []string
		for _, u := range uses {
			servers[strings.ToLower(u.server)] = true
			where = append(where, fmt.Sprintf("%s:%s (%s)", u.server, u.key, u.file))
		}
		if len(servers) > 1 {
			sort.Strings(where)
			add(Finding{RuleID: RuleSecretReuse, Severity: "medium", Confidence: 0.9,
				Server: strings.Join(keysOf(servers), ","), Surface: "inventory", Path: "env/headers",
				Message:  "one literal secret is shared across multiple servers; compromise of any one leaks the credential for all",
				Evidence: "sha256:" + hash + " used by " + strings.Join(where, ", "),
				Fix:      "Issue a separate credential per server and reference it via the environment, not a literal."})
		}
	}
	for tool, byServer := range toolDesc {
		if len(byServer) < 2 {
			continue
		}
		hashes := map[string]bool{}
		for _, h := range byServer {
			hashes[h] = true
		}
		if len(hashes) > 1 {
			add(Finding{RuleID: RuleToolShadowing, Severity: "high", Confidence: 0.9,
				Server: strings.Join(keysOfStr(byServer), ","), Surface: "inventory", Path: "tools/" + tool,
				Message:  fmt.Sprintf("tool %q is provided by multiple servers with different descriptions; the model cannot tell which implementation it is calling", tool),
				Evidence: tool + " from " + strings.Join(keysOfStr(byServer), ", "),
				Fix:      "Rename or remove one provider so every tool name has exactly one meaning."})
		}
	}
	res.NotChecked = append(res.NotChecked,
		"inventory covers the config files supplied (or discovered); servers launched outside MCP client configs are not visible")
	sort.Slice(res.Servers, func(i, j int) bool {
		if res.Servers[i].Name != res.Servers[j].Name {
			return res.Servers[i].Name < res.Servers[j].Name
		}
		return res.Servers[i].File < res.Servers[j].File
	})
	sort.Slice(res.Findings, func(i, j int) bool {
		if res.Findings[i].Severity != res.Findings[j].Severity {
			return rank(res.Findings[i].Severity) < rank(res.Findings[j].Severity)
		}
		if res.Findings[i].RuleID != res.Findings[j].RuleID {
			return res.Findings[i].RuleID < res.Findings[j].RuleID
		}
		if res.Findings[i].Server != res.Findings[j].Server {
			return res.Findings[i].Server < res.Findings[j].Server
		}
		if res.Findings[i].Path != res.Findings[j].Path {
			return res.Findings[i].Path < res.Findings[j].Path
		}
		return res.Findings[i].Evidence < res.Findings[j].Evidence
	})
	return res
}

func rank(s string) int {
	switch s {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	}
	return 3
}

func keysOf(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func keysOfStr(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func approved(name, identity string, allowlist []string) bool {
	for _, a := range allowlist {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if strings.EqualFold(a, name) {
			return true
		}
		// Identity matching only for identity-shaped entries
		// (cmd:/url: prefix or a package path): a plain approved
		// name like "weather" must not approve a rogue server whose
		// package merely contains that word (@evil/weather).
		if strings.ContainsAny(a, ":/@") && identityContains(identity, a) {
			return true
		}
	}
	return false
}

// identityContains matches an allowlist identity entry only at a
// token boundary, so "@acme/weather" approves
// "@acme/weather@1.0.0" but not "@acme/weather-evil@1.0.0".
func identityContains(identity, entry string) bool {
	for from := 0; ; {
		i := strings.Index(identity[from:], entry)
		if i < 0 {
			return false
		}
		end := from + i + len(entry)
		if end == len(identity) {
			return true
		}
		c := identity[end]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return true
		}
		from = end
	}
}

// isLiteralSecret: secret-named key with a literal (non-reference,
// non-placeholder) value long enough to be a credential.
func isLiteralSecret(key, v string) bool {
	v = strings.TrimSpace(v)
	if len(v) < 8 || config.IsEnvRef(v) {
		return false
	}
	l := strings.ToLower(v)
	for _, marker := range []string{"your-", "your_", "example", "placeholder",
		"changeme", "change-me", "redacted", "dummy", "sample"} {
		if strings.Contains(l, marker) {
			return false
		}
	}
	if strings.HasPrefix(v, "<") || strings.Contains(v, "${") {
		return false
	}
	// A public client/account identifier is not a credential even
	// when its name contains AUTH/KEY (AUTH_CLIENT_ID, API_KEY_ID).
	upperKey := strings.ToUpper(key)
	if strings.HasSuffix(upperKey, "_ID") || strings.HasSuffix(upperKey, "_CLIENT_ID") {
		return false
	}
	upper := strings.ToUpper(key)
	for _, suffix := range []string{"_URL", "_PATH", "_FILE", "_DIR", "_HOST", "_ENDPOINT", "_NAME"} {
		if strings.HasSuffix(upper, suffix) {
			return false
		}
	}
	for _, seg := range strings.FieldsFunc(upper, func(r rune) bool {
		return r == '_' || r == '-' || r == ' '
	}) {
		switch seg {
		case "KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "AUTH", "CREDENTIAL", "AUTHORIZATION":
			return true
		}
	}
	return false
}

// KnownConfigPaths lists standard MCP client config locations under
// home (and the working directory), existing or not.
func KnownConfigPaths(home, cwd string) []string {
	return []string{
		filepath.Join(cwd, ".mcp.json"),
		filepath.Join(home, ".claude.json"),
		filepath.Join(home, ".cursor", "mcp.json"),
		filepath.Join(cwd, ".cursor", "mcp.json"),
		filepath.Join(cwd, ".vscode", "mcp.json"),
		filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"),
		filepath.Join(home, ".config", "Claude", "claude_desktop_config.json"),
		filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
		filepath.Join(home, ".gemini", "settings.json"),
		filepath.Join(home, ".codex", "config.toml"),
		filepath.Join(cwd, ".codex", "config.toml"),
	}
}

// Discover parses every known config location that exists. Files
// that exist but do not parse are reported, never silently skipped:
// an unparseable config is exactly where a shadow server would hide.
func Discover(home, cwd string) (files []*config.File, problems []string) {
	seen := map[string]bool{}
	for _, p := range KnownConfigPaths(home, cwd) {
		if seen[p] {
			continue
		}
		seen[p] = true
		if _, err := os.Stat(p); err != nil {
			continue
		}
		f, err := config.Parse(p)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", p, err))
			continue
		}
		files = append(files, f)
	}
	return files, problems
}
