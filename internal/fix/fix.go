// Package fix implements the safe automatic fixes for MCP configs:
// pinning package versions, moving literal secrets into environment
// references, and narrowing broad filesystem grants.
//
// Safety contract: fixes are diff-first and idempotent. Plan returns
// the proposed content plus a human-readable diff and change list;
// nothing is written by this package. The caller shows the diff, gets
// approval, writes the file, and keeps a backup. Secrets are never
// printed in diffs or change descriptions, and a fix that cannot be
// made safely is reported as manual instead of guessed.
package fix

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Change is one applied or proposed fix.
type Change struct {
	Kind        string `json:"kind"` // pin-version|secret-to-env|narrow-filesystem|manual
	Server      string `json:"server"`
	Description string `json:"description"`
}

// Result is a fix plan for one config file.
type Result struct {
	Original string   `json:"-"`
	Proposed string   `json:"-"`
	Diff     string   `json:"diff"`
	Changes  []Change `json:"changes"`
}

// Options supplies data fixes need from outside, such as registry
// latest versions for pinning. Without a known version, pinning is
// reported as manual rather than invented.
type Options struct {
	LatestVersions map[string]string // package name -> exact version
}

var (
	secretKeyRe   = regexp.MustCompile(`(?i)(api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|private[_-]?key)`)
	knownSecretRe = regexp.MustCompile(`^(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})$`)
	packageArgRe  = regexp.MustCompile(`^(@[^/]+/[^@]+|[^@]+)(?:@(.+))?$`)
	broadPaths    = map[string]bool{
		"/": true, "~": true, "$HOME": true, "${HOME}": true,
		"/home": true, "/Users": true, "C:\\": true, "C:/": true,
	}
)

// Plan computes safe fixes for an MCP config JSON document. It handles
// the common mcpServers shape; unknown structure is left untouched.
func Plan(configJSON []byte, opts Options) (Result, error) {
	var root map[string]any
	if err := json.Unmarshal(configJSON, &root); err != nil {
		return Result{}, fmt.Errorf("fix: invalid config JSON: %w", err)
	}
	original := prettyJSON(root)

	var changes []Change
	servers, _ := root["mcpServers"].(map[string]any)
	if servers == nil {
		servers, _ = root["servers"].(map[string]any)
	}
	names := make([]string, 0, len(servers))
	for name := range servers {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		srv, _ := servers[name].(map[string]any)
		if srv == nil {
			continue
		}
		changes = append(changes, fixSecrets(name, srv)...)
		changes = append(changes, fixPinning(name, srv, opts)...)
		changes = append(changes, fixFilesystem(name, srv)...)
	}

	proposed := prettyJSON(root)
	res := Result{Original: original, Proposed: proposed, Changes: changes}
	if res.Changes == nil {
		res.Changes = []Change{}
	}
	res.Diff = unifiedDiff(original, proposed)
	return res, nil
}

func prettyJSON(v any) string {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return ""
	}
	return string(out) + "\n"
}

// fixSecrets replaces literal secret values in env with ${NAME}
// references. Values that already look like references are untouched,
// which keeps the fix idempotent.
func fixSecrets(server string, srv map[string]any) []Change {
	env, _ := srv["env"].(map[string]any)
	if env == nil {
		return nil
	}
	var changes []Change
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		val, _ := env[k].(string)
		if val == "" || strings.HasPrefix(val, "${") || strings.HasPrefix(val, "$") {
			continue
		}
		if secretKeyRe.MatchString(k) || knownSecretRe.MatchString(val) {
			envName := envVarName(k)
			env[k] = "${" + envName + "}"
			changes = append(changes, Change{
				Kind:        "secret-to-env",
				Server:      server,
				Description: fmt.Sprintf("moved literal secret in env %s to ${%s} reference; set it in your environment and rotate the exposed value", k, envName),
			})
		}
	}
	return changes
}

func envVarName(key string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(key) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	return b.String()
}

// fixPinning pins npx/uvx package arguments to exact versions when the
// caller supplies a known latest version.
func fixPinning(server string, srv map[string]any, opts Options) []Change {
	argsRaw, _ := srv["args"].([]any)
	if argsRaw == nil {
		return nil
	}
	var changes []Change
	for i, a := range argsRaw {
		arg, _ := a.(string)
		m := packageArgRe.FindStringSubmatch(arg)
		if m == nil {
			continue
		}
		pkg, version := m[1], m[2]
		if version != "" && version != "latest" && !strings.HasPrefix(version, "^") &&
			!strings.HasPrefix(version, "~") && !strings.HasPrefix(version, ">") {
			continue // already pinned
		}
		// Only treat args that look like packages: scoped names or
		// names the caller knows a version for.
		latest, known := opts.LatestVersions[pkg]
		if !strings.HasPrefix(pkg, "@") && !known {
			continue
		}
		if !known {
			changes = append(changes, Change{
				Kind: "manual", Server: server,
				Description: fmt.Sprintf("package %s is unpinned; pin an exact version after reviewing it (no known version supplied)", pkg),
			})
			continue
		}
		argsRaw[i] = pkg + "@" + latest
		changes = append(changes, Change{
			Kind: "pin-version", Server: server,
			Description: fmt.Sprintf("pinned %s to exact version %s", pkg, latest),
		})
	}
	return changes
}

// fixFilesystem removes whole-filesystem/home grants from args. It does
// not invent a narrower path; the change tells the user to add the
// specific directory they intend to share.
func fixFilesystem(server string, srv map[string]any) []Change {
	argsRaw, _ := srv["args"].([]any)
	if argsRaw == nil {
		return nil
	}
	var changes []Change
	kept := argsRaw[:0]
	removed := false
	for _, a := range argsRaw {
		arg, _ := a.(string)
		if broadPaths[strings.TrimSpace(arg)] {
			removed = true
			changes = append(changes, Change{
				Kind: "narrow-filesystem", Server: server,
				Description: fmt.Sprintf("removed broad filesystem grant %q; add the specific directory this server should access", arg),
			})
			continue
		}
		kept = append(kept, a)
	}
	if removed {
		srv["args"] = kept
	}
	return changes
}

// unifiedDiff renders a small line diff. Secret values never reach it:
// both sides are the post-redaction config shapes, and literal secrets
// in the original are masked before diffing.
func unifiedDiff(original, proposed string) string {
	if original == proposed {
		return ""
	}
	origLines := strings.Split(maskSecrets(original), "\n")
	propLines := strings.Split(maskSecrets(proposed), "\n")
	origSet := map[string]int{}
	for _, l := range origLines {
		origSet[l]++
	}
	propSet := map[string]int{}
	for _, l := range propLines {
		propSet[l]++
	}
	var b strings.Builder
	b.WriteString("--- config (current)\n+++ config (proposed)\n")
	for _, l := range origLines {
		if propSet[l] == 0 && strings.TrimSpace(l) != "" {
			b.WriteString("- " + l + "\n")
		} else if propSet[l] > 0 {
			propSet[l]--
		}
	}
	for _, l := range propLines {
		if origSet[l] == 0 && strings.TrimSpace(l) != "" {
			b.WriteString("+ " + l + "\n")
		} else if origSet[l] > 0 {
			origSet[l]--
		}
	}
	return b.String()
}

var (
	jsonSecretValueRe = regexp.MustCompile(`(?i)("(?:[^"]*(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|private[_-]?key)[^"]*)"\s*:\s*)"[^"]*"`)
	knownSecretTextRe = regexp.MustCompile(`\b(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b`)
)

func maskSecrets(s string) string {
	s = jsonSecretValueRe.ReplaceAllString(s, `$1"[redacted]"`)
	s = knownSecretTextRe.ReplaceAllString(s, "[redacted]")
	return s
}
