package config

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Minimal TOML subset for Codex-style config (~/.codex/config.toml):
//
//	[mcp_servers.github]
//	command = "npx"
//	args = ["-y", "server@1.2.3"]   (multi-line arrays supported)
//	url = "https://..."
//	bearer_token_env_var = "TOKEN"  (auth via env var, not a literal)
//	[mcp_servers.github.env]
//	TOKEN = "${TOKEN}"
//	[mcp_servers.github.http_headers]
//	Authorization = "Bearer ${TOKEN}"
//	[mcp_servers.github.env_http_headers]
//	X-Api-Key = "API_KEY_ENV_VAR"   (value is an env var NAME)
//
// Dotted keys (env.TOKEN = "..."), inline tables, single-quoted literal
// strings and quoted dotted server names ("my.server") are handled.
// Only string / string-array values inside mcp_servers tables are read;
// everything else is ignored, never executed.
func parseTOML(path string, data []byte) (*File, error) {
	f := &File{Path: path}
	servers := map[string]*Server{}
	var current *Server
	var section []string
	for _, raw := range logicalLines(string(data)) {
		line := strings.TrimSpace(stripComment(raw))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") && !strings.HasPrefix(line, "[[") {
			section = splitDotted(strings.TrimSpace(line[1 : len(line)-1]))
			current = nil
			if len(section) >= 2 && section[0] == "mcp_servers" {
				name := section[1]
				if servers[name] == nil {
					servers[name] = &Server{Name: name, Env: map[string]string{}, Headers: map[string]string{}}
				}
				current = servers[name]
			}
			continue
		}
		if current == nil {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		keyParts := splitDotted(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		sub := ""
		if len(section) > 2 {
			sub = section[2]
		}
		// Dotted key inside the server table: env.TOKEN = "..."
		if sub == "" && len(keyParts) > 1 {
			sub, keyParts = keyParts[0], keyParts[1:]
		}
		key = strings.Join(keyParts, ".")
		switch {
		case sub == "env":
			current.Env[key] = tomlString(val)
		case sub == "http_headers" || sub == "headers":
			current.Headers[key] = tomlString(val)
		case sub == "env_http_headers":
			// Value names an env var; record as a reference so it counts
			// as auth present without looking like a literal secret.
			current.Headers[key] = "${" + tomlString(val) + "}"
		case key == "command":
			current.Command = tomlString(val)
		case key == "url":
			current.URL = tomlString(val)
		case key == "args":
			current.Args = tomlStringArray(val)
		case key == "env" && strings.HasPrefix(val, "{"):
			for k, v := range tomlInlineTable(val) {
				current.Env[k] = v
			}
		case (key == "http_headers" || key == "headers") && strings.HasPrefix(val, "{"):
			for k, v := range tomlInlineTable(val) {
				current.Headers[k] = v
			}
		case key == "env_http_headers" && strings.HasPrefix(val, "{"):
			for k, v := range tomlInlineTable(val) {
				current.Headers[k] = "${" + v + "}"
			}
		case key == "bearer_token_env_var":
			current.Headers["Authorization"] = "Bearer ${" + tomlString(val) + "}"
		case key == "enabled":
			current.Disabled = val == "false"
		case key == "disabled":
			current.Disabled = val == "true"
		}
	}
	names := make([]string, 0, len(servers))
	for n := range servers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		f.Servers = append(f.Servers, *servers[n])
	}
	if len(f.Servers) == 0 {
		return nil, fmt.Errorf("%s: no [mcp_servers.*] tables found", path)
	}
	return f, nil
}

// logicalLines joins physical lines while brackets/braces are unbalanced
// or a multi-line basic string (""") is open, so a multi-line args array
// is one logical line instead of being silently dropped.
func logicalLines(data string) []string {
	var out []string
	var cur strings.Builder
	depth := 0
	for _, phys := range strings.Split(data, "\n") {
		if cur.Len() > 0 {
			cur.WriteByte('\n')
		}
		cur.WriteString(phys)
		depth += bracketDelta(stripComment(phys))
		if depth <= 0 && !strings.Contains(cur.String(), `"""`) ||
			depth <= 0 && strings.Count(cur.String(), `"""`)%2 == 0 {
			out = append(out, cur.String())
			cur.Reset()
			depth = 0
		}
	}
	if strings.TrimSpace(cur.String()) != "" {
		out = append(out, cur.String())
	}
	return out
}

func bracketDelta(line string) int {
	d := 0
	inD, inS, esc := false, false, false
	for _, r := range line {
		switch {
		case esc:
			esc = false
		case inD && r == '\\':
			esc = true
		case inD:
			if r == '"' {
				inD = false
			}
		case inS:
			if r == '\'' {
				inS = false
			}
		case r == '"':
			inD = true
		case r == '\'':
			inS = true
		case r == '[' || r == '{':
			d++
		case r == ']' || r == '}':
			d--
		}
	}
	return d
}

// splitDotted splits a dotted key/section on '.' outside quotes, unquoting
// each segment: mcp_servers."my.server".env -> [mcp_servers my.server env].
func splitDotted(s string) []string {
	var parts []string
	var cur strings.Builder
	inD, inS := false, false
	for _, r := range s {
		switch {
		case r == '"' && !inS:
			inD = !inD
		case r == '\'' && !inD:
			inS = !inS
		case r == '.' && !inD && !inS:
			parts = append(parts, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	parts = append(parts, strings.TrimSpace(cur.String()))
	return parts
}

func stripComment(line string) string {
	inD, inS, esc := false, false, false
	for i, r := range line {
		switch {
		case esc:
			esc = false
		case inD && r == '\\':
			esc = true
		case inD:
			if r == '"' {
				inD = false
			}
		case inS:
			if r == '\'' {
				inS = false
			}
		case r == '"':
			inD = true
		case r == '\'':
			inS = true
		case r == '#':
			return line[:i]
		}
	}
	return line
}

func tomlString(v string) string {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, `"""`) && strings.HasSuffix(v, `"""`) && len(v) >= 6 {
		inner := v[3 : len(v)-3]
		if unq, err := strconv.Unquote(`"` + strings.ReplaceAll(inner, "\n", `\n`) + `"`); err == nil {
			return unq
		}
		return inner
	}
	if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
		return v[1 : len(v)-1] // literal string: no escapes
	}
	if len(v) >= 2 && v[0] == '"' {
		if unq, err := strconv.Unquote(v); err == nil {
			return unq
		}
		return strings.Trim(v, `"`)
	}
	return v
}

func tomlStringArray(v string) []string {
	v = strings.TrimSpace(v)
	v = strings.TrimSuffix(strings.TrimPrefix(v, "["), "]")
	var out []string
	for _, part := range splitTopLevel(v) {
		if strings.TrimSpace(part) != "" {
			out = append(out, tomlString(part))
		}
	}
	return out
}

func tomlInlineTable(v string) map[string]string {
	out := map[string]string{}
	v = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(v), "{"), "}"))
	for _, pair := range splitTopLevel(v) {
		k, val, ok := strings.Cut(pair, "=")
		if ok {
			out[strings.Join(splitDotted(strings.TrimSpace(k)), ".")] = tomlString(val)
		}
	}
	return out
}

// splitTopLevel splits on commas outside any quoted string.
func splitTopLevel(v string) []string {
	var out []string
	var cur strings.Builder
	inD, inS, esc := false, false, false
	for _, r := range v {
		switch {
		case esc:
			esc = false
			cur.WriteRune(r)
		case inD && r == '\\':
			esc = true
			cur.WriteRune(r)
		case r == '"' && !inS:
			inD = !inD
			cur.WriteRune(r)
		case r == '\'' && !inD:
			inS = !inS
			cur.WriteRune(r)
		case r == ',' && !inD && !inS:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	out = append(out, cur.String())
	return out
}
