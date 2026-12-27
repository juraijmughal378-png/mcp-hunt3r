// Package config parses MCP client configuration files across dialects:
// Claude Code / Claude Desktop / Cursor / Gemini (mcpServers),
// VS Code (servers, JSONC comments/trailing commas, inputs, envFile),
// remote entries (url/httpUrl/serverUrl + headers, requestInit.headers),
// and tools/list dumps for tool-description scanning.
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

type Server struct {
	Name     string            `json:"name"`
	Command  string            `json:"command,omitempty"`
	Args     []string          `json:"args,omitempty"`
	Env      map[string]string `json:"env,omitempty"`
	URL      string            `json:"url,omitempty"`
	Headers  map[string]string `json:"headers,omitempty"`
	Type     string            `json:"type,omitempty"`
	EnvFile  string            `json:"envFile,omitempty"`
	Disabled bool              `json:"disabled,omitempty"`
	OAuth    bool              `json:"oauth,omitempty"`
	Raw      json.RawMessage   `json:"-"`
}

type Tool struct {
	Name         string          `json:"name"`
	Title        string          `json:"title,omitempty"`
	Description  string          `json:"description,omitempty"`
	InputSchema  json.RawMessage `json:"inputSchema,omitempty"`
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
	Icons        json.RawMessage `json:"icons,omitempty"`
	Annotations  json.RawMessage `json:"annotations,omitempty"`
	Meta         json.RawMessage `json:"_meta,omitempty"`
	Server       string          `json:"server,omitempty"`
}

// UnmarshalJSON tolerates dialect aliases: input_schema / parameters for
// the schema, and annotations.title/description carrying extra text that
// is shown to the model (so it must be scanned too).
func (t *Tool) UnmarshalJSON(data []byte) error {
	var raw struct {
		Name         string          `json:"name"`
		Title        string          `json:"title"`
		Description  string          `json:"description"`
		InputSchema  json.RawMessage `json:"inputSchema"`
		InputSnake   json.RawMessage `json:"input_schema"`
		Parameters   json.RawMessage `json:"parameters"`
		OutputSchema json.RawMessage `json:"outputSchema"`
		Icons        json.RawMessage `json:"icons"`
		Annotations  json.RawMessage `json:"annotations"`
		Meta         json.RawMessage `json:"_meta"`
		Server       string          `json:"server"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	t.Name, t.Title, t.Description, t.Server = raw.Name, raw.Title, raw.Description, raw.Server
	t.OutputSchema, t.Icons, t.Annotations, t.Meta = raw.OutputSchema, raw.Icons, raw.Annotations, raw.Meta
	var ann struct {
		Title       string `json:"title"`
		Description string `json:"description"`
	}
	_ = json.Unmarshal(raw.Annotations, &ann)
	t.InputSchema = raw.InputSchema
	if len(t.InputSchema) == 0 {
		t.InputSchema = raw.InputSnake
	}
	if len(t.InputSchema) == 0 {
		t.InputSchema = raw.Parameters
	}
	for _, extra := range []string{ann.Title, ann.Description} {
		if extra != "" && !strings.Contains(t.Description, extra) {
			t.Description = strings.TrimSpace(t.Description + " " + extra)
		}
	}
	return nil
}

// Input is a VS Code "inputs" prompt definition. A password input with a
// literal default is a secret sitting in the config file.
type Input struct {
	ID       string `json:"id"`
	Password bool   `json:"password,omitempty"`
	Default  string `json:"-"`
}

type File struct {
	Path    string
	Servers []Server
	Tools   []Tool
	Inputs  []Input
	// Raw is the (JSONC-stripped) source bytes, retained so scanners
	// can judge raw-wire shapes the decoded form hides, e.g.
	// duplicate JSON keys.
	Raw []byte
}

type rawServer struct {
	Name        string          `json:"name"`
	Command     json.RawMessage `json:"command"`
	Args        json.RawMessage `json:"args"`
	Env         json.RawMessage `json:"env"`
	URL         string          `json:"url"`
	HTTPURL     string          `json:"httpUrl"`
	ServerURL   string          `json:"serverUrl"`
	Headers     json.RawMessage `json:"headers"`
	RequestInit struct {
		Headers json.RawMessage `json:"headers"`
	} `json:"requestInit"`
	Type     string          `json:"type"`
	EnvFile  string          `json:"envFile"`
	Disabled bool            `json:"disabled"`
	Enabled  *bool           `json:"enabled"`
	OAuth    json.RawMessage `json:"oauth"`
	Tools    []Tool          `json:"tools"`
}

func (rs rawServer) toServer(name string) Server {
	if name == "" {
		name = rs.Name
	}
	cmd, cmdArgs := coerceCommand(rs.Command)
	args := append(cmdArgs, coerceArgs(rs.Args)...)
	url := rs.URL
	if url == "" {
		url = rs.HTTPURL
	}
	if url == "" {
		url = rs.ServerURL
	}
	headers := coerceStringMap(rs.Headers)
	for k, v := range coerceStringMap(rs.RequestInit.Headers) {
		if headers == nil {
			headers = map[string]string{}
		}
		if _, ok := headers[k]; !ok {
			headers[k] = v
		}
	}
	disabled := rs.Disabled || (rs.Enabled != nil && !*rs.Enabled)
	return Server{Name: name, Command: cmd, Args: args, Env: coerceStringMap(rs.Env),
		URL: url, Headers: headers, Type: rs.Type, EnvFile: rs.EnvFile,
		Disabled: disabled, OAuth: len(rs.OAuth) > 0 && string(rs.OAuth) != "null" && string(rs.OAuth) != "false"}
}

// coerceCommand accepts "npx" or ["bash","-c","..."].
func coerceCommand(raw json.RawMessage) (string, []string) {
	if len(raw) == 0 {
		return "", nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s, nil
	}
	parts := coerceArgs(raw)
	if len(parts) == 0 {
		return "", nil
	}
	return parts[0], parts[1:]
}

// coerceArgs accepts ["-y","pkg"], "-y pkg", or scalars like [8080,true].
// A type error here must never abort the whole scan: an attacker config
// that one client tolerates should not blind the scanner.
func coerceArgs(raw json.RawMessage) []string {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.Fields(s)
	}
	var arr []json.RawMessage
	if json.Unmarshal(raw, &arr) != nil {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, el := range arr {
		out = append(out, scalarString(el))
	}
	return out
}

func coerceStringMap(raw json.RawMessage) map[string]string {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = scalarString(v)
	}
	return out
}

func scalarString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	// numbers, booleans: keep their literal text ("8080", "true")
	return strings.TrimSpace(string(raw))
}

func Parse(path string) (*File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(strings.ToLower(path), ".toml") {
		return parseTOML(path, data)
	}
	return ParseBytes(path, data)
}

func ParseBytes(path string, data []byte) (*File, error) {
	data = stripJSONC(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	// Bare tools array: [{"name":...}, ...]
	if trimmed := bytes.TrimSpace(data); len(trimmed) > 0 && trimmed[0] == '[' {
		var tools []Tool
		if err := json.Unmarshal(data, &tools); err != nil {
			return nil, fmt.Errorf("%s: invalid JSON: %w", path, err)
		}
		if len(tools) == 0 {
			return nil, fmt.Errorf("%s: no mcpServers/servers/tools found", path)
		}
		return &File{Path: path, Tools: tools, Raw: data}, nil
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("%s: invalid JSON: %w", path, err)
	}
	f := &File{Path: path, Raw: data}
	for _, key := range []string{"mcpServers", "servers"} {
		raw, ok := root[key]
		if !ok {
			continue
		}
		// Object form: {"name": {...}} — the common dialect.
		var servers map[string]rawServer
		if err := json.Unmarshal(raw, &servers); err == nil {
			names := make([]string, 0, len(servers))
			for n := range servers {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				rs := servers[n]
				f.Servers = append(f.Servers, rs.toServer(n))
				for _, t := range rs.Tools {
					t.Server = n
					f.Tools = append(f.Tools, t)
				}
			}
			continue
		}
		// Array form: [{"name":"x", ...}]
		var list []rawServer
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, fmt.Errorf("%s: %s: %w", path, key, err)
		}
		for _, rs := range list {
			s := rs.toServer("")
			f.Servers = append(f.Servers, s)
			for _, t := range rs.Tools {
				t.Server = s.Name
				f.Tools = append(f.Tools, t)
			}
		}
	}
	// VS Code inputs (password defaults are literal secrets).
	var inputs []struct {
		ID       string          `json:"id"`
		Password bool            `json:"password"`
		Default  json.RawMessage `json:"default"`
	}
	if raw, ok := root["inputs"]; ok && json.Unmarshal(raw, &inputs) == nil {
		for _, in := range inputs {
			f.Inputs = append(f.Inputs, Input{ID: in.ID, Password: in.Password,
				Default: scalarString(in.Default)})
		}
	}
	// tools/list dump: {"tools":[...]} or {"result":{"tools":[...]}}
	var dump struct {
		Tools  []Tool `json:"tools"`
		Result struct {
			Tools []Tool `json:"tools"`
		} `json:"result"`
	}
	_ = json.Unmarshal(data, &dump)
	f.Tools = append(f.Tools, dump.Tools...)
	f.Tools = append(f.Tools, dump.Result.Tools...)
	if len(f.Servers) == 0 && len(f.Tools) == 0 {
		return nil, fmt.Errorf("%s: no mcpServers/servers/tools found", path)
	}
	return f, nil
}

// stripJSONC removes // and /* */ comments and trailing commas outside
// strings, so VS Code's JSONC mcp.json parses instead of erroring out
// (an erroring scanner is a bypass). String contents are untouched.
func stripJSONC(data []byte) []byte {
	var out bytes.Buffer
	inStr, esc := false, false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inStr {
			out.WriteByte(c)
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch {
		case c == '"':
			inStr = true
			out.WriteByte(c)
		case c == '/' && i+1 < len(data) && data[i+1] == '/':
			for i < len(data) && data[i] != '\n' {
				i++
			}
			i-- // keep the newline
		case c == '/' && i+1 < len(data) && data[i+1] == '*':
			i += 2
			for i+1 < len(data) && !(data[i] == '*' && data[i+1] == '/') {
				i++
			}
			i++
		case c == ',':
			// trailing comma if next non-space is } or ]
			j := i + 1
			for j < len(data) && (data[j] == ' ' || data[j] == '\t' || data[j] == '\r' || data[j] == '\n') {
				j++
			}
			if j < len(data) && (data[j] == '}' || data[j] == ']') {
				continue
			}
			out.WriteByte(c)
		default:
			out.WriteByte(c)
		}
	}
	return out.Bytes()
}

// IsEnvRef reports whether a value is an environment reference, not a literal.
// Kept permissive for probe: anything reference-shaped is never sent as-is.
func IsEnvRef(v string) bool {
	v = strings.TrimSpace(v)
	return strings.HasPrefix(v, "${") || strings.HasPrefix(v, "$") && len(v) > 1 && !strings.Contains(v, " ")
}

// EnvRefDefault extracts the literal fallback of ${VAR:-default} /
// ${VAR-default}: the default IS a literal secret sitting in the file
// even though the value as a whole is reference-shaped.
func EnvRefDefault(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, "${") || !strings.HasSuffix(v, "}") {
		return "", false
	}
	inner := v[2 : len(v)-1]
	for _, sep := range []string{":-", "-"} {
		if i := strings.Index(inner, sep); i > 0 {
			return inner[i+len(sep):], true
		}
	}
	return "", false
}
