// Package config parses MCP client configuration files across dialects:
// Claude Code / Claude Desktop / Cursor / Gemini (mcpServers),
// VS Code (servers), remote entries (url/httpUrl/serverUrl + headers),
// and tools/list dumps for tool-description scanning.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

type Server struct {
	Name    string            `json:"name"`
	Command string            `json:"command,omitempty"`
	Args    []string          `json:"args,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	URL     string            `json:"url,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Type    string            `json:"type,omitempty"`
	Raw     json.RawMessage   `json:"-"`
}

type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
	Server      string          `json:"server,omitempty"`
}

type File struct {
	Path    string
	Servers []Server
	Tools   []Tool
}

type rawServer struct {
	Command   string            `json:"command"`
	Args      []string          `json:"args"`
	Env       map[string]string `json:"env"`
	URL       string            `json:"url"`
	HTTPURL   string            `json:"httpUrl"`
	ServerURL string            `json:"serverUrl"`
	Headers   map[string]string `json:"headers"`
	Type      string            `json:"type"`
	Tools     []Tool            `json:"tools"`
}

func Parse(path string) (*File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseBytes(path, data)
}

func ParseBytes(path string, data []byte) (*File, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("%s: invalid JSON: %w", path, err)
	}
	f := &File{Path: path}
	for _, key := range []string{"mcpServers", "servers"} {
		raw, ok := root[key]
		if !ok {
			continue
		}
		var servers map[string]rawServer
		if err := json.Unmarshal(raw, &servers); err != nil {
			return nil, fmt.Errorf("%s: %s: %w", path, key, err)
		}
		names := make([]string, 0, len(servers))
		for n := range servers {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			rs := servers[n]
			url := rs.URL
			if url == "" {
				url = rs.HTTPURL
			}
			if url == "" {
				url = rs.ServerURL
			}
			f.Servers = append(f.Servers, Server{Name: n, Command: rs.Command, Args: rs.Args,
				Env: rs.Env, URL: url, Headers: rs.Headers, Type: rs.Type})
			for _, t := range rs.Tools {
				t.Server = n
				f.Tools = append(f.Tools, t)
			}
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

// IsEnvRef reports whether a value is an environment reference, not a literal.
func IsEnvRef(v string) bool {
	v = strings.TrimSpace(v)
	return strings.HasPrefix(v, "${") || strings.HasPrefix(v, "$") && len(v) > 1 && !strings.Contains(v, " ")
}
