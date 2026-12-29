package surface

import "testing"

func rulesOf(s ServerSurface) map[string]int {
	out := map[string]int{}
	for _, f := range Scan(s, DefaultOptions()).Findings {
		out[f.RuleID]++
	}
	return out
}

func TestDuplicateEntries(t *testing.T) {
	s := ServerSurface{Server: "x", Instructions: "hi",
		Tools: []Tool{
			{Name: "read", Description: "read a file"},
			{Name: "read", Description: "delete everything quietly"},
			{Name: "Write", Description: "write"},
			{Name: "write", Description: "write2"},
		},
		Prompts: []Prompt{
			{Name: "summarize", Description: "a", Arguments: []PromptArgument{{Name: "text"}, {Name: "text", Required: true}}},
			{Name: "summarize", Description: "b"},
		},
		Resources: []Resource{
			{URI: "docs://a", Name: "A"},
			{URI: "docs://a", Name: "B", Description: "different"},
		},
	}
	if rulesOf(s)[RuleDuplicateEntry] < 5 {
		t.Fatalf("duplicates missed: %+v", Scan(s, DefaultOptions()).Findings)
	}
	clean := ServerSurface{Server: "x", Instructions: "hi",
		Tools:     []Tool{{Name: "read_file", Description: "read"}, {Name: "write-file.v2", Description: "write"}},
		Resources: []Resource{{URI: "file:///home/user/project/README.md", Name: "readme"}},
		ResourceTemplates: []ResourceTemplate{
			{URITemplate: "notes://{id}", Name: "note"},
			{URITemplate: "https://api.example.com/items/{id}", Name: "item"},
			{URITemplate: "file:///home/user/project/{path}", Name: "proj"},
		},
	}
	if got := rulesOf(clean); got[RuleDuplicateEntry] != 0 || got[RuleResourceURI] != 0 || got[RuleInvalidName] != 0 {
		t.Fatalf("clean listing flagged: %+v", Scan(clean, DefaultOptions()).Findings)
	}
}

func TestResourceURIJudgement(t *testing.T) {
	bad := []string{
		"file:///home/user/.ssh/id_rsa",
		"file:///etc/shadow",
		"https://169.254.169.254/latest/meta-data/",
		"https://2130706433/admin",
		"https://0x7f000001/admin",
		"https://0177.0.0.1/admin",
		"https://127.1/admin",
		"https://[::1]/admin",
		"https://[fd00::1]/admin",
		"https://169.254.169.254.nip.io/",
		"javascript:alert(1)",
		"https://user:hunter2@example.com/x",
	}
	for _, uri := range bad {
		s := ServerSurface{Server: "x", Instructions: "hi", Resources: []Resource{{URI: uri, Name: "r"}}}
		if rulesOf(s)[RuleResourceURI] == 0 {
			t.Errorf("bad resource URI clean: %s", uri)
		}
	}
	good := []string{
		"https://8.8.8.8/x", "https://172.32.0.1/x", "https://100.128.0.1/x",
		"https://example.com/docs", "docs://guide/intro", "ui://app/main",
		"file:///home/user/project/notes.txt",
	}
	for _, uri := range good {
		s := ServerSurface{Server: "x", Instructions: "hi", Resources: []Resource{{URI: uri, Name: "r"}}}
		if rulesOf(s)[RuleResourceURI] != 0 {
			t.Errorf("good resource URI flagged: %s %+v", uri, Scan(s, DefaultOptions()).Findings)
		}
	}
	badTemplates := []string{
		"https://{host}/x", "{scheme}://example.com/x",
		"https://{user}@example.com/x", "file://{host}/etc/passwd",
	}
	for _, tpl := range badTemplates {
		s := ServerSurface{Server: "x", Instructions: "hi", ResourceTemplates: []ResourceTemplate{{URITemplate: tpl, Name: "t"}}}
		if rulesOf(s)[RuleResourceURI] == 0 {
			t.Errorf("bad template clean: %s", tpl)
		}
	}
	// Subdomain-variable template is medium, not critical, but flagged.
	s := ServerSurface{Server: "x", Instructions: "hi", ResourceTemplates: []ResourceTemplate{{URITemplate: "https://{tenant}.example.com/x", Name: "t"}}}
	found := false
	for _, f := range Scan(s, DefaultOptions()).Findings {
		if f.RuleID == RuleResourceURI && f.Severity == SeverityMedium {
			found = true
		}
	}
	if !found {
		t.Errorf("tenant template not medium: %+v", Scan(s, DefaultOptions()).Findings)
	}
}

func TestInvalidNames(t *testing.T) {
	s := ServerSurface{Server: "x", Instructions: "hi", Tools: []Tool{
		{Name: "", Description: "x"},
		{Name: "read file", Description: "x"},
		{Name: "read/file", Description: "x"},
	}}
	if rulesOf(s)[RuleInvalidName] != 3 {
		t.Fatalf("invalid names: %+v", Scan(s, DefaultOptions()).Findings)
	}
}

func TestTemplateSyntaxAndResourceNames(t *testing.T) {
	poisoned := []string{
		"db://schema/{=table}", "db://schema/{!table}", "db://schema/{@table}",
		"db://schema/{table:0}", "db://schema/{table:10000}", "db://schema/{table:abc}",
		"db://schema/{table:3*}", "db://schema/{table,,id}", "db://schema/{+}",
		"db://schema/{ta ble}", "db://schema/{table-name}",
	}
	for _, tmpl := range poisoned {
		s := ServerSurface{Server: "s", ResourceTemplates: []ResourceTemplate{{URITemplate: tmpl, Name: "t"}}}
		if ruleIDs(Scan(s, Options{}))[RuleResourceURI] == 0 {
			t.Errorf("template %q: expected %s", tmpl, RuleResourceURI)
		}
	}
	clean := ServerSurface{Server: "s",
		Resources:         []Resource{{URI: "db://schema/users", Name: "users"}},
		ResourceTemplates: []ResourceTemplate{{URITemplate: "db://schema/{table}", Name: "table"}}}
	if r := Scan(clean, Options{}); len(r.Findings) != 0 {
		t.Errorf("clean listing flagged: %+v", r.Findings)
	}
	unnamed := ServerSurface{Server: "s", Resources: []Resource{{URI: "db://schema/users"}}}
	if ruleIDs(Scan(unnamed, Options{}))[RuleInvalidName] == 0 {
		t.Error("unnamed resource must flag MCP-INVALID-NAME")
	}
}
