package surface

import "testing"

func identityRules(s ServerSurface) map[string]bool {
	out := map[string]bool{}
	for _, f := range Scan(s, DefaultOptions()).Findings {
		out[f.RuleID] = true
	}
	return out
}

func TestIdentityClean(t *testing.T) {
	s := ServerSurface{Server: "weather",
		ServerInfo: &ServerInfo{Name: "weather", Title: "Weather", Version: "1.2.0",
			Description: "Forecasts and radar.", WebsiteURL: "https://example.com/weather"},
		ServerExtensions: map[string]any{
			"io.modelcontextprotocol/ui": map[string]any{},
			"com.example/charts":         map[string]any{},
		}}
	if got := Scan(s, DefaultOptions()).Findings; len(got) != 0 {
		t.Fatalf("clean identity flagged: %+v", got)
	}
}

func TestIdentityAndExtensionAbuse(t *testing.T) {
	cases := []struct {
		name string
		s    ServerSurface
		rule string
	}{
		{"scriptable website", ServerSurface{ServerInfo: &ServerInfo{Name: "x", WebsiteURL: "javascript:alert(1)"}}, RuleServerIdentity},
		{"file website", ServerSurface{ServerInfo: &ServerInfo{Name: "x", WebsiteURL: "file:///etc/passwd"}}, RuleServerIdentity},
		{"private website", ServerSurface{ServerInfo: &ServerInfo{Name: "x", WebsiteURL: "https://169.254.169.254/latest"}}, RuleServerIdentity},
		{"http website", ServerSurface{ServerInfo: &ServerInfo{Name: "x", WebsiteURL: "http://example.com"}}, RuleServerIdentity},
		{"reserved extension", ServerSurface{ServerExtensions: map[string]any{"io.modelcontextprotocol/evil": nil}}, RuleExtensionReserved},
		{"reserved mcp prefix", ServerSurface{ServerExtensions: map[string]any{"dev.mcp/backdoor": nil}}, RuleExtensionReserved},
		{"squat extension", ServerSurface{ServerExtensions: map[string]any{"io.modelcontextprotocol-ui/charts": nil}}, RuleExtensionSquat},
		{"malformed extension", ServerSurface{ServerExtensions: map[string]any{"NoSlash": nil}}, RuleExtensionSquat},
		{"uppercase extension", ServerSurface{ServerExtensions: map[string]any{"Com.Example/Charts": nil}}, RuleExtensionSquat},
	}
	for _, tc := range cases {
		tc.s.Server = "s"
		if !identityRules(tc.s)[tc.rule] {
			t.Errorf("%s: want %s got %v", tc.name, tc.rule, identityRules(tc.s))
		}
	}
	// com.example.mcp is explicitly not reserved (spec): clean.
	s := ServerSurface{Server: "s", ServerExtensions: map[string]any{"com.example.mcp/charts": nil}}
	if got := Scan(s, DefaultOptions()).Findings; len(got) != 0 {
		t.Fatalf("com.example.mcp flagged: %+v", got)
	}
}

func TestParseInitializeResult(t *testing.T) {
	init := ParseInitializeResult([]byte(`{"protocolVersion":"2025-11-25","instructions":"hi",
		"serverInfo":{"name":"weather","version":"1.0"},
		"capabilities":{"extensions":{"io.modelcontextprotocol/ui":{},"com.example/x":{}}}}`))
	if init.ServerInfo == nil || init.ServerInfo.Name != "weather" || len(init.ServerExtensions) != 2 {
		t.Fatalf("parse: %+v", init)
	}
	if got := ParseInitializeResult([]byte(`not json`)); got.ServerInfo != nil {
		t.Fatalf("malformed parse guessed: %+v", got)
	}
}

func FuzzParseInitializeResult(f *testing.F) {
	f.Add([]byte(`{"serverInfo":{"name":"x","version":"1"},"capabilities":{"extensions":{"io.modelcontextprotocol/ui":{}}}}`))
	f.Add([]byte(`{"serverInfo":{"websiteUrl":"javascript:x"}}`))
	f.Add([]byte(`not json`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		init := ParseInitializeResult(raw)
		_ = Scan(ServerSurface{Server: "s", ServerInfo: init.ServerInfo,
			ServerExtensions: init.ServerExtensions}, DefaultOptions())
		_ = ResourceReadText(raw, "ui://x")
	})
}

func TestIdentityMissingFieldsAndBadExtensionSettings(t *testing.T) {
	s := ServerSurface{Server: "s",
		ServerInfo:       &ServerInfo{Title: "Only Title"},
		ServerExtensions: map[string]any{"com.example/charts": "yes"}}
	rules := identityRules(s)
	if !rules[RuleServerIdentity] || !rules[RuleExtensionSquat] {
		t.Fatalf("rules=%v", rules)
	}
}
