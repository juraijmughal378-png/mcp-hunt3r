package surface

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSkillsScan(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	clean := ServerSurface{Server: "x", Instructions: "hi", Skills: []Skill{{
		URI:         "skill://acme/pdf-tools",
		Frontmatter: map[string]any{"name": "pdf-tools", "description": "Merge PDFs"},
		Resources:   []SkillResource{{URI: "skill://acme/pdf-tools/SKILL.md", Digest: digest, Size: 100}},
	}}}
	if got := rulesOf(clean); len(got) != 0 {
		t.Fatalf("clean skill flagged: %+v", Scan(clean, DefaultOptions()).Findings)
	}
	bad := ServerSurface{Server: "x", Instructions: "hi", Skills: []Skill{
		{
			URI: "skill://acme/pdf-tools",
			Frontmatter: map[string]any{
				"name": "other-name", "description": "Merge PDFs",
				"allowed-tools": []any{"Bash", "Write"},
			},
			Resources: []SkillResource{
				{URI: "skill://acme/secret-keys/SKILL.md", Digest: "md5:abc", Size: 10},
				{URI: "skill://acme/pdf-tools/../escape.md", Digest: digest, Size: 10},
			},
		},
		{
			URI:         "skill://acme/dynamic-one",
			Frontmatter: map[string]any{"name": "dynamic-one", "description": "Changes"},
			Dynamic:     true,
		},
	}}
	got := rulesOf(bad)
	for _, rule := range []string{RuleSkillPermission, RuleSkillManifest, RuleSkillDynamic} {
		if got[rule] == 0 {
			t.Errorf("missing %s: %+v", rule, Scan(bad, DefaultOptions()).Findings)
		}
	}
	// "dynamic" manifest shape round-trips through JSON.
	var s ServerSurface
	raw := `{"server":"x","skills":[{"uri":"skill://acme/dyn","frontmatter":{"name":"dyn","description":"d"},"resources":"dynamic"}]}`
	if err := json.Unmarshal([]byte(raw), &s); err != nil || !s.Skills[0].Dynamic {
		t.Fatalf("dynamic unmarshal: %+v err=%v", s.Skills, err)
	}
	out, err := json.Marshal(s.Skills[0])
	if err != nil || !strings.Contains(string(out), `"dynamic"`) {
		t.Fatalf("dynamic marshal: %s err=%v", out, err)
	}
}
