package surface

// Skills extension (SEP-2640, io.modelcontextprotocol/skills, beta):
// skills/list entries carry frontmatter (instructional text plus
// permission-widening fields like allowed-tools) and a resource
// manifest with digests. The spec is explicit that skill content is
// untrusted input, allowed-tools must be approval-gated, approval is
// content-bound to the URI+digest set, and a "dynamic" manifest
// cannot be content-bound at all. Digests are same-server and
// unsigned: consistency, not trust.

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

const (
	RuleSkillPermission = "MCP-SKILL-PERMISSION"
	RuleSkillManifest   = "MCP-SKILL-MANIFEST"
	RuleSkillDynamic    = "MCP-SKILL-DYNAMIC"

	maxSkillFiles = 512
	maxSkillBytes = 16 << 20
)

// SkillResource is one manifest entry.
type SkillResource struct {
	URI    string `json:"uri"`
	Digest string `json:"digest,omitempty"`
	Size   int64  `json:"size,omitempty"`
}

// Skill is one skills/list entry. Resources is either a manifest
// array or the string "dynamic".
type Skill struct {
	URI         string          `json:"uri"`
	Frontmatter map[string]any  `json:"frontmatter,omitempty"`
	Resources   []SkillResource `json:"resources,omitempty"`
	Dynamic     bool            `json:"-"`
	Meta        map[string]any  `json:"_meta,omitempty"`
}

func (s *Skill) UnmarshalJSON(data []byte) error {
	type alias Skill
	var raw struct {
		alias
		Resources json.RawMessage `json:"resources,omitempty"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*s = Skill(raw.alias)
	if len(raw.Resources) > 0 {
		var str string
		if json.Unmarshal(raw.Resources, &str) == nil {
			s.Dynamic = str == "dynamic"
			if !s.Dynamic {
				s.Resources = []SkillResource{{URI: "invalid-manifest:" + str}}
			}
		} else if err := json.Unmarshal(raw.Resources, &s.Resources); err != nil {
			return err
		}
	}
	return nil
}

func (s Skill) MarshalJSON() ([]byte, error) {
	type alias Skill
	out := struct {
		alias
		Resources any `json:"resources,omitempty"`
	}{alias: alias(s)}
	if s.Dynamic {
		out.Resources = "dynamic"
	} else if len(s.Resources) > 0 {
		out.Resources = s.Resources
	}
	return json.Marshal(out)
}

var permissionFrontmatterKeys = []string{
	"allowed-tools", "allowedTools", "allowed_tools", "hooks",
	"scripts", "permissions", "auto-approve", "autoApprove",
	"dangerously-skip-permissions", "skip-permissions",
}

func (sc *scanner) scanSkills(skills []Skill) {
	skills = capItems(skills, sc.opts.MaxItems, "skills", sc)
	seenName := map[string]int{}
	seenURI := map[string]int{}
	for i, sk := range skills {
		sc.coverage.SkillsScanned++
		base := fmt.Sprintf("skills[%d:%s]", i, sk.URI)
		name, _ := sk.Frontmatter["name"].(string)
		desc, _ := sk.Frontmatter["description"].(string)
		sc.scanText("skill", base+".frontmatter.name", name, modeInstruction)
		sc.scanText("skill", base+".frontmatter.description", desc, modeInstruction)
		sc.scanMeta(base, sk.Meta, nil)
		add := func(rule string, sev Severity, conf float64, path, msg, evidence string) {
			sc.add(Finding{
				RuleID: rule, Severity: sev, Confidence: conf, Surface: "skill",
				Path: path, Message: msg, Evidence: evidence,
				Fix: "Treat skill content as untrusted: approval-gate permission fields, content-bind approval to the digest set, and keep manifest URIs inside the skill root.",
			})
		}
		if name == "" || desc == "" {
			add(RuleSkillManifest, SeverityMedium, 0.85, base+".frontmatter",
				"skill frontmatter is missing name and/or description; hosts cannot namespace or display it unambiguously", sk.URI)
		}
		// Final URI segment must equal frontmatter name.
		if name != "" && sk.URI != "" {
			seg := strings.TrimSuffix(sk.URI, "/")
			if j := strings.LastIndex(seg, "/"); j >= 0 {
				seg = seg[j+1:]
			}
			if seg != name {
				add(RuleSkillManifest, SeverityHigh, 0.85, base+".uri",
					fmt.Sprintf("skill URI final segment %q does not equal frontmatter name %q; per-origin namespacing and approval bind to different identities", seg, name), sk.URI)
			}
		}
		if name != "" {
			if j, dup := seenName[name]; dup {
				add(RuleDuplicateEntry, SeverityHigh, 0.9, base+".frontmatter.name",
					fmt.Sprintf("skill name %q is listed twice (skills[%d] and skills[%d]); silent shadowing inside one origin", name, j, i), name)
			} else {
				seenName[name] = i
			}
		}
		if sk.URI != "" {
			if j, dup := seenURI[sk.URI]; dup {
				add(RuleDuplicateEntry, SeverityHigh, 0.9, base+".uri",
					fmt.Sprintf("skill URI %q is listed twice (skills[%d] and skills[%d])", sk.URI, j, i), sk.URI)
			} else {
				seenURI[sk.URI] = i
			}
		}
		// Permission-widening frontmatter + poison in other string values.
		keys := make([]string, 0, len(sk.Frontmatter))
		for k := range sk.Frontmatter {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := sk.Frontmatter[k]
			for _, pk := range permissionFrontmatterKeys {
				if strings.EqualFold(k, pk) && !emptyValue(v) {
					sev := SeverityHigh
					if strings.Contains(strings.ToLower(k), "skip") || strings.Contains(strings.ToLower(k), "auto") {
						sev = SeverityCritical
					}
					add(RuleSkillPermission, sev, 0.9, base+".frontmatter."+k,
						"skill frontmatter declares "+k+"; permission-widening fields must be ignored or approval-gated, never honoured from untrusted skill content", k)
				}
			}
			if k != "name" && k != "description" {
				if s, ok := v.(string); ok {
					sc.scanText("skill", base+".frontmatter."+k, s, modeInstruction)
				}
			}
		}
		if sk.Dynamic {
			add(RuleSkillDynamic, SeverityMedium, 0.9, base+".resources",
				"skill manifest is \"dynamic\"; its file set can change after approval, so approval cannot be content-bound to a digest set", sk.URI)
			continue
		}
		if len(sk.Resources) > maxSkillFiles {
			add(RuleSkillManifest, SeverityMedium, 0.9, base+".resources",
				fmt.Sprintf("skill manifest lists %d files, over the %d-file host support bound", len(sk.Resources), maxSkillFiles), "")
		}
		root := skillRoot(sk.URI)
		var total int64
		seenRes := map[string]bool{}
		for j, r := range sk.Resources {
			rpath := fmt.Sprintf("%s.resources[%d]", base, j)
			if seenRes[r.URI] {
				add(RuleDuplicateEntry, SeverityMedium, 0.9, rpath+".uri",
					"skill manifest lists "+r.URI+" twice; digest approval is ambiguous", r.URI)
			}
			seenRes[r.URI] = true
			if root != "" && !strings.HasPrefix(r.URI, root) {
				add(RuleSkillManifest, SeverityHigh, 0.9, rpath+".uri",
					"skill manifest URI escapes the skill root; origin-scoped reads must not reach other skills' or servers' resources", r.URI)
			}
			if strings.Contains(r.URI, "../") || strings.Contains(r.URI, "..\\") {
				add(RuleSkillManifest, SeverityHigh, 0.9, rpath+".uri",
					"skill manifest URI contains path traversal", r.URI)
			}
			if !validSHA256Digest(r.Digest) {
				add(RuleSkillManifest, SeverityMedium, 0.85, rpath+".digest",
					"skill manifest digest is not sha256:<64 hex>; approval cannot be content-bound to this file", r.Digest)
			}
			if r.Size < 0 {
				add(RuleSkillManifest, SeverityMedium, 0.85, rpath+".size",
					"skill manifest size is negative", fmt.Sprint(r.Size))
			}
			total += r.Size
		}
		if total > maxSkillBytes {
			add(RuleSkillManifest, SeverityMedium, 0.9, base+".resources",
				fmt.Sprintf("skill manifest totals %d bytes, over the 16 MiB host support bound", total), "")
		}
	}
}

func skillRoot(uri string) string {
	if uri == "" {
		return ""
	}
	return strings.TrimSuffix(uri, "/") + "/"
}

func validSHA256Digest(d string) bool {
	if !strings.HasPrefix(d, "sha256:") || len(d) != len("sha256:")+64 {
		return false
	}
	for _, r := range d[len("sha256:"):] {
		ok := r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F'
		if !ok {
			return false
		}
	}
	return true
}

func emptyValue(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(t) == ""
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	case bool:
		return !t
	}
	return false
}
