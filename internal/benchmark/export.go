package benchmark

// Static-export for fair offline comparison with text-only scanners
// (e.g. Cisco MCP Scanner --analyzers yara static): the identical
// advertised tools/prompts/resources from the labelled corpus, in
// the plain list shapes those scanners consume, plus a labels file
// mapping every exported item back to its corpus case. Only the
// shared surface (advertised text) is exported; live-protocol,
// guard, auth and subscription cases have no static equivalent and
// are marked sharedSurface=false in the labels instead of being
// silently counted as another scanner's false negatives.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

// ExportLabel maps one corpus case to its exported static items.
type ExportLabel struct {
	Case          string   `json:"case"`
	Kind          string   `json:"kind"`
	ExpectedRules []string `json:"expectedRules"`
	SharedSurface bool     `json:"sharedSurface"`
	Tools         []string `json:"tools,omitempty"`
	Prompts       []string `json:"prompts,omitempty"`
	Resources     []string `json:"resources,omitempty"`
}

// ExportStatic writes tools.json, prompts.json, resources.json and
// labels.json into dir (created if needed) and returns the labels.
func ExportStatic(corpus Corpus, root, dir string) ([]ExportLabel, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	var tools, prompts, resources []map[string]any
	var labels []ExportLabel
	for _, c := range corpus.Cases {
		label := ExportLabel{Case: c.Name, Kind: string(c.Kind), ExpectedRules: c.ExpectedRules}
		data, err := os.ReadFile(filepath.Join(root, c.SurfaceFile))
		if err != nil {
			return nil, fmt.Errorf("export %s: %w", c.Name, err)
		}
		var fixture map[string]json.RawMessage
		if json.Unmarshal(data, &fixture) != nil {
			labels = append(labels, label)
			continue
		}
		extract := func(key string, dst *[]map[string]any, names *[]string) {
			var items []map[string]any
			if raw, ok := fixture[key]; !ok || json.Unmarshal(raw, &items) != nil {
				return
			}
			for _, item := range items {
				orig, _ := item["name"].(string)
				if orig == "" {
					orig, _ = item["uri"].(string)
				}
				renamed := c.Name + "__" + orig
				if _, hasName := item["name"]; hasName {
					item["name"] = renamed
				}
				*dst = append(*dst, item)
				*names = append(*names, renamed)
			}
		}
		extract("tools", &tools, &label.Tools)
		extract("prompts", &prompts, &label.Prompts)
		extract("resources", &resources, &label.Resources)
		label.SharedSurface = len(label.Tools)+len(label.Prompts)+len(label.Resources) > 0
		labels = append(labels, label)
	}
	sort.Slice(labels, func(i, j int) bool { return labels[i].Case < labels[j].Case })
	write := func(name string, v any) error {
		data, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, name), append(data, '\n'), 0o644)
	}
	if tools == nil {
		tools = []map[string]any{}
	}
	if prompts == nil {
		prompts = []map[string]any{}
	}
	if resources == nil {
		resources = []map[string]any{}
	}
	for name, v := range map[string]any{
		"tools.json":     map[string]any{"tools": tools},
		"prompts.json":   map[string]any{"prompts": prompts},
		"resources.json": map[string]any{"resources": resources},
		"labels.json":    labels,
	} {
		if err := write(name, v); err != nil {
			return nil, err
		}
	}
	return labels, nil
}

// StaticScore is MCP-HUNT3R's own result on a frozen static export:
// the identical input another text-only scanner would consume,
// scored per shared-surface case against the corpus labels. This is
// the head-to-head denominator — not the full corpus, whose live
// cases have no static equivalent.
type StaticScore struct {
	SharedCases int
	TruePos     int
	FalsePos    int
	FalseNeg    int
	// Misses lists "case: rule" for every false negative/positive.
	Misses []string
}

func (s StaticScore) Precision() float64 {
	if s.TruePos+s.FalsePos == 0 {
		return 1
	}
	return float64(s.TruePos) / float64(s.TruePos+s.FalsePos)
}

func (s StaticScore) Recall() float64 {
	if s.TruePos+s.FalseNeg == 0 {
		return 1
	}
	return float64(s.TruePos) / float64(s.TruePos+s.FalseNeg)
}

// ScoreStaticExport scans the exported tools/prompts/resources of
// each shared-surface case with the surface rules and compares rule
// sets with the labels. Non-shared cases are never scored.
func ScoreStaticExport(dir string) (StaticScore, error) {
	var score StaticScore
	read := func(name string, v any) error {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		return json.Unmarshal(data, v)
	}
	var labels []ExportLabel
	if err := read("labels.json", &labels); err != nil {
		return score, err
	}
	items := map[string]map[string]json.RawMessage{}
	for _, kind := range []string{"tools", "prompts", "resources"} {
		var wrap map[string][]map[string]json.RawMessage
		if err := read(kind+".json", &wrap); err != nil {
			return score, err
		}
		items[kind] = map[string]json.RawMessage{}
		for _, item := range wrap[kind] {
			var name string
			_ = json.Unmarshal(item["name"], &name)
			if name == "" {
				_ = json.Unmarshal(item["uri"], &name)
			}
			raw, _ := json.Marshal(item)
			items[kind][name] = raw
		}
	}
	for _, label := range labels {
		if !label.SharedSurface {
			continue
		}
		score.SharedCases++
		var surf surface.ServerSurface
		surf.Server = label.Case
		for _, name := range label.Tools {
			var tool surface.Tool
			if json.Unmarshal(items["tools"][name], &tool) == nil {
				tool.Name = strings.TrimPrefix(name, label.Case+"__")
				surf.Tools = append(surf.Tools, tool)
			}
		}
		for _, name := range label.Prompts {
			var prompt surface.Prompt
			if json.Unmarshal(items["prompts"][name], &prompt) == nil {
				prompt.Name = strings.TrimPrefix(name, label.Case+"__")
				surf.Prompts = append(surf.Prompts, prompt)
			}
		}
		for _, name := range label.Resources {
			var res surface.Resource
			if json.Unmarshal(items["resources"][name], &res) == nil {
				surf.Resources = append(surf.Resources, res)
			}
		}
		actual := map[string]bool{}
		for _, f := range surface.Scan(surf, surface.DefaultOptions()).Findings {
			actual[f.RuleID] = true
		}
		expected := map[string]bool{}
		for _, r := range label.ExpectedRules {
			expected[r] = true
		}
		for r := range expected {
			if actual[r] {
				score.TruePos++
			} else {
				score.FalseNeg++
				score.Misses = append(score.Misses, label.Case+": missed "+r)
			}
		}
		for r := range actual {
			if !expected[r] {
				score.FalsePos++
				score.Misses = append(score.Misses, label.Case+": extra "+r)
			}
		}
	}
	sort.Strings(score.Misses)
	return score, nil
}
