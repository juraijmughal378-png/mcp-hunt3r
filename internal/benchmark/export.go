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
