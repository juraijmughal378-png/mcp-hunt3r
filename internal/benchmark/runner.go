package benchmark

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/toxicflow"
)

// Run fills ActualRules for every case by running the analysers over
// its fixture file, resolved relative to root. A fixture is either a
// surface.ServerSurface JSON or a toxicflow.Setup JSON ({"servers":…});
// both analysers run when the shape allows. Cases that already carry
// ActualRules (e.g. from another scanner) are left untouched, which
// is how Snyk/Cisco results on the same ground truth get scored.
func Run(c Corpus, root string) (Corpus, error) {
	out := c
	out.Cases = append([]Case{}, c.Cases...)
	for i, tc := range out.Cases {
		if len(tc.ActualRules) > 0 || tc.SurfaceFile == "" {
			continue
		}
		data, err := os.ReadFile(joinRoot(root, tc.SurfaceFile))
		if err != nil {
			return out, fmt.Errorf("case %s: %w", tc.Name, err)
		}
		rules := map[string]bool{}
		var surf surface.ServerSurface
		if json.Unmarshal(data, &surf) == nil && (len(surf.Tools) > 0 || surf.Instructions != "") {
			for _, f := range surface.Scan(surf, surface.DefaultOptions()).Findings {
				rules[f.RuleID] = true
			}
		}
		var setup toxicflow.Setup
		if json.Unmarshal(data, &setup) == nil && len(setup.Servers) > 0 {
			for _, f := range toxicflow.Analyse(setup).Findings {
				rules[f.RuleID] = true
			}
			for _, f := range toxicflow.AnalyseChains(setup, 4) {
				rules[f.RuleID] = true
			}
		}
		for r := range rules {
			out.Cases[i].ActualRules = append(out.Cases[i].ActualRules, r)
		}
		sort.Strings(out.Cases[i].ActualRules)
	}
	return out, nil
}

func joinRoot(root, path string) string {
	if root == "" || path == "" || path[0] == '/' {
		return path
	}
	return root + string(os.PathSeparator) + path
}
