package collect

import (
	"fmt"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

// Assembled is a collected server surface plus collection honesty:
// what was truncated or never fetched is listed, never silent.
type Assembled struct {
	Surface   surface.ServerSurface
	Truncated []string
}

// Assemble builds a surface.ServerSurface from paginated probe
// results. Any truncated collection is recorded in NotScanned so a
// partial surface can never read as a clean full scan.
func Assemble(server, instructions string,
	tools Result[surface.Tool],
	prompts Result[surface.Prompt],
	resources Result[surface.Resource],
	templates Result[surface.ResourceTemplate],
) Assembled {
	s := surface.ServerSurface{
		Server: server, Instructions: instructions,
		Tools: tools.Items, Prompts: prompts.Items,
		Resources: resources.Items, ResourceTemplates: templates.Items,
	}
	var truncated []string
	for _, part := range []struct {
		kind      string
		truncated bool
		reason    string
	}{
		{"tools", tools.Truncated, tools.Reason},
		{"prompts", prompts.Truncated, prompts.Reason},
		{"resources", resources.Truncated, resources.Reason},
		{"resource templates", templates.Truncated, templates.Reason},
	} {
		if part.truncated {
			note := fmt.Sprintf("%s collection truncated: %s", part.kind, part.reason)
			truncated = append(truncated, note)
			s.NotScanned = append(s.NotScanned, note)
		}
	}
	if instructions == "" {
		s.NotScanned = append(s.NotScanned, "server instructions not collected")
	}
	return Assembled{Surface: s, Truncated: truncated}
}

// ScanAssembled collects-then-scans in one step for the probe path.
func ScanAssembled(a Assembled) surface.Result {
	return surface.Scan(a.Surface, surface.DefaultOptions())
}
