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

// ApplyInitialize folds the initialize result (serverInfo identity,
// declared extensions) into an assembled surface so identity and
// extension rules judge the live handshake, not just saved dumps.
func ApplyInitialize(a *Assembled, init surface.InitializeResult) {
	if init.ServerInfo != nil {
		a.Surface.ServerInfo = init.ServerInfo
	}
	if len(init.ServerExtensions) > 0 {
		a.Surface.ServerExtensions = init.ServerExtensions
	}
}

// MaxAppResources bounds ui:// fetches per probe: Apps HTML is judged,
// but a server advertising hundreds of UI resources must not turn the
// probe into a crawl.
const MaxAppResources = 8

// AppResourceURIs lists the ui:// resources worth fetching (bounded),
// plus a coverage note when the bound bites.
func AppResourceURIs(resources []surface.Resource) (uris []string, note string) {
	for _, r := range resources {
		if surface.IsAppHTML(r.URI, r.MimeType) && len(r.URI) >= 5 && r.URI[:5] == "ui://" {
			uris = append(uris, r.URI)
		}
	}
	if len(uris) > MaxAppResources {
		note = fmt.Sprintf("Apps HTML: %d ui:// resources advertised, only first %d fetched and scanned", len(uris), MaxAppResources)
		uris = uris[:MaxAppResources]
	}
	return uris, note
}

// ApplyAppHTML stores fetched ui:// HTML on the matching resource so
// the surface scan judges content, not only the declaration.
func ApplyAppHTML(a *Assembled, uri, text string) {
	for i := range a.Surface.Resources {
		if a.Surface.Resources[i].URI == uri {
			a.Surface.Resources[i].Text = text
			if a.Surface.Resources[i].MimeType == "" {
				a.Surface.Resources[i].MimeType = "text/html;profile=mcp-app"
			}
			return
		}
	}
	a.Surface.Resources = append(a.Surface.Resources, surface.Resource{
		URI: uri, MimeType: "text/html;profile=mcp-app", Text: text})
}
