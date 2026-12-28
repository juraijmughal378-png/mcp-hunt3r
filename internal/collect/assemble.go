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
	// ExtraFindings are protocol-level findings observed on the raw
	// wire during collection (e.g. duplicate JSON keys) that the
	// decoded surface can no longer represent.
	ExtraFindings []surface.Finding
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
	res := surface.Scan(a.Surface, surface.DefaultOptions())
	seen := map[string]bool{}
	for _, f := range res.Findings {
		seen[f.Fingerprint] = true
	}
	for _, f := range a.ExtraFindings {
		if f.Server == "" {
			f.Server = a.Surface.Server
		}
		if !seen[f.Fingerprint] {
			seen[f.Fingerprint] = true
			res.Findings = append(res.Findings, f)
		}
	}
	return res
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
	if init.Capabilities != nil {
		a.Surface.DeclaredCapabilities = init.Capabilities
		a.Surface.DeclaredClientCaps = init.DeclaredClientCaps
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

// DeclaredExtension reports whether the initialize result declared
// the named extension id; probes only call extension list methods
// the server actually declared.
func DeclaredExtension(a Assembled, id string) bool {
	_, ok := a.Surface.ServerExtensions[id]
	return ok
}

// ApplyExtensionLists folds collected skills/events into the surface,
// recording truncation/failure honestly like other lists.
func ApplyExtensionLists(a *Assembled, skills Result[surface.Skill], skillsErr error, events Result[surface.EventType], eventsErr error) {
	a.Surface.Skills = skills.Items
	a.Surface.Events = events.Items
	if skills.Truncated {
		note := "skills collection truncated: " + skills.Reason
		a.Truncated = append(a.Truncated, note)
		a.Surface.NotScanned = append(a.Surface.NotScanned, note)
	}
	if events.Truncated {
		note := "events collection truncated: " + events.Reason
		a.Truncated = append(a.Truncated, note)
		a.Surface.NotScanned = append(a.Surface.NotScanned, note)
	}
	if skillsErr != nil {
		a.Surface.NotScanned = append(a.Surface.NotScanned, "skills/list failed: "+skillsErr.Error())
	}
	if eventsErr != nil {
		a.Surface.NotScanned = append(a.Surface.NotScanned, "events/list failed: "+eventsErr.Error())
	}
}
