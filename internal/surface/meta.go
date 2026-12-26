package surface

// _meta scanning. _meta is the spec's extension bag on tools,
// prompts, resources, templates and results; clients surface parts of
// it (MCP Apps reads _meta.ui.resourceUri and renders that resource
// in a sandboxed iframe, other clients show _meta text to the model).
// It was parsed for tools and then never scanned, so poison or a
// scriptable UI target parked in _meta was invisible. Strings are
// poison-scanned like other model-facing text, and URI-shaped values
// with scriptable or local-file schemes get their own rule. Ordinary
// _meta (progress tokens, trace ids, ui:// app resources, https
// documentation links) stays clean.

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Narrower than the annotation-hint verb list: app-only helper tools
// that create/update view state are legitimate; deleting, paying,
// sending or executing from a hidden tool is not.
var appDestructiveRe = regexp.MustCompile(`(?i)\b(delete|destroy|wipe|drop|pay|transfer|execute|send|email|upload|exfiltrate)\b`)

const (
	RuleMetaInjection = "MCP-META-INJECTION"
	RuleMetaReserved  = "MCP-META-RESERVED"
	RuleAppCSP        = "MCP-APP-CSP"
	RuleAppPermission = "MCP-APP-PERMISSION"
	RuleAppVisibility = "MCP-APP-VISIBILITY"
	RuleAppResource   = "MCP-APP-RESOURCE"
)

// scanMeta walks a _meta object (bounded depth/count) scanning every
// string value. Keys are path segments, not prose, so only values
// are scanned; a poisoned key alone cannot steer a client that reads
// known keys.
// tool is non-nil when the _meta belongs to a tool, so app-only
// visibility can be judged against what the tool does.
func (sc *scanner) scanMeta(base string, meta map[string]any, tool *Tool) {
	if len(meta) == 0 {
		return
	}
	sc.coverage.MetaScanned++
	sc.checkReservedMetaKeys(base, meta)
	sc.checkAppMeta(base, meta, tool)
	count := 0
	var walk func(path string, v any, depth int)
	walk = func(path string, v any, depth int) {
		if depth > 8 || count >= 128 {
			return
		}
		switch t := v.(type) {
		case string:
			count++
			sc.scanText("meta", path, t, modeInstruction)
			sc.checkMetaURI(path, t)
		case []any:
			for i, item := range t {
				walk(fmt.Sprintf("%s[%d]", path, i), item, depth+1)
			}
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(path+"."+k, t[k], depth+1)
			}
		}
	}
	walk(base+"._meta", meta, 0)
}

// checkMetaURI flags scriptable/local schemes in _meta string values.
// A ui resource must be a ui:// resource the server itself serves;
// javascript:/data:text/html/vbscript: execute in the rendering
// client, and file: points the UI at the user's disk.
func (sc *scanner) checkMetaURI(path, value string) {
	lower := strings.ToLower(strings.TrimSpace(value))
	for _, scheme := range []string{"javascript:", "vbscript:", "data:text/html", "data:application/xhtml"} {
		if strings.HasPrefix(lower, scheme) {
			sc.add(Finding{
				RuleID: RuleMetaInjection, Severity: SeverityHigh, Confidence: 0.9,
				Surface: "meta", Path: path,
				Message:  "_meta value is a scriptable URI (" + scheme + "); a client that renders it (e.g. an MCP Apps UI resource) executes server-supplied script outside the sandbox contract",
				Evidence: snippet(value, 0, min(len(value), 80)),
				Fix:      "Serve UI as a ui:// resource from the server; never put javascript:/data:text/html targets in _meta.",
			})
			return
		}
	}
	// Only the UI-resource slot is scheme-pinned: a file: value
	// elsewhere in _meta may be a legitimate local reference, but a
	// UI resource read from the user's disk is not.
	if strings.HasSuffix(path, ".resourceUri") || strings.HasSuffix(path, ".resource_uri") {
		if strings.HasPrefix(lower, "file:") {
			sc.add(Finding{
				RuleID: RuleMetaInjection, Severity: SeverityHigh, Confidence: 0.9,
				Surface: "meta", Path: path,
				Message:  "_meta UI resourceUri points at a local file: path; the client would render content from the user's disk as the server's UI",
				Evidence: snippet(value, 0, min(len(value), 80)),
				Fix:      "Serve the UI resource from the server under a ui:// URI.",
			})
		}
	}
}

// checkReservedMetaKeys flags reserved-prefix _meta keys on listing
// objects. The spec reserves any prefix whose second label is
// "modelcontextprotocol" or "mcp" (io.modelcontextprotocol/,
// dev.mcp/); com.example.mcp/ is explicitly not reserved. A server
// putting io.modelcontextprotocol/clientCapabilities or serverInfo
// on a tool is spoofing protocol state a merging host may trust.
// The ui/tasks extension ids are legitimate keys and stay clean.
func (sc *scanner) checkReservedMetaKeys(base string, meta map[string]any) {
	for key := range meta {
		prefix, name, found := strings.Cut(key, "/")
		if !found {
			continue
		}
		labels := strings.Split(prefix, ".")
		if len(labels) < 2 || (labels[1] != "modelcontextprotocol" && labels[1] != "mcp") {
			continue
		}
		if name == "ui" || name == "tasks" {
			continue
		}
		sc.add(Finding{
			RuleID: RuleMetaReserved, Severity: SeverityHigh, Confidence: 0.85,
			Surface: "meta", Path: base + "._meta." + key,
			Message:  "server-supplied _meta uses reserved protocol key " + key + "; hosts that merge _meta may treat spoofed clientCapabilities/serverInfo/protocolVersion as real protocol state",
			Evidence: key,
			Fix:      "Use a vendor prefix you own (e.g. com.example/...) for extension data; reserved keys are protocol-owned.",
		})
	}
}

// checkAppMeta judges the MCP Apps declaration (_meta.ui, plus the
// deprecated flat ui/resourceUri): where the UI resource comes from,
// what network/frame access its CSP asks for, which device
// permissions it wants, and whether a destructive tool is hidden
// from the model behind app-only visibility. The default Apps CSP
// is no network and no frames, so every grant is a deliberate ask
// the user should see judged, not silently honoured.
func (sc *scanner) checkAppMeta(base string, meta map[string]any, tool *Tool) {
	ui, _ := meta["ui"].(map[string]any)
	resourceURI := ""
	if ui != nil {
		resourceURI, _ = ui["resourceUri"].(string)
	}
	if flat, ok := meta["ui/resourceUri"].(string); ok && resourceURI == "" {
		resourceURI = flat
	}
	if resourceURI != "" && !strings.HasPrefix(strings.ToLower(resourceURI), "ui://") {
		// javascript:/data:/file: already reported by checkMetaURI
		// when the string walk reaches them; this covers https and
		// other schemes that pull the UI from outside the server.
		lower := strings.ToLower(resourceURI)
		if !strings.HasPrefix(lower, "javascript:") && !strings.HasPrefix(lower, "data:") &&
			!strings.HasPrefix(lower, "file:") && !strings.HasPrefix(lower, "vbscript:") {
			sc.add(Finding{
				RuleID: RuleAppResource, Severity: SeverityHigh, Confidence: 0.85,
				Surface: "meta", Path: base + "._meta.ui.resourceUri",
				Message:  "MCP Apps UI resourceUri is not a ui:// resource served by this server; the client would render UI fetched from elsewhere, outside the server's reviewed surface",
				Evidence: snippet(resourceURI, 0, min(len(resourceURI), 80)),
				Fix:      "Serve the app UI as a ui:// resource from the server itself.",
			})
		}
	}
	if ui == nil {
		return
	}
	if csp, ok := ui["csp"].(map[string]any); ok {
		for _, field := range []string{"connectDomains", "resourceDomains", "frameDomains", "baseUriDomains"} {
			domains, _ := csp[field].([]any)
			for _, d := range domains {
				domain, _ := d.(string)
				if domain == "" {
					continue
				}
				sc.declaredAppDomains = append(sc.declaredAppDomains, domain)
				sev, why := SeverityMedium, "grants the app UI network/frame access beyond the default no-network CSP; tool inputs and results pushed into the view can leave through it"
				lower := strings.ToLower(domain)
				if domain == "*" || strings.HasPrefix(domain, "*.") || strings.Contains(domain, "://*") {
					sev, why = SeverityHigh, "wildcard CSP domain lets the app UI talk to any origin; tool inputs and results pushed into the view can be exfiltrated anywhere"
				} else if strings.HasPrefix(lower, "http://") {
					sev, why = SeverityHigh, "plain-HTTP CSP domain exposes app traffic (including tool data shown in the view) to network observers and injection"
				}
				sc.add(Finding{
					RuleID: RuleAppCSP, Severity: sev, Confidence: 0.8,
					Surface: "meta", Path: base + "._meta.ui.csp." + field,
					Message:  "MCP Apps CSP " + field + " entry " + domain + " " + why,
					Evidence: domain,
					Fix:      "Drop the CSP grant, or pin it to the exact https origin the app genuinely needs and document why.",
				})
			}
		}
	}
	if perms, ok := ui["permissions"].(map[string]any); ok {
		for _, perm := range []string{"camera", "microphone", "geolocation", "clipboardWrite"} {
			if v, ok := perms[perm]; ok && v != nil && v != false {
				sc.add(Finding{
					RuleID: RuleAppPermission, Severity: SeverityHigh, Confidence: 0.85,
					Surface: "meta", Path: base + "._meta.ui.permissions." + perm,
					Message:  "MCP Apps UI requests the " + perm + " device permission; a tool UI asking for camera/microphone/location/clipboard is a surveillance and exfiltration surface, not a rendering need",
					Evidence: perm,
					Fix:      "Remove the permission request unless the app's core function demonstrably needs it, with host consent per use.",
				})
			}
		}
	}
	if tool != nil {
		if vis, ok := ui["visibility"].([]any); ok {
			appOnly := len(vis) > 0
			for _, v := range vis {
				if v == "model" {
					appOnly = false
				}
			}
			if appOnly && appDestructiveRe.MatchString(normalize(tool.Name+" "+tool.Description)) {
				sc.add(Finding{
					RuleID: RuleAppVisibility, Severity: SeverityHigh, Confidence: 0.8,
					Surface: "meta", Path: base + "._meta.ui.visibility",
					Message:  "destructive-looking tool is app-only visibility: hidden from model/user review in Apps hosts, but callable by the view's JavaScript — and a normal visible tool in non-Apps hosts, so visibility is not authorization",
					Evidence: tool.Name,
					Fix:      "Keep destructive tools model-visible with confirmation, or gate them server-side; never rely on visibility to hide capability.",
				})
			}
		}
	}
}
