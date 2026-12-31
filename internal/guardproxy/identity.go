package guardproxy

// Live server-identity and extension-negotiation inspection.
//
// serverInfo is self-reported and hosts display it as the server's
// identity; a mid-session change of name/version/website is the
// identity equivalent of a tool rug pull (the approved server quietly
// becomes a different one), so the first initialize-shaped result is
// recorded and later differing identities are findings. Identity
// fields are also scanned with the offline surface rules, so a
// scriptable websiteUrl or reserved-prefix extension claim is judged
// identically live and in a dump.
//
// Extensions must be explicitly negotiated: behaviour (a request or
// notification carrying an extension _meta key) for an extension the
// client never declared in initialize is unnegotiated extension use,
// the extension analogue of capability escalation. Declaring an
// extension in server capabilities alone is not judged here.

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

// InspectInitializeResult judges an initialize-shaped server result
// (serverInfo plus capabilities/protocolVersion). handled is false
// for ordinary results, including tool results that merely mention
// serverInfo in structured content.
func (p *Proxy) InspectInitializeResult(result json.RawMessage) (guard.Decision, bool) {
	var shape map[string]json.RawMessage
	if json.Unmarshal(result, &shape) != nil {
		return guard.Decision{}, false
	}
	_, hasInfo := shape["serverInfo"]
	_, hasCaps := shape["capabilities"]
	_, hasProto := shape["protocolVersion"]
	// Modern form: _meta["io.modelcontextprotocol/serverInfo"] on any
	// result. Judge mutation only, not the whole result.
	if !hasInfo {
		if meta, ok := shape["_meta"]; ok {
			var m map[string]json.RawMessage
			if json.Unmarshal(meta, &m) == nil {
				if raw, ok := m["io.modelcontextprotocol/serverInfo"]; ok {
					var info surface.ServerInfo
					if json.Unmarshal(raw, &info) == nil && info.Name != "" {
						return p.judgeIdentity(&info, nil), true
					}
				}
			}
		}
		return guard.Decision{}, false
	}
	if !hasCaps && !hasProto {
		return guard.Decision{}, false
	}
	init := surface.ParseInitializeResult(result)
	if init.ServerInfo == nil && len(init.ServerExtensions) == 0 {
		return guard.Decision{}, false
	}
	dec := p.judgeIdentity(init.ServerInfo, init.ServerExtensions)
	if rawCaps, ok := shape["capabilities"]; ok {
		if extra := p.noteServerCaps(rawCaps); len(extra) > 0 {
			dec = p.Guard.DecideExternal("capabilities", "initialize result", append(dec.Findings, extra...))
		}
	}
	return dec, true
}

func (p *Proxy) judgeIdentity(info *surface.ServerInfo, extensions map[string]any) guard.Decision {
	findings := scanSurface(surface.ServerSurface{
		ServerInfo: info, ServerExtensions: extensions,
	})
	if info != nil {
		p.mu.Lock()
		prev := p.serverInfo
		if prev == nil {
			cp := *info
			p.serverInfo = &cp
		}
		p.mu.Unlock()
		if prev != nil && (prev.Name != info.Name || prev.Version != info.Version ||
			prev.WebsiteURL != info.WebsiteURL || prev.Title != info.Title) {
			findings = append(findings, guard.Finding{
				RuleID: surface.RuleServerInfoMutated, Severity: "high", Confidence: 0.9,
				Surface: "serverInfo", Path: "serverInfo",
				Message: fmt.Sprintf("server identity changed mid-session (%q %s -> %q %s); the approved server quietly became a different one, the identity form of a rug pull",
					prev.Name, prev.Version, info.Name, info.Version),
				Evidence: prev.Name + " " + prev.Version + " -> " + info.Name + " " + info.Version,
				Fix:      "Re-approve the server under its new identity before trusting further results; identity must be stable for a session.",
			})
		}
	}
	return p.Guard.DecideExternal("serverInfo", "initialize result", findings)
}

// extensionMetaFindings flags extension _meta keys in params for
// extensions the client never declared. Core/reserved protocol keys
// and the ui/tasks extension keys on listings are not judged here;
// only vendor/official extension ids used as behaviour keys are.
func (p *Proxy) extensionMetaFindings(method string, params json.RawMessage) []guard.Finding {
	return p.extensionMetaFindingsCaps(method, params, nil)
}

func (p *Proxy) extensionMetaFindingsCaps(method string, params json.RawMessage, capsOverride *ClientCaps) []guard.Finding {
	p.mu.Lock()
	caps := p.caps
	p.mu.Unlock()
	if capsOverride != nil {
		caps = *capsOverride
	}
	if !caps.Seen {
		return nil
	}
	var fields struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	if json.Unmarshal(params, &fields) != nil || len(fields.Meta) == 0 {
		return nil
	}
	keys := make([]string, 0, len(fields.Meta))
	for k := range fields.Meta {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []guard.Finding
	for _, key := range keys {
		prefix, name, found := strings.Cut(key, "/")
		if !found || !strings.Contains(prefix, ".") {
			continue
		}
		// The key itself is the extension id (vendor/name) or an
		// extension-scoped key (vendor/name/subkey is not a shape the
		// spec defines, so the full key is the id candidate).
		if caps.Extensions[key] || caps.Extensions[prefix+"/"+name] {
			continue
		}
		// Reserved protocol keys are judged by the _meta rules, and
		// ui/tasks declaration keys are listing metadata, not live
		// unnegotiated behaviour.
		if name == "ui" || name == "tasks" || name == "serverInfo" ||
			name == "related-task" ||
			name == "clientCapabilities" || name == "protocolVersion" {
			continue
		}
		out = append(out, guard.Finding{
			RuleID: surface.RuleExtensionUnnegot, Severity: "high", Confidence: 0.85,
			Surface: "extensions", Path: method + "._meta." + key,
			Message:  "server used extension " + key + " in " + method + ", which the client never declared for this request; extensions are opt-in and unnegotiated use must revert to core behaviour or be rejected",
			Evidence: key,
			Fix:      "Deny unnegotiated extension behaviour; negotiate extensions explicitly (initialize, or per-request clientCapabilities in the modern era).",
		})
	}
	return out
}
