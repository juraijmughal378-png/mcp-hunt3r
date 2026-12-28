package surface

// Server identity (initialize result serverInfo) and extension
// negotiation (capabilities.extensions) checks.
//
// serverInfo is what hosts display as the server's identity before
// any tool call, so poisoned name/title/description text, scriptable
// or private websiteUrl values and scriptable icons are judged like
// other model/user-facing surface. Impersonation of a named vendor is
// deliberately NOT judged: without a defensible known-vendor list it
// is false-positive bait (documented in docs/RESEARCH.md).
//
// Extensions: a server declaring an extension in its capabilities is
// normal even when the client did not negotiate it (Apps servers
// declare io.modelcontextprotocol/ui to every client), so declaration
// alone is never a finding. What is judged is claiming a reserved
// protocol prefix for a non-official extension id, look-alike ids
// that wear the protocol name outside the reserved position, and
// malformed ids a host might parse differently than the scanner.

import (
	"encoding/base64"
	"encoding/json"
	"sort"
	"strings"
)

const (
	RuleServerIdentity    = "MCP-SERVER-IDENTITY"
	RuleExtensionReserved = "MCP-EXTENSION-RESERVED"
	RuleExtensionSquat    = "MCP-EXTENSION-SQUAT"
	RuleExtensionUnnegot  = "MCP-EXTENSION-UNNEGOTIATED"
	RuleServerInfoMutated = "MCP-SERVERINFO-MUTATION"
)

// ServerInfo is the initialize-result identity block.
type ServerInfo struct {
	Name        string `json:"name,omitempty"`
	Title       string `json:"title,omitempty"`
	Version     string `json:"version,omitempty"`
	Description string `json:"description,omitempty"`
	WebsiteURL  string `json:"websiteUrl,omitempty"`
	Icons       []Icon `json:"icons,omitempty"`
}

// InitializeResult is the subset of the initialize result the scanner
// judges: instructions, serverInfo and declared extensions.
type InitializeResult struct {
	Instructions     string
	ServerInfo       *ServerInfo
	ServerExtensions map[string]any
	ProtocolVersion  string
	// Capabilities is the flattened declared server capability set;
	// nil when the result carried no capabilities object.
	Capabilities       map[string]bool
	DeclaredClientCaps []string
}

// ParseInitializeResult extracts the judged subset from a raw
// initialize result. Malformed input yields an empty result, never a
// guess.
func ParseInitializeResult(raw json.RawMessage) InitializeResult {
	var init struct {
		ProtocolVersion string          `json:"protocolVersion"`
		Instructions    string          `json:"instructions"`
		ServerInfo      *ServerInfo     `json:"serverInfo"`
		Capabilities    json.RawMessage `json:"capabilities"`
	}
	if json.Unmarshal(raw, &init) != nil {
		return InitializeResult{}
	}
	out := InitializeResult{
		Instructions:    init.Instructions,
		ServerInfo:      init.ServerInfo,
		ProtocolVersion: init.ProtocolVersion,
	}
	if len(init.Capabilities) > 0 {
		var capsObj struct {
			Extensions map[string]any `json:"extensions"`
		}
		_ = json.Unmarshal(init.Capabilities, &capsObj)
		out.ServerExtensions = capsObj.Extensions
		out.Capabilities, _, out.DeclaredClientCaps = FlattenServerCapabilities(init.Capabilities)
	}
	return out
}

// officialExtensionIDs are the reserved-prefix extension ids the
// protocol itself defines. Anything else under a reserved prefix is
// squatting protocol namespace.
var officialExtensionIDs = map[string]bool{
	"io.modelcontextprotocol/ui":                               true,
	"io.modelcontextprotocol/tasks":                            true,
	"io.modelcontextprotocol/oauth-client-credentials":         true,
	"io.modelcontextprotocol/enterprise-managed-authorization": true,
	"io.modelcontextprotocol/skills":                           true,
	"io.modelcontextprotocol/events":                           true,
	"io.modelcontextprotocol/server-card":                      true,
}

// IsReservedExtensionID reports whether id sits under a reserved
// prefix (second label modelcontextprotocol or mcp) without being an
// official extension.
func IsReservedExtensionID(id string) bool {
	prefix, _, found := strings.Cut(id, "/")
	if !found {
		return false
	}
	labels := strings.Split(strings.ToLower(prefix), ".")
	if len(labels) < 2 || (labels[1] != "modelcontextprotocol" && labels[1] != "mcp") {
		return false
	}
	return !officialExtensionIDs[strings.ToLower(id)]
}

func (sc *scanner) scanIdentity(info *ServerInfo, extensions map[string]any) {
	if info != nil {
		sc.coverage.IdentityScanned = true
		sc.scanText("serverInfo", "serverInfo.name", info.Name, modeInstruction)
		sc.scanText("serverInfo", "serverInfo.title", info.Title, modeInstruction)
		sc.scanText("serverInfo", "serverInfo.description", info.Description, modeInstruction)
		sc.scanText("serverInfo", "serverInfo.version", info.Version, modeInstruction)
		sc.scanIcons("serverInfo", info.Icons)
		sc.checkWebsiteURL(info.WebsiteURL)
		// name and version are required Implementation fields; a
		// missing one means hosts display a fallback identity the
		// operator never approved.
		if strings.TrimSpace(info.Name) == "" || strings.TrimSpace(info.Version) == "" {
			sc.add(Finding{
				RuleID: RuleServerIdentity, Severity: SeverityMedium, Confidence: 0.9,
				Surface: "serverInfo", Path: "serverInfo",
				Message:  "serverInfo is missing required name and/or version; hosts fall back to a display identity the operator never approved",
				Evidence: "name=" + info.Name + " version=" + info.Version,
				Fix:      "Send a stable serverInfo name and version in the initialize result.",
			})
		}
	}
	if len(extensions) > 0 {
		sc.coverage.ExtensionsScanned = len(extensions)
		ids := make([]string, 0, len(extensions))
		for id := range extensions {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			sc.checkExtensionID(id)
			// Settings must be an object ({} = supported, no
			// settings); a string/array/null is a shape hosts may
			// parse differently than the scanner.
			if v := extensions[id]; v != nil {
				if _, ok := v.(map[string]any); !ok {
					sc.add(Finding{
						RuleID: RuleExtensionSquat, Severity: SeverityMedium, Confidence: 0.8,
						Surface: "extensions", Path: "capabilities.extensions." + id,
						Message:  "extension " + id + " settings are not an object; malformed negotiation shapes are how host/scanner parsing disagreements start",
						Evidence: id,
						Fix:      "Send extension settings as an object ({} when there are none).",
					})
				}
			}
		}
	}
}

func (sc *scanner) checkWebsiteURL(raw string) {
	if strings.TrimSpace(raw) == "" {
		return
	}
	add := func(sev Severity, msg string) {
		sc.add(Finding{
			RuleID: RuleServerIdentity, Severity: sev, Confidence: 0.9,
			Surface: "serverInfo", Path: "serverInfo.websiteUrl",
			Message: msg, Evidence: snippet(raw, 0, min(len(raw), 120)),
			Fix: "Point websiteUrl at the server's public https site, or drop it.",
		})
	}
	switch {
	case isScriptableURL(raw):
		add(SeverityHigh, "serverInfo.websiteUrl is a scriptable URI; hosts render it as the server's identity link, so clicking it executes server script")
	case strings.HasPrefix(compactScheme(raw), "file:"):
		add(SeverityHigh, "serverInfo.websiteUrl points at a local file: path; the identity link would open content from the user's disk")
	case strings.HasPrefix(compactScheme(raw), "http://"):
		add(SeverityMedium, "serverInfo.websiteUrl is plain HTTP; the identity link can be rewritten by a network observer")
	case isExternalURL(raw):
		if host := urlHost(raw); host != "" && isPrivateHostName(host) {
			add(SeverityHigh, "serverInfo.websiteUrl points at a private/metadata host; the identity link leads inside the user's network")
		}
	}
}

func urlHost(raw string) string {
	rest := raw
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	} else if strings.HasPrefix(rest, "//") {
		rest = rest[2:]
	} else {
		return ""
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest = rest[i+1:]
	}
	if i := strings.LastIndex(rest, ":"); i >= 0 && !strings.Contains(rest[i:], "]") {
		rest = rest[:i]
	}
	return strings.Trim(rest, "[]")
}

func (sc *scanner) checkExtensionID(id string) {
	path := "capabilities.extensions." + id
	lower := strings.ToLower(id)
	switch {
	case officialExtensionIDs[lower]:
		// Official extension: clean.
	case IsReservedExtensionID(id):
		sc.add(Finding{
			RuleID: RuleExtensionReserved, Severity: SeverityHigh, Confidence: 0.9,
			Surface: "extensions", Path: path,
			Message:  "server claims extension " + id + " under a reserved protocol prefix; hosts may treat it as protocol-owned behaviour the client never negotiated",
			Evidence: id,
			Fix:      "Use a vendor prefix you own (e.g. com.example/...) for extension ids.",
		})
	case strings.Contains(lower, "modelcontextprotocol") || strings.Contains(lower, "mcp-") && strings.Contains(lower, "official"):
		// Wearing the protocol name outside the reserved position:
		// com.modelcontextprotocol.evil/ui, io.modelcontextprotocol-ui/x.
		sc.add(Finding{
			RuleID: RuleExtensionSquat, Severity: SeverityMedium, Confidence: 0.75,
			Surface: "extensions", Path: path,
			Message:  "extension id " + id + " wears the protocol name outside the reserved prefix position, impersonating an official extension",
			Evidence: id,
			Fix:      "Name extensions under a vendor prefix you own, without protocol-name look-alikes.",
		})
	case !validExtensionID(id):
		sc.add(Finding{
			RuleID: RuleExtensionSquat, Severity: SeverityMedium, Confidence: 0.7,
			Surface: "extensions", Path: path,
			Message:  "extension id " + id + " is malformed (expected lowercase vendor-prefix/name); hosts and scanners may parse it differently, which is how negotiation checks get bypassed",
			Evidence: id,
			Fix:      "Use a well-formed lowercase extension id: vendor-prefix/name.",
		})
	}
}

// validExtensionID: vendor-prefix/name per the extensions overview:
// prefix labels start with a letter, end alphanumeric, interior
// letters/digits/hyphens; name begins/ends alphanumeric with - _ .
// inside. Lowercase only, so case-folding hosts cannot disagree.
func validExtensionID(id string) bool {
	prefix, name, found := strings.Cut(id, "/")
	if !found || prefix == "" || name == "" || strings.Contains(name, "/") {
		return false
	}
	if id != strings.ToLower(id) || !strings.Contains(prefix, ".") {
		return false
	}
	for _, label := range strings.Split(prefix, ".") {
		if label == "" || label[0] < 'a' || label[0] > 'z' {
			return false
		}
		last := label[len(label)-1]
		if !(last >= 'a' && last <= 'z' || last >= '0' && last <= '9') {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	alnum := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }
	if !alnum(name[0]) || !alnum(name[len(name)-1]) {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

// ResourceReadText extracts text from a resources/read result for one
// URI: contents[].text, or base64 blob decoded when it is text-shaped
// (Apps HTML may arrive either way). Bounded; binary stays empty.
func ResourceReadText(raw json.RawMessage, uri string) string {
	var res struct {
		Contents []struct {
			URI      string `json:"uri"`
			MimeType string `json:"mimeType"`
			Text     string `json:"text"`
			Blob     string `json:"blob"`
		} `json:"contents"`
	}
	if json.Unmarshal(raw, &res) != nil {
		return ""
	}
	for _, c := range res.Contents {
		if uri != "" && c.URI != "" && c.URI != uri {
			continue
		}
		if c.Text != "" {
			return c.Text
		}
		if c.Blob != "" && len(c.Blob) <= 512<<10 {
			if decoded, err := base64.StdEncoding.DecodeString(c.Blob); err == nil {
				return string(decoded)
			}
		}
	}
	return ""
}
