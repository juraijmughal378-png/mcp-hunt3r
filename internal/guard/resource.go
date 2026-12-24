package guard

// resources/read URI inspection: injected content steers the model to
// read URIs the server never advertised — cloud metadata endpoints,
// localhost admin, credential files via traversal. The guard checks
// the URI itself; whether it was advertised is the caller's inventory
// question and stays a policy choice there.

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/authprobe"
)

const RuleResourceURI = "MCP-GUARD-RESOURCE-URI"

// InspectResourceRead checks one resources/read URI.
func (g *Guard) InspectResourceRead(uri string) Decision {
	var findings []Finding
	add := func(sev, msg, evidence string) {
		findings = append(findings, makeFinding(Finding{
			RuleID: RuleResourceURI, Severity: sev, Confidence: 0.9,
			Surface: "guard", Path: "resources/read",
			Message: msg, Evidence: evidence,
			Fix: "Only read resources the server advertised, inside the declared roots; never metadata, loopback-admin or credential paths.",
		}))
	}
	raw := strings.TrimSpace(uri)
	if strings.Contains(raw, "\x00") {
		add("high", "resource URI contains a NUL byte (path truncation shape)", "NUL in URI")
		return g.decide("resource", raw, findings, nil)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		add("medium", "resource URI does not parse or has no scheme", snippet(raw, 0, len(raw)))
		return g.decide("resource", raw, findings, nil)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		if authprobe.IsPrivateOrMetadataHost(u.Hostname()) {
			add("critical", fmt.Sprintf("resource URI points at a private/metadata host (%s): SSRF through resources/read", u.Hostname()), u.Scheme+"://"+u.Host)
		}
		if u.User != nil {
			add("high", "resource URI embeds credentials in userinfo", u.Scheme+"://"+u.Host+u.Path)
		}
	case "file":
		decoded, derr := url.PathUnescape(u.Path)
		if derr != nil {
			decoded = u.Path
		}
		// Double-encoded traversal is still an escape attempt shape:
		// decode once more only to detect, never to resolve.
		again, _ := url.PathUnescape(decoded)
		normalised := strings.ReplaceAll(decoded, "\\", "/")
		if strings.Contains(normalised, "/../") || strings.HasSuffix(normalised, "/..") ||
			strings.Contains(strings.ReplaceAll(again, "\\", "/"), "/../") {
			add("high", "file resource URI contains path traversal segments", snippet(raw, 0, len(raw)))
		}
		if loc := sensitivePathLoc(normalised); loc != nil {
			add("critical", "file resource URI points at a credential path", normalised[loc[0]:loc[1]])
		}
		if h := strings.ToLower(u.Hostname()); h != "" && h != "localhost" {
			add("high", "file resource URI points at a remote file host", u.Host)
		}
	case "gopher", "dict", "ftp", "ldap", "ldaps", "tftp":
		add("high", fmt.Sprintf("resource URI uses the %s scheme, a classic SSRF protocol-smuggling shape", u.Scheme), u.Scheme+"://"+u.Host)
	}
	return g.decide("resource", raw, findings, nil)
}
