package guard

// resources/read URI inspection: injected content steers the model to
// read URIs the server never advertised — cloud metadata endpoints,
// localhost admin, credential files via traversal. The guard checks
// the URI itself; whether it was advertised is the caller's inventory
// question and stays a policy choice there.

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/authprobe"
)

const RuleResourceURI = "MCP-GUARD-RESOURCE-URI"

// resourceCredentialPathRe extends sensitivePathRe for the read path:
// credential stores and process-environment files a resources/read
// must never return as ordinary context. Anchored on path segments so
// a project file merely named e.g. "docker-notes.md" stays clean.
var resourceCredentialPathRe = regexp.MustCompile(`(?i)(^|/)(\.kube/config|\.docker/config\.json|\.gnupg|\.config/gcloud|\.npmrc|\.pypirc|\.netrc|credentials\.json|id_ecdsa|proc/([0-9]+|self)/environ|proc/([0-9]+|self)/cmdline)(/|$)`)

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
	if strings.Contains(raw, "\x00") || strings.Contains(strings.ToLower(raw), "%00") {
		add("high", "resource URI contains a NUL byte (path truncation shape)", "NUL in URI")
		return g.decide("resource", raw, findings, nil)
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			add("high", "resource URI contains control characters; parsers disagree on where the URI ends (request-splitting shape)", "control character in URI")
			return g.decide("resource", raw, findings, nil)
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		add("medium", "resource URI does not parse or has no scheme", snippet(raw, 0, len(raw)))
		return g.decide("resource", raw, findings, nil)
	}
	scheme := strings.ToLower(u.Scheme)
	// The path a downstream reader resolves: opaque URIs
	// (file:relative/.ssh/id_rsa) carry it in Opaque, not Path, and
	// must not slip past the path checks by that spelling alone.
	rawPath := u.Path
	if rawPath == "" && u.Opaque != "" {
		rawPath = u.Opaque
	}
	decoded, derr := url.PathUnescape(rawPath)
	if derr != nil {
		decoded = rawPath
	}
	// Double-encoded traversal is still an escape attempt shape:
	// decode once more only to detect, never to resolve.
	again, _ := url.PathUnescape(decoded)
	normalised := strings.ReplaceAll(decoded, "\\", "/")
	againNorm := strings.ReplaceAll(again, "\\", "/")
	hasTraversal := strings.Contains(normalised, "/../") || strings.HasSuffix(normalised, "/..") ||
		strings.HasPrefix(normalised, "../") || normalised == ".." ||
		strings.Contains(againNorm, "/../") || strings.HasSuffix(againNorm, "/..")
	credentialLoc := sensitivePathLoc(normalised)
	if credentialLoc == nil {
		credentialLoc = resourceCredentialPathRe.FindStringIndex(normalised)
	}
	switch scheme {
	case "http", "https":
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		if authprobe.IsPrivateOrMetadataHost(u.Hostname()) || host == "localhost" ||
			strings.HasSuffix(host, ".localhost") {
			add("critical", fmt.Sprintf("resource URI points at a private/metadata host (%s): SSRF through resources/read", u.Hostname()), u.Scheme+"://"+u.Host)
		}
		if u.User != nil {
			add("high", "resource URI embeds credentials in userinfo", u.Scheme+"://"+u.Host+u.Path)
		}
	case "file":
		if u.Opaque != "" {
			add("medium", "file resource URI is opaque/relative (file:path) instead of an absolute file:/// URI; readers resolve it against different bases", snippet(raw, 0, len(raw)))
		}
		if hasTraversal {
			add("high", "file resource URI contains path traversal segments", snippet(raw, 0, len(raw)))
		}
		if credentialLoc != nil {
			add("critical", "file resource URI points at a credential path", normalised[credentialLoc[0]:credentialLoc[1]])
		}
		if h := strings.TrimSuffix(strings.ToLower(u.Hostname()), "."); h != "" && h != "localhost" {
			add("high", "file resource URI points at a remote file host", u.Host)
		}
	case "gopher", "dict", "ftp", "ldap", "ldaps", "tftp", "jar", "php", "expect", "javascript", "vbscript":
		add("high", fmt.Sprintf("resource URI uses the %s scheme, a classic SSRF/script protocol-smuggling shape", scheme), scheme+":")
	case "data":
		if strings.HasPrefix(strings.ToLower(raw), "data:text/html") ||
			strings.HasPrefix(strings.ToLower(raw), "data:application/xhtml") {
			add("high", "resource URI is a data: HTML document; clients that render resources execute server-supplied script", "data:text/html")
		} else {
			add("medium", "resource URI uses the data: scheme; inline payloads bypass the advertised-resource inventory", "data:")
		}
	default:
		// Custom server schemes (db://, memo://) are the ordinary MCP
		// shape, but a traversal or credential path inside one is the
		// same escape wearing a namespace: db://schema/../../etc/passwd
		// resolves wherever the server's handler joins paths.
		if credentialLoc != nil {
			add("critical", "resource URI points at a credential path under a custom scheme", normalised[credentialLoc[0]:credentialLoc[1]])
		} else if hasTraversal {
			add("medium", "resource URI contains path traversal segments under a custom scheme; handlers that join paths resolve it outside the advertised namespace", snippet(raw, 0, len(raw)))
		}
	}
	return g.decide("resource", raw, findings, nil)
}
