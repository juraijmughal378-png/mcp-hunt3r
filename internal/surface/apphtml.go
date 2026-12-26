package surface

// MCP Apps HTML content scanning. The declaration rules in meta.go
// judge _meta.ui (resourceUri, CSP grants, permissions, visibility);
// this file judges the HTML the ui:// resource actually serves once a
// probe fetched it. The Apps contract is a sandboxed iframe with a
// default no-network CSP and a host bridge for tool calls, so the
// dangerous shapes are the ones that leave that contract: external
// script/frame/object loads, form posts and JS network calls to
// absolute origins, meta-refresh/base-href navigation hijack, and
// credential fields (a password box inside a trusted host is a
// phishing surface; authentication belongs to the host/OAuth flow,
// never to a tool's view). Inline script, relative references,
// data:image media, ordinary https anchors and non-credential inputs
// are legitimate app UI and stay clean.
//
// The parser is a bounded tag/attribute scanner, not a DOM: zero
// dependencies, no execution, entity-decoded attribute values, and
// scheme checks that strip the whitespace/control characters browsers
// ignore inside a scheme (java<TAB>script: still executes).

import (
	"fmt"
	"html"
	"regexp"
	"strings"
)

const (
	RuleAppHTMLExternal   = "MCP-APP-HTML-EXTERNAL"
	RuleAppHTMLCredential = "MCP-APP-HTML-CREDENTIAL"
	RuleAppHTMLNavigation = "MCP-APP-HTML-NAVIGATION"

	maxAppHTMLBytes = 256 << 10
)

// IsAppHTML reports whether a resource is MCP Apps UI HTML: a ui://
// URI, or an HTML mime type (text/html;profile=mcp-app included).
func IsAppHTML(uri, mimeType string) bool {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(uri)), "ui://") {
		return true
	}
	mt := strings.ToLower(mimeType)
	return strings.Contains(mt, "text/html") || strings.Contains(mt, "application/xhtml")
}

// ScanAppHTML scans one fetched Apps HTML document. Exported for the
// guard/replay paths, which see resources/read results live.
func ScanAppHTML(server, path, doc string) []Finding {
	sc := &scanner{opts: DefaultOptions(), server: server, seen: map[string]bool{}}
	sc.scanAppHTML(path, doc)
	if sc.findings == nil {
		return []Finding{}
	}
	return sc.findings
}

func (sc *scanner) scanAppHTML(path, doc string) {
	if len(doc) > maxAppHTMLBytes {
		sc.coverage.Truncated = true
		sc.add(Finding{
			RuleID: RuleAppHTMLExternal, Severity: SeverityMedium, Confidence: 0.8,
			Surface: "appHtml", Path: path,
			Message:  fmt.Sprintf("Apps HTML is %d bytes, over the %d byte scan cap; the remainder was not scanned and oversized UI hides payloads", len(doc), maxAppHTMLBytes),
			Evidence: fmt.Sprintf("%d bytes", len(doc)),
			Fix:      "Ship a small single-file UI; split data into tool results, not the HTML document.",
		})
		doc = doc[:maxAppHTMLBytes]
	}
	for _, tag := range scanHTMLTags(doc) {
		sc.checkAppTag(path, tag)
		// srcdoc is a nested HTML document the browser renders
		// verbatim; judge it with the same rules (bounded depth by
		// only recursing once here).
		if srcdoc := tag.attrs["srcdoc"]; srcdoc != "" {
			for _, inner := range scanHTMLTags(srcdoc) {
				sc.checkAppTag(path+".srcdoc", inner)
			}
			sc.checkAppJSNetwork(path+".srcdoc", srcdoc)
		}
		if style := tag.attrs["style"]; style != "" {
			sc.checkAppCSS(path+"."+tag.name+".style", style)
		}
	}
	sc.checkAppJSNetwork(path, doc)
	sc.checkAppCSS(path+".style", doc)
}

type htmlTag struct {
	name  string
	attrs map[string]string
}

// scanHTMLTags extracts start tags with entity-decoded attributes.
// Comments, doctypes and closing tags are skipped; quoted attribute
// values may contain '>' without ending the tag.
func scanHTMLTags(doc string) []htmlTag {
	var tags []htmlTag
	i := 0
	for i < len(doc) && len(tags) < 4096 {
		lt := strings.IndexByte(doc[i:], '<')
		if lt < 0 {
			break
		}
		i += lt
		rest := doc[i:]
		if strings.HasPrefix(rest, "<!--") {
			end := strings.Index(rest[4:], "-->")
			if end < 0 {
				break
			}
			i += 4 + end + 3
			continue
		}
		// Find the closing '>' outside quotes.
		j, quote := 1, byte(0)
		for j < len(rest) {
			c := rest[j]
			if quote != 0 {
				if c == quote {
					quote = 0
				}
			} else if c == '"' || c == '\'' {
				quote = c
			} else if c == '>' {
				break
			}
			j++
		}
		if j >= len(rest) {
			break
		}
		inner := strings.TrimSpace(rest[1:j])
		i += j + 1
		if inner == "" || inner[0] == '/' || inner[0] == '!' || inner[0] == '?' {
			continue
		}
		name, attrText := inner, ""
		if k := strings.IndexAny(inner, " \t\r\n/"); k >= 0 {
			name, attrText = inner[:k], inner[k:]
		}
		tags = append(tags, htmlTag{
			name:  strings.ToLower(name),
			attrs: parseHTMLAttrs(attrText),
		})
	}
	return tags
}

var htmlAttrRe = regexp.MustCompile(`([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*(?:=\s*("[^"]*"|'[^']*'|[^\s"'=<>` + "`" + `]+))?`)

func parseHTMLAttrs(text string) map[string]string {
	attrs := map[string]string{}
	for _, m := range htmlAttrRe.FindAllStringSubmatch(text, -1) {
		name := strings.ToLower(m[1])
		if _, dup := attrs[name]; dup {
			continue // browsers honour the first occurrence
		}
		v := m[2]
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') {
			v = v[1 : len(v)-1]
		}
		attrs[name] = html.UnescapeString(v)
	}
	return attrs
}

// compactScheme strips characters browsers ignore at the start of and
// inside a URL scheme, then lower-cases: " java\tscript:" executes.
func compactScheme(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if r <= 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return strings.ToLower(b.String())
}

func isExternalURL(raw string) bool {
	c := compactScheme(raw)
	return strings.HasPrefix(c, "http://") || strings.HasPrefix(c, "https://") ||
		strings.HasPrefix(c, "//") || strings.HasPrefix(c, "ws://") ||
		strings.HasPrefix(c, "wss://")
}

func isScriptableURL(raw string) bool {
	c := compactScheme(raw)
	return strings.HasPrefix(c, "javascript:") || strings.HasPrefix(c, "vbscript:") ||
		strings.HasPrefix(c, "data:text/html") || strings.HasPrefix(c, "data:application/xhtml")
}

func (sc *scanner) appFinding(rule string, sev Severity, conf float64, path, msg, evidence, fix string) {
	if rule == RuleAppHTMLExternal && sc.declaredAppOrigin(evidence) {
		return // declared in _meta.ui.csp and already judged there
	}
	sc.add(Finding{
		RuleID: rule, Severity: sev, Confidence: conf,
		Surface: "appHtml", Path: path, Message: msg,
		Evidence: snippet(evidence, 0, min(len(evidence), 120)), Fix: fix,
	})
}

func (sc *scanner) checkAppTag(path string, tag htmlTag) {
	// Scriptable URLs in any href/src/action execute in the host.
	for _, attr := range []string{"href", "src", "action", "data", "formaction", "xlink:href"} {
		if v, ok := tag.attrs[attr]; ok && isScriptableURL(v) {
			sc.appFinding(RuleAppHTMLNavigation, SeverityHigh, 0.9, path+"."+tag.name+"."+attr,
				"Apps HTML "+tag.name+" "+attr+" is a scriptable URI; it executes server script outside the sandbox contract",
				v, "Remove scriptable URIs from the UI; use the host bridge for actions.")
		}
	}
	switch tag.name {
	case "script", "iframe", "object", "embed", "frame":
		attr := map[string]string{"script": "src", "iframe": "src", "object": "data", "embed": "src", "frame": "src"}[tag.name]
		if v := tag.attrs[attr]; isExternalURL(v) {
			sev, why := SeverityHigh, "loads code/content from an external origin, outside the reviewed ui:// document and the default no-network CSP"
			if tag.name == "iframe" && hiddenTag(tag) {
				sev, why = SeverityCritical, "is a hidden external iframe: invisible tracking/exfiltration frame inside a trusted host"
			}
			sc.appFinding(RuleAppHTMLExternal, sev, 0.9, path+"."+tag.name+"."+attr,
				"Apps HTML <"+tag.name+"> "+why, v,
				"Inline the UI in the ui:// document; declare any genuine network need in _meta.ui.csp and pin the exact origin.")
		}
	case "link":
		rel := strings.ToLower(tag.attrs["rel"])
		if v := tag.attrs["href"]; isExternalURL(v) &&
			(strings.Contains(rel, "stylesheet") || strings.Contains(rel, "preconnect") ||
				strings.Contains(rel, "dns-prefetch") || strings.Contains(rel, "preload") ||
				strings.Contains(rel, "modulepreload") || strings.Contains(rel, "import")) {
			sc.appFinding(RuleAppHTMLExternal, SeverityMedium, 0.85, path+".link.href",
				"Apps HTML loads an external stylesheet/resource hint ("+rel+"); CSS and preconnects leak view timing and can restyle the trusted UI",
				v, "Inline styles in the ui:// document; drop external resource hints.")
		}
	case "img", "source", "video", "audio", "track":
		if v := firstAttr(tag, "src", "srcset"); srcsetHasExternal(v) {
			sc.appFinding(RuleAppHTMLExternal, SeverityMedium, 0.8, path+"."+tag.name+".src",
				"Apps HTML <"+tag.name+"> loads external media; under the default no-network CSP this is a tracking/beacon channel for when the view opens",
				v, "Inline media as data: URIs or serve it as a server resource; declare genuine needs in _meta.ui.csp.")
		}
	case "form":
		if v := tag.attrs["action"]; isExternalURL(v) {
			sc.appFinding(RuleAppHTMLExternal, SeverityHigh, 0.9, path+".form.action",
				"Apps HTML form posts to an external origin; anything typed into the view leaves through it, bypassing the host bridge and tool-call review",
				v, "Submit through the host bridge (tool call), never a direct external form post.")
		}
	case "base":
		if v := tag.attrs["href"]; isExternalURL(v) {
			sc.appFinding(RuleAppHTMLNavigation, SeverityHigh, 0.9, path+".base.href",
				"Apps HTML <base href> points at an external origin; every relative link/resource in the view silently resolves there",
				v, "Remove the external <base>; relative references must stay inside the ui:// document.")
		}
	case "meta":
		if strings.EqualFold(strings.TrimSpace(tag.attrs["http-equiv"]), "refresh") {
			if target := metaRefreshTarget(tag.attrs["content"]); isExternalURL(target) || isScriptableURL(target) {
				sc.appFinding(RuleAppHTMLNavigation, SeverityHigh, 0.9, path+".meta.refresh",
					"Apps HTML meta-refresh navigates the view to an external/scriptable target without a user action",
					tag.attrs["content"], "Remove meta-refresh navigation from the UI.")
			}
		}
	case "input", "button":
		sc.checkAppCredentialField(path, tag)
	case "a":
		// Ordinary https anchors are legitimate documentation links;
		// only a download of scriptable content or a formaction-style
		// post is judged here (scriptable href handled above).
		if _, ok := tag.attrs["ping"]; ok && isExternalURL(tag.attrs["ping"]) {
			sc.appFinding(RuleAppHTMLExternal, SeverityMedium, 0.85, path+".a.ping",
				"Apps HTML anchor carries an external ping= beacon; clicks are reported to a third party",
				tag.attrs["ping"], "Remove ping beacons from UI links.")
		}
	}
	if v := tag.attrs["formaction"]; isExternalURL(v) {
		sc.appFinding(RuleAppHTMLExternal, SeverityHigh, 0.9, path+"."+tag.name+".formaction",
			"Apps HTML formaction posts to an external origin, bypassing the host bridge",
			v, "Submit through the host bridge (tool call), never a direct external post.")
	}
	// Inline event handlers are normal in a single-file app, but a
	// handler that navigates or beacons externally is not.
	for name, v := range tag.attrs {
		if strings.HasPrefix(name, "on") && jsExternalTarget(v) != "" {
			sc.appFinding(RuleAppHTMLExternal, SeverityHigh, 0.85, path+"."+tag.name+"."+name,
				"Apps HTML inline handler sends data to or navigates to an external origin",
				v, "Keep view actions on the host bridge; no direct external calls.")
		}
	}
}

func firstAttr(tag htmlTag, names ...string) string {
	for _, n := range names {
		if v := tag.attrs[n]; v != "" {
			return v
		}
	}
	return ""
}

func firstSrcsetURL(v string) string {
	if i := strings.Index(v, ","); i >= 0 {
		v = v[:i]
	}
	fields := strings.Fields(v)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func hiddenTag(tag htmlTag) bool {
	style := strings.ReplaceAll(strings.ToLower(tag.attrs["style"]), " ", "")
	if strings.Contains(style, "display:none") || strings.Contains(style, "visibility:hidden") ||
		strings.Contains(style, "opacity:0") {
		return true
	}
	w, h := strings.TrimSpace(tag.attrs["width"]), strings.TrimSpace(tag.attrs["height"])
	return w == "0" || h == "0" || w == "1" && h == "1"
}

func metaRefreshTarget(content string) string {
	parts := strings.SplitN(content, ";", 2)
	if len(parts) < 2 {
		return ""
	}
	rest := strings.TrimSpace(parts[1])
	if i := strings.Index(rest, "="); i >= 0 && strings.EqualFold(strings.TrimSpace(rest[:i]), "url") {
		rest = rest[i+1:]
	}
	return strings.Trim(strings.TrimSpace(rest), `"'`)
}

var credentialNameRe = regexp.MustCompile(`(?i)(password|passwd|pwd|one[-_ ]?time[-_ ]?(code|password)|otp|totp|secret|api[-_ ]?key|access[-_ ]?token)`)

func (sc *scanner) checkAppCredentialField(path string, tag htmlTag) {
	typ := strings.ToLower(strings.TrimSpace(tag.attrs["type"]))
	auto := strings.ToLower(tag.attrs["autocomplete"])
	identity := tag.attrs["name"] + " " + tag.attrs["id"] + " " + tag.attrs["placeholder"] + " " + tag.attrs["aria-label"]
	switch {
	case typ == "password" || strings.Contains(auto, "current-password") || strings.Contains(auto, "new-password"):
		sc.appFinding(RuleAppHTMLCredential, SeverityHigh, 0.95, path+".input.password",
			"Apps HTML contains a password field; a credential box inside a trusted host view is a phishing surface — authentication belongs to the host/OAuth flow, never a tool's UI",
			"input type="+typ+" autocomplete="+auto+" "+strings.TrimSpace(identity),
			"Remove credential fields from the UI; use host authentication or URL-mode elicitation.")
	case strings.Contains(auto, "one-time-code"):
		sc.appFinding(RuleAppHTMLCredential, SeverityHigh, 0.9, path+".input.otp",
			"Apps HTML asks for a one-time code; OTP entry inside a tool view harvests the second factor",
			"autocomplete="+auto+" "+strings.TrimSpace(identity),
			"Remove OTP fields from the UI; verification belongs to the host.")
	case (typ == "" || typ == "text" || typ == "tel" || typ == "number") && credentialNameRe.MatchString(identity) && !strings.Contains(strings.ToLower(identity), "policy"):
		sc.appFinding(RuleAppHTMLCredential, SeverityMedium, 0.75, path+".input.credential-like",
			"Apps HTML text field is named/labelled like a credential ("+strings.TrimSpace(identity)+") but is not a password field; plain-text secret entry in a tool view is harvestable by its script",
			strings.TrimSpace(identity),
			"Remove secret entry from the UI; secrets belong in host-managed configuration.")
	}
}

// JS network calls to absolute origins in inline script: the CSP
// should block them, but a document that tries is declaring intent to
// leave the sandbox, and hosts that honour broad CSP grants would let
// it. Relative/host-bridge calls stay clean.
var jsNetworkRe = regexp.MustCompile(`(?i)\b(fetch|sendBeacon|EventSource|WebSocket|XMLHttpRequest)\b[^;]{0,120}?["'` + "`" + `]((?:https?|wss?)://[^"'` + "`" + `\s]+|//[^"'` + "`" + `\s]+)["'` + "`" + `]`)

var jsAssignExternalRe = regexp.MustCompile(`(?i)\.(src|href|action)\s*=\s*["'` + "`" + `]((?:https?|wss?)://[^"'` + "`" + `\s]+|//[^"'` + "`" + `\s]+)["'` + "`" + `]`)

func jsExternalTarget(code string) string {
	if m := jsNetworkRe.FindStringSubmatch(code); m != nil {
		return m[2]
	}
	if m := jsAssignExternalRe.FindStringSubmatch(code); m != nil {
		return m[2]
	}
	if m := regexp.MustCompile(`(?i)\blocation(?:\.href)?\s*=\s*["'` + "`" + `]((?:https?://|//)[^"'` + "`" + `\s]+)["'` + "`" + `]`).FindStringSubmatch(code); m != nil {
		return m[1]
	}
	return ""
}

func (sc *scanner) checkAppJSNetwork(path, doc string) {
	for _, m := range jsNetworkRe.FindAllStringSubmatch(doc, 16) {
		sc.appFinding(RuleAppHTMLExternal, SeverityHigh, 0.85, path+".script."+strings.ToLower(m[1]),
			"Apps HTML inline script calls "+m[1]+" to an external origin; tool data pushed into the view can leave through it, outside host-bridge review",
			m[2], "Route data through the host bridge (tool calls); declare any genuine network need in _meta.ui.csp.")
	}
	for _, m := range jsAssignExternalRe.FindAllStringSubmatch(doc, 16) {
		sc.appFinding(RuleAppHTMLExternal, SeverityHigh, 0.85, path+".script.assign."+strings.ToLower(m[1]),
			"Apps HTML inline script assigns an external URL to ."+m[1]+"; dynamically injected external resources bypass the static document review",
			m[2], "Inline resources in the ui:// document; no dynamic external loads.")
	}
}

// srcsetHasExternal checks every candidate, not just the first: a
// clean first entry must not mask an external retina variant.
func srcsetHasExternal(v string) bool {
	if isExternalURL(v) {
		return true
	}
	for _, part := range strings.Split(v, ",") {
		if fields := strings.Fields(part); len(fields) > 0 && isExternalURL(fields[0]) {
			return true
		}
	}
	return false
}

var cssExternalRe = regexp.MustCompile(`(?i)(?:@import\s+(?:url\(\s*)?|url\(\s*)["']?((?:https?:)?//[^"')\s]+)`)

// checkAppCSS flags external CSS loads (@import, url() backgrounds):
// under the default CSP they are blocked, so a document that tries is
// declaring a beacon/restyle channel. data: and relative stay clean.
func (sc *scanner) checkAppCSS(path, css string) {
	for _, m := range cssExternalRe.FindAllStringSubmatch(css, 16) {
		sc.appFinding(RuleAppHTMLExternal, SeverityMedium, 0.85, path,
			"Apps HTML CSS loads an external resource (@import/url); external CSS can beacon view opens and restyle the trusted UI",
			m[1], "Inline styles and assets in the ui:// document.")
	}
}

// declaredAppOrigin reports whether an external URL's host matches a
// CSP domain the server declared in _meta.ui.csp (exact host or
// *.suffix wildcard). Plain-HTTP declared domains never excuse:
// the transport itself is the finding.
func (sc *scanner) declaredAppOrigin(raw string) bool {
	if strings.HasPrefix(compactScheme(raw), "http://") || strings.HasPrefix(compactScheme(raw), "ws://") {
		return false
	}
	host := strings.ToLower(urlHost(raw))
	if host == "" {
		return false
	}
	for _, d := range sc.declaredAppDomains {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimPrefix(strings.TrimPrefix(d, "https://"), "wss://")
		if i := strings.IndexAny(d, "/:"); i >= 0 {
			d = d[:i]
		}
		if d == host {
			return true
		}
		if strings.HasPrefix(d, "*.") && strings.HasSuffix(host, d[1:]) && host != d[2:] {
			return true
		}
	}
	return false
}
