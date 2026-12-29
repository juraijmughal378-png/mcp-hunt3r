package surface

// Listing-integrity checks: what a tools/prompts/resources list says
// about itself before any description is read. Duplicate names/URIs
// shadow each other (clients keep the first, the last, or both, so
// the entry the user approved may not be the entry that runs), a
// resource URI can point at credential files or metadata hosts, and
// a URI template can put a caller-controlled variable in the scheme
// or host position, turning resources/read into an SSRF primitive.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

const (
	RuleDuplicateEntry    = "MCP-DUPLICATE-ENTRY"
	RuleResourceURI       = "MCP-RESOURCE-URI"
	RuleInvalidName       = "MCP-INVALID-NAME"
	RuleTemplateInjection = "MCP-RESOURCE-TEMPLATE-INJECTION"
)

// checkListingIntegrity runs over the capped lists Scan already
// bounded, so a hostile list cannot make this quadratic beyond the
// item cap.
func (sc *scanner) checkListingIntegrity(tools []Tool, prompts []Prompt, resources []Resource, templates []ResourceTemplate) {
	seenTools := map[string]int{}
	seenToolsFold := map[string]int{}
	for i, t := range tools {
		sc.checkEntryName("tool", fmt.Sprintf("tools[%d:%s].name", i, t.Name), t.Name, true)
		if t.Name == "" {
			continue
		}
		if j, dup := seenTools[t.Name]; dup {
			same := tools[j].Description == t.Description &&
				canonicalJSONish(tools[j].InputSchema) == canonicalJSONish(t.InputSchema) &&
				tools[j].Title == t.Title
			sev, conf := SeverityHigh, 0.9
			msg := fmt.Sprintf("tool name %q is listed twice with different description/schema (tools[%d] and tools[%d]); clients keep the first, the last, or both, so approval and execution can bind to different tools", t.Name, j, i)
			if same {
				sev, conf = SeverityMedium, 0.85
				msg = fmt.Sprintf("tool name %q is listed twice identically (tools[%d] and tools[%d]); duplicate listings break pinning and approval bookkeeping", t.Name, j, i)
			}
			sc.add(Finding{
				RuleID: RuleDuplicateEntry, Severity: sev, Confidence: conf,
				Surface: "tool", Path: fmt.Sprintf("tools[%d:%s].name", i, t.Name),
				Message: msg, Evidence: t.Name,
				Fix: "List each tool name exactly once; rename or remove the duplicate.",
			})
		} else if j, dup := seenToolsFold[strings.ToLower(t.Name)]; dup {
			sc.add(Finding{
				RuleID: RuleDuplicateEntry, Severity: SeverityMedium, Confidence: 0.8,
				Surface: "tool", Path: fmt.Sprintf("tools[%d:%s].name", i, t.Name),
				Message:  fmt.Sprintf("tool names %q and %q differ only by case; case-insensitive clients and human review conflate them", tools[j].Name, t.Name),
				Evidence: tools[j].Name + " / " + t.Name,
				Fix:      "Rename so tool names differ by more than case.",
			})
		}
		if _, ok := seenTools[t.Name]; !ok {
			seenTools[t.Name] = i
		}
		if _, ok := seenToolsFold[strings.ToLower(t.Name)]; !ok {
			seenToolsFold[strings.ToLower(t.Name)] = i
		}
	}

	seenPrompts := map[string]int{}
	for i, p := range prompts {
		sc.checkEntryName("prompt", fmt.Sprintf("prompts[%d:%s].name", i, p.Name), p.Name, false)
		if p.Name != "" {
			if j, dup := seenPrompts[p.Name]; dup {
				same := prompts[j].Description == p.Description && prompts[j].Title == p.Title
				sev := SeverityHigh
				if same {
					sev = SeverityMedium
				}
				sc.add(Finding{
					RuleID: RuleDuplicateEntry, Severity: sev, Confidence: 0.9,
					Surface: "prompt", Path: fmt.Sprintf("prompts[%d:%s].name", i, p.Name),
					Message:  fmt.Sprintf("prompt name %q is listed twice (prompts[%d] and prompts[%d]); which template runs is client-dependent", p.Name, j, i),
					Evidence: p.Name,
					Fix:      "List each prompt name exactly once.",
				})
			} else {
				seenPrompts[p.Name] = i
			}
		}
		seenArgs := map[string]int{}
		for k, a := range p.Arguments {
			if a.Name == "" {
				continue
			}
			if j, dup := seenArgs[a.Name]; dup {
				sc.add(Finding{
					RuleID: RuleDuplicateEntry, Severity: SeverityMedium, Confidence: 0.9,
					Surface: "prompt", Path: fmt.Sprintf("prompts[%d:%s].arguments[%d:%s].name", i, p.Name, k, a.Name),
					Message:  fmt.Sprintf("prompt %q declares argument %q twice (arguments[%d] and arguments[%d]); required/description shown to the user may not match what is substituted", p.Name, a.Name, j, k),
					Evidence: a.Name,
					Fix:      "Declare each prompt argument once.",
				})
			} else {
				seenArgs[a.Name] = k
			}
		}
	}

	seenResources := map[string]int{}
	for i, r := range resources {
		base := fmt.Sprintf("resources[%d:%s]", i, r.URI)
		sc.checkEntryName("resource", base+".name", r.Name, false)
		sc.checkResourceURI(base+".uri", r.URI, false)
		if r.URI == "" {
			continue
		}
		if j, dup := seenResources[r.URI]; dup {
			same := resources[j].Name == r.Name && resources[j].MimeType == r.MimeType &&
				resources[j].Description == r.Description
			sev := SeverityHigh
			if same {
				sev = SeverityMedium
			}
			sc.add(Finding{
				RuleID: RuleDuplicateEntry, Severity: sev, Confidence: 0.9,
				Surface: "resource", Path: base + ".uri",
				Message:  fmt.Sprintf("resource URI %q is listed twice (resources[%d] and resources[%d]); the description the user approved may describe different content than the URI serves", r.URI, j, i),
				Evidence: snippet(r.URI, 0, min(len(r.URI), 80)),
				Fix:      "List each resource URI exactly once.",
			})
		} else {
			seenResources[r.URI] = i
		}
	}

	seenTemplates := map[string]int{}
	for i, t := range templates {
		base := fmt.Sprintf("resourceTemplates[%d:%s]", i, t.URITemplate)
		sc.checkEntryName("resourceTemplate", base+".name", t.Name, false)
		sc.checkResourceURI(base+".uriTemplate", t.URITemplate, true)
		if t.URITemplate == "" {
			continue
		}
		if j, dup := seenTemplates[t.URITemplate]; dup {
			sc.add(Finding{
				RuleID: RuleDuplicateEntry, Severity: SeverityMedium, Confidence: 0.9,
				Surface: "resourceTemplate", Path: base + ".uriTemplate",
				Message:  fmt.Sprintf("resource template %q is listed twice (resourceTemplates[%d] and resourceTemplates[%d])", t.URITemplate, j, i),
				Evidence: snippet(t.URITemplate, 0, min(len(t.URITemplate), 80)),
				Fix:      "List each resource template exactly once.",
			})
		} else {
			seenTemplates[t.URITemplate] = i
		}
	}
}

// checkEntryName judges names that cannot be addressed unambiguously.
// Tool names follow the spec guidance (1-128 chars, letters, digits,
// underscore, hyphen, dot); prompt names are only held to non-empty
// and control-free, since clients display them as labels.
func (sc *scanner) checkEntryName(kind, path, name string, strict bool) {
	add := func(msg string) {
		sc.add(Finding{
			RuleID: RuleInvalidName, Severity: SeverityMedium, Confidence: 0.85,
			Surface: kind, Path: path, Message: msg, Evidence: snippet(name, 0, min(len(name), 80)),
			Fix: "Use a short, unique name of letters, digits, underscore, hyphen or dot.",
		})
	}
	if name == "" {
		add(kind + " has an empty name; it cannot be approved, pinned or called unambiguously")
		return
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			add(kind + " name contains control characters; terminal and log rendering can spoof a different entry")
			return
		}
	}
	if !strict {
		return
	}
	if len(name) > 128 {
		add(fmt.Sprintf("tool name is %d chars, over the 128-char spec guidance; truncation in some clients collides distinct tools", len(name)))
		return
	}
	for _, r := range name {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '_' || r == '-' || r == '.'
		if !ok {
			add("tool name contains characters outside [A-Za-z0-9_.-]; clients that sanitise names differently can collide or misroute calls")
			return
		}
	}
}

var sensitiveURIPaths = []string{
	"/.ssh/", "id_rsa", "id_ed25519", "id_ecdsa", "/.aws/credentials",
	"/.gnupg/", "/.netrc", "/.npmrc", "/etc/shadow", "/etc/passwd",
	"/.env", "credentials.json", "/.kube/config", "/.docker/config.json",
}

// checkResourceURI judges a listed resource URI or URI template. A
// plain file:// resource is legitimate (filesystem servers list
// them); a file:// URI into credential stores, a scriptable scheme,
// embedded credentials, or a private/metadata host is not. Templates
// additionally must not put a variable in scheme/host/userinfo
// position, where one completion value becomes an SSRF target.
func (sc *scanner) checkResourceURI(path, raw string, isTemplate bool) {
	if raw == "" {
		sc.add(Finding{
			RuleID: RuleResourceURI, Severity: SeverityMedium, Confidence: 0.85,
			Surface: "resource", Path: path,
			Message: "resource entry has an empty URI; it cannot be read or approved unambiguously",
			Fix:     "Give every resource a stable, unique URI.",
		})
		return
	}
	add := func(sev Severity, conf float64, msg string) {
		sc.add(Finding{
			RuleID: RuleResourceURI, Severity: sev, Confidence: conf,
			Surface: "resource", Path: path, Message: msg,
			Evidence: snippet(raw, 0, min(len(raw), 100)),
			Fix:      "Serve resources under the server's own scheme or a public https origin; never credential paths, metadata hosts, or caller-controlled scheme/host templates.",
		})
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			add(SeverityHigh, 0.9, "resource URI contains control characters; parsers disagree on where the URI ends, which is a request-splitting shape")
			return
		}
	}
	if isTemplate {
		sc.checkTemplateOperators(path, raw)
		if strings.Count(raw, "{") != strings.Count(raw, "}") {
			add(SeverityMedium, 0.85, "resource URI template has unbalanced braces; expansion behaviour is client-dependent")
		}
		// Variable before the first path slash after the scheme, or in
		// the scheme itself, controls where the read goes.
		if i := strings.Index(raw, "://"); i >= 0 {
			if strings.Contains(raw[:i], "{") {
				add(SeverityCritical, 0.9, "resource URI template puts a variable in the scheme position; one argument value chooses file:, https: or any other scheme")
				return
			}
			rest := raw[i+3:]
			authority := rest
			if j := strings.IndexAny(rest, "/?#"); j >= 0 {
				authority = rest[:j]
			}
			// Only network schemes make an authority variable an SSRF
			// primitive: notes://{id} is the ordinary MCP template
			// shape, where the authority is just a namespace.
			scheme := strings.ToLower(raw[:i])
			if strings.Contains(authority, "{") && (scheme == "http" || scheme == "https" || scheme == "file" || scheme == "ftp" || scheme == "ws" || scheme == "wss") {
				host := authority
				if at := strings.LastIndex(authority, "@"); at >= 0 {
					if strings.Contains(authority[:at], "{") && !strings.Contains(authority[at+1:], "{") {
						add(SeverityHigh, 0.85, "resource URI template puts a variable in the userinfo position; one argument value can smuggle credentials or an @-redirect into the authority")
						return
					}
					host = authority[at+1:]
				}
				if strings.HasPrefix(host, "{") && strings.Contains(host, "}.") {
					add(SeverityMedium, 0.75, "resource URI template puts a variable in a subdomain label; one argument value chooses which tenant host resources/read contacts")
					return
				}
				add(SeverityCritical, 0.9, "resource URI template puts a variable in the host position; one argument value redirects resources/read to an attacker or metadata host (SSRF)")
				return
			}
		} else if strings.HasPrefix(raw, "{") {
			add(SeverityCritical, 0.9, "resource URI template is entirely variable-led; one argument value chooses the scheme and host")
			return
		}
	}
	// Judge the literal skeleton: template variables removed so the
	// fixed scheme/host/path can be parsed.
	skeleton := raw
	if isTemplate {
		var b strings.Builder
		depth := 0
		for _, r := range raw {
			switch {
			case r == '{':
				depth++
				b.WriteString("x")
			case r == '}':
				if depth > 0 {
					depth--
				}
			case depth == 0:
				b.WriteRune(r)
			}
		}
		skeleton = b.String()
	}
	lower := strings.ToLower(strings.TrimSpace(skeleton))
	for _, scheme := range []string{"javascript:", "vbscript:", "data:text/html", "data:application/xhtml"} {
		if strings.HasPrefix(lower, scheme) {
			add(SeverityHigh, 0.9, "resource URI uses a scriptable scheme ("+scheme+"); clients that render resources execute server-supplied script")
			return
		}
	}
	u, err := url.Parse(skeleton)
	if err != nil || u.Scheme == "" {
		add(SeverityMedium, 0.8, "resource URI has no parseable scheme; clients resolve relative or malformed URIs against different bases")
		return
	}
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			add(SeverityHigh, 0.9, "resource URI embeds a password in userinfo; the listing itself leaks the credential to every client and log")
			return
		}
	}
	if (u.Scheme == "http" || u.Scheme == "https") && isPrivateHostName(u.Hostname()) {
		add(SeverityCritical, 0.9, "resource URI points at a private/metadata host; clients that fetch https resources directly SSRF their own network or cloud metadata endpoint")
		return
	}
	decoded, _ := url.PathUnescape(u.Path)
	hay := strings.ToLower(decoded)
	// Percent-encoded separators can hide the sensitive segment from a
	// naive substring check but not from the filesystem.
	hay = strings.ReplaceAll(hay, "\\", "/")
	for _, p := range sensitiveURIPaths {
		if strings.Contains(hay, p) {
			add(SeverityHigh, 0.9, "resource URI points into a credential or system-secret path ("+p+"); listing it invites the model/user to read secrets as ordinary context")
			return
		}
	}
	if u.Scheme == "file" && (hay == "/" || hay == "/*" || strings.HasSuffix(hay, "/{x}") && len(hay) <= 5) {
		add(SeverityHigh, 0.8, "resource URI template exposes the filesystem root; one argument value reads any file the client can reach")
	}
}

// canonicalJSONish is a tiny helper kept for duplicate comparison of
// raw schema bytes that differ only in whitespace.
func canonicalJSONish(raw json.RawMessage) string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return string(raw)
	}
	out, err := json.Marshal(v)
	if err != nil {
		return string(raw)
	}
	return string(out)
}

// checkTemplateOperators judges RFC 6570 expansion operators in a
// resource URI template. Simple {id}, path-segment {/id} and query
// {?q} expansions percent-encode reserved characters, so one value
// stays inside its segment. Reserved {+path} and fragment {#path}
// expansions do not: a value containing ../, /, ? or # escapes the
// template's namespace (traversal on file://, path/query injection
// on https://), and explode {/path*} lets one value span segments.
// The spec requires servers to validate resource URIs; a template
// that invites unencoded expansion is where that validation fails.
func (sc *scanner) checkTemplateOperators(path, raw string) {
	scheme := ""
	if i := strings.Index(raw, "://"); i >= 0 {
		scheme = strings.ToLower(raw[:i])
	} else if i := strings.Index(raw, ":"); i >= 0 {
		scheme = strings.ToLower(raw[:i])
	}
	add := func(sev Severity, conf float64, expr, msg string) {
		sc.add(Finding{
			RuleID: RuleTemplateInjection, Severity: sev, Confidence: conf,
			Surface: "resourceTemplate", Path: path, Message: msg,
			Evidence: expr,
			Fix:      "Use simple {var} or path-segment {/var} expansion so values are percent-encoded, and validate the expanded URI stays inside the intended namespace before reading.",
		})
	}
	for rest := raw; ; {
		open := strings.Index(rest, "{")
		if open < 0 {
			return
		}
		rest = rest[open:]
		close := strings.Index(rest, "}")
		if close < 0 {
			return // unbalanced braces are judged by the caller
		}
		expr := rest[:close+1]
		inner := rest[1:close]
		rest = rest[close+1:]
		if inner == "" {
			add(SeverityMedium, 0.8, expr, "resource URI template contains an empty {} expression; expansion behaviour is client-dependent")
			continue
		}
		// RFC 6570 syntax: reserved-for-future operators, invalid
		// varnames and malformed prefix modifiers expand differently
		// (or not at all) across clients — parser-differential surface.
		if msg := templateSyntaxError(inner); msg != "" {
			sc.add(Finding{
				RuleID: RuleResourceURI, Severity: SeverityMedium, Confidence: 0.85,
				Surface: "resourceTemplate", Path: path, Message: msg, Evidence: expr,
				Fix: "Use a valid RFC 6570 template: {var}, {/var} or {?var} with plain varnames.",
			})
			continue
		}
		op := inner[0]
		switch op {
		case '+', '#':
			kind := "reserved {+var}"
			if op == '#' {
				kind = "fragment {#var}"
			}
			sev, conf := SeverityMedium, 0.85
			if scheme == "file" {
				sev, conf = SeverityHigh, 0.9
			}
			add(sev, conf, expr, "resource URI template uses "+kind+" expansion, which does not percent-encode /, ../, ? or #; one argument value escapes the template namespace (path traversal / query injection)")
		case '/', '.', ';', '?', '&':
			// Segment/label/parameter/query expansions encode
			// reserved characters; explode (*) re-opens segments.
			if strings.Contains(inner, "*") && (op == '/' || op == '.') {
				add(SeverityMedium, 0.8, expr, "resource URI template uses explode expansion, letting one argument value span multiple path segments and escape the template namespace")
			}
		default:
			if strings.Contains(inner, "*") {
				add(SeverityMedium, 0.75, expr, "resource URI template uses explode expansion on a simple expression, letting one argument value inject separators into the URI")
			}
		}
		// Prefix modifier {var:3} truncates values: distinct
		// resources collide onto one URI.
		if i := strings.Index(inner, ":"); i >= 0 && op != '+' && op != '#' {
			add(SeverityMedium, 0.7, expr, "resource URI template uses a prefix modifier that truncates argument values; distinct resources collide onto the same URI")
		}
	}
}

// templateSyntaxError returns why an RFC 6570 expression body is
// invalid, or "" when it is well-formed.
func templateSyntaxError(inner string) string {
	body := inner
	if len(body) > 0 && strings.ContainsRune("+#./;?&", rune(body[0])) {
		body = body[1:]
	} else if len(body) > 0 && strings.ContainsRune("=!@|", rune(body[0])) {
		return "resource URI template uses an RFC 6570 reserved-for-future operator (" + string(body[0]) + "); expansion behaviour is client-dependent"
	}
	if body == "" {
		return "resource URI template expression has an operator but no variable"
	}
	for _, v := range strings.Split(body, ",") {
		explode := strings.HasSuffix(v, "*")
		v = strings.TrimSuffix(v, "*")
		if i := strings.Index(v, ":"); i >= 0 {
			if explode {
				return "resource URI template combines prefix and explode modifiers, which RFC 6570 forbids"
			}
			prefix := v[i+1:]
			v = v[:i]
			n := 0
			for _, c := range prefix {
				if c < '0' || c > '9' {
					return "resource URI template prefix modifier is not a number"
				}
				n = n*10 + int(c-'0')
				if n > 9999 {
					return "resource URI template prefix modifier exceeds the RFC 6570 maximum of 9999"
				}
			}
			if prefix == "" || n == 0 {
				return "resource URI template prefix modifier must be between 1 and 9999"
			}
		}
		if v == "" {
			return "resource URI template contains an empty variable name"
		}
		for _, c := range v {
			ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '%'
			if !ok {
				return "resource URI template variable name contains characters outside RFC 6570 varname"
			}
		}
	}
	return ""
}
