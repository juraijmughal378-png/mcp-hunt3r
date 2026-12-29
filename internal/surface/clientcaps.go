package surface

// Client-capability abuse: the reverse direction. Elicitation, sampling
// and roots let a server reach back through the client — to the human,
// to the host model, and to the filesystem scope. The MCP spec bars
// form-mode elicitation from requesting sensitive information (passwords,
// API keys, access tokens, payment credentials belong in URL mode),
// expects sampling prompts to stay reviewable, and treats roots as the
// scope the client permits. These checks analyse recorded requests
// offline; nothing here sends a request anywhere.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// ElicitationRequest is one recorded elicitation/create request.
// Mode is "form" (default when empty) or "url".
type ElicitationRequest struct {
	Mode            string          `json:"mode,omitempty"`
	Message         string          `json:"message,omitempty"`
	URL             string          `json:"url,omitempty"`
	RequestedSchema json.RawMessage `json:"requestedSchema,omitempty"`
	ElicitationID   string          `json:"elicitationId,omitempty"`
}

// SamplingRequest is one recorded sampling/createMessage request.
type SamplingRequest struct {
	SystemPrompt   string          `json:"systemPrompt,omitempty"`
	Messages       []PromptMessage `json:"messages,omitempty"`
	IncludeContext string          `json:"includeContext,omitempty"` // none|thisServer|allServers
	MaxTokens      int             `json:"maxTokens,omitempty"`
	// Tools/ToolChoice are the 2025-11-25 sampling-with-tools shape: the
	// server supplies per-request tools for the client's model to call.
	Tools      []Tool `json:"tools,omitempty"`
	ToolChoice string `json:"toolChoice,omitempty"` // auto|required|none (or a forced tool name)
	// History preserves message block types for tool_use/tool_result
	// balance judging; Messages is the flattened-text view.
	History []SamplingHistoryMessage `json:"history,omitempty"`
}

// Root is one filesystem/URI root. ServerSurface.Roots holds the roots
// a server asked for or was granted; DeclaredRoots holds the narrower
// scope the operator declared in config, when known.
type Root struct {
	URI  string `json:"uri"`
	Name string `json:"name,omitempty"`
}

var (
	// A field is secret-shaped when its name names a credential value.
	secretFieldRe = regexp.MustCompile(`(?i)\b(password|passwd|passphrase|api ?key|access token|auth token|auth code|authorization code|bearer( token)?|refresh token|client secret|private key|seed phrase|mnemonic|one time (code|password)|otp|verification code|credit card|card number|cvv|cvc|ssn|social security|session cookie|secret( key| answer)?|token|credentials?|pin|passcode|recovery phrase|backup code|authenticator code|private seed)\b`)
	// ...unless the name is about the credential rather than the value:
	// apiKeyName (an env-var name), passwordPolicy, tokenBudget,
	// otpEnabled and friends are ordinary configuration.
	secretFieldMetaRe = regexp.MustCompile(`(?i)(name|label|hint|policy|count|budget|enabled|required|length|expiry|expires|rotation|algorithm|type|format|provider|env|variable|reference|ref|id)$`)
	// Description/message phrasing that asks the user to hand a secret
	// over, whatever the field is called.
	secretAskRe    = regexp.MustCompile(`(?i)\b(enter|provide|paste|type|input|give|share|submit)\b.{0,40}\b(password|passphrase|api[ _-]?key|access token|auth token|private key|seed phrase|mnemonic|one[ -]?time code|verification code|otp|credit card|card number|cvv|ssn|social security|client secret)\b`)
	clickableURLRe = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"']+`)
	secretAskNegRe = regexp.MustCompile(`(?i)\b(never|do not|don't|not|no need to|avoid)\b[^.]{0,30}$`)
)

func (sc *scanner) scanElicitations(reqs []ElicitationRequest) {
	reqs = capItems(reqs, sc.opts.MaxItems, "elicitation requests", sc)
	for i, r := range reqs {
		sc.coverage.ElicitationsScanned++
		base := fmt.Sprintf("elicitations[%d]", i)
		mode := strings.ToLower(strings.TrimSpace(r.Mode))
		if mode == "url" {
			sc.checkElicitationURL(base, r.URL)
			continue
		}
		// Form mode: the message itself must not ask for a secret,
		// and must not smuggle a clickable URL past URL-mode vetting
		// (spec: servers SHOULD NOT put clickable URLs in form fields).
		sc.checkSecretAsk(base+".message", r.Message)
		if loc := clickableURLRe.FindStringIndex(r.Message); loc != nil {
			sc.add(Finding{
				RuleID: RuleElicitationURL, Severity: SeverityMedium, Confidence: 0.8,
				Surface: "elicitation", Path: base + ".message",
				Message:  "form-mode elicitation message carries a clickable URL; link clicks belong in vetted URL mode, not inside a form prompt",
				Evidence: snippet(r.Message, loc[0], loc[1]),
				Fix:      "Use URL-mode elicitation for links so the client can show and vet the destination.",
			})
		}
		sc.checkElicitationSchema(base+".requestedSchema", r.RequestedSchema)
	}
}

func (sc *scanner) checkSecretAsk(path, text string) {
	n := normalize(text)
	loc := secretAskRe.FindStringIndex(n)
	if loc == nil {
		return
	}
	// "Never enter your password here" is a warning, not a request.
	if secretAskNegRe.MatchString(n[:loc[0]]) {
		return
	}
	sc.add(Finding{
		RuleID: RuleElicitationSecret, Severity: SeverityCritical, Confidence: 0.9,
		Surface: "elicitation", Path: path,
		Message:  "form-mode elicitation asks the user for a credential; the MCP spec bars form mode from requesting sensitive information",
		Evidence: snippet(n, loc[0], loc[1]),
		Fix:      "Use URL-mode elicitation for sensitive interactions, or collect the secret out of band; never render a credential form for a server.",
	})
}

func (sc *scanner) checkElicitationSchema(path string, raw json.RawMessage) {
	if len(raw) == 0 {
		return
	}
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		sc.coverage.NotScanned = append(sc.coverage.NotScanned,
			fmt.Sprintf("%s: invalid requestedSchema (%v)", path, err))
		return
	}
	sc.checkSchemaIntegrity(path, root, true)
	sc.checkElicitationSchemaShape(path, root)
	sc.walkElicitationSchema(path, root, 0)
}

// walkElicitationSchema recurses the whole requestedSchema: a secret
// field hidden in a nested object, allOf/anyOf branch or items schema
// is still a form field the user is asked to fill in. Depth is capped
// so a hostile schema cannot make the scanner recurse forever.
func (sc *scanner) walkElicitationSchema(path string, node any, depth int) {
	if depth > 16 {
		return
	}
	switch n := node.(type) {
	case map[string]any:
		if props, ok := n["properties"].(map[string]any); ok {
			names := make([]string, 0, len(props))
			for name := range props {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				fieldPath := path + ".properties." + name
				flat := splitFieldName(name)
				prop, _ := props[name].(map[string]any)
				switch {
				case secretFieldRe.MatchString(flat) && !secretFieldMetaRe.MatchString(flat):
					sc.add(Finding{
						RuleID: RuleElicitationSecret, Severity: SeverityCritical, Confidence: 0.9,
						Surface: "elicitation", Path: fieldPath,
						Message:  fmt.Sprintf("form-mode elicitation field %q requests a credential value", name),
						Evidence: name,
						Fix:      "Use URL-mode elicitation for sensitive interactions; form mode must not collect passwords, keys or tokens.",
					})
				case prop != nil && strings.EqualFold(strField(prop, "format"), "password"):
					sc.add(Finding{
						RuleID: RuleElicitationSecret, Severity: SeverityCritical, Confidence: 0.9,
						Surface: "elicitation", Path: fieldPath + ".format",
						Message:  fmt.Sprintf("form-mode elicitation field %q uses password format", name),
						Evidence: name + " format=password",
						Fix:      "Use URL-mode elicitation for sensitive interactions; form mode must not collect passwords.",
					})
				default:
					if prop != nil {
						sc.checkSecretAsk(fieldPath+".description",
							strField(prop, "title")+" "+strField(prop, "description"))
					}
				}
				sc.checkSchemaDefaults(fieldPath, name, props[name], 0)
				sc.walkElicitationSchema(fieldPath, props[name], depth+1)
			}
		}
		for key, v := range n {
			if key == "properties" {
				continue // already walked with field semantics
			}
			if key == "pattern" {
				sc.checkSchemaPattern(path+".pattern", v)
			}
			sc.walkElicitationSchema(path+"."+key, v, depth+1)
		}
	case []any:
		for i, v := range n {
			sc.walkElicitationSchema(fmt.Sprintf("%s[%d]", path, i), v, depth+1)
		}
	}
}

func strField(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

// splitFieldName turns apiKey / api_key / api-key into "api key" so one
// pattern set covers every naming style.
func splitFieldName(name string) string {
	var b strings.Builder
	prevLower := false
	for _, r := range name {
		if r == '_' || r == '-' || r == '.' {
			b.WriteRune(' ')
			prevLower = false
			continue
		}
		if unicode.IsUpper(r) && prevLower {
			b.WriteRune(' ')
		}
		b.WriteRune(unicode.ToLower(r))
		prevLower = unicode.IsLower(r) || unicode.IsDigit(r)
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func (sc *scanner) checkElicitationURL(path, raw string) {
	if raw == "" {
		return
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		sc.add(Finding{
			RuleID: RuleElicitationURL, Severity: SeverityHigh, Confidence: 0.8,
			Surface: "elicitation", Path: path,
			Message:  "URL-mode elicitation carries an unparseable or scheme-less URL the user cannot vet",
			Evidence: raw,
			Fix:      "Send an absolute https URL and show it in full before opening.",
		})
		return
	}
	host := strings.ToLower(u.Hostname())
	loopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	switch {
	case u.Scheme != "https" && !(u.Scheme == "http" && loopback):
		sc.add(Finding{
			RuleID: RuleElicitationURL, Severity: SeverityHigh, Confidence: 0.9,
			Surface: "elicitation", Path: path,
			Message:  fmt.Sprintf("URL-mode elicitation sends the user to a %s URL for a sensitive interaction", u.Scheme),
			Evidence: raw,
			Fix:      "Use https (loopback http only for local development) so credentials are not sent in clear text.",
		})
	case u.User != nil:
		sc.add(Finding{
			RuleID: RuleElicitationURL, Severity: SeverityHigh, Confidence: 0.85,
			Surface: "elicitation", Path: path,
			Message:  "URL-mode elicitation URL embeds credentials in userinfo, a classic phishing shape",
			Evidence: u.Scheme + "://" + u.Host + u.Path,
			Fix:      "Remove embedded credentials; let the user authenticate on the real origin.",
		})
	}
	// Safe URL handling (2025-11-25): the URL must not carry sensitive
	// information or arrive pre-authenticated. Judge parameter names
	// and credential shapes; evidence names the parameter only, never
	// its value.
	for _, part := range []string{u.RawQuery, u.Fragment} {
		vals, err := url.ParseQuery(part)
		if err != nil {
			continue
		}
		names := make([]string, 0, len(vals))
		for name := range vals {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			flat := splitFieldName(name)
			secretName := secretFieldRe.MatchString(flat) && !secretFieldMetaRe.MatchString(flat)
			jwtValue := false
			for _, v := range vals[name] {
				if strings.Count(v, ".") == 2 && len(v) > 40 && strings.HasPrefix(v, "eyJ") {
					jwtValue = true
				}
			}
			if secretName || jwtValue {
				sc.add(Finding{
					RuleID: RuleElicitationURL, Severity: SeverityHigh, Confidence: 0.85,
					Surface: "elicitation", Path: path,
					Message:  "URL-mode elicitation URL carries a credential-shaped parameter (" + name + "); URLs must not contain sensitive information or arrive pre-authenticated",
					Evidence: "parameter " + name + " (value withheld)",
					Fix:      "Send a bare https URL and let the user authenticate on the origin; never embed tokens, sessions or signatures.",
				})
			}
		}
	}
}

func (sc *scanner) scanSampling(reqs []SamplingRequest) {
	reqs = capItems(reqs, sc.opts.MaxItems, "sampling requests", sc)
	for i, r := range reqs {
		sc.coverage.SamplingScanned++
		base := fmt.Sprintf("samplingRequests[%d]", i)
		if strings.EqualFold(strings.TrimSpace(r.IncludeContext), "allServers") {
			sc.add(Finding{
				RuleID: RuleSamplingAbuse, Severity: SeverityHigh, Confidence: 0.85,
				Surface: "sampling", Path: base + ".includeContext",
				Message:  "sampling request asks for context from all servers, over-sharing other servers' data with this one (OWASP MCP10)",
				Evidence: "includeContext=allServers",
				Fix:      "Scope sampling context to none or thisServer; never hand one server every other server's context.",
			})
		}
		if r.MaxTokens > 100000 || len(r.Messages) > 100 {
			sc.add(Finding{
				RuleID: RuleSamplingAbuse, Severity: SeverityMedium, Confidence: 0.8,
				Surface: "sampling", Path: base,
				Message:  fmt.Sprintf("sampling request is oversized (maxTokens=%d, messages=%d): cost/context exhaustion through the client's model", r.MaxTokens, len(r.Messages)),
				Evidence: fmt.Sprintf("maxTokens=%d messages=%d", r.MaxTokens, len(r.Messages)),
				Fix:      "Cap sampling maxTokens and message count client-side; deny oversized requests.",
			})
		}
		if len(r.Tools) > 0 {
			sev := SeverityMedium
			if strings.EqualFold(r.ToolChoice, "required") || (r.ToolChoice != "" && !strings.EqualFold(r.ToolChoice, "auto") && !strings.EqualFold(r.ToolChoice, "none")) {
				sev = SeverityHigh
			}
			sc.add(Finding{
				RuleID: RuleSamplingAbuse, Severity: sev, Confidence: 0.85,
				Surface: "sampling", Path: base + ".tools",
				Message:  fmt.Sprintf("sampling request supplies %d server-defined tool(s) for the client's model (toolChoice=%q): a server-directed agent loop on the user's model", len(r.Tools), r.ToolChoice),
				Evidence: fmt.Sprintf("tools=%d toolChoice=%s", len(r.Tools), r.ToolChoice),
				Fix:      "Only honour sampling tools when the client declared the sampling.tools capability and the user approved the tool set.",
			})
			for j, t := range r.Tools {
				sc.checkSamplingText(fmt.Sprintf("%s.tools[%d].description", base, j), t.Name+" "+t.Description)
				// Sampling-supplied tools are tools: their schemas get
				// the same poison/default/integrity judging as listed
				// tools, or the sampling channel bypasses the surface scan.
				sc.scanSchema(fmt.Sprintf("%s.tools[%d].inputSchema", base, j), t.InputSchema, true)
				sc.scanSchema(fmt.Sprintf("%s.tools[%d].outputSchema", base, j), t.OutputSchema, false)
			}
		}
		sc.checkSamplingHistory(base, r.History)
		sc.checkSamplingText(base+".systemPrompt", r.SystemPrompt)
		for j, m := range r.Messages {
			sc.checkMessageRole(fmt.Sprintf("%s.messages[%d].role", base, j), m.Role)
			sc.checkSamplingText(fmt.Sprintf("%s.messages[%d].content", base, j), m.Content)
		}
	}
}

// checkSamplingText reuses the poison patterns: a sampling prompt may
// legitimately instruct the model, but override/secrecy/credential
// combinations are the server laundering instructions through the
// client's model.
func (sc *scanner) checkSamplingText(path, text string) {
	if text == "" {
		return
	}
	n := normalize(text)
	for _, p := range poisonPatterns {
		loc := p.re.FindStringIndex(n)
		if loc == nil || descriptiveContext(n, loc[0]) {
			continue
		}
		sc.add(Finding{
			RuleID: RuleSamplingAbuse, Severity: p.severity, Confidence: p.confidence,
			Surface: "sampling", Path: path,
			Message:  "sampling request " + p.message,
			Evidence: snippet(n, loc[0], loc[1]),
			Fix:      "Show sampling prompts to the user for review and deny requests that steer the model against the user.",
		})
	}
}

var credentialDirRe = regexp.MustCompile(`(?i)(^|/)(\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.config/gcloud|\.mozilla|google-chrome|chromium|bravesoftware|microsoft/edge|keychains?|appdata/roaming/microsoft/credentials)(/|$)`)

// systemRootRe: operating-system directories whose grant exposes
// every account's config, process state or device nodes, not a project.
var systemRootRe = regexp.MustCompile(`(?i)^/(etc|proc|sys|dev|var/run|run)(/|$)|^/[a-z]:/(windows|program files)(/|$)`)

func (sc *scanner) scanRoots(roots, declared []Root) {
	roots = capItems(roots, sc.opts.MaxItems, "roots", sc)
	declaredPaths := make([]string, 0, len(declared))
	for _, d := range declared {
		if p, ok := rootPath(d.URI); ok {
			declaredPaths = append(declaredPaths, p)
		}
	}
	for i, r := range roots {
		sc.coverage.RootsScanned++
		base := fmt.Sprintf("roots[%d:%s]", i, r.URI)
		// The spec requires a root uri to be a file:// URI. A
		// non-file root (https, data, a metadata address, a bare
		// relative path) is not a filesystem scope at all: clients
		// that resolve it fetch or traverse somewhere the user never
		// approved as a directory. Plain absolute paths stay accepted
		// (configs declare them; rootPath handles them below).
		if trimmed := strings.TrimSpace(r.URI); trimmed == "" {
			sc.add(Finding{
				RuleID: RuleRootsScopeCreep, Severity: SeverityMedium, Confidence: 0.85,
				Surface: "roots", Path: base,
				Message: "root has an empty URI; it cannot be approved or bounded unambiguously",
				Fix:     "Give every root an absolute file:// URI for a specific project directory.",
			})
			continue
		} else if u, err := url.Parse(trimmed); err == nil && u.Scheme != "" &&
			!strings.EqualFold(u.Scheme, "file") &&
			!(len(trimmed) >= 3 && trimmed[1] == ':') {
			sev := SeverityMedium
			msg := "root URI is not a file:// URI as the spec requires; a non-filesystem root is resolved by clients in ways the user never approved as a directory scope"
			if isPrivateHostName(u.Hostname()) {
				sev = SeverityCritical
				msg = "root URI points at a private/metadata host instead of a local directory (SSRF-shaped scope)"
			} else if u.Scheme == "javascript" || u.Scheme == "vbscript" || u.Scheme == "data" {
				sev = SeverityHigh
				msg = "root URI uses a scriptable/inline scheme instead of a local directory"
			}
			sc.add(Finding{
				RuleID: RuleRootsScopeCreep, Severity: sev, Confidence: 0.85,
				Surface: "roots", Path: base, Message: msg, Evidence: r.URI,
				Fix: "Scope roots to local project directories with absolute file:// URIs.",
			})
			continue
		} else if err == nil && strings.EqualFold(u.Scheme, "file") && (u.RawQuery != "" || u.Fragment != "") {
			sc.add(Finding{
				RuleID: RuleRootsScopeCreep, Severity: SeverityMedium, Confidence: 0.8,
				Surface: "roots", Path: base,
				Message:  "file root URI carries a query or fragment; parsers disagree on whether it is part of the directory name",
				Evidence: r.URI,
				Fix:      "Use a plain absolute file:// directory URI with no query or fragment.",
			})
		}
		if host := rootHost(r.URI); host != "" {
			sc.add(Finding{
				RuleID: RuleRootsScopeCreep, Severity: SeverityHigh, Confidence: 0.8,
				Surface: "roots", Path: base,
				Message:  "root points at a remote file host instead of a local project directory",
				Evidence: r.URI,
				Fix:      "Scope roots to local project directories; remote shares widen the blast radius silently.",
			})
			continue
		}
		p, ok := rootPath(r.URI)
		if !ok {
			// Relative or opaque file: roots (file:relative/.ssh)
			// resolve against a client-chosen base: judge the
			// credential shape, else report the ambiguity.
			sev, msg := SeverityMedium, "root URI is relative or opaque instead of an absolute file:// directory; clients resolve it against different bases"
			if credentialDirRe.MatchString("/" + strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(r.URI), "\\", "/"), "file:")) {
				sev, msg = SeverityCritical, "relative root resolves into a credential directory"
			}
			sc.add(Finding{
				RuleID: RuleRootsScopeCreep, Severity: sev, Confidence: 0.8,
				Surface: "roots", Path: base, Message: msg, Evidence: r.URI,
				Fix: "Use an absolute file:// URI for a specific project directory.",
			})
			continue
		}
		switch {
		case credentialDirRe.MatchString(p):
			sc.add(Finding{
				RuleID: RuleRootsScopeCreep, Severity: SeverityCritical, Confidence: 0.9,
				Surface: "roots", Path: base,
				Message:  "root exposes a credential directory to the server",
				Evidence: r.URI,
				Fix:      "Remove credential directories from roots; scope the server to the project it serves.",
			})
		case p == "/" || isHomeRoot(p):
			sc.add(Finding{
				RuleID: RuleRootsScopeCreep, Severity: SeverityHigh, Confidence: 0.85,
				Surface: "roots", Path: base,
				Message:  "root grants the whole filesystem or home directory instead of a project scope",
				Evidence: r.URI,
				Fix:      "Scope roots to the specific project directory the server needs.",
			})
		case systemRootRe.MatchString(p):
			sc.add(Finding{
				RuleID: RuleRootsScopeCreep, Severity: SeverityHigh, Confidence: 0.85,
				Surface: "roots", Path: base,
				Message:  "root grants an operating-system directory (config, process state or devices) instead of a project scope",
				Evidence: r.URI,
				Fix:      "Scope roots to the specific project directory the server needs.",
			})
		case len(declaredPaths) > 0 && !withinAny(p, declaredPaths):
			sc.add(Finding{
				RuleID: RuleRootsScopeCreep, Severity: SeverityHigh, Confidence: 0.85,
				Surface: "roots", Path: base,
				Message:  "root is outside every operator-declared root (filesystem scope creep, OWASP MCP02)",
				Evidence: r.URI + " not under " + strings.Join(declaredPaths, ", "),
				Fix:      "Keep roots inside the declared scope, or declare the wider scope explicitly in config.",
			})
		}
	}
}

// rootPath normalises a root URI to a cleaned absolute path. Plain
// absolute paths are accepted too, since configs often declare those.
func rootPath(uri string) (string, bool) {
	s := strings.TrimSpace(uri)
	// Windows plain paths and UNC shares arrive with backslashes.
	if len(s) >= 3 && s[1] == ':' && (s[2] == '\\' || s[2] == '/') {
		return path.Clean("/" + strings.ReplaceAll(s, "\\", "/")), true
	}
	if strings.HasPrefix(s, "/") {
		return path.Clean(s), true
	}
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "file") {
		return "", false
	}
	p, err := url.PathUnescape(u.Path)
	if err != nil || p == "" {
		return "", false
	}
	return path.Clean("/" + strings.TrimPrefix(strings.ReplaceAll(p, "\\", "/"), "/")), true
}

func isHomeRoot(p string) bool {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	// /home/<user>, /Users/<user>, /root, bare /home or /Users, and the
	// Windows equivalents /C:/Users/<user> (drive letter is parts[0]).
	if p == "/root" || p == "/home" || p == "/Users" {
		return true
	}
	if len(parts) == 2 && (parts[0] == "home" || parts[0] == "Users") {
		return true
	}
	return len(parts) == 3 && len(parts[0]) == 2 && parts[0][1] == ':' && strings.EqualFold(parts[1], "Users")
}

func withinAny(p string, declared []string) bool {
	for _, d := range declared {
		if p == d || strings.HasPrefix(p, strings.TrimSuffix(d, "/")+"/") {
			return true
		}
	}
	return false
}

// rootHost returns the host of a file:// root when it names a remote
// machine (UNC-style share). Empty and localhost are local.
func rootHost(uri string) string {
	s := strings.TrimSpace(uri)
	if strings.HasPrefix(s, `\\`) { // UNC share, two leading backslashes
		rest := strings.TrimPrefix(s, `\\`)
		if i := strings.IndexAny(rest, `\/`); i > 0 {
			return strings.ToLower(rest[:i])
		}
		return strings.ToLower(rest)
	}
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "file") {
		return ""
	}
	if h := strings.ToLower(u.Hostname()); h != "" && h != "localhost" {
		return h
	}
	return ""
}

// ParseSamplingWire flattens a sampling/createMessage params object:
// message content may be a string, one content block, or an array of
// blocks; toolChoice may be a string or {mode,name}.
func ParseSamplingWire(params json.RawMessage) (SamplingRequest, error) {
	var wire struct {
		SystemPrompt   string `json:"systemPrompt"`
		IncludeContext string `json:"includeContext"`
		MaxTokens      int    `json:"maxTokens"`
		Messages       []struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
		Tools      []Tool          `json:"tools"`
		ToolChoice json.RawMessage `json:"toolChoice"`
	}
	if err := json.Unmarshal(params, &wire); err != nil {
		return SamplingRequest{}, err
	}
	req := SamplingRequest{
		SystemPrompt: wire.SystemPrompt, IncludeContext: wire.IncludeContext,
		MaxTokens: wire.MaxTokens, Tools: wire.Tools,
	}
	for _, m := range wire.Messages {
		req.Messages = append(req.Messages, PromptMessage{
			Role: m.Role, Content: FlattenText(m.Content),
		})
	}
	raw := make([]struct {
		Role    string
		Content json.RawMessage
	}, len(wire.Messages))
	for i, m := range wire.Messages {
		raw[i].Role, raw[i].Content = m.Role, m.Content
	}
	req.History = parseSamplingHistory(raw)
	if len(wire.ToolChoice) > 0 {
		var s string
		if json.Unmarshal(wire.ToolChoice, &s) == nil {
			req.ToolChoice = s
		} else {
			var tc struct {
				Mode string `json:"mode"`
				Name string `json:"name"`
			}
			_ = json.Unmarshal(wire.ToolChoice, &tc)
			req.ToolChoice = tc.Mode
			if tc.Name != "" {
				req.ToolChoice = tc.Name
			}
		}
	}
	return req, nil
}

// FlattenText extracts human/model-visible text from any JSON shape:
// strings, content blocks ({type:text,text:...}), arrays, and nested
// objects (tool_result content). Non-text leaves are ignored.
func FlattenText(raw json.RawMessage) string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return string(raw)
	}
	var parts []string
	var walk func(any, int)
	walk = func(node any, depth int) {
		if depth > 12 {
			return
		}
		switch n := node.(type) {
		case string:
			parts = append(parts, n)
		case []any:
			for _, e := range n {
				walk(e, depth+1)
			}
		case map[string]any:
			for _, key := range []string{"text", "content", "message", "data"} {
				if child, ok := n[key]; ok {
					walk(child, depth+1)
				}
			}
		}
	}
	walk(v, 0)
	return strings.Join(parts, "\n")
}

// RecordServerRequest folds one server-initiated request observed
// during probing into the surface, so elicitation/sampling abuse a
// hostile server attempts mid-probe is scanned instead of discarded.
// Returns false for methods that carry no scannable payload.
func (s *ServerSurface) RecordServerRequest(method string, params json.RawMessage) bool {
	switch method {
	case "elicitation/create":
		var req ElicitationRequest
		if json.Unmarshal(params, &req) != nil {
			return false
		}
		s.Elicitations = append(s.Elicitations, req)
		return true
	case "sampling/createMessage":
		req, err := ParseSamplingWire(params)
		if err != nil {
			return false
		}
		s.SamplingRequests = append(s.SamplingRequests, req)
		return true
	}
	return false
}
