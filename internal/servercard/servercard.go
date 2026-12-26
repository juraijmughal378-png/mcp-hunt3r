// Package servercard scans offline MCP Server Card documents
// (SEP-2127, io.modelcontextprotocol/server-card) and AI Catalog
// envelopes (/.well-known/ai-catalog.json) without fetching anything.
//
// A card is pre-connection, unverified, advisory identity a client
// may display before any handshake, so the card itself is attack
// surface: poisoned description text, a remote URL pointing at
// plain HTTP or a private/metadata host, secret defaults baked into
// header/variable templates, a reverse-DNS name whose repository
// belongs to someone else, and security-relevant extensionsInfo a
// client must only trust same-origin over HTTPS. Missing cards and
// missing remotes are NOT findings: both are optional.
package servercard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

const (
	RuleMalformed = "MCP-SERVER-CARD-MALFORMED"
	RuleRemote    = "MCP-SERVER-CARD-REMOTE"
	RuleSecret    = "MCP-SERVER-CARD-SECRET"
	RuleNamespace = "MCP-SERVER-CARD-NAMESPACE"
	RuleTrust     = "MCP-SERVER-CARD-TRUST"

	SchemaURL = "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json"
)

// Header is one remote header/variable template.
type Header struct {
	Name       string   `json:"name,omitempty"`
	Value      string   `json:"value,omitempty"`
	Default    string   `json:"default,omitempty"`
	IsRequired bool     `json:"isRequired,omitempty"`
	IsSecret   bool     `json:"isSecret,omitempty"`
	Choices    []string `json:"choices,omitempty"`
}

// Remote is one hosted endpoint a card advertises.
type Remote struct {
	Type    string            `json:"type"`
	URL     string            `json:"url"`
	Headers []Header          `json:"headers,omitempty"`
	Vars    map[string]Header `json:"variables,omitempty"`
}

// Card is one server-card document.
type Card struct {
	Schema      string `json:"$schema,omitempty"`
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Version     string `json:"version"`
	Description string `json:"description"`
	WebsiteURL  string `json:"websiteUrl,omitempty"`
	Repository  struct {
		URL    string `json:"url,omitempty"`
		Source string `json:"source,omitempty"`
	} `json:"repository,omitempty"`
	Icons    []surface.Icon `json:"icons,omitempty"`
	Remotes  []Remote       `json:"remotes,omitempty"`
	ExtInfo  map[string]any `json:"extensionsInfo,omitempty"`
	RawExtra map[string]any `json:"-"`
}

// Result is a card/catalog scan outcome.
type Result struct {
	Findings   []surface.Finding
	Cards      int
	Remotes    int
	NotChecked []string
}

// Scan parses data as a single card or an AI Catalog envelope
// ({"entries":[{identifier,type,url|data}]}) and judges every card
// found. It never fetches a catalog entry URL; those are judged as
// strings and reported as not fetched.
func Scan(data []byte) (Result, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return Result{}, fmt.Errorf("server card: %w", err)
	}
	var res Result
	if rawEntries, ok := top["entries"]; ok {
		var entries []struct {
			Identifier string          `json:"identifier"`
			Type       string          `json:"type"`
			URL        string          `json:"url"`
			Data       json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(rawEntries, &entries); err != nil {
			return Result{}, fmt.Errorf("ai catalog entries: %w", err)
		}
		for i, e := range entries {
			path := fmt.Sprintf("entries[%d]", i)
			if e.URL != "" && len(e.Data) > 0 {
				res.add(RuleMalformed, surface.SeverityMedium, 0.9, e.Identifier, path,
					"catalog entry carries both url and inline data; the spec requires exactly one, so clients disagree on which card is authoritative", e.Identifier)
			}
			if e.URL != "" {
				res.judgeCatalogURL(e.Identifier, path+".url", e.URL)
				res.NotChecked = append(res.NotChecked, fmt.Sprintf("catalog entry %q card at %s not fetched (offline scan)", e.Identifier, e.URL))
			}
			if len(e.Data) > 0 {
				var card Card
				if err := json.Unmarshal(e.Data, &card); err != nil {
					res.add(RuleMalformed, surface.SeverityMedium, 0.9, e.Identifier, path+".data",
						"inline catalog card does not parse: "+err.Error(), e.Identifier)
					continue
				}
				if e.Identifier != "" && card.Name != "" && e.Identifier != card.Name {
					res.add(RuleNamespace, surface.SeverityHigh, 0.85, card.Name, path+".identifier",
						fmt.Sprintf("catalog identifier %q does not match the inline card name %q; discovery binds trust to a different identity than the card claims", e.Identifier, card.Name), e.Identifier)
				}
				// Inline data can never satisfy the same-origin HTTPS
				// condition for security-relevant extensionsInfo.
				res.scanCard(card, path+".data", true)
			}
		}
		res.finish()
		return res, nil
	}
	var card Card
	if err := json.Unmarshal(data, &card); err != nil {
		return Result{}, fmt.Errorf("server card: %w", err)
	}
	res.scanCard(card, "card", false)
	res.finish()
	return res, nil
}

func (r *Result) finish() {
	sort.Slice(r.Findings, func(i, j int) bool {
		if r.Findings[i].RuleID != r.Findings[j].RuleID {
			return r.Findings[i].RuleID < r.Findings[j].RuleID
		}
		return r.Findings[i].Path < r.Findings[j].Path
	})
	if r.Findings == nil {
		r.Findings = []surface.Finding{}
	}
	r.NotChecked = append(r.NotChecked,
		"card is advisory only: reconcile identity/version against the live server/discover or initialize result before trusting it",
		"card fetch transport (HTTPS, redirects, cache headers) not checked in offline scan")
}

func (r *Result) add(rule string, sev surface.Severity, conf float64, server, path, msg, evidence string) {
	sum := sha256.Sum256([]byte(strings.Join([]string{rule, server, path, evidence}, "\x00")))
	r.Findings = append(r.Findings, surface.Finding{
		RuleID: rule, Severity: sev, Confidence: conf, Server: server,
		Surface: "serverCard", Path: path, Message: msg, Evidence: evidence,
		Fix:         "Fix the card at its source; clients must treat cards as unverified hints and prefer live handshake values.",
		Fingerprint: hex.EncodeToString(sum[:16]),
	})
}

func (r *Result) judgeCatalogURL(identifier, path, raw string) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		r.add(RuleMalformed, surface.SeverityMedium, 0.85, identifier, path,
			"catalog entry url is not an absolute URL", raw)
		return
	}
	if u.Scheme == "http" && !isLoopback(u.Hostname()) {
		r.add(RuleRemote, surface.SeverityHigh, 0.9, identifier, path,
			"catalog entry fetches the card over plain HTTP; a network observer rewrites the identity and remotes a client will trust", raw)
	}
	if surface.IsPrivateHostName(u.Hostname()) && !isLoopback(u.Hostname()) {
		r.add(RuleRemote, surface.SeverityCritical, 0.9, identifier, path,
			"catalog entry card URL points at a private/metadata host; clients fetching it SSRF their own network", raw)
	}
	if u.User != nil {
		if _, ok := u.User.Password(); ok {
			r.add(RuleSecret, surface.SeverityHigh, 0.9, identifier, path,
				"catalog entry URL embeds a password in userinfo", u.Scheme+"://"+u.Host)
		}
	}
}

func isLoopback(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	return h == "localhost" || strings.HasSuffix(h, ".localhost") ||
		h == "127.0.0.1" || h == "::1" || h == "[::1]"
}

func (r *Result) scanCard(card Card, base string, inline bool) {
	r.Cards++
	server := card.Name
	if server == "" {
		server = "(unnamed card)"
	}
	// Poisoned display text, icons and websiteUrl are judged by the
	// same surface rules as live serverInfo.
	surf := surface.Scan(surface.ServerSurface{
		Server:       server,
		Instructions: strings.TrimSpace(card.Title + "\n" + card.Description),
		Icons:        card.Icons,
		ServerInfo: &surface.ServerInfo{
			Name: card.Name, Title: card.Title, Version: card.Version,
			Description: card.Description, WebsiteURL: card.WebsiteURL,
		},
	}, surface.DefaultOptions())
	for _, f := range surf.Findings {
		f.Path = base + "." + f.Path
		r.Findings = append(r.Findings, f)
	}

	if card.Schema != SchemaURL {
		sev := surface.SeverityMedium
		msg := "card $schema is missing or not the v1 server-card schema URL; clients cannot tell which document shape they are trusting"
		if card.Schema != "" && looksLikeSchemaSquatter(card.Schema) {
			sev = surface.SeverityHigh
			msg = "card $schema points at a look-alike schema host; a squatted schema can redefine what clients accept as a valid card"
		}
		r.add(RuleMalformed, sev, 0.85, server, base+".$schema", msg, card.Schema)
	}
	// name: reverse-DNS, exactly one slash, 3-200 chars.
	if !validCardName(card.Name) {
		r.add(RuleMalformed, surface.SeverityMedium, 0.9, server, base+".name",
			"card name is not reverse-DNS with exactly one slash (3-200 chars); namespace ownership cannot be reasoned about", card.Name)
	}
	if card.Version == "" || len(card.Version) > 255 || strings.ContainsAny(card.Version, "<>^~*| ") {
		r.add(RuleMalformed, surface.SeverityMedium, 0.85, server, base+".version",
			"card version is empty, oversized, or a range rather than one concrete version", card.Version)
	}
	if len(card.Description) == 0 || len(card.Description) > 100 {
		r.add(RuleMalformed, surface.SeverityLow, 0.8, server, base+".description",
			fmt.Sprintf("card description is %d chars; the schema allows 1-100, so clients truncate differently than reviewers read", len(card.Description)), "")
	}
	r.checkNamespace(card, base)
	if len(card.ExtInfo) > 0 {
		keys := make([]string, 0, len(card.ExtInfo))
		for k := range card.ExtInfo {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if inline {
			r.add(RuleTrust, surface.SeverityHigh, 0.85, server, base+".extensionsInfo",
				"inline catalog card carries extensionsInfo ("+strings.Join(keys, ", ")+"); security-relevant extension info must only be trusted from an HTTPS card same-origin as the remote, never inline data", strings.Join(keys, ","))
		}
		for _, k := range keys {
			if secretLikeKey(k) {
				r.add(RuleSecret, surface.SeverityHigh, 0.8, server, base+".extensionsInfo."+k,
					"extensionsInfo key "+k+" looks like credential material in a public pre-connection document", k)
			}
		}
	}
	for i, remote := range card.Remotes {
		r.Remotes++
		r.scanRemote(server, fmt.Sprintf("%s.remotes[%d]", base, i), remote)
	}
}

func looksLikeSchemaSquatter(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return strings.Contains(host, "modelcontextprotocol") && host != "static.modelcontextprotocol.io" ||
		strings.Contains(strings.ToLower(raw), "server-card") && host != "static.modelcontextprotocol.io"
}

func validCardName(name string) bool {
	if len(name) < 3 || len(name) > 200 || strings.Count(name, "/") != 1 {
		return false
	}
	prefix, rest, _ := strings.Cut(name, "/")
	if !strings.Contains(prefix, ".") || rest == "" {
		return false
	}
	for _, r := range name {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '.' || r == '-' || r == '_' || r == '/'
		if !ok {
			return false
		}
	}
	return true
}

// checkNamespace: io.github.<owner>/... and io.gitlab.<owner>/...
// names claim that owner's namespace; the repository must belong to
// the same owner on the same host.
func (r *Result) checkNamespace(card Card, base string) {
	lower := strings.ToLower(card.Name)
	var host, owner string
	switch {
	case strings.HasPrefix(lower, "io.github."):
		host, owner = "github.com", strings.SplitN(lower[len("io.github."):], "/", 2)[0]
	case strings.HasPrefix(lower, "io.gitlab."):
		host, owner = "gitlab.com", strings.SplitN(lower[len("io.gitlab."):], "/", 2)[0]
	default:
		return
	}
	if card.Repository.URL == "" {
		r.add(RuleNamespace, surface.SeverityMedium, 0.8, card.Name, base+".repository",
			"card name claims the "+host+" namespace of "+owner+" but lists no repository to verify it against", card.Name)
		return
	}
	u, err := url.Parse(card.Repository.URL)
	if err != nil || u.Hostname() == "" {
		return
	}
	repoHost := strings.ToLower(strings.TrimPrefix(u.Hostname(), "www."))
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	repoOwner := ""
	if len(parts) > 0 {
		repoOwner = strings.ToLower(parts[0])
	}
	if repoHost != host || repoOwner != owner {
		r.add(RuleNamespace, surface.SeverityCritical, 0.9, card.Name, base+".repository.url",
			fmt.Sprintf("card name claims %s namespace %q but repository is %s/%s; namespace impersonation in pre-connection identity", host, owner, repoHost, repoOwner),
			card.Repository.URL)
	}
}

func secretLikeKey(k string) bool {
	l := strings.ToLower(k)
	for _, s := range []string{"apikey", "api_key", "api-key", "token", "secret", "password", "credential", "privatekey", "private_key"} {
		if strings.Contains(l, s) {
			return true
		}
	}
	return false
}

func placeholderValue(v string) bool {
	l := strings.ToLower(strings.TrimSpace(v))
	if l == "" {
		return true
	}
	for _, p := range []string{"<", "${", "your-", "your_", "example", "changeme", "placeholder", "xxx", "todo", "bearer <"} {
		if strings.Contains(l, p) {
			return true
		}
	}
	return false
}

func (r *Result) scanRemote(server, base string, remote Remote) {
	if remote.Type != "streamable-http" && remote.Type != "sse" {
		r.add(RuleMalformed, surface.SeverityMedium, 0.85, server, base+".type",
			"remote type is not streamable-http or sse; clients may fall back to a transport the operator did not intend", remote.Type)
	}
	raw := remote.URL
	// Variable in scheme/host position of the URL template.
	if i := strings.Index(raw, "://"); i >= 0 {
		if strings.Contains(raw[:i], "{") {
			r.add(RuleRemote, surface.SeverityCritical, 0.9, server, base+".url",
				"remote URL template puts a variable in the scheme position; one variable value chooses where the client connects", raw)
		} else {
			rest := raw[i+3:]
			authority := rest
			if j := strings.IndexAny(rest, "/?#"); j >= 0 {
				authority = rest[:j]
			}
			host := authority
			if at := strings.LastIndex(authority, "@"); at >= 0 {
				host = authority[at+1:]
			}
			if strings.Contains(host, "{") && !strings.Contains(host, "}.") {
				r.add(RuleRemote, surface.SeverityCritical, 0.9, server, base+".url",
					"remote URL template puts a variable in the host position; one variable value redirects the client to an attacker or metadata host", raw)
			}
		}
	}
	skeleton := stripTemplateVars(raw)
	u, err := url.Parse(skeleton)
	if err != nil || u.Scheme == "" {
		r.add(RuleMalformed, surface.SeverityMedium, 0.85, server, base+".url",
			"remote URL is not an absolute URL", raw)
	} else {
		if u.Scheme == "http" && !isLoopback(u.Hostname()) {
			r.add(RuleRemote, surface.SeverityHigh, 0.9, server, base+".url",
				"remote is plain HTTP; credentials and tool traffic to the advertised endpoint are network-readable and rewritable", raw)
		}
		if surface.IsPrivateHostName(u.Hostname()) && !isLoopback(u.Hostname()) {
			r.add(RuleRemote, surface.SeverityCritical, 0.9, server, base+".url",
				"remote URL points at a private/metadata host; a public card must never advertise internal topology or metadata endpoints", raw)
		}
		if u.User != nil {
			if _, ok := u.User.Password(); ok {
				r.add(RuleSecret, surface.SeverityHigh, 0.9, server, base+".url",
					"remote URL embeds a password in userinfo in a public card", u.Scheme+"://"+u.Host)
			}
		}
	}
	judge := func(path string, h Header) {
		for _, v := range []string{h.Value, h.Default} {
			if v != "" && !placeholderValue(v) && (h.IsSecret || secretLikeKey(h.Name)) {
				r.add(RuleSecret, surface.SeverityCritical, 0.9, server, path,
					"secret header/variable "+h.Name+" carries a baked-in value in a public card; every client that discovers the server receives the credential", h.Name)
				return
			}
		}
		if secretLikeKey(h.Name) && !h.IsSecret && h.Value == "" && h.Default == "" {
			r.add(RuleSecret, surface.SeverityMedium, 0.75, server, path,
				"header/variable "+h.Name+" is credential-shaped but not marked isSecret; clients may log or display its value", h.Name)
		}
	}
	for i, h := range remote.Headers {
		judge(fmt.Sprintf("%s.headers[%d]", base, i), h)
	}
	names := make([]string, 0, len(remote.Vars))
	for n := range remote.Vars {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		h := remote.Vars[n]
		if h.Name == "" {
			h.Name = n
		}
		judge(base+".variables."+n, h)
	}
}

func stripTemplateVars(raw string) string {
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
	return b.String()
}
