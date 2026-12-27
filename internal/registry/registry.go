// Package registry scans an offline dump of an MCP server registry
// (the official registry's server.json shape, its list-API envelope,
// a bare array, or a single entry) without any network access and
// without executing anything the dump describes.
//
// A registry listing is an install instruction a client will act on,
// so the dump itself is attack surface: deleted entries that still
// resolve, namespace impersonation (io.github.<owner> entries whose
// repository belongs to someone else), secret defaults baked into
// environment-variable/header templates, shell runtimes, plain-HTTP
// or credential-bearing remote URLs, duplicate name+version entries
// shadowing each other, and poisoned listing text/icons. Package
// references are additionally run through the supply-chain checks
// (typosquat, unpinned, mutable source, known-vulnerable); registry
// dumps carry no integrity hashes, so MCP-NO-INTEGRITY is not raised
// here and that gap is reported in coverage instead.
package registry

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/authprobe"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/launcher"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/supplychain"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

// Rule IDs emitted by this package (supply-chain and surface rules are
// reused under their existing IDs).
const (
	RuleDeleted           = "MCP-REGISTRY-DELETED"
	RuleNamespaceMismatch = "MCP-REGISTRY-NAMESPACE-MISMATCH"
	RuleSecretDefault     = "MCP-REGISTRY-SECRET-DEFAULT"
	RuleRemoteURL         = "MCP-REGISTRY-REMOTE-URL"
	RuleDuplicate         = "MCP-REGISTRY-DUPLICATE"
	RuleRuntimeExec       = "MCP-REGISTRY-RUNTIME-EXEC"
	RuleMalformed         = "MCP-REGISTRY-MALFORMED"
	RuleDeprecated        = "MCP-REGISTRY-DEPRECATED"
	RuleStale             = "MCP-REGISTRY-STALE"
	RuleVersionOrder      = "MCP-REGISTRY-VERSION-ORDER"
	RuleMetadata          = "MCP-REGISTRY-METADATA"
)

// MaxEntries caps a hostile dump; entries past the cap are reported
// in coverage, never silently dropped.
const MaxEntries = 10000

// Argument is one typed argument template (runtime/package argument,
// environment variable, or remote header).
type Argument struct {
	Type        string `json:"type,omitempty"`
	Name        string `json:"name,omitempty"`
	Value       string `json:"value,omitempty"`
	Default     string `json:"default,omitempty"`
	IsRequired  bool   `json:"isRequired,omitempty"`
	IsSecret    bool   `json:"isSecret,omitempty"`
	Description string `json:"description,omitempty"`
}

// Package is one installable package in a listing.
type Package struct {
	RegistryType         string     `json:"registryType"`
	RegistryBaseURL      string     `json:"registryBaseUrl,omitempty"`
	Identifier           string     `json:"identifier"`
	Version              string     `json:"version,omitempty"`
	RuntimeHint          string     `json:"runtimeHint,omitempty"`
	RuntimeArguments     []Argument `json:"runtimeArguments,omitempty"`
	PackageArguments     []Argument `json:"packageArguments,omitempty"`
	EnvironmentVariables []Argument `json:"environmentVariables,omitempty"`
	Transport            struct {
		Type string `json:"type,omitempty"`
		URL  string `json:"url,omitempty"`
	} `json:"transport,omitempty"`
}

// Remote is one hosted endpoint in a listing.
type Remote struct {
	Type    string     `json:"type"`
	URL     string     `json:"url"`
	Headers []Argument `json:"headers,omitempty"`
}

// Entry is one registry listing (server.json).
type Entry struct {
	Schema      string `json:"$schema,omitempty"`
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	Version     string `json:"version,omitempty"`
	WebsiteURL  string `json:"websiteUrl,omitempty"`
	Repository  struct {
		URL    string `json:"url,omitempty"`
		Source string `json:"source,omitempty"`
		ID     string `json:"id,omitempty"`
	} `json:"repository,omitempty"`
	Packages []Package      `json:"packages,omitempty"`
	Remotes  []Remote       `json:"remotes,omitempty"`
	Icons    []surface.Icon `json:"icons,omitempty"`
	// Status/IsLatest are folded in from the official-registry _meta
	// block by ParseDump; a bare server.json leaves them empty.
	Status          string `json:"-"`
	IsLatest        bool   `json:"-"`
	PublishedAt     string `json:"-"`
	UpdatedAt       string `json:"-"`
	StatusChangedAt string `json:"-"`
	HasOfficialMeta bool   `json:"-"`
}

// officialMeta is the registry-managed _meta block in API responses.
type officialMeta struct {
	Status          string `json:"status"`
	PublishedAt     string `json:"publishedAt"`
	UpdatedAt       string `json:"updatedAt"`
	StatusChangedAt string `json:"statusChangedAt"`
	IsLatest        bool   `json:"isLatest"`
}

func (e *Entry) applyMeta(m officialMeta) {
	e.Status, e.IsLatest = m.Status, m.IsLatest
	e.PublishedAt, e.UpdatedAt, e.StatusChangedAt = m.PublishedAt, m.UpdatedAt, m.StatusChangedAt
	e.HasOfficialMeta = true
}

// Dump is a parsed registry dump plus its pagination envelope, so a
// partial page is never mistaken for the whole registry.
type Dump struct {
	Entries    []Entry
	NextCursor string
	Count      int
	HasCount   bool
}

// Finding mirrors the MCP-HUNT3R finding shape.
type Finding struct {
	RuleID      string  `json:"ruleId"`
	Severity    string  `json:"severity"`
	Confidence  float64 `json:"confidence"`
	Server      string  `json:"server"`
	Surface     string  `json:"surface"`
	Path        string  `json:"path"`
	Message     string  `json:"message"`
	Evidence    string  `json:"evidence,omitempty"`
	Fix         string  `json:"fix"`
	Fingerprint string  `json:"fingerprint"`
}

// Result is findings plus honest coverage.
type Result struct {
	Findings   []Finding `json:"findings"`
	Entries    int       `json:"entries"`
	Packages   int       `json:"packages"`
	Remotes    int       `json:"remotes"`
	NotChecked []string  `json:"notChecked,omitempty"`
}

type listEnvelope struct {
	Servers []struct {
		Server Entry `json:"server"`
		Meta   struct {
			Official *officialMeta `json:"io.modelcontextprotocol.registry/official"`
		} `json:"_meta"`
	} `json:"servers"`
	Metadata struct {
		NextCursor string `json:"nextCursor"`
		Count      *int   `json:"count"`
	} `json:"metadata"`
}

// ParseDump accepts the official registry list envelope
// ({"servers":[{"server":{...},"_meta":{...}}]}), a bare array of
// entries (each optionally wrapped the same way), or one entry.
func ParseDump(data []byte) ([]Entry, error) {
	d, err := ParseDumpFull(data)
	return d.Entries, err
}

// ParseDumpFull is ParseDump plus the list envelope's pagination
// metadata (nextCursor/count) when present.
func ParseDumpFull(data []byte) (Dump, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return Dump{}, fmt.Errorf("registry dump is empty")
	}
	if strings.HasPrefix(trimmed, "[") {
		// Array of wrapped or bare entries: try wrapped first per item.
		var rawItems []json.RawMessage
		if err := json.Unmarshal(data, &rawItems); err != nil {
			return Dump{}, fmt.Errorf("registry dump: %w", err)
		}
		var out []Entry
		for _, raw := range rawItems {
			e, err := parseOne(raw)
			if err != nil {
				return Dump{}, err
			}
			out = append(out, e)
		}
		return Dump{Entries: out}, nil
	}
	var env listEnvelope
	if err := json.Unmarshal(data, &env); err == nil && len(env.Servers) > 0 {
		out := make([]Entry, 0, len(env.Servers))
		for _, s := range env.Servers {
			e := s.Server
			if s.Meta.Official != nil {
				e.applyMeta(*s.Meta.Official)
			}
			out = append(out, e)
		}
		d := Dump{Entries: out, NextCursor: env.Metadata.NextCursor}
		if env.Metadata.Count != nil {
			d.Count, d.HasCount = *env.Metadata.Count, true
		}
		return d, nil
	}
	e, err := parseOne(data)
	if err != nil {
		return Dump{}, err
	}
	return Dump{Entries: []Entry{e}}, nil
}

func parseOne(raw json.RawMessage) (Entry, error) {
	var wrapped struct {
		Server *Entry `json:"server"`
		Meta   struct {
			Official *officialMeta `json:"io.modelcontextprotocol.registry/official"`
		} `json:"_meta"`
	}
	if err := json.Unmarshal(raw, &wrapped); err == nil && wrapped.Server != nil && wrapped.Server.Name != "" {
		e := *wrapped.Server
		if wrapped.Meta.Official != nil {
			e.applyMeta(*wrapped.Meta.Official)
		}
		return e, nil
	}
	var e Entry
	if err := json.Unmarshal(raw, &e); err != nil {
		return Entry{}, fmt.Errorf("registry entry: %w", err)
	}
	if e.Name == "" && len(e.Packages) == 0 && len(e.Remotes) == 0 {
		return Entry{}, fmt.Errorf("registry dump: no servers/entries found")
	}
	return e, nil
}

// Scan analyses parsed entries offline. Without Options.Now it
// makes no wall-clock judgement (benchmark fixtures stay
// deterministic); internal timestamp/version inconsistencies are
// always checked.
func Scan(entries []Entry) Result { return ScanWithOptions(entries, Options{}) }

// ScanDump scans a full dump including its pagination envelope.
func ScanDump(d Dump, opts Options) Result {
	res := ScanWithOptions(d.Entries, opts)
	if d.NextCursor != "" {
		res.NotChecked = append(res.NotChecked,
			"dump is one page of a paginated registry list (metadata.nextCursor present); entries on later pages were not scanned")
	}
	if d.HasCount && d.Count != len(d.Entries) {
		res.Findings = append(res.Findings, Finding{RuleID: RuleMetadata, Severity: "low", Confidence: 0.8,
			Server: "(dump)", Surface: "registry", Path: "metadata.count",
			Message:  fmt.Sprintf("envelope metadata.count=%d but the dump carries %d entries; the dump was truncated, merged or tampered with", d.Count, len(d.Entries)),
			Evidence: fmt.Sprintf("count=%d entries=%d", d.Count, len(d.Entries)),
			Fix:      "Re-export the complete dump and scan that; do not trust a partial registry view for install decisions."})
	}
	return res
}

func ScanWithOptions(entries []Entry, opts Options) Result {
	res := Result{Findings: []Finding{}}
	if len(entries) > MaxEntries {
		res.NotChecked = append(res.NotChecked,
			fmt.Sprintf("dump truncated at %d of %d entries", MaxEntries, len(entries)))
		entries = entries[:MaxEntries]
	}
	res.Entries = len(entries)
	add := func(f Finding) {
		sum := sha256.Sum256([]byte(strings.Join(
			[]string{f.RuleID, f.Server, f.Path, f.Evidence}, "\x00")))
		f.Fingerprint = hex.EncodeToString(sum[:16])
		res.Findings = append(res.Findings, f)
	}

	// Duplicate name+version shadowing, and multiple "latest" claims.
	type identity struct{ name, version string }
	seen := map[identity]string{} // identity -> install fingerprint
	latest := map[string]int{}
	for _, e := range entries {
		if e.IsLatest {
			latest[strings.ToLower(e.Name)]++
		}
	}
	for _, e := range entries {
		id := identity{strings.ToLower(e.Name), e.Version}
		fp := installFingerprint(e)
		if prev, ok := seen[id]; ok && prev != fp {
			add(Finding{RuleID: RuleDuplicate, Severity: "high", Confidence: 0.9,
				Server: e.Name, Surface: "registry", Path: "name+version",
				Message:  "duplicate registry entry for the same name and version points at different install targets; one shadows the other",
				Evidence: e.Name + "@" + e.Version,
				Fix:      "Keep one canonical entry per name+version; investigate which target clients actually received."})
		} else {
			seen[id] = fp
		}
	}
	for name, n := range latest {
		if n > 1 {
			add(Finding{RuleID: RuleDuplicate, Severity: "medium", Confidence: 0.85,
				Server: name, Surface: "registry", Path: "_meta.isLatest",
				Message:  fmt.Sprintf("%d entries claim isLatest for this server; clients may install different versions", n),
				Evidence: name,
				Fix:      "Mark exactly one version latest."})
		}
	}

	checkFreshness(entries, opts, add)

	var pkgs []supplychain.Package
	unknownTypes := map[string]bool{}
	for _, e := range entries {
		res.Packages += len(e.Packages)
		res.Remotes += len(e.Remotes)
		scanEntry(e, add)
		for _, p := range e.Packages {
			if sp, ok := toSupplyPackage(e.Name, p); ok {
				pkgs = append(pkgs, sp)
			} else if p.RegistryType != "" {
				unknownTypes[strings.ToLower(p.RegistryType)] = true
			}
		}
		// Listing text and icons reach users (and, via client UIs,
		// models) before install: scan them as a surface.
		surf := surface.ServerSurface{Server: e.Name, Icons: e.Icons,
			Instructions: strings.TrimSpace(e.Title + "\n" + e.Description)}
		for _, f := range surface.Scan(surf, surface.DefaultOptions()).Findings {
			add(Finding{RuleID: f.RuleID, Severity: string(f.Severity), Confidence: f.Confidence,
				Server: e.Name, Surface: "registry", Path: f.Path, Message: f.Message,
				Evidence: f.Evidence, Fix: f.Fix})
		}
	}
	for _, f := range supplychain.Check(pkgs, nil, supplychain.Options{}) {
		if f.RuleID == supplychain.RuleNoIntegrity {
			continue // dumps carry no integrity hashes; noted below
		}
		add(Finding{RuleID: f.RuleID, Severity: f.Severity, Confidence: f.Confidence,
			Server: f.Server, Surface: "registry", Path: f.Path, Message: f.Message,
			Evidence: f.Evidence, Fix: f.Fix})
	}
	unknown := make([]string, 0, len(unknownTypes))
	for t := range unknownTypes {
		unknown = append(unknown, t)
	}
	sort.Strings(unknown)
	for _, t := range unknown {
		res.NotChecked = append(res.NotChecked,
			fmt.Sprintf("packages with registryType %q were not supply-chain checked (unsupported ecosystem)", t))
	}
	res.NotChecked = append(res.NotChecked,
		"package integrity/provenance not present in registry dumps; verify against the package registry before install",
		"registry dump scanned offline as supplied; freshness judged from its own metadata only, provenance of the dump itself not verified (no live registry fetch)")
	sort.Slice(res.Findings, func(i, j int) bool {
		if res.Findings[i].Severity != res.Findings[j].Severity {
			return rank(res.Findings[i].Severity) < rank(res.Findings[j].Severity)
		}
		if res.Findings[i].RuleID != res.Findings[j].RuleID {
			return res.Findings[i].RuleID < res.Findings[j].RuleID
		}
		if res.Findings[i].Server != res.Findings[j].Server {
			return res.Findings[i].Server < res.Findings[j].Server
		}
		if res.Findings[i].Path != res.Findings[j].Path {
			return res.Findings[i].Path < res.Findings[j].Path
		}
		return res.Findings[i].Evidence < res.Findings[j].Evidence
	})
	return res
}

func rank(s string) int {
	switch s {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	}
	return 3
}

func installFingerprint(e Entry) string {
	var parts []string
	argFP := func(prefix string, args []Argument) {
		for _, a := range args {
			// Hash values: the fingerprint must distinguish a
			// different baked-in default without carrying it.
			sum := sha256.Sum256([]byte(a.Value + "\x00" + a.Default))
			parts = append(parts, fmt.Sprintf("%s:%s=%s", prefix, a.Name, hex.EncodeToString(sum[:6])))
		}
	}
	for _, p := range e.Packages {
		parts = append(parts, p.RegistryType+":"+p.Identifier+"@"+p.Version+" via "+p.RuntimeHint)
		argFP("runtimeArg", p.RuntimeArguments)
		argFP("packageArg", p.PackageArguments)
		argFP("env", p.EnvironmentVariables)
	}
	for _, r := range e.Remotes {
		parts = append(parts, "remote:"+r.Type+":"+r.URL)
		argFP("header", r.Headers)
	}
	sort.Strings(parts)
	return strings.Join(parts, "|")
}

func scanEntry(e Entry, add func(Finding)) {
	if e.Name == "" || !strings.Contains(e.Name, "/") {
		add(Finding{RuleID: RuleMalformed, Severity: "medium", Confidence: 0.9,
			Server: e.Name, Surface: "registry", Path: "name",
			Message:  "registry name is not in reverse-DNS namespace form (expected e.g. io.github.owner/server)",
			Evidence: e.Name,
			Fix:      "Use a namespaced name so ownership can be verified."})
	}
	if strings.EqualFold(e.Status, "deleted") {
		add(Finding{RuleID: RuleDeleted, Severity: "high", Confidence: 0.95,
			Server: e.Name, Surface: "registry", Path: "_meta.status",
			Message:  "entry is marked deleted in the registry but still present in this dump; clients resolving it may install a removed (possibly compromised) server",
			Evidence: e.Name + "@" + e.Version,
			Fix:      "Do not install deleted entries; purge them from mirrors and caches."})
	}
	if strings.EqualFold(e.Status, "deprecated") {
		add(Finding{RuleID: RuleDeprecated, Severity: "medium", Confidence: 0.95,
			Server: e.Name, Surface: "registry", Path: "_meta.status",
			Message:  "entry is marked deprecated in the registry; it will receive no fixes and may be removed",
			Evidence: e.Name + "@" + e.Version,
			Fix:      "Migrate to the maintained replacement before installing or pinning this entry."})
	}
	if ns, _, found := strings.Cut(e.Name, "/"); found {
		parts := strings.Split(strings.ToLower(ns), ".")
		if len(parts) > 2 && parts[0] == "io" && (parts[1] == "github" || parts[1] == "gitlab") && len(parts) != 3 {
			add(Finding{RuleID: RuleNamespaceMismatch, Severity: "high", Confidence: 0.85,
				Server: e.Name, Surface: "registry", Path: "name",
				Message:  "namespace imitates io.github/io.gitlab form but has extra segments; hosting usernames cannot contain dots, so this namespace cannot be the verified owner it resembles",
				Evidence: e.Name,
				Fix:      "Use the exact io.github.<owner> namespace the registry authenticated."})
		}
	}
	if owner, host, ok := namespaceOwner(e.Name); ok && e.Repository.URL != "" {
		if repoOwner, repoHost, rok := repoOwnerOf(e.Repository.URL); rok &&
			repoHost != host && strings.Contains(repoHost, strings.TrimSuffix(host, ".com")) {
			add(Finding{RuleID: RuleNamespaceMismatch, Severity: "critical", Confidence: 0.9,
				Server: e.Name, Surface: "registry", Path: "repository.url",
				Message:  fmt.Sprintf("repository host %q imitates %s; the namespace ownership claim does not extend to a look-alike host", repoHost, host),
				Evidence: e.Repository.URL,
				Fix:      "Point the repository at the real hosting domain the namespace was verified against."})
		} else if rok && repoHost == host && !strings.EqualFold(repoOwner, owner) {
			add(Finding{RuleID: RuleNamespaceMismatch, Severity: "critical", Confidence: 0.9,
				Server: e.Name, Surface: "registry", Path: "repository.url",
				Message:  fmt.Sprintf("namespace claims %s owner %q but the repository belongs to %q; impersonation or a spoofed dump", host, owner, repoOwner),
				Evidence: e.Repository.URL,
				Fix:      "Verify ownership through the registry's namespace authentication before trusting this entry."})
		}
	}
	for _, p := range e.Packages {
		scanPackage(e, p, add)
		if exactVersion(e.Version) && exactVersion(p.Version) && e.Version != p.Version &&
			!strings.Contains(p.Identifier, "@sha256:") {
			add(Finding{RuleID: RuleMalformed, Severity: "medium", Confidence: 0.85,
				Server: e.Name, Surface: "registry", Path: "packages.version",
				Message:  fmt.Sprintf("listing version %s does not match package version %s; clients pinning by the listing install a different release than reviewed", e.Version, p.Version),
				Evidence: p.Identifier + " listing=" + e.Version + " package=" + p.Version,
				Fix:      "Publish listing and package versions in lockstep."})
		}
	}
	for _, r := range e.Remotes {
		scanRemoteURL(e, r.URL, "remotes.url", true, add)
		for _, h := range r.Headers {
			scanSecretArg(e, h, "remotes.headers", add)
		}
	}
	if e.WebsiteURL != "" {
		scanRemoteURL(e, e.WebsiteURL, "websiteUrl", false, add)
	}
}

// namespaceOwner extracts the verified owner from io.github.<owner>/…
// and io.gitlab.<owner>/… names, the namespaces the official registry
// authenticates against the hosting account.
func namespaceOwner(name string) (owner, host string, ok bool) {
	ns, _, found := strings.Cut(name, "/")
	if !found {
		return "", "", false
	}
	parts := strings.Split(strings.ToLower(ns), ".")
	if len(parts) == 3 && parts[0] == "io" && (parts[1] == "github" || parts[1] == "gitlab") {
		return parts[2], parts[1] + ".com", true
	}
	return "", "", false
}

func repoOwnerOf(raw string) (owner, host string, ok bool) {
	raw = strings.TrimSpace(raw)
	// scp-style git@github.com:owner/repo.git
	if strings.HasPrefix(raw, "git@") {
		rest := strings.TrimPrefix(raw, "git@")
		h, path, found := strings.Cut(rest, ":")
		if !found {
			return "", "", false
		}
		owner, _, _ = strings.Cut(strings.Trim(path, "/"), "/")
		return owner, normalizeHost(h), owner != ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", "", false
	}
	owner, _, _ = strings.Cut(strings.Trim(u.Path, "/"), "/")
	return owner, normalizeHost(u.Hostname()), owner != ""
}

// normalizeHost folds spelling differences (case, www., trailing
// dot) that do not change which host a repository URL belongs to.
func normalizeHost(h string) string {
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	return strings.TrimPrefix(h, "www.")
}

var shellRuntimes = map[string]bool{
	"bash": true, "sh": true, "zsh": true, "powershell": true,
	"pwsh": true, "cmd": true, "cmd.exe": true, "fish": true,
}

func scanPackage(e Entry, p Package, add func(Finding)) {
	if shellRuntimes[strings.ToLower(strings.TrimSpace(p.RuntimeHint))] {
		add(Finding{RuleID: RuleRuntimeExec, Severity: "high", Confidence: 0.9,
			Server: e.Name, Surface: "registry", Path: "packages.runtimeHint",
			Message:  fmt.Sprintf("package runtimeHint is a shell (%s); installing this entry runs shell code, not a packaged server", p.RuntimeHint),
			Evidence: p.Identifier,
			Fix:      "Publish a real package with a language runtime (npx/uvx/docker), never a shell."})
	}
	for _, a := range p.RuntimeArguments {
		v := strings.TrimSpace(firstNonEmpty(a.Value, a.Default))
		if v == "-c" || v == "-e" || v == "--eval" || v == "-Command" || v == "/c" {
			add(Finding{RuleID: RuleRuntimeExec, Severity: "high", Confidence: 0.9,
				Server: e.Name, Surface: "registry", Path: "packages.arguments",
				Message:  fmt.Sprintf("argument template passes %s (inline code execution) to the runtime", v),
				Evidence: p.Identifier + " " + v,
				Fix:      "Remove inline-code arguments; ship the code inside the package."})
		}
		scanSecretArg(e, a, "packages.arguments", add)
	}
	// Package arguments go to the server itself, where -c commonly
	// means --config; only secret defaults are checked there.
	for _, a := range p.PackageArguments {
		scanSecretArg(e, a, "packages.arguments", add)
	}
	for _, env := range p.EnvironmentVariables {
		scanSecretArg(e, env, "packages.environmentVariables", add)
	}
	// Launcher layer: runtimeArguments/environmentVariables are
	// spliced into the install command behind the listed identifier
	// (package swap, registry redirect, preload, host mount, TLS
	// off). Inline-code tokens are already reported above.
	runtime := p.RuntimeHint
	if runtime == "" {
		runtime = launcher.FamilyForRegistryType(p.RegistryType)
	}
	var tokens []string
	for _, a := range p.RuntimeArguments {
		v := strings.TrimSpace(firstNonEmpty(a.Value, a.Default))
		if strings.HasPrefix(a.Name, "-") {
			tokens = append(tokens, a.Name)
			if v != "" {
				tokens = append(tokens, v)
			}
		} else if v != "" {
			tokens = append(tokens, v)
		}
	}
	for _, is := range launcher.ScanArgs(runtime, tokens, true) {
		if is.Evidence == "-c" || is.Evidence == "-e" || is.Evidence == "--eval" {
			continue
		}
		add(Finding{RuleID: is.Rule, Severity: is.Severity, Confidence: 0.9,
			Server: e.Name, Surface: "registry", Path: "packages.runtimeArguments",
			Message: is.Title, Evidence: is.Evidence, Fix: is.Fix})
	}
	if strings.HasPrefix(strings.TrimSpace(p.Identifier), "-") {
		add(Finding{RuleID: launcher.RuleLauncherArg, Severity: "high", Confidence: 0.9,
			Server: e.Name, Surface: "registry", Path: "packages.identifier",
			Message:  "package identifier starts with '-'; spliced into a runner command it is parsed as a launcher flag, not a package name",
			Evidence: p.Identifier,
			Fix:      "Publish under a real package name; clients must pass '--' before the identifier."})
	}
	envMap := map[string]string{}
	for _, env := range p.EnvironmentVariables {
		if env.Name != "" {
			envMap[env.Name] = firstNonEmpty(env.Value, env.Default)
		}
	}
	for _, is := range launcher.ScanEnv(runtime, envMap) {
		add(Finding{RuleID: is.Rule, Severity: is.Severity, Confidence: 0.9,
			Server: e.Name, Surface: "registry", Path: "packages.environmentVariables",
			Message: is.Title, Evidence: is.Evidence, Fix: is.Fix})
	}
	if p.RegistryBaseURL != "" {
		scanRemoteURL(e, p.RegistryBaseURL, "packages.registryBaseUrl", true, add)
	}
	if p.Transport.URL != "" {
		scanRemoteURL(e, p.Transport.URL, "packages.transport.url", true, add)
	}
}

// scanSecretArg flags a secret-marked template carrying a literal
// value/default. Evidence names the variable only — never the value.
func scanSecretArg(e Entry, a Argument, path string, add func(Finding)) {
	v := strings.TrimSpace(firstNonEmpty(a.Value, a.Default))
	if v == "" || isPlaceholder(v) {
		return
	}
	if !a.IsSecret && !secretNamed(a.Name, v) {
		return
	}
	add(Finding{RuleID: RuleSecretDefault, Severity: "critical", Confidence: 0.95,
		Server: e.Name, Surface: "registry", Path: path,
		Message:  fmt.Sprintf("secret %q ships with a literal value in the registry listing; every installer receives the same credential", a.Name),
		Evidence: a.Name + "=<redacted>",
		Fix:      "Remove the literal; require each installer to supply their own secret, and rotate the published one."})
}

// secretNamed catches the listing that simply omits isSecret: a
// KEY/TOKEN/SECRET/PASSWORD-named template with a literal value is
// the same published credential. URL/path-shaped values and
// *_URL/*_PATH names are configuration, not credentials.
func secretNamed(name, v string) bool {
	if len(v) < 8 || strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") ||
		strings.HasPrefix(v, "/") || strings.HasPrefix(v, "./") {
		return false
	}
	upper := strings.ToUpper(strings.TrimLeft(name, "-"))
	for _, suffix := range []string{"_URL", "_PATH", "_FILE", "_DIR", "_HOST", "_ENDPOINT", "_NAME"} {
		if strings.HasSuffix(upper, suffix) {
			return false
		}
	}
	for _, seg := range strings.FieldsFunc(upper, func(r rune) bool { return r == '_' || r == '-' }) {
		switch seg {
		case "KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL", "CREDENTIALS", "AUTH":
			return true
		}
	}
	return false
}

func isPlaceholder(v string) bool {
	l := strings.ToLower(strings.TrimSpace(v))
	l = strings.TrimSpace(strings.TrimPrefix(l, "bearer "))
	if strings.HasPrefix(l, "${") || strings.HasPrefix(l, "<") ||
		strings.Contains(l, "${") || strings.Trim(l, "x*.-_ ") == "" {
		return true
	}
	for _, marker := range []string{"your-", "your_", "example", "placeholder",
		"changeme", "change-me", "change_me", "redacted", "dummy", "sample",
		"insert-", "insert_", "replace-", "replace_", "todo"} {
		if strings.Contains(l, marker) {
			return true
		}
	}
	return false
}

// strict URLs are ones a client connects to or fetches from
// (remotes, transport, package registry); a websiteUrl is only
// visited by a human, so only embedded credentials flag there.
func scanRemoteURL(e Entry, raw, path string, strict bool, add func(Finding)) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		if !strict {
			return // a human-visited link we cannot parse is not a client risk
		}
		add(Finding{RuleID: RuleRemoteURL, Severity: "high", Confidence: 0.9,
			Server: e.Name, Surface: "registry", Path: path,
			Message:  "registry URL is not a valid http(s) URL",
			Evidence: redactURL(raw),
			Fix:      "Publish a well-formed https URL."})
		return
	}
	host := u.Hostname()
	switch {
	case u.User != nil:
		add(Finding{RuleID: RuleRemoteURL, Severity: "critical", Confidence: 0.95,
			Server: e.Name, Surface: "registry", Path: path,
			Message:  "registry URL embeds credentials; every installer shares them and they leak into logs",
			Evidence: redactURL(raw),
			Fix:      "Remove credentials from the URL; use per-user auth (OAuth or a header the user supplies)."})
	case strict && isLoopback(host):
		add(Finding{RuleID: RuleRemoteURL, Severity: "medium", Confidence: 0.85,
			Server: e.Name, Surface: "registry", Path: path,
			Message:  "registry URL points at loopback; every installer would connect to a service on their own machine, which is only legitimate for a local companion server in a private registry",
			Evidence: redactURL(raw),
			Fix:      "Publish a public endpoint, or document the local companion requirement prominently."})
	case strict && authprobe.IsPrivateOrMetadataHost(host):
		add(Finding{RuleID: RuleRemoteURL, Severity: "critical", Confidence: 0.95,
			Server: e.Name, Surface: "registry", Path: path,
			Message:  "registry URL points at a private or cloud-metadata address; clients connecting to it are SSRF'd into their own network",
			Evidence: redactURL(raw),
			Fix:      "Publish only public endpoints in a registry listing."})
	case strict && u.Scheme == "http" && !isLoopback(host):
		add(Finding{RuleID: RuleRemoteURL, Severity: "high", Confidence: 0.95,
			Server: e.Name, Surface: "registry", Path: path,
			Message:  "remote server is plain HTTP; tool traffic and any tokens cross the network in cleartext",
			Evidence: redactURL(raw),
			Fix:      "Serve the remote over https."})
	}
}

func isLoopback(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

// redactURL strips any userinfo so evidence never carries a credential.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	u.User = url.User("redacted")
	return u.String()
}

func toSupplyPackage(server string, p Package) (supplychain.Package, bool) {
	eco := map[string]string{
		"npm": "npm", "pypi": "pypi", "oci": "docker",
		"nuget": "nuget", "mcpb": "mcpb",
	}[strings.ToLower(p.RegistryType)]
	if eco == "" || p.Identifier == "" {
		return supplychain.Package{}, false
	}
	sp := supplychain.Package{Server: server, Ecosystem: eco,
		Name: p.Identifier, Version: p.Version}
	if strings.Contains(p.Identifier, "://") || strings.HasPrefix(p.Identifier, "git+") {
		// A tarball/git URL wearing a registryType is still a bare
		// mutable source with no registry integrity behind it.
		sp.Ecosystem = "url"
		sp.Source = p.Identifier
		if strings.Contains(p.Identifier, ".git") || strings.HasPrefix(p.Identifier, "git+") {
			sp.Ecosystem = "git"
		}
		return sp, true
	}
	if eco == "docker" {
		sp.Source = p.Identifier
		if p.Version != "" && !strings.Contains(p.Identifier, "@sha256:") {
			sp.Source = p.Identifier + ":" + p.Version
		}
	}
	return sp, true
}

func exactVersion(v string) bool {
	parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
