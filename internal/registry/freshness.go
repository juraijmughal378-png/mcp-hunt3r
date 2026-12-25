package registry

// Freshness/authenticity checks for a registry dump, all offline.
// The official registry's API _meta block carries status,
// publishedAt, updatedAt, statusChangedAt and isLatest; a spoofed,
// truncated or stale dump betrays itself through inconsistencies in
// exactly those fields (a "latest" that is not the highest version,
// timestamps that run backwards, a status outside the known set),
// and a genuinely old latest entry is a maintenance-risk signal.
// Wall-clock judgements (stale age, future timestamps) only run
// when the caller supplies Options.Now, so labelled benchmark
// fixtures never rot with the calendar; the CLI supplies it.

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Options tunes ScanWithOptions/ScanDump.
type Options struct {
	// Now enables age/future checks. Zero disables them.
	Now time.Time
	// StaleAfter is how old an isLatest entry's updatedAt (or
	// publishedAt) may be before MCP-REGISTRY-STALE fires.
	// Zero means the default of 365 days; negative disables.
	StaleAfter time.Duration
}

const defaultStaleAfter = 365 * 24 * time.Hour

// futureSkew tolerates clock differences between registry and scanner.
const futureSkew = 48 * time.Hour

func checkFreshness(entries []Entry, opts Options, add func(Finding)) {
	staleAfter := opts.StaleAfter
	if staleAfter == 0 {
		staleAfter = defaultStaleAfter
	}
	for _, e := range entries {
		checkEntryMeta(e, opts, staleAfter, add)
	}
	checkVersionOrder(entries, add)
}

func checkEntryMeta(e Entry, opts Options, staleAfter time.Duration, add func(Finding)) {
	// Unknown lifecycle status: the official registry emits only
	// active/deprecated/deleted. Anything else means a foreign or
	// tampered dump whose status clients may misread as installable.
	if e.HasOfficialMeta && e.Status != "" {
		switch strings.ToLower(e.Status) {
		case "active", "deprecated", "deleted":
		default:
			add(Finding{RuleID: RuleMetadata, Severity: "medium", Confidence: 0.85,
				Server: e.Name, Surface: "registry", Path: "_meta.status",
				Message:  fmt.Sprintf("official-registry status %q is not active/deprecated/deleted; clients may treat an unrecognised lifecycle state as installable", e.Status),
				Evidence: e.Name + "@" + e.Version + " status=" + e.Status,
				Fix:      "Verify this entry against the real registry before trusting its lifecycle state."})
		}
	}

	pub, pubOK := parseTS(e.PublishedAt)
	upd, updOK := parseTS(e.UpdatedAt)
	changed, changedOK := parseTS(e.StatusChangedAt)
	for _, ts := range []struct {
		name, raw string
		ok        bool
	}{
		{"publishedAt", e.PublishedAt, pubOK},
		{"updatedAt", e.UpdatedAt, updOK},
		{"statusChangedAt", e.StatusChangedAt, changedOK},
	} {
		if ts.raw != "" && !ts.ok {
			add(Finding{RuleID: RuleMetadata, Severity: "low", Confidence: 0.85,
				Server: e.Name, Surface: "registry", Path: "_meta." + ts.name,
				Message:  fmt.Sprintf("official-registry %s %q is not an RFC3339 timestamp; freshness of this entry cannot be established", ts.name, ts.raw),
				Evidence: e.Name + "@" + e.Version,
				Fix:      "Re-export the dump from the registry; do not hand-edit its metadata."})
		}
	}
	// Timestamps must not run backwards.
	if pubOK && updOK && upd.Before(pub) {
		add(Finding{RuleID: RuleStale, Severity: "medium", Confidence: 0.9,
			Server: e.Name, Surface: "registry", Path: "_meta.updatedAt",
			Message:  "updatedAt predates publishedAt; the dump's metadata is inconsistent (merged, replayed or tampered)",
			Evidence: fmt.Sprintf("%s@%s publishedAt=%s updatedAt=%s", e.Name, e.Version, e.PublishedAt, e.UpdatedAt),
			Fix:      "Re-export the dump from the registry and compare before trusting it."})
	}
	if pubOK && changedOK && changed.Before(pub) {
		add(Finding{RuleID: RuleStale, Severity: "medium", Confidence: 0.9,
			Server: e.Name, Surface: "registry", Path: "_meta.statusChangedAt",
			Message:  "statusChangedAt predates publishedAt; the dump's metadata is inconsistent (merged, replayed or tampered)",
			Evidence: fmt.Sprintf("%s@%s publishedAt=%s statusChangedAt=%s", e.Name, e.Version, e.PublishedAt, e.StatusChangedAt),
			Fix:      "Re-export the dump from the registry and compare before trusting it."})
	}

	if !opts.Now.IsZero() {
		for _, ts := range []struct {
			name string
			t    time.Time
			ok   bool
		}{{"publishedAt", pub, pubOK}, {"updatedAt", upd, updOK}} {
			if ts.ok && ts.t.After(opts.Now.Add(futureSkew)) {
				add(Finding{RuleID: RuleStale, Severity: "medium", Confidence: 0.85,
					Server: e.Name, Surface: "registry", Path: "_meta." + ts.name,
					Message:  fmt.Sprintf("%s is in the future; a dump claiming entries from tomorrow is spoofed or clock-skewed beyond tolerance", ts.name),
					Evidence: fmt.Sprintf("%s@%s %s=%s", e.Name, e.Version, ts.name, ts.t.Format(time.RFC3339)),
					Fix:      "Re-export the dump from the registry; check the exporting machine's clock."})
			}
		}
		// Stale latest: only the version clients actually install
		// matters, and only when it still claims to be active.
		if e.IsLatest && staleAfter > 0 && !strings.EqualFold(e.Status, "deleted") {
			last, ok := upd, updOK
			if !ok {
				last, ok = pub, pubOK
			}
			if ok && opts.Now.Sub(last) > staleAfter {
				add(Finding{RuleID: RuleStale, Severity: "low", Confidence: 0.8,
					Server: e.Name, Surface: "registry", Path: "_meta.updatedAt",
					Message:  fmt.Sprintf("latest entry has not been updated in %d days; an unmaintained server accumulates unpatched vulnerabilities", int(opts.Now.Sub(last).Hours()/24)),
					Evidence: fmt.Sprintf("%s@%s lastUpdate=%s", e.Name, e.Version, last.Format(time.RFC3339)),
					Fix:      "Check whether the project is still maintained and whether a maintained replacement exists before pinning it."})
			}
		}
	}

	// Provenance signal, deliberately narrow: an io.github/io.gitlab
	// namespace is an ownership claim, and without a repository URL
	// there is nothing to cross-check it against. Other namespaces
	// and remote-only entries legitimately omit repositories, so
	// they stay quiet.
	if _, _, ok := namespaceOwner(e.Name); ok && len(e.Packages) > 0 &&
		strings.TrimSpace(e.Repository.URL) == "" {
		add(Finding{RuleID: RuleMetadata, Severity: "low", Confidence: 0.75,
			Server: e.Name, Surface: "registry", Path: "repository.url",
			Message:  "hosting-namespace entry ships installable packages but no repository URL, so the namespace ownership claim cannot be cross-checked against source",
			Evidence: e.Name + "@" + e.Version,
			Fix:      "Publish the source repository in the listing so installers can verify ownership and audit the code."})
	}
	// repository.source naming a host the URL does not belong to.
	if src := strings.ToLower(strings.TrimSpace(e.Repository.Source)); (src == "github" || src == "gitlab") && e.Repository.URL != "" {
		if _, host, ok := repoOwnerOf(e.Repository.URL); ok && host != src+".com" {
			add(Finding{RuleID: RuleMetadata, Severity: "medium", Confidence: 0.85,
				Server: e.Name, Surface: "registry", Path: "repository.source",
				Message:  fmt.Sprintf("repository.source claims %q but the repository URL is on %q", src, host),
				Evidence: e.Repository.URL,
				Fix:      "Make repository.source and repository.url agree; verify which host actually holds the source."})
		}
	}
	// Look-alike $schema host: a schema URL is a trust anchor for
	// validators; one imitating modelcontextprotocol is spoofing.
	if e.Schema != "" {
		if u, err := url.Parse(e.Schema); err == nil && u.Host != "" {
			host := strings.ToLower(u.Hostname())
			if strings.Contains(host, "modelcontextprotocol") &&
				host != "modelcontextprotocol.io" &&
				!strings.HasSuffix(host, ".modelcontextprotocol.io") {
				add(Finding{RuleID: RuleMetadata, Severity: "medium", Confidence: 0.85,
					Server: e.Name, Surface: "registry", Path: "$schema",
					Message:  fmt.Sprintf("$schema host %q imitates modelcontextprotocol.io; validators fetching it would trust a look-alike schema", host),
					Evidence: e.Schema,
					Fix:      "Use the official schema URL or none."})
			}
		}
	}
}

// checkVersionOrder flags an isLatest claim that is not the highest
// active version of the same server in the dump: clients resolving
// "latest" then install an older (possibly vulnerable) release while
// a newer one exists — the stale-mirror / rollback shape. A higher
// prerelease alone does not flag a stable latest (that is the normal
// stable-channel pattern), and non-numeric versions are not ordered.
func checkVersionOrder(entries []Entry, add func(Finding)) {
	byName := map[string][]Entry{}
	for _, e := range entries {
		byName[strings.ToLower(e.Name)] = append(byName[strings.ToLower(e.Name)], e)
	}
	for _, group := range byName {
		if len(group) < 2 {
			continue
		}
		for _, e := range group {
			if !e.IsLatest {
				continue
			}
			latest, ok := parseSemver(e.Version)
			if !ok {
				continue
			}
			for _, other := range group {
				if other.Version == e.Version || strings.EqualFold(other.Status, "deleted") ||
					strings.EqualFold(other.Status, "deprecated") {
					continue
				}
				ov, ok := parseSemver(other.Version)
				if !ok || compareSemver(ov, latest) <= 0 {
					continue
				}
				if ov.pre != "" && latest.pre == "" {
					continue // stable latest + newer prerelease: normal
				}
				add(Finding{RuleID: RuleVersionOrder, Severity: "medium", Confidence: 0.85,
					Server: e.Name, Surface: "registry", Path: "_meta.isLatest",
					Message:  fmt.Sprintf("isLatest points at %s but the dump also carries newer active version %s; clients resolving latest install the older release (stale mirror or rollback)", e.Version, other.Version),
					Evidence: fmt.Sprintf("%s latest=%s newer=%s", e.Name, e.Version, other.Version),
					Fix:      "Mark the newest active version latest, or deprecate it explicitly if the rollback is intentional."})
				break
			}
		}
	}
}

type semver struct {
	nums [3]int
	pre  string
}

// parseSemver accepts 1.2.3, v1.2, 2025.7.1, 2.0.0-beta.1 (+build
// ignored). Ranges/tags do not parse.
func parseSemver(s string) (semver, bool) {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "v"))
	if s == "" {
		return semver{}, false
	}
	if i := strings.Index(s, "+"); i >= 0 {
		s = s[:i]
	}
	var out semver
	if i := strings.Index(s, "-"); i >= 0 {
		out.pre = s[i+1:]
		s = s[:i]
		if out.pre == "" {
			return semver{}, false
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return semver{}, false
	}
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 || part == "" {
			return semver{}, false
		}
		out.nums[i] = n
	}
	return out, true
}

func compareSemver(a, b semver) int {
	for i := 0; i < 3; i++ {
		if a.nums[i] != b.nums[i] {
			if a.nums[i] < b.nums[i] {
				return -1
			}
			return 1
		}
	}
	// A release outranks its prereleases; prerelease identifiers
	// compare dot-wise, numeric below alphanumeric (semver §11).
	if a.pre == b.pre {
		return 0
	}
	if a.pre == "" {
		return 1
	}
	if b.pre == "" {
		return -1
	}
	ap, bp := strings.Split(a.pre, "."), strings.Split(b.pre, ".")
	for i := 0; i < len(ap) && i < len(bp); i++ {
		an, aerr := strconv.Atoi(ap[i])
		bn, berr := strconv.Atoi(bp[i])
		switch {
		case aerr == nil && berr == nil:
			if an != bn {
				if an < bn {
					return -1
				}
				return 1
			}
		case aerr == nil:
			return -1
		case berr == nil:
			return 1
		case ap[i] != bp[i]:
			if ap[i] < bp[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(ap) < len(bp):
		return -1
	case len(ap) > len(bp):
		return 1
	}
	return 0
}

func parseTS(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	return t, err == nil
}
