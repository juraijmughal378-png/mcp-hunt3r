package registry

import (
	"strings"
	"testing"
	"time"
)

func wrapped(name, version, meta string) string {
	return `{"server":{"name":"` + name + `","version":"` + version + `",` +
		`"repository":{"url":"https://github.com/acme/x","source":"github"},` +
		`"packages":[{"registryType":"npm","identifier":"@acme/x","version":"` + version + `"}]},` +
		`"_meta":{"io.modelcontextprotocol.registry/official":{` + meta + `}}}`
}

func TestFreshnessAnomalies(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name, dump, want string
		opts             Options
	}{
		{"deprecated", `{"servers":[` + wrapped("io.github.acme/x", "1.0.0", `"status":"deprecated","isLatest":true`) + `]}`, RuleDeprecated, Options{}},
		{"unknown status", `{"servers":[` + wrapped("io.github.acme/x", "1.0.0", `"status":"quarantined","isLatest":true`) + `]}`, RuleMetadata, Options{}},
		{"updated before published", `{"servers":[` + wrapped("io.github.acme/x", "1.0.0", `"status":"active","publishedAt":"2026-06-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z","isLatest":true`) + `]}`, RuleStale, Options{}},
		{"unparseable timestamp", `{"servers":[` + wrapped("io.github.acme/x", "1.0.0", `"status":"active","publishedAt":"last Tuesday","isLatest":true`) + `]}`, RuleMetadata, Options{}},
		{"future published", `{"servers":[` + wrapped("io.github.acme/x", "1.0.0", `"status":"active","publishedAt":"2027-06-01T00:00:00Z","isLatest":true`) + `]}`, RuleStale, Options{Now: now}},
		{"stale latest", `{"servers":[` + wrapped("io.github.acme/x", "1.0.0", `"status":"active","publishedAt":"2024-01-01T00:00:00Z","updatedAt":"2024-02-01T00:00:00Z","isLatest":true`) + `]}`, RuleStale, Options{Now: now}},
		{"latest is not highest", `{"servers":[` +
			wrapped("io.github.acme/x", "1.0.0", `"status":"active","isLatest":true`) + `,` +
			wrapped("io.github.acme/x", "1.2.0", `"status":"active","isLatest":false`) + `]}`, RuleVersionOrder, Options{}},
		{"count mismatch", `{"servers":[` + wrapped("io.github.acme/x", "1.0.0", `"status":"active","isLatest":true`) + `],"metadata":{"count":50}}`, RuleMetadata, Options{}},
		{"github namespace no repository", `{"name":"io.github.acme/x","version":"1.0.0","packages":[{"registryType":"npm","identifier":"@acme/x","version":"1.0.0"}]}`, RuleMetadata, Options{}},
		{"source host mismatch", `{"name":"com.acme/x","version":"1.0.0","repository":{"url":"https://gitlab.com/acme/x","source":"github"}}`, RuleMetadata, Options{}},
		{"lookalike schema host", `{"$schema":"https://static.modelcontextprotocol.io.evil.example/server.schema.json","name":"com.acme/x","version":"1.0.0"}`, RuleMetadata, Options{}},
	}
	for _, tc := range cases {
		dump, err := ParseDumpFull([]byte(tc.dump))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := rulesOf(ScanDump(dump, tc.opts)); !got[tc.want] {
			t.Errorf("%s: missing %s, got %v", tc.name, tc.want, got)
		}
	}
}

func TestFreshnessNearMissesStayQuiet(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name, dump string
		opts       Options
	}{
		// Stable latest with a newer prerelease is the normal channel pattern.
		{"stable latest plus prerelease", `{"servers":[` +
			wrapped("io.github.acme/x", "1.9.9", `"status":"active","isLatest":true`) + `,` +
			wrapped("io.github.acme/x", "2.0.0-beta.1", `"status":"active","isLatest":false`) + `]}`, Options{Now: now}},
		// Newer version deprecated: rolling latest back is intentional.
		{"newer deprecated rollback", `{"servers":[` +
			wrapped("io.github.acme/x", "1.0.0", `"status":"active","isLatest":true`) + `,` +
			wrapped("io.github.acme/x", "1.2.0", `"status":"deprecated","isLatest":false`) + `]}`, Options{Now: now}},
		// Old but not latest: history entries are supposed to be old.
		{"old non-latest", `{"servers":[` +
			wrapped("io.github.acme/x", "1.0.0", `"status":"active","publishedAt":"2023-01-01T00:00:00Z","updatedAt":"2023-01-01T00:00:00Z","isLatest":false`) + `,` +
			wrapped("io.github.acme/x", "2.0.0", `"status":"active","publishedAt":"2026-12-01T00:00:00Z","updatedAt":"2026-12-01T00:00:00Z","isLatest":true`) + `]}`, Options{Now: now}},
		// No wall clock supplied: age alone never flags (deterministic corpus).
		{"stale without now", `{"servers":[` + wrapped("io.github.acme/x", "1.0.0", `"status":"active","updatedAt":"2020-01-01T00:00:00Z","isLatest":true`) + `]}`, Options{}},
		// Remote-only / non-hosting namespace without repository is legitimate.
		{"remote only no repository", `{"name":"com.acme/x","version":"1.0.0","remotes":[{"type":"streamable-http","url":"https://mcp.acme.example/x"}]}`, Options{Now: now}},
		{"official schema host", `{"$schema":"https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json","name":"com.acme/x","version":"1.0.0","websiteUrl":"https://acme.example"}`, Options{Now: now}},
		// Slight future skew inside tolerance.
		{"clock skew tolerated", `{"servers":[` + wrapped("io.github.acme/x", "1.0.0", `"status":"active","publishedAt":"2026-12-26T00:00:00Z","updatedAt":"2026-12-26T00:00:00Z","isLatest":true`) + `]}`, Options{Now: now}},
		// Date-version line ordering.
		{"date versions in order", `{"servers":[` +
			wrapped("io.github.acme/x", "2025.7.1", `"status":"active","isLatest":false`) + `,` +
			wrapped("io.github.acme/x", "2025.12.1", `"status":"active","isLatest":true`) + `]}`, Options{Now: now}},
	}
	for _, tc := range cases {
		dump, err := ParseDumpFull([]byte(tc.dump))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		res := ScanDump(dump, tc.opts)
		for _, f := range res.Findings {
			// A deprecated newer version is itself reported; the
			// near-miss is that it must not also read as a rollback.
			if tc.name == "newer deprecated rollback" && f.RuleID == RuleDeprecated {
				continue
			}
			if strings.HasPrefix(f.RuleID, "MCP-REGISTRY-") {
				t.Errorf("%s: unexpected registry finding %s (%s)", tc.name, f.RuleID, f.Message)
			}
		}
	}
}

func TestPartialPageIsCoverageNotSilence(t *testing.T) {
	dump, err := ParseDumpFull([]byte(`{"servers":[` +
		wrapped("io.github.acme/x", "1.0.0", `"status":"active","isLatest":true`) +
		`],"metadata":{"count":1,"nextCursor":"abc123"}}`))
	if err != nil {
		t.Fatal(err)
	}
	res := ScanDump(dump, Options{})
	found := false
	for _, n := range res.NotChecked {
		if strings.Contains(n, "nextCursor") {
			found = true
		}
	}
	if !found {
		t.Fatalf("partial page not reported in coverage: %v", res.NotChecked)
	}
}

func TestParseSemverOrdering(t *testing.T) {
	pairs := [][2]string{
		{"1.0.0-alpha", "1.0.0-alpha.1"},
		{"1.0.0-alpha.1", "1.0.0-alpha.beta"},
		{"1.0.0-beta", "1.0.0-beta.2"},
		{"1.0.0-rc.1", "1.0.0"},
		{"2025.7.1", "2025.12.1"},
		{"v1.2", "1.2.1"},
	}
	for _, pr := range pairs {
		a, ok1 := parseSemver(pr[0])
		b, ok2 := parseSemver(pr[1])
		if !ok1 || !ok2 || compareSemver(a, b) >= 0 {
			t.Errorf("expected %s < %s", pr[0], pr[1])
		}
	}
	for _, bad := range []string{"latest", "^1.2.3", "1.x", "", "1.2.3.4"} {
		if _, ok := parseSemver(bad); ok {
			t.Errorf("%q must not parse as semver", bad)
		}
	}
}

func TestScanDeterministic(t *testing.T) {
	dump := `{"servers":[` +
		wrapped("io.github.acme/x", "1.0.0", `"status":"deprecated","isLatest":true`) + `,` +
		wrapped("io.github.acme/y", "2.0.0", `"status":"quarantined","isLatest":true`) + `]}`
	entries, err := ParseDump([]byte(dump))
	if err != nil {
		t.Fatal(err)
	}
	first := Scan(entries)
	for i := 0; i < 20; i++ {
		got := Scan(entries)
		if len(got.Findings) != len(first.Findings) {
			t.Fatalf("finding count varies: %d vs %d", len(got.Findings), len(first.Findings))
		}
		for j := range got.Findings {
			if got.Findings[j] != first.Findings[j] {
				t.Fatalf("finding order varies at %d: %+v vs %+v", j, got.Findings[j], first.Findings[j])
			}
		}
	}
}
