# Piece 9: release polish, fuzzer, IDE linting

## Release (`.github/workflows/release.yml`)

Tag-triggered (`v*`) cross-platform builds — linux/darwin/windows,
amd64/arm64 — with tests first, reproducible flags (`-trimpath`,
`-buildid=`), SHA-256 checksums, and keyless cosign signing of the
checksum file. Nothing publishes from branches. `docs/INSTALL.md`
covers release verification (checksum + cosign identity), source
builds, CI use and safety notes.

## Threat model (`docs/THREAT-MODEL.md`)

Maps every defence to the OWASP MCP Top 10, states the trust
boundaries (offline scan, explicit authorized probe, guard failure
modes, diff-first fixes) and the known limits honestly.

## Protocol fuzzer (`internal/fuzzcheck`)

Capped parsers for untrusted protocol input — JSON-RPC messages and
tools/list results — with size, nesting-depth and node-count caps
enforced before decoding, plus native Go fuzz targets with seed
corpora. This hardens MCP-HUNT3R's own parsers; it opens no
connections and cannot be pointed at third-party servers as a DoS
tool. Run with `go test -fuzz=FuzzParseJSONRPC ./internal/fuzzcheck/`
(and likewise for tools/list), time-boxed in CI.

## IDE linting (`.vscode/tasks.json`)

VS Code task with a problem matcher so scan findings land in the
Problems panel. A full language-server extension remains a later
phase, once CLI output formats are frozen at v1.0.

## README / changelog

Suggested README additions at integration: the full rule table from
pieces 1–7, guard mode, GitHub Action and pre-commit usage, benchmark
methodology, and links to INSTALL and THREAT-MODEL. Suggested
changelog entry: v1.0.0 listing full-surface scan, CI layer
(baseline/policy/SARIF), toxic-flow and chaining, supply chain,
source scanning, auth/transport checks, runtime guard, fix command,
Action/pre-commit, signed releases.

## Deliberately left out

- Actually tagging/publishing a release and marketplace listing;
  that waits for integration and the owner's push decision.
- Signed tool bill of materials, pending the key-management decision.
