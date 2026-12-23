# MCP-HUNT3R build batch 1: final summary

All nine roadmap pieces, built piece by piece, Go standard library
only, zero dependencies. Every package is pure/offline unless its
whole purpose is an explicit, authorized probe step, and even then the
package itself performs no network access.

## Packages

| Piece | Package / files | Tests |
| --- | --- | --- |
| 1 | `internal/surface` — full-surface scan: instructions, tools, deep schema, prompts, resources, templates; semantic pollution, annotation mismatch, invisible Unicode, entropy secrets, context caps, coverage reporting, stable fingerprints, offline import guard | 9 |
| 2 | `internal/ci` — baseline/suppression with required reasons and expiry, policy, SARIF 2.1.0, exit codes; `internal/benchmark` — labelled corpus, precision/recall/F1 | 8 |
| 3 | `internal/toxicflow` — capability classification with evidence, lethal trifecta, cross-server confused deputy, SSRF parameter mapping, multi-turn chaining BFS, explained risk score | 10 |
| 4 | `internal/supplychain` — typosquat, pinning, integrity/provenance, mutable sources, registry mismatch, CycloneDX SBOM/AIBOM, inventory hash | 5 |
| 5 | `internal/sourcescan` — JS/TS/Python/Go shell exec, SSRF, path traversal, hardcoded secrets, SQL injection, unsafe deserialization, description-vs-code mismatch | 4 |
| 6 | `internal/authprobe` — auth/transport checks, confused deputy, token passthrough/audience, OAuth SSRF, DNS rebinding, session, scope creep; explicit authorized probe-plan validation | 5 |
| 7 | `internal/guard` — rug-pull drift, call/result inspection, fail-open vs fail-closed, hash-chained redacted audit log | 5 |
| 8 | `internal/fix` — diff-first idempotent fixes; `action.yml`, example workflow, `.pre-commit-hooks.yaml` | 3 |
| 9 | `internal/fuzzcheck` — capped protocol parsers + native fuzz targets; release workflow with signed checksums, INSTALL, THREAT-MODEL, VS Code task | 4 |

**Total: 53 test/fuzz functions, all passing** under Go 1.23.4
(`gofmt`, `go vet`, `go test -count=1` per package), plus a 5-second
fuzz session (36,687 executions, no crashes) and YAML/JSON validation
of all config files. Each piece directory carries a `PIECE<n>.md`
with design, rules, caps and deliberately-left-out items.

## Deliberately left for integration

1. CLI wiring: `--fail-on`, `--sarif`, `--baseline`, `--policy`,
   fix command file writing with backup, guard mode entry point.
2. Probe collector: pagination, prompts/get and resources/read
   fetching, OAuth discovery fetching with DNS pinning — bounded by
   the validated probe plan.
3. Report renderers consuming the new finding shapes; adapt packages
   to existing report structs where they clash.
4. Guard proxy transport (stdio/HTTP interception) and persistence of
   pins/audit log.
5. Benchmark corpus growth and the Snyk/Cisco comparison run on the
   same ground truth.
6. Signed tool bill of materials, pending a key-management decision;
   canonical inventory hash is ready to sign.
7. README rule table, v1.0.0 changelog, tagging the release and
   marketplace listing — after integration and the push decision.

## Safety invariants held throughout

- `scan` never executes servers and makes no network calls.
- Probing is explicit-only, authorized-target only, allowlisted and
  capped in code.
- Secrets are redacted in every evidence field, diff and audit entry.
- Unknown posture is reported as not checked, never as safe.
- No GitHub push until the project owner gives the word.
