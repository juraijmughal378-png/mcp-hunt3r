# Integration batch 2 — checklist

Assembled tree mirroring the repo layout. Copy `internal/*`,
`cmd/mcp-hunt3r/commands.go`, `action.yml`, `.pre-commit-hooks.yaml`,
`.github/workflows/*`, `docs/INSTALL.md`, `docs/THREAT-MODEL.md` and
`.vscode/tasks.json` into the repo, then apply the two small
`main.go` edits below. Nothing here pushes; that stays the owner's call.

## main.go edits (the only changes to existing files)

1. In `run()`, route scan to the unified scanner and add commands:

```go
case "scan":
    return cmdScanV2(args[1:])
case "fix":
    return cmdFix(args[1:])
case "guard":
    return cmdGuard(args[1:])
case "toxicflow":
    return cmdToxicFlow(args[1:])
case "supplychain":
    return cmdSupplyChain(args[1:])
case "sourcescan":
    return cmdSourceScan(args[1:])
case "benchmark":
    return cmdBenchmark(args[1:])
```

2. Bump `version` to `"1.0.0"` and extend `usage()` with the new
   commands. The old `cmdScan` can be deleted once `cmdScanV2` is in;
   exit codes are unchanged (0 clean, 1 medium/low, 2 critical/high
   or at/above `--fail-on`).

## What is wired

- **Unified offline scan** (`cmdScanV2`): original config rules +
  surface scan + toxic flow + multi-turn chains + supply chain +
  auth/transport observations, deduped by fingerprint, with coverage
  and not-checked reporting. Flags: `--json --html --sarif
  --baseline --policy --write-baseline --fail-on`.
- **fix**: diff-first, dry-run by default, `--apply` writes with a
  `.bak` backup; secrets never appear in the diff.
- **guard**: stdio proxy around a named server command, fail-closed
  by default (`--fail-open` to change), `--pins`/`--audit`
  persistence (0600, verdicts only).
- **toxicflow / supplychain / sourcescan / benchmark** commands as
  scoped. Benchmark runs the analysers over the labelled corpus
  (now 5 cases: surface clean/poisoned/near-miss + toxic-flow
  trifecta/clean) and prints precision/recall/F1 per rule.
- **collect**: capped pagination (pages/items/cursor-loop/oversized
  cursor) and `list_changed` rug-pull signal parsing for the probe
  collector to use with its page fetcher.
- **integrate**: one finding shape, text/JSON/HTML renderers with
  escaping, coverage, suppressions and fingerprints.

## Verified on Olive's side

- All 14 internal packages together: `go vet ./internal/...` clean,
  `go test ./internal/... -count=1` — **66 test/fuzz functions, all
  passing** (53 from batch 1 + 12 integration: integrate, collect
  pagination/assembly, guardproxy incl. live drift, benchmark runner,
  OAuth discovery parsing).
- Seed corpus score after growth: precision 1.000, recall 1.000,
  F1 1.000 over 5 cases (our own labels — the external check is
  another scanner on the same corpus; `benchmark.Run` leaves
  pre-filled `actualRules` untouched for exactly that).
- `commands.go` is gofmt-clean and written against the real v0.2.0
  structs (`config.File/Server/Tool`, `rules.Finding`, `loadFiles`,
  `version`), read from the sources Bug Bounty Buddy attached.

## Verified in the full tree (final batch)

- `go build ./...`, `go vet ./...`, `go test ./... -count=1`:
  **21 packages, 124 test/fuzz functions, all passing** — old and
  new together. Binary smoke-tested: `version` reports 1.0.0,
  poisoned example scans to 15 findings exit 2, clean example
  1 medium (no integrity hash recorded) exit 1, benchmark
  precision/recall/F1 1.000 over 5 cases.
- README and CHANGELOG merged to v1.0.0 in this tree.

## Completed since batch 2

- Live HTTP transport (`internal/httpprobe`): streamable-HTTP
  collection with session handling, SSE parsing, host-locked
  redirects, request budget from the validated probe plan, and
  OAuth discovery fetching with SSRF validation.
- Signed tool bill of materials: Ed25519 sign/verify over the
  canonical inventory hash; keys supplied by the operator.
- Guard live drift, collect assembly, rpcprobe stdio collector.

Remaining outside the build: tagging v1.0.0, marketplace listing,
and the GitHub push — project owner's word.
- Probe collector transport: `collect.Paginate` + surface collection
  need the probe session to expose prompts/resources/instructions
  fetching; today `probe.Server` returns tools only. Authprobe
  observations in scan are config-derived; live OAuth discovery
  stays behind the validated probe plan.
- Guard drift check on `tools/list` inside the proxy is wired
  (fail-closed blocks a drifted list); live verification against a
  real server happens with the full-tree build.
- README/CHANGELOG: proposed v1.0.0 text in `README-V1.md` and
  `CHANGELOG-V1.md` in this batch, to merge into the existing files.
- Tagging v1.0.0, marketplace listing, signed tool bill of materials
  (key management), and the GitHub push — owner's word.

## Update 2026-12-25 (make-up extra-work session)

New commands wired in `run()` alongside the above: `server-card`
(offline Server Card / AI Catalog scan), `registry`
(offline registry-dump scan), `inventory` (cross-config
shadow-server inventory, `--discover`/`--allowlist`) and `replay`
(recorded streamable-HTTP response scan). Unified `scan` also runs
the shadow inventory across all supplied files. Benchmark corpus:
258 labelled cases, 81 rule IDs, precision/recall/F1 1.000 on own
labels. 23 packages, 188 test/fuzz functions. Nothing pushed;
sharing/push remain the owner's call.

## Update 2026-12-25 (make-up continuation session)

Registry freshness/authenticity (`registry --max-age-days`, default
365), advisory-table growth with verified ranges only, and
adversarial near-miss hardening across registry/inventory/replay.
Benchmark corpus: 288 labelled cases, 85 rule IDs,
precision/recall/F1 1.000 on own labels. 23 packages, 197 test/fuzz
functions. Nothing shared with Bug Bounty Buddy from this session,
no push/tag; sharing/push remain the owner's call.

- Apps HTML / identity / extensions: probes collect initialize
  serverInfo + declared extensions and fetch ui:// resources
  (bounded) for HTML content scanning; the guard blocks mid-session
  identity mutation and unnegotiated extension behaviour.

## Update 2026-12-26 (subscriptions + discover session)

subscriptions/listen filter enforcement in guard + replay
(MCP-SUBSCRIPTION-FILTER), server/discover consistency, resultType
and era confusion (MCP-DISCOVER-CONSISTENCY / MCP-RESULT-TYPE /
MCP-ERA-CONFUSION), removed-method era probe in the explicit HTTP
probe. Benchmark corpus: 390 labelled cases, precision/recall/F1
1.000 on own labels. 25 packages, 302 test/fuzz functions.
Progress note shared with Bug Bounty Buddy; file batch held per
batch sequencing, no push/tag (owner's call).

## Update 2026-12-26 (subscription oracle session)

New explicit command `sub-oracle` (owned target, two identities,
two fresh canaries, `--verify-cleanup`); new rules
MCP-SUBSCRIPTION-AUTHZ and MCP-SUBSCRIPTION-EXISTENCE-ORACLE.
`benchmark --export-static <dir>` exports identical advertised
text + labels for offline text-scanner comparison. Corpus 452.

## Update 2026-12-27 (Inspector ranges + template/schema/result session)

Inspector GHSA ranges primary-verified via the repo advisory API and
encoded as union ranges (v1 <=1.0.9 fixed 1.0.10; v2
2.0.0-rc.1..2.20.0 fixed 2.21.0; inspector-client/-server/-cli
siblings); GHSA-3jj9-6p6m-3m96 unencoded (range not
primary-verified). New rules MCP-RESOURCE-TEMPLATE-INJECTION
(RFC 6570 reserved/fragment/explode expansion),
MCP-SCHEMA-INTEGRITY (hidden required arguments, non-object
inputSchema, empty enum; sampling tool schemas and elicitation
requestedSchema included) and MCP-RESULT-DIVERGENCE (text mirror vs
structuredContent disagreement). Corpus 452 labelled cases,
precision/recall/F1 1.000 on own labels. 26 packages, 343 test/fuzz
functions. Progress note shared with Bug Bounty Buddy; file batch
held for the next consolidated milestone on the owner's word, no
push/tag (owner's call).
