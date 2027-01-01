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

## Update 2026-12-27 (completion oracle session)

New explicit command `completion-oracle` (owned target, two
identities, two fresh canaries, `--verify-cleanup`, optional
`--context name=value` for context.arguments); new rules
MCP-COMPLETION-AUTHZ and MCP-COMPLETION-EXISTENCE-ORACLE, with the
same verdict discipline as `sub-oracle`: generic suggestions and
metadata differences never confirm. GHSA-3jj9-6p6m-3m96 re-queried
(observed 2.18.0, fixed 2.19.0, lower bound still not
primary-verified; already inside the encoded union). Corpus 457
labelled cases, precision/recall/F1 1.000 on own labels. 26
packages, 359 test/fuzz functions. Progress note shared with Bug
Bounty Buddy; file batch held for the next consolidated milestone
on the owner's word, no push/tag (owner's call).

## Update 2026-12-28 (declared-vs-observed capability session)

Guard proxy judges observed behaviour against declared server
capabilities (MCP-CAPABILITY-MISMATCH: stealth non-empty lists,
undeclared list_changed/updated/log notifications, completion/task
from an undeclared surface, server declaring client capabilities)
and snapshots complete lists for silent redefinition/removal with
no list_changed (MCP-SILENT-SURFACE-CHANGE). Corpus 474 labelled
cases, precision/recall/F1 1.000 on own labels. 26 packages, 369
test/fuzz functions. Cisco YARA-only run still pending an
operator-installed pinned version offline (pin 4.8.9; verify
prompt_defense exclusion); live Snyk head-to-head still blocked on
token+consent. Progress note shared with Bug Bounty Buddy; file
batch held for the next consolidated milestone on the owner's
word, no push/tag (owner's call).

## Update 2026-12-28 (lifecycle + response-id session)

Guard proxy tracks the initialize handshake phase
(MCP-PRE-INITIALIZED / MCP-LIFECYCLE: pre-handshake
elicitation/sampling/roots incl. -32042, re-initialize
renegotiation, early/duplicate/orphan initialized; ping/logging
exempt) and response-id integrity (MCP-RESPONSE-ID: duplicate
answers blocked, unsolicited ids flagged). Corpus 496 labelled
cases, precision/recall/F1 1.000 on own labels. 26 packages, 378
test/fuzz functions. Cisco YARA-only run still pending an
operator-installed pinned version offline (pin 4.8.9; verify
prompt_defense exclusion; export-static now 88/496 shared; freeze the export from the exact held corpus before any Cisco run, record its SHA-256 + exact shared/total counts in docs/COMPARISON.md, and run MCP-HUNT3R on that identical frozen export); live
Snyk head-to-head still blocked on token+consent. Progress note
shared with Bug Bounty Buddy; file batch held for the next
consolidated milestone on the owner's word, no push/tag.

## Update 2026-12-28 (sampling history + elicitation id + envelope session)

Guard/offline judging adds MCP-SAMPLING-HISTORY (tool_use/tool_result
balance), MCP-ELICITATION-ID (completion spoofing, id reuse, -32042
shape), MCP-ENVELOPE-INTEGRITY (JSON-RPC envelope smuggling), and
prompts/get nested-block content judging. Corpus 516 labelled cases,
precision/recall/F1 1.000 on own labels. Cisco comparison input is
frozen at corpus 516: export-static 88/516 shared, SHA-256 hashes and
MCP-HUNT3R's own frozen-export score (precision 1.000, recall 0.938,
tp 61 fp 0 fn 4 — the 4 misses need instructions/declared-capability
context the static export does not carry) recorded in
docs/COMPARISON.md; Cisco still not installed/run, nothing sent
anywhere, pin cisco-ai-mcp-scanner==4.8.9 for the operator run. Live
Snyk head-to-head still blocked on token+consent. Progress note
shared with Bug Bounty Buddy; file batch held for the next
consolidated milestone on the owner's word, no push/tag.

## Update 2026-12-28 (elicitation schema shape session)

Guard/offline judging adds MCP-ELICITATION-SCHEMA (requestedSchema
outside the restricted form subset, label/value confusion, default
outside its own menu, required-undeclared, contradictory bounds,
unknown formats; titled oneOf enums and multi-select enum arrays
clean). Corpus 536 labelled cases, precision/recall/F1 1.000 on own
labels. Cisco comparison input remains the frozen hashed corpus-516
snapshot (88/516) per docs/COMPARISON.md — not regenerated as the
corpus grows; Cisco still not installed/run, nothing sent anywhere.
File batch held for the next consolidated milestone on the owner's
word; no push/tag.

## Update 2026-12-29 (roots/resource-URI boundary session)

Guard read/subscribe judging covers credential stores, localhost
spellings, smuggling schemes, opaque file: and custom-scheme
traversal; advertised-template matching is operator-aware; roots
judging covers non-file/system/credential/browser-profile roots;
listing judging covers invalid RFC 6570 syntax and unnamed
resources/templates. Corpus 564 labelled cases, precision/recall/F1
1.000 on own labels. Cisco comparison input remains the frozen
hashed corpus-516 snapshot (88/516) per docs/COMPARISON.md — not
regenerated; Cisco still not installed/run, nothing sent anywhere.
File batch held for the next consolidated milestone on the owner's
word; no push/tag.

## Update 2026-12-29 (completion/prompt ref boundary session)

completion/complete and prompts/get requests are bound to the
advertised prompts/templates inventory (MCP-COMPLETION-REF,
MCP-GUARD-PROMPT): unadvertised refs and malformed refs block,
undeclared argument/context keys and traversal/slash prefixes
report, concrete advertised resources and reserved-expansion
slashes stay clean. Corpus 584 labelled cases, precision/recall/F1
1.000 on own labels. Cisco comparison input remains the frozen
hashed corpus-516 snapshot (88/516) per docs/COMPARISON.md — not
regenerated; Cisco still not installed/run, nothing sent anywhere.
File batch held for the next consolidated milestone on the owner's
word; no push/tag.

## Update 2026-12-29 (tools/call binding session)

tools/call is bound to the advertised inventory and inputSchema
(MCP-GUARD-TOOL-CALL), completing the binding family: only a fresh
complete tools/list judges (paginated partial pages accumulate and
never judge alone; list_changed invalidates until a fresh complete
list), unadvertised names and additionalProperties=false violations
block, undeclared-unspecified/missing-required/type/enum mismatches
report, composition/pattern/AP-schema/remote-$ref shapes stay clean
where the schema is ambiguous. structuredContent is likewise bound
to the advertised outputSchema (MCP-GUARD-OUTPUT-SCHEMA,
report-only). Corpus 619 labelled cases,
precision/recall/F1 1.000 on own labels. Cisco comparison input
remains the frozen hashed corpus-516 snapshot (88/516) per
docs/COMPARISON.md — not regenerated; Cisco still not installed/run,
nothing sent anywhere. File batch held for the next consolidated
milestone on the owner's word; no push/tag.

## Update 2026-12-29 (task-lifecycle session)

The guard proxy tracks server-hosted taskIds across create/get/
list/status/result/cancel (MCP-GUARD-TASK-LIFECYCLE): terminal
regression and creation reuse block high (stale snapshots and
post-expiry recycling excepted), answer substitution blocks, and
backwards lastUpdatedAt / past-ttl serving / flapping / missing
related-task metadata report only. Evidence carries a salted
hash prefix, never the taskId. Corpus 649 labelled cases,
precision/recall/F1 1.000 on own labels. Cisco comparison input
remains the frozen hashed corpus-516 snapshot (88/516) per
docs/COMPARISON.md — not regenerated; Cisco still not installed/run,
nothing sent anywhere. File batch held for the next consolidated
milestone on the owner's word; no push/tag.

## Update 2026-12-30 (client-hosted task session)

The guard proxy tracks client-hosted tasks in their own namespace
(MCP-GUARD-CLIENT-TASK + per-namespace MCP-GUARD-TASK-LIFECYCLE):
a server may task-augment only declared sampling/elicitation and
use tasks/list|cancel only when declared, enumeration of
never-issued client taskIds reports then blocks, and client
answers bind to server task requests like server answers do.
Corpus 676 labelled cases, precision/recall/F1 1.000 on own
labels. Cisco comparison input remains the frozen hashed
corpus-516 snapshot (88/516) per docs/COMPARISON.md — not
regenerated; Cisco still not installed/run, nothing sent
anywhere. File batch held for the next consolidated milestone on
the owner's word; no push/tag.

## Update 2026-12-30 (request-ID lifecycle session)

The guard proxy tracks request ids per direction through
issued/answered/cancelled (MCP-GUARD-REQUEST-ID): in-flight reuse
blocks high and is dropped unanswered, reuse after answer/cancel
reports only on negotiated 2025-11-25 and earlier, results and
progress for cancelled ids report only, and cancellation is
judged in both directions. Corpus 706 labelled cases,
precision/recall/F1 1.000 on own labels. Cisco comparison input
remains the frozen hashed corpus-516 snapshot (88/516) per
docs/COMPARISON.md — not regenerated; Cisco still not installed/run,
nothing sent anywhere. File batch held for the next consolidated
milestone on the owner's word; no push/tag.

## Update 2026-12-30 (progress-token lifecycle session)

Progress tokens are bound per direction (MCP-PROGRESS-ABUSE):
never-issued tokens drop when the session was observed from
initialize (report-only/clean mid-session), equal/regressing
progress drops without lowering the watermark, first
post-terminal progress reports and repeated drops, client
progress is judged symmetrically, and task-augmented tokens live
until terminal task status. Evidence carries a hash prefix only.
Corpus 728 labelled cases, precision/recall/F1 1.000 on own
labels. Cisco comparison input remains the frozen hashed
corpus-516 snapshot (88/516), not regenerated; Cisco still not
installed/run, nothing sent anywhere. File batch held for the
next consolidated milestone on the owner's word; no push/tag.

## Update 2026-12-30 (logLevel binding session)

Modern log notifications are bound to the in-flight request that
opted in (MCP-ERA-CONFUSION / MCP-LOG-ABUSE): a log is clean only
while a client request carrying a valid
io.modelcontextprotocol/logLevel is in flight and the severity is
at or above its level; zero permitting active requests drops the
log high as unsolicited, below every active level reports, and an
invalid logLevel grants nothing. Legacy sessions keep
logging/setLevel governing; unobserved or dual-era sessions stand
down. Logger/data shape is judged with hash-only evidence.
Corpus 752 labelled cases, precision/recall/F1 1.000 on own
labels. Cisco comparison input remains the frozen hashed
corpus-516 snapshot (88/516), not regenerated; Cisco still not
installed/run, nothing sent anywhere. Work held for the next
consolidated milestone batch on the owner's word; no push/tag.

## Update 2026-12-31 (modern _meta completeness session)

Once the modern era is established on the wire, every client
request is judged for the required params._meta
io.modelcontextprotocol/protocolVersion and
io.modelcontextprotocol/clientCapabilities (missing/malformed
reports; the server must reject -32602). Declared capabilities
bind to the originating request: MRTR inputRequests for
elicitation/sampling/roots the request never declared escalate
high, capabilities dropped on a later request are never inferred
from earlier ones, and -32021/-32022 errors contradicting what
the request declared report high. StripCaps now rewrites modern
_meta clientCapabilities as well as initialize. Legacy,
unobserved and dual-era sessions stand down.
Corpus 779 labelled cases, precision/recall/F1 1.000 on own
labels. Cisco comparison input remains the frozen hashed
corpus-516 snapshot (88/516), not regenerated; Cisco still not
installed/run, nothing sent anywhere. Work held for the next
consolidated milestone batch on the owner's word; no push/tag.

## Update 2026-12-31 (modern-era notification set session)

Cross-era notifications are judged once an era is established on
the wire: on modern sessions client initialized/roots-list_changed/
tasks-status report, server elicitation/complete, tasks/status and
list_changed/resources-updated with no subscriptions/listen block;
on legacy sessions subscriptions/acknowledged reports. Dual-era and
unobserved sessions stand down and vendor notifications stay clean.
A core notification carrying a request id reports as envelope
integrity. Corpus 801, precision/recall/F1 1.000 on own labels;
Cisco freeze remains corpus-516. Held for the next consolidated
batch on the owner's word; no push/tag from Olive.

## Update 2026-12-31 (modern-era client request set session)

Cross-era client requests report medium once an era is established
on the wire: ping, logging/setLevel and
resources/subscribe|unsubscribe on modern sessions (including
self-declared modern _meta on a removed method), bare
server/discover and subscriptions/listen on legacy sessions.
Initialize-after-modern, dual-era and unobserved sessions stand
down; vendor and both-era methods stay clean; subscriptions/listen
binds to discover supportedVersions where advertised. Corpus 823,
precision/recall/F1 1.000 on own labels; Cisco freeze remains
corpus-516. Held for the next consolidated batch on the owner's
word; no push/tag from Olive.

## Update 2026-12-31 (modern tasks-extension client requests session)

tasks/get|update|cancel on an established modern session report
medium unless that request declares io.modelcontextprotocol/tasks
in clientCapabilities.extensions (per-request, malformed values
grant nothing, missing clientCapabilities does not double-report).
Legacy tasks/result|list report on modern; undeclared legacy
params.task augmentation reports. Legacy, dual-era and unobserved
sessions stand down; vendor task-like methods stay clean. Corpus
849, precision/recall/F1 1.000 on own labels; Cisco freeze remains
corpus-516. Held for the next consolidated batch on the owner's
word; no push/tag from Olive.

## Update 2027-01-01 (server-side tasks-extension results session)

Guard: CreateTaskResult handles (resultType "task") are bound to
the originating request's per-request io.modelcontextprotocol/tasks
declaration; undeclared handles and handles answering core methods
other than tools/call block high, legacy nested shape reports
medium when declared, unobserved/legacy/dual-era stand down.
Corpus 863, precision/recall/F1 1.000 on own labels; Cisco freeze
remains corpus-516, not regenerated.

## Update 2027-01-01 (task-state inputRequests session)

Guard: DetailedTask inputRequests (tasks/get result and
notifications/tasks) are judged against the originating and
polling requests' declared clientCapabilities; undeclared
elicitation/sampling/roots input blocks, only input_required may
carry inputRequests, lifetime key reuse blocks, and tasks/update
answers bind to outstanding keys (unmatched/malformed report,
well-formed answers retire). Legacy/dual-era/unobserved stand
down. Corpus 887, precision/recall/F1 1.000 on own labels; Cisco
freeze remains corpus-516, not regenerated. Held for the next
consolidated batch on the owner's word; no push/tag from Olive.

## Update 2027-01-01 (subscriptions/listen taskIds session)

Guard: notifications/tasks pushes are bound to the acknowledged
notifications.taskIds subset of an active listen that declared
io.modelcontextprotocol/tasks on its own request; unacked,
before-ack, untagged/unknown-tag and after-ended pushes block,
ack-superset taskIds grant nothing, repeated terminal pushes
report. Legacy/dual-era/unobserved stand down. Corpus 910,
precision/recall/F1 1.000 on own labels; Cisco freeze remains
corpus-516, not regenerated. Held for the next consolidated
batch on the owner's word; no push/tag from Olive.
