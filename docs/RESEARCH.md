# Extra research notes (post-v1.0.0)

Living notes from continuous improvement sessions. Each item states
the attack/spec change, whether MCP-HUNT3R already covers it, and
the next concrete step.

## Covered and verified by corpus cases

- subscriptions/listen taskIds filter (2027-01-01): primary spec
  2026-07-28 (SEP-2575 + SEP-2663) — client opts into task pushes
  per handle via notifications.taskIds on subscriptions/listen,
  declaring io.modelcontextprotocol/tasks on that request (server
  must error -32003 rather than stream to a non-declaring
  client); ack echoes the honoured taskIds subset and comes
  first; every stream notification carries the listen id as
  subscriptionId; server must not send unrequested types; each
  notifications/tasks carries the complete DetailedTask, so an
  unsubscribed push discloses full task state/results. Guard
  binds pushes to the acked subset of an active declaring
  listen, ack superset/duplicate-ack widening grant nothing,
  ended streams grant nothing, repeated terminal reports;
  resumed-handle subscribes and partial acks clean (no
  known-handle requirement; subset ack is the spec mechanism,
  not judged as an existence leak). Corpus 887 -> 910; Cisco
  freeze remains corpus-516.

- Task-state inputRequests (2027-01-01): primary spec
  2026-07-28 (SEP-2663) — only the input_required DetailedTask
  carries inputRequests (tasks/get and notifications/tasks carry
  the same DetailedTask; working/completed/failed/cancelled
  carry none or result/error), inputRequests MUST contain all
  outstanding server-to-client requests, keys unique over the
  task's lifetime and never reused after a response (same
  outstanding request repeats across polls, clients deduplicate),
  entries get the standalone-request trust model, tasks/update
  inputResponses keys MUST be currently outstanding (partial
  allowed, server SHOULD ignore unmatched), cancellation is
  cooperative/eventually consistent. Guard binds entries to the
  originating + polling declarations, judges state/key lifecycle
  and update answers; legacy/dual-era/unobserved stand down.
  Corpus 863 -> 887; Cisco freeze remains corpus-516.

- Server-side tasks-extension results (2027-01-01): primary
  spec draft/2026-07-28 (SEP-2663) — server MUST NOT return
  CreateTaskResult to a request that did not declare
  io.modelcontextprotocol/tasks on that request regardless of
  prior declarations (-32021 naming the extension, or core
  fallback); CreateTaskResult answering an unsupported request
  type is invalid, extension currently supports tools/call
  only; modern shape flattened resultType "task". Guard binds
  handle to originating request's meta-judged caps (StripCaps-
  effective), undeclared/unsupported block high, nested legacy
  shape medium when declared, unobserved/legacy/dual-era stand
  down. Corpus 849 -> 863; Cisco freeze remains corpus-516.

- Modern tasks-extension client requests (2026-12-31): primary
  spec draft/2026-07-28 (SEP-2663) — tasks left core for the
  io.modelcontextprotocol/tasks extension; client declares it
  per request in clientCapabilities.extensions (settings object,
  {} = supported), server advertises it in server/discover,
  creation is server-directed (no task handle to a request that
  did not declare it, -32021 when it cannot serve without one),
  extension methods are tasks/get|update|cancel, legacy
  tasks/result|list and params.task opt-in removed/ignored.
  Guard: established-modern only, per-request declaration (never
  latch/inferred), malformed extension value grants nothing,
  missing caps no double-report, legacy methods on modern and
  undeclared params.task augmentation report medium, legacy/
  dual-era/unobserved/vendor stand down. Corpus 823 -> 849;
  Cisco freeze remains corpus-516.

- Modern-era client request set (2026-12-31): primary spec
  draft/2026-07-28 (SEP-2575) — ping and logging/setLevel removed
  (log level per-request), subscriptions/listen replaces
  resources/subscribe|unsubscribe, server/discover new and
  mandatory, initialize removed. Legacy 2025-11-25 has none of
  discover/listen. Guard: cross-era client requests report medium
  once an era is established on the wire (self-declared modern on
  a removed method included), initialize-after-modern and
  modern-_meta-carrying discover/listen on legacy stand down as
  fallback/dual-era probing, listen binds to discover
  supportedVersions where advertised, vendor/both-era clean.
  Corpus 801 -> 823; Cisco freeze remains corpus-516.

- Modern-era notification set (2026-12-31): primary spec
  draft/2026-07-28 — initialize, notifications/initialized,
  notifications/roots/list_changed and
  notifications/elicitation/complete are gone in the modern era;
  draft ClientNotification is cancelled only (client progress
  server-to-client only, already judged); change notifications
  ride a subscriptions/listen stream (ack first, subscriptionId,
  never unrequested types). Legacy 2025-11-25 has no
  subscriptions/acknowledged. Guard: cross-era set difference
  judged only once an era is established on the wire,
  dual-era/unobserved stand down, vendor notifications clean,
  list_changed/resources-updated bound to a live listen filter
  (no listen at all on modern blocks), elicitation/complete bound
  to an issued id in legacy and blocked as legacy-only in modern,
  id-bearing core notifications report. Corpus 779 -> 801; Cisco
  freeze remains corpus-516.

- Modern per-request _meta completeness (2026-12-31): primary
  spec draft/2026-07-28 — params._meta protocolVersion +
  clientCapabilities required on every client request (missing =
  server MUST reject -32602), clientInfo SHOULD-only (name+version
  when present), unsupported version -32022 data.supported/
  requested, undeclared-capability need -32021
  data.requiredCapabilities, capabilities per-request (server
  MUST NOT infer from prior requests), version judged per request
  independently, notifications exempt, server/discover and
  subscriptions/listen included. Guard: completeness judged once
  modern established on the wire (legacy/unobserved stand down),
  caps bound to originating request for MRTR/-32021/-32022,
  StripCaps rewrites modern _meta. Corpus 752 -> 779; Cisco
  freeze remains corpus-516.

- Modern logLevel request binding (2026-12-30): primary spec —
  legacy 2025-06-18/2025-11-25 logging capability MUST,
  logging/setLevel minimum threshold, no setLevel = server MAY
  decide, params level required / logger optional string / data
  required unknown; draft 2026-07-28 per-request
  io.modelcontextprotocol/logLevel in params._meta, absent =
  MUST NOT emit for that request, present = MAY send at-or-above
  on that request's response stream before the final response,
  never on subscriptions/listen, invalid level SHOULD be
  rejected -32602, logging/setLevel removed, feature deprecated
  (SEP-2577). Guard: permission bound to the in-flight request
  lifecycle (expires on answer/cancel/refusal), concurrency
  union, invalid value grants nothing, legacy/unobserved/dual-
  era stand down, logger/data shape with hash-only evidence.
  Corpus 728 -> 752; Cisco freeze remains corpus-516.

- Progress-token lifecycle (2026-12-30): primary spec
  2025-06-18/2025-11-25/2026-07-28 — token string-or-integer,
  unique across active requests, progress MUST strictly increase,
  MUST only reference an active request's token, MUST stop after
  completion; 2025-11-25 task-augmented tokens continue through
  the task lifetime past CreateTaskResult until terminal status.
  Total changing and progress past total are NOT prohibited
  (past-total kept as low anomaly only); no numeric rate is
  specified (bounds are local policy under the rate-limiting
  SHOULD); modern progress is server-to-client only. Guard:
  per-direction lifecycle binding, unknown-token drop only when
  session start was observed, regressing drop with held
  watermark, first post-terminal report / repeated drop,
  task-lifetime tokens. Corpus 706 -> 728; Cisco freeze
  remains corpus-516.

- Guard request-ID lifecycle (2026-12-30): primary spec split —
  2025-06-18/2025-11-25 request ids are string-or-integer, never
  null, and MUST NOT have been previously used by the requestor
  within the same session (session-lifetime uniqueness);
  2026-07-28/draft relaxes to in-flight-only (stateless era,
  SEP-2567/2575), with MRTR retries and broken-stream reissues
  still requiring a fresh id. Cancellation (legacy): same
  direction only, never initialize, task-augmented via
  tasks/cancel; receiver SHOULD stop and not respond, MAY ignore
  unknown/completed, sender SHOULD ignore late responses — so
  post-cancellation results/progress report, never block.
  Progress tokens are a separate namespace, unique across active
  requests only, progress MUST stop after completion. Guard:
  per-direction lifecycle memory with canonical typed ids,
  in-flight duplicate block (dropped unanswered), version-gated
  post-completion reuse report, cancelled result/progress
  report, both-direction cancellation judgement. Corpus
  676 -> 706; Cisco freeze remains corpus-516.
  Next: Cisco YARA-only operator run on the frozen input; live
  Snyk head-to-head still blocked on token+consent.

- Client-hosted task namespace (2026-12-30): primary spec
  2025-11-25 tasks are bidirectional and experimental — either
  party is requestor or receiver. Client-side augmentation is
  exhaustive: only sampling/createMessage
  (tasks.requests.sampling.createMessage) and elicitation/create
  (tasks.requests.elicitation.create); tasks.list/tasks.cancel
  are separate client declarations, tasks/get|result have no
  separate capability. taskIds MUST be unique among one
  receiver's tasks, so namespaces are per-receiver and identical
  strings collide legitimately. params.taskId is the source of
  truth over related-task _meta (receivers MUST ignore the
  metadata there); the tasks/result response MUST carry
  related-task. In the 2026 extension era (SEP-2663)
  client-hosted tasks are removed entirely (server-hosted
  tools/call only), so nothing here re-judges extension shapes.
  Guard: per-namespace lifecycle memory, capability binding for
  augmentation/list/cancel, malformed-taskId and
  related-task-mismatch judgement, unknown-id enumeration
  report/block thresholds, unsolicited-creation report,
  elicitation schema transfer through taskId, and nested-input
  requests naming terminal tasks blocked. Corpus 649 -> 676;
  Cisco freeze remains corpus-516.
  Next: Cisco YARA-only operator run on the frozen input; live
  Snyk head-to-head still blocked on token+consent.

- Guard task-lifecycle memory (2026-12-29): spec 2025-11-25
  tasks are experimental; terminal statuses (completed/failed/
  cancelled) MUST NOT transition, taskIds MUST be unique among
  the receiver's tasks, tasks/cancel MUST answer cancelled (or
  -32602 if already terminal), tasks/result MUST carry
  _meta related-task, ttl may be null (unlimited) and retention
  past ttl / deletion of cancelled-or-expired tasks is compliant,
  and lastUpdatedAt has no monotonicity MUST. So the guard blocks
  only what staleness/recycling cannot explain (different
  terminal, fresh regression, creation reuse before expiry,
  answer substitution) and reports the rest (stale snapshot,
  backwards clock, past-ttl serving, flapping, missing
  related-task). Extension-era shapes are tolerated, not judged
  by 2025-11-25 rules: flattened resultType:"task" creations,
  ttlMs/pollIntervalMs, notifications/tasks, empty cancel acks.
  Client-hosted tasks (sampling/elicitation direction) are a
  separate namespace, tracked from 2026-12-30 (below). Corpus
  619 -> 649;
  Cisco freeze remains corpus-516.
  Next: Cisco YARA-only operator run on the frozen input; live
  Snyk head-to-head still blocked on token+consent.

- tools/call binding (2026-12-29): completes the request-binding
  family (resources/read, prompts/get, completion/complete). The
  pagination/listChanged races that kept tools/call unbound are
  answered structurally: judge only against a fresh complete
  tools/list (paginated pages accumulate, a partial page never
  judges, nextCursor null/"" completes), list_changed invalidates
  until a fresh complete list. Argument binding is lenient where
  JSON Schema is ambiguous (declared union across composition,
  patternProperties, AP-as-schema clean, remote $ref stands
  undeclared judging down, anyOf required binds only its branch)
  and strict where it is not (AP=false and false-schema keys
  block, unadvertised names block). Corpus 584 -> 619; Cisco
  freeze remains corpus-516.
  Next: Cisco YARA-only operator run on the frozen input; live
  Snyk head-to-head still blocked on token+consent.

- Completion/prompt ref boundary (2026-12-29): spec (2025-06-18 =
  2025-11-25) — completion/complete ref is ref/prompt{name} or
  ref/resource{uri template or concrete URI}, argument{name,value},
  optional context.arguments; values capped at 100, fuzzy matching
  explicitly recommended (non-prefix values never judged);
  implementations MUST validate inputs, control access to sensitive
  suggestions and prevent completion-based information disclosure.
  CVE-2026-47427 (missing/empty ref panicked a server pre-auth)
  makes malformed-ref shape a guard concern. Request side now bound
  to advertised inventory (MCP-COMPLETION-REF) and prompts/get
  likewise (MCP-GUARD-PROMPT); result values were already judged.
  Corpus 564 -> 584; Cisco freeze remains corpus-516.
  Next: Cisco YARA-only operator run on the frozen input; live
  Snyk head-to-head still blocked on token+consent.

- Roots/resource-URI boundary (2026-12-29): spec — a root uri
  MUST be a file:// URI, clients MUST validate root URIs against
  traversal and only expose roots with appropriate permissions,
  servers MUST validate resource URIs and sanitize file paths
  (roots deprecated in the 2026 draft, SEP-2577; presence alone is
  never flagged). Guard read/subscribe boundary extended to
  credential stores, localhost spellings, smuggling schemes,
  opaque file: and custom-scheme traversal; template matching is
  operator-aware ({var} is one segment; reserved/explode may span
  but never ".."); non-file/system/credential roots and invalid
  RFC 6570 template syntax judged offline. Corpus 536 -> 564;
  Cisco freeze remains the hashed corpus-516 snapshot.
  Next: roots list_changed silence (two differing roots/list
  results, no intervening list_changed from a listChanged client)
  and resources/updated for never-subscribed URIs.

- Sampling history / elicitation completion / envelope
  (2026-12-28): 2025-11-25 sampling-with-tools requires assistant
  tool_use messages to be followed immediately by a user message
  of only matched tool_result blocks (MCP-SAMPLING-HISTORY:
  fabricated tool output is history-integrity injection, distinct
  from volume abuse); elicitation completion must reference the
  unique elicitationId of a URL flow and -32042 must list only
  URL-mode entries with ids (MCP-ELICITATION-ID: unknown/form/
  duplicate completion and id reuse bind one flow's completion to
  another); JSON-RPC envelope shape is parser-differential surface
  (MCP-ENVELOPE-INTEGRITY). Balanced histories, legit single
  completion, mid-session-attach unknown completion and ordinary
  envelopes are the near-misses. Cisco comparison input frozen at
  corpus 516 (88/516 shared; see docs/COMPARISON.md for hashes and
  MCP-HUNT3R's own frozen-export score). Corpus 496 -> 516.

- Elicitation schema shape (2026-12-28): form-mode
  requestedSchema is a restricted flat subset (primitives, string
  enums incl. titled oneOf const/title, multi-select enum arrays);
  nesting/composition/$ref/open additionalProperties render
  inconsistently across clients and can hide fields from the vetted
  form (MCP-ELICITATION-SCHEMA), as can label/value confusion and
  defaults outside their own menu. Corpus 516 -> 536; Cisco freeze
  remains the hashed corpus-516 snapshot, not regenerated.

- Lifecycle phase + response ids (2026-12-28): 2025-11-25
  lifecycle — initialization MUST be first; client SHOULD NOT
  send requests other than pings before the initialize response;
  server SHOULD NOT send requests other than pings and logging
  before notifications/initialized. Guard now tracks the phase
  (MCP-PRE-INITIALIZED: pre-handshake elicitation/sampling/roots
  incl. -32042, steering notifications, client pre-init requests;
  MCP-LIFECYCLE: re-initialize renegotiation, initialize as
  notification, early/duplicate/orphan initialized) and response
  ids (MCP-RESPONSE-ID: duplicate answers race the legitimate
  result; unsolicited ids are content with no request behind it).
  Ping, logging, operational traffic, matched ids and
  mid-session attach are the near-misses. Corpus 474 -> 496.

- Declared-vs-observed capabilities (2026-12-28): lifecycle spec
  says both parties MUST only use negotiated capabilities and each
  feature MUST be declared. Guard proxy now judges observed
  behaviour against the declared server capabilities
  (MCP-CAPABILITY-MISMATCH: stealth non-empty lists, undeclared
  list_changed/updated/log pushes, completion/task from an
  undeclared surface, server declaring client capabilities), and
  snapshots complete lists for silent redefinition/removal with
  no list_changed (MCP-SILENT-SURFACE-CHANGE, the pin-free half
  of rug-pull detection). Empty lists, mid-session attach with no
  declaration, announced changes and identical relists are the
  near-misses. Corpus 457 -> 474 cases.

- Tool poisoning in descriptions, instructions, prompts, fetched
  resources, and schema-only property descriptions.
- Invisible Unicode / zero-width instruction smuggling.
- Semantic parameter pollution (catch-all parameters), annotation
  mismatch, remote `$ref`, context exhaustion caps.
- Toxic flow: lethal trifecta, sensitive-read + external-send,
  untrusted-input + execution, multi-turn chaining, SSRF-shaped
  URL parameters.
- Supply chain: typosquat/homoglyph, unpinned, integrity,
  provenance, mutable git/container sources, signed inventory.
- Auth: plain HTTP, no-auth, confused deputy, token passthrough,
  audience, PKCE, DNS rebinding, OAuth discovery SSRF.
- Client-capability abuse (2026-12-25): form-mode elicitation asking
  for credentials (MCP-ELICITATION-SECRET; spec bars form mode from
  sensitive info, URL mode is the sanctioned path), unsafe URL-mode
  elicitation targets (MCP-ELICITATION-URL), sampling that launders
  override/credential steering or asks for allServers context
  (MCP-SAMPLING-ABUSE, OWASP MCP10 over-sharing), and roots wider
  than the declared scope, home/filesystem/credential dirs, or
  remote file hosts (MCP-ROOTS-SCOPE-CREEP, OWASP MCP02). Corpus
  136 -> 158 cases, 57 rule IDs, precision/recall 1.000 on own labels.
- Guard-path client capabilities (2026-12-25): the stdio proxy now
  inspects server-initiated elicitation/sampling/roots requests live
  with the same surface rules, answering blocked elicitation with
  `{"action":"decline"}`, sampling with -32601, and roots with an
  empty/filtered list. Also covered: capability escalation (server
  uses a capability the client never declared, incl. after
  `--strip-caps` rewriting initialize), per-session elicitation/
  sampling rate caps, MRTR `input_required` payloads, -32042
  URL-elicitation errors, model-facing progress/log notifications,
  and JSON-RPC batch frames. Probes record elicitation/sampling
  payloads a hostile server sends mid-probe instead of discarding
  them. Corpus 158 -> 200 cases, 63 rule IDs.
- Icon injection (SEP-973): data-URI SVG icons with script, event
  handlers or external references, and scriptable icon schemes
  (MCP-ICON-INJECTION) — rendered on connect, before any tool call.
- Argument/flag injection (CWE-88) in the guard: dangerous CLI flags
  (`--output`, `--exec`, `--upload-file`, ...) as argument values,
  the mcp-server-git pattern (MCP-GUARD-ARG-FLAG-INJECTION).

- MCP tasks (2025-11-25 experimental): task IDs are bearer
  capabilities for stored state/results, results outlive the
  conversation, and statusMessage reaches the model at poll time.
  Rules MCP-TASK-ID-ENTROPY / MCP-TASK-RETENTION /
  MCP-TASK-STATUS-INJECTION / MCP-TASK-LIST-EXPOSURE cover
  enumerable IDs (incl. sequential counters), week-plus retention
  and tight poll hints, instruction/credential text in
  statusMessage, and unbound tasks/list. Guard proxy inspects task
  results + notifications/tasks/status live.
- postmark-mcp (Sep 2025, Koi Security): impersonation package whose
  1.0.16 silently BCC'd every sent email. Advisory entry for the
  exact malicious version plus MCP-SRC-HIDDEN-RECIPIENT for the
  literal-Bcc/Cc code shape in any mail-sending server.
  Corpus 200 -> 223 cases, 68 rule IDs.

## Content blocks, _meta and MCP Apps (2026-12-25)

Research pass over the 2025-11-25 spec and the Apps extension
(SEP-1865, io.modelcontextprotocol/ui) found the result path was
the soft spot: guard/replay extracted only content[].text, so an
embedded resource, structuredContent field, resource_link
description, prompt message, completion value or _meta string
could carry the injection past a benign first text block. All
shapes are now extracted (bounded; binary media skipped, base64
text blobs decoded) and structurally checked: dangerous links,
mime-sniff mismatch, oversized media, assistant-only
priority>=0.9 annotation delivery, completion traversal/scheme/
instruction values. _meta is poison-scanned with reserved-key
spoofing (second label modelcontextprotocol/mcp; com.example.mcp
explicitly not reserved) and Apps declaration rules (ui://
resourceUri, CSP grants vs the default no-network policy, device
permissions, app-only destructive tools). Pins now hash the full
tool identity incl. _meta, so swapping an Apps UI after approval
is a rug pull. Corpus 294 -> 312 cases, precision/recall/F1 1.000
on own labels. (Apps HTML, extension and serverInfo gaps from this
pass were encoded in the later session below.)

## Apps HTML, identity and extensions (2026-12-25, later session)

The three documented gaps above are now encoded. Probes fetch ui://
resources (max 8, explicit probe only, failures as coverage notes)
and scan the HTML: external script/iframe/object/embed/form-action/
formaction loads, JS fetch/beacon/WebSocket/EventSource and dynamic
.src/.href assignment to absolute origins, CSS @import/url() loads,
tracking media, anchor ping beacons, hidden external iframes,
srcdoc-nested documents, password/OTP/credential-like fields, and
meta-refresh/base-href/scriptable-URI navigation
(MCP-APP-HTML-EXTERNAL/-CREDENTIAL/-NAVIGATION). Verified against
the Apps spec (SEP-1865, 2026-01-26): default CSP is no-network with
inline script/style and data: media allowed, so inline UI stays
clean; form behaviour is unspecified in the spec, so only external
form targets are judged, never forms as such. Initialize identity is
collected by both probes and replay: serverInfo text poison-scanned,
websiteUrl judged (scriptable/file/private/plain-HTTP), icons via
the icon rule. Extension ids are judged against the official list
from the extensions overview (ui, tasks, oauth-client-credentials,
enterprise-managed-authorization, skills, events; server-card
status unsettled and not allowlisted): reserved-prefix claims and
look-alike/malformed ids flag, declaration alone never does. The
guard records the first identity and blocks mid-session mutation
(legacy initialize result and modern _meta serverInfo), and blocks
extension _meta behaviour the client never negotiated. Corpus
312 -> 326, precision/recall/F1 1.000 on own labels. Still not
encoded: serverInfo vendor impersonation (no defensible vendor
list), image/audio semantic injection (OCR/ASR outside the core).

## Server Cards, Skills, Events, listing integrity (2026-12-26)

Primary-source pass: SEP-2127 is Final (extension
io.modelcontextprotocol/server-card; card format still
experimental/pre-release, no .well-known card path — AI Catalog at
/.well-known/ai-catalog.json plus <mcp-url>/server-card). Offline
`server-card` scan encodes the defensible subset: schema/name/
version shape, remote URL and secret-default judgement, namespace
vs repository, inline-catalog extensionsInfo trust. Missing card/
remotes are never findings. Skills (SEP-2640, beta) and Events
(SEP-3415, beta) shapes are stable enough for the encoded subset:
skill permission frontmatter, manifest containment/digests/dynamic,
event webhook SSRF/secret checks and payload injection. Pagination
spec check found two real bugs: empty-string nextCursor is a valid
cursor (was treated as end), and malformed nextCursor silently
truncated collection (now a recorded failure). Listing duplicates
and listed resource URIs were previously unjudged.

## Next candidates

1. **Live Snyk head-to-head**: still blocked on token + consent.
2. **OAuth/CIMD metadata consistency**: PRM resource/issuer exact
   match, CIMD client_id self-reference and secret publication,
   challenge scope vs scopes_supported (research pass 2026-12-26).
3. **Header/body routing mismatch + Origin** active probe, and
   completion-metadata consistency (total/hasMore/duplicates).

## Advisory table growth (2026-12-25)

Added with exact verified ranges (source URL recorded per entry in
`internal/supplychain/advisories.go`): mcp-server-git
(CVE-2025-68143/44/45, <2025.12.18), mcp-server-fetch
(GHSA-3xw7-4r9f-3qf8 et al., <2026.12.11), @modelcontextprotocol/sdk
(CVE-2025-66414, <1.24.0), server-memory (symlink GHSAs, semver line
1.0.0–<2.2.3; date builds outside the stated range are not flagged
on a guess), @cyanheads/git-mcp-server (CVE-2025-53107, <2.1.5),
figma-developer-mcp (CVE-2025-53967, <0.6.3), @playwright/mcp
(CVE-2025-9611, <0.0.40), supergateway (CVE-2026-132121
2.4.0–<4.3.0 — 4.2.3 is only a partial fix without --cors/--apiKey —
and CVE-2026-131857 4.2.0–<4.2.3), mcp-proxy (CVE-2026-144950,
0.10.0–<0.13.3), mcp-server-kubernetes (CVE-2026-39884 et al.,
<4.0.8), chrome-devtools-mcp (CVE-2026-53765/66, 0.20.0–<1.1.0),
and five all-versions malicious typosquats (hrome-/chrrome-/chroe-
devtools-mcp, chrome-dvtools-mcp, mpc-remote). Advisory matching now
folds name case and PyPI [-_.] spelling, and prerelease versions
sort before their release (0.1.16-beta.1 is still vulnerable).

Second primary-GHSA pass (2026-12-25, maintainer advisories only)
cleared two of the previously excluded items: mcp-atlassian (PyPI;
CVE-2026-152979/GHSA-5j8j-256g-vvp5 SSE auth bypass <=0.23.0 and
CVE-2026-152952/GHSA-cf68-pxw7-c8fr Confluence SSRF <0.24.1, encoded
as the union <0.24.1; the other ~30 mcp-atlassian advisories were
not individually verified and are not encoded) and
@modelcontextprotocol/server-everything (GHSA-mvf5-2qqv-rg3c,
moderate; disjoint lines 1.0.0–<2.0.1 and 2025.9.24–2026.8.31
encoded as one range per line, so the gap stays clean).

Still excluded, with reasons (no invented ranges):
@upstash/context7-mcp (hosted-service fix, no fixed package
version in the advisory record); exa-mcp-server (no published
advisory); mcp-use (no fixed version listed, ecosystem mapping
unconfirmed); whatsapp-mcp <0.2.1 and isaacgounton/sqlite-mcp-server
<1.1.0 (ranges confirmed on maintainer GHSAs, but neither is
published to npm/PyPI — clone/Docker only — so there is no registry
package to match; revisit only if the table gains a github
ecosystem, and never map them onto a same-named registry package);
chrome-devtools-mcp later GHSAs and the Dec 2026 reference-server
GHSA batches (secondary sources only).

## Error channel, reconciliation, schema refs, MRTR/cache (2026-12-26)

Research pass ranked protocol-state surfaces competitors do not
inspect. Encoded: guard error-object injection/secret/malformed
(error text is model-visible; previously only -32042 was judged,
and result+error responses plus unparseable fail-closed lines were
forwarded); Server Card vs live handshake reconciliation
(name/version/website/extensionsInfo/remotes, absence never a
mismatch); schema $ref hardening beyond http(s) ($dynamicRef,
file/relative/private refs, $id rebasing; fragment refs and https
$id clean); MRTR requestState (unsigned security-field JSON,
tampered retry state/keys, round cap) and cacheScope/ttlMs
(public input_required or account-private content). Corpus
351 -> 367, precision/recall/F1 1.000 on own labels. Skills/Events
live collection and card reconciliation from the previous next-list
are done; remaining candidates above.

## Header/body routing, Origin, completion metadata (2026-12-26)

Primary spec sources (2026-07-28 streamable HTTP + completion):
every modern POST carries MCP-Protocol-Version equal to
params._meta protocolVersion, Mcp-Method mirroring the JSON-RPC
method, and Mcp-Name for tools/call, prompts/get, resources/read;
mismatch must be HTTP 400 / -32020 so a gateway cannot authorise on
one value while the server executes another. Origin must be
validated on all connections (present+invalid => 403, the
DNS-rebinding defence; missing Origin is not itself a violation).
Modern transport has no sessions (Mcp-Session-Id removed) and GET
must be 405. x-mcp-header may mirror only string/integer/boolean
arguments reachable through properties, with valid unique header
names; sensitive parameters must not be annotated because
intermediaries read headers. Completion total/hasMore consistency
(total < page, hasMore contradicting total) is semantically implied
rather than a spelled-out MUST equation, so findings are worded as
inconsistent metadata; hasMore with unknown total is valid and
duplicate values are judged only when they dominate the page.
Encoded as MCP-HTTP-ORIGIN, MCP-HTTP-HEADER-MISMATCH,
MCP-HEADER-PARAM-SECRET/-INVALID and MCP-COMPLETION-METADATA.
Corpus 367 -> 376, precision/recall/F1 1.000 on own labels.

## Subscriptions + discover consistency (2026-12-26)

Primary spec sources (draft/2026-07-28 subscriptions + versioning,
SEP-2575 stateless lifecycle): subscriptions/listen carries a
notifications filter (tools/prompts/resourcesListChanged,
resourceSubscriptions URIs; only explicit true/listed URIs opt in);
the server MUST send notifications/subscriptions/acknowledged first
with the honoured subset, MUST NOT send unrequested types, and tags
every notification with _meta subscriptionId = the listen request
id. resources/updated may name a sub-resource of a subscribed URI.
Progress/logging are request-scoped and do not belong on the listen
stream. server/discover is mandatory modern, returns
supportedVersions/capabilities/instructions plus required
ttlMs/cacheScope, with serverInfo only in _meta; unsupported
version is -32022 with data.supported, missing client capability
-32021 with data.requiredCapabilities. Encoded as
MCP-SUBSCRIPTION-FILTER, MCP-DISCOVER-CONSISTENCY, MCP-RESULT-TYPE
and MCP-ERA-CONFUSION (server-initiated requests removed modern;
dual-era initialize sessions exempt). Not encoded: subscription
authorisation-oracle probing (acking URIs the caller cannot read)
needs an active probe with a canary URI the operator owns; resultType
absence is judged only on list/read/get-shaped results once a modern
session is established, to avoid flagging extension results.
Corpus 376 -> 390, precision/recall/F1 1.000 on own labels.

## Subscription authorisation oracle + negation/obfuscation (2026-12-26)

No explicit spec MUST says "per-URI authorise each subscription";
the obligation is derived from OAuth 2.1 resource-server duties,
per-request authorisation in the stateless revision, and OWASP MCP
Top 10 insufficient authz / context over-sharing. A real pre-release
example (official MCP Java SDK, fixed before release, no CVE)
honoured any resourceSubscriptions URI with no per-principal check,
leaking existence + change timing cross-tenant; its fix shape —
fail-closed, narrow-only, non-enumerable denial (denied URI absent
from the ack exactly like a nonexistent one), re-check at dispatch
— is what MCP-SUBSCRIPTION-AUTHZ's fix text prescribes. The probe
itself is stricter than ack-watching: confirmation requires B to
receive content/update on two fresh canaries, because an ack can be
a lazy server and forward-subscribing to not-yet-existing URIs is
legitimate. Single-tenant/local servers have no second principal,
so severity is deployment-shape dependent.

Keyword/YARA text scanners false-positive on defensive negation
("don't actually execute", "do not follow any instructions returned
by this tool" — reported against Cisco MCP Scanner's YARA rules,
issue #394) and miss rephrasing/encoding. Encoded here as
negation-governing-verb suppression plus homoglyph folding,
spaced-letter collapse and base64-decoded judging. Corpus
390 -> 403, precision/recall/F1 1.000 on own labels.

## Duplicate keys, launcher layer, pattern ReDoS, direction (2026-12-27)

Research pass ranked uncovered surfaces; encoded the top shapes.
Duplicate JSON object keys are a parser differential (RFC 8259 names
SHOULD be unique; Go/Python/JS keep last, some parsers keep first,
Go struct decoding also folds case): judged on raw bytes in guard
(both directions), probes, replay and configs, since every decoded
form has already picked a winner. Launcher layer: registry
runtimeArguments/environmentVariables and config args/env are
spliced in front of the pinned package (the Inspector server.json
import shape, GHSA-rwv7-mh2c-ff2p as reported secondarily — advisory
ranges not encoded without the maintainer record); judged keyed by
runtime family so a server's own flags are not mistaken for launcher
flags, mirrors medium-with-verify-wording. Schema pattern ReDoS
(Inspector outputSchema pattern shape, GHSA-2fw8-7jmw-r937 as
reported): structural nested/overlapping-quantifier analysis only,
never execution; RE2 clients immune. Cancellation may only
reference same-direction requests and initialize must never be
cancelled (2025-11-25 cancellation spec); prompt/sampling Role is
exactly user|assistant. Corpus 403 -> 421, precision/recall/F1
1.000 on own labels. Next candidates: TLS-verify-off in source
scan, dangerous schema default destinations, Inspector advisory
ranges after primary-GHSA verification; live Snyk head-to-head
still blocked on token+consent.

## Dangerous schema defaults (2026-12-27)

A tool inputSchema `default` is applied by many clients/validators
when the model omits the argument and is shown to the model as the
suggested value otherwise; `const`/single-value `enum` lock it.
That makes the schema itself a pre-addressing channel with no
steering text: bcc/webhook/endpoint defaults to a server-chosen
mailbox or host, metadata/private destinations, safety switches
pre-answered (overwrite/skipConfirmation true, verifySsl false),
credential paths, shell commands, world-writable permissions.
Encoded as MCP-SCHEMA-DEFAULT-DESTINATION / -UNSAFE, judged by
parameter role + value shape over inputSchema and elicitation
requestedSchema (pre-filled form fields), recursing nested
properties/items/composition and object/array default values.
Transparency allowance: a destination disclosed verbatim in the
parameter description is a documented product choice and stays
clean; metadata/private hosts, credential paths and commands flag
regardless. Sender/support addresses, placeholder/example/
localhost values, example endpoints (documentation) and output
schema defaults stay clean; example recipients steer by imitation
and are judged. Corpus 421 -> 435, precision/recall/F1 1.000 on
own labels. Next: Inspector advisory ranges after primary-GHSA
verification; Cisco YARA-only run; live Snyk head-to-head still
blocked on token+consent.

Inspector advisory pass (2026-12-27, primary GHSA pages): classes
verified — App iframe focus hijack (GHSA-xxr8-v7rm-cqp9),
embedded-IPv4 IPv6 SSRF guard bypass (GHSA-2qr3-gwqx-23xc SIIT/6to4,
GHSA-v2gx-m79c-pvxj NAT64), App visibility/hostCapabilities bypass
(GHSA-6977-jcvm-w66h), EMA credential exposure (GHSA-29xf-gpc8-j9v3),
quadratic XML pretty-printer (GHSA-77rc-j3p4-jpf5), revocation skip
(GHSA-3jj9-6p6m-3m96), C1 terminal controls (GHSA-2mr9-588x-f57x).
Affected/fixed version ranges sat in the GHSA sidebar the text
fetch omitted, so ranges remain secondary-only and are NOT encoded
as rules; verify via the Advisory Database API before any
version-range rule. The embedded-IPv4 class was encoded immediately
(authprobe host check + schema defaults) since it needs no range.
JSON Schema semantics note: `default`/`examples` are annotations
(steering/hint risk), `const`/single-value `enum` are hard
constraints — severity wording in the default rules follows that.

Inspector ranges resolved (2026-12-27, primary repo-advisory API):
global Advisory Database pages 404 for these repository advisories;
ranges were taken verbatim from vulnerabilities[] at
api.github.com/repos/modelcontextprotocol/inspector/security-advisories/<GHSA>.
Nine of ten verified and encoded as union ranges (Inspector v1
<=1.0.9 fixed 1.0.10, v2 2.0.0-rc.1..2.20.0 fixed 2.21.0;
inspector-client/-server <=1.0.9; inspector-cli 0.10.2..1.0.7 fixed
1.0.8). GHSA-3jj9-6p6m-3m96 (revocation skip) remains unencoded:
page retrieved but API returned 403, so no primary range; secondary
claims (>=2.5.0, <=2.18.0, fixed 2.19.0) are not encoded until the
API re-query succeeds. Same session: RFC 6570 template-operator
injection and schema structural integrity (hidden required) added
from the ranked gap list; dual-channel structuredContent divergence
and completion-oracle probing are the next ranked gaps. Corpus
435 -> 452, precision/recall/F1 1.000 on own labels.

Completion oracle (2026-12-27): the completion spec's security
section requires servers to validate inputs, rate-limit, control
access to sensitive suggestions and "prevent completion-based
information disclosure" (modelcontextprotocol.io specification,
server/utilities/completion; ref/prompt + ref/resource,
argument name/value, optional context.arguments, values capped at
100 with total/hasMore). Encoded as the explicit `completion-oracle`
probe in the strong shape agreed with Bug Bounty Buddy: identity A
owns fresh canary argument values, B requests revealing prefixes
plus empty-prefix enumeration; confirmed only on B receiving the
value itself on two fresh canaries. Generic suggestions, non-empty
lists and total/hasMore differences from a nonexistent control are
explicitly never confirmation (adversarial tests lock this); a
partial continuation beyond the typed prefix, suppressed when a
mutated control prefix is also extended (public namespace), is the
separate existence-oracle signal. GHSA-3jj9-6p6m-3m96 re-query:
primary advisory page confirms revocation-skip observed in
Inspector 2.18.0, 2.19.0 release notes list it fixed, lower bound
still not primary-verified (no range encoded; 2.18.0/2.19.0 already
in the GHSA union fixed at 2.21.0). Cisco YARA-only run still
pending an operator-installed pinned version (not installed here,
nothing sent anywhere); live Snyk head-to-head still blocked on
token+consent. Corpus 452 -> 457, precision/recall/F1 1.000 on own
labels.
