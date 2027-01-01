# Changelog

## Unreleased (post-v1.0.0 extra work)

- subscriptions/listen taskIds filter enforcement
  (MCP-SUBSCRIPTION-FILTER extended, no new rule):
  ParseSubscriptionFilter now parses notifications.taskIds
  (malformed field grants nothing, exact handle matching), the
  ack-superset check judges acked-but-unrequested taskIds with
  salted hash evidence, and the stored honoured subset is the
  ack intersected with the request so excess entries grant
  nothing; a duplicate ack never replaces the first. On an
  established modern session with an observed listen,
  notifications/tasks is bound to live permission: clean only
  while the tagged subscription is active, acked, declared
  io.modelcontextprotocol/tasks on its listen request, and its
  acknowledged taskIds name that exact handle. Missing/unknown
  subscriptionId, before-ack, after-ended (cancel either
  direction, graceful closure result, guard-refused listen) and
  unacked-handle pushes block high; repeated terminal pushes on
  one subscription report medium. Concurrent listens are
  independent (wrong tag is not rescued by another listen).
  Requesting side: subscribing to a never-observed durable
  handle and partial acks stay clean (resumed tasks; ack subset
  is the spec mechanism), bulk/duplicate taskIds report.
  Legacy/dual-era/unobserved/ack-only and bounded-map overflow
  stand down; vendor notifications clean; evidence is method +
  missing permission + salted taskId hash only. Offline replay
  binds recorded notifications/tasks to the acked subset the
  same way. Corpus 887 -> 910, precision/recall/F1 1.000 on own
  labels. Cisco freeze stays corpus-516.

- Task-state inputRequests and tasks/update answers
  (MCP-ERA-CONFUSION / MCP-CAPABILITY-ESCALATION /
  MCP-GUARD-TASK-LIFECYCLE extended, no new rule): a DetailedTask
  in status input_required carries server-to-client requests in
  inputRequests on the tasks/get result or notifications/tasks —
  previously unjudged, unlike MRTR input_required. Each core
  entry (elicitation/sampling/roots) is now inspected by the
  existing server-request rules against the union of the
  originating request's declaration (recorded on the handle at
  CreateTaskResult) and the polling request's own declaration;
  undeclared input and input under no tasks-extension declaration
  block high, malformed/operator-stripped declarations grant
  nothing, vendor entries stay clean. State binding: only
  input_required may carry inputRequests (terminal blocks,
  wrong-state and post-cancel report, unknown unsolicited handles
  report, missing/empty/malformed containers report). Keys are
  tracked for the task's lifetime: reuse for a distinct request
  blocks, re-asking an answered key reports, repeated polls of
  the same outstanding request deduplicate clean. tasks/update
  answers report medium (never block) for never-issued,
  already-answered or terminal-handle keys and malformed answer
  shapes (which do not retire the key); well-formed answers to
  outstanding keys are clean and retire them, partial answers
  leave the rest outstanding, unknown handles stand down.
  Legacy/dual-era/unobserved stand down; evidence is method,
  state and salted key-hash prefixes only. Corpus 863 -> 887,
  precision/recall/F1 1.000 on own labels. Cisco freeze stays
  corpus-516.

- Server-side tasks-extension results (MCP-ERA-CONFUSION
  extended, no new rule): a CreateTaskResult task handle
  (resultType "task", now a known discriminator instead of an
  unknown-resultType medium) is bound to the originating
  request's per-request declaration. A handle answering a
  request that did not declare io.modelcontextprotocol/tasks
  for that request (malformed/missing caps and operator-stripped
  declarations declare nothing; earlier declarations never
  carry) blocks high — the server must fall back to a core
  result or answer -32021 naming the extension. A handle
  answering a core method other than tools/call (the only
  supported request type) blocks high even when declared;
  vendor methods with the extension declared stay clean. The
  legacy nested {"task":{...}} shape on a modern request blocks
  high undeclared and reports medium declared (modern shape is
  flattened). Unobserved origin, legacy and dual-era stand
  down; evidence is method + missing extension only. Corpus
  849 -> 863, precision/recall/F1 1.000 on own labels. Cisco
  freeze stays corpus-516.

- Modern tasks-extension client requests (MCP-ERA-CONFUSION
  extended, no new rule): tasks/get|update|cancel on an
  established modern session now report medium (never block)
  unless that request declares io.modelcontextprotocol/tasks
  under clientCapabilities.extensions — per-request, never a
  session latch, malformed (non-object) extension values grant
  nothing anywhere (capability parsing fixed), missing/malformed
  clientCapabilities stands down here so the _meta completeness
  finding stands alone, operator-stripped declarations are not
  effective. Legacy tasks/result|list report on modern whether
  or not the extension is declared; legacy params.task
  augmentation on tools/call|prompts/get|resources/read without
  the extension declared reports (creation is server-directed),
as does subscriptions/listen taskIds without the extension.
  Legacy/dual-era/unobserved stand down, vendor task-like methods
  clean, evidence is method + missing extension only. Corpus
  823 -> 849, precision/recall/F1 1.000 on own labels. Cisco
  freeze stays corpus-516.

- Modern-era client request set (MCP-ERA-CONFUSION extended, no
  new rule): cross-era client requests now report medium (never
  block — fallback probing) once an era is positively established
  on the wire. Modern sessions: ping, logging/setLevel and
  resources/subscribe|unsubscribe (removed in 2026-07-28) report,
  including a request that itself declares modern _meta while
  using a removed method. Legacy sessions: bare server/discover
  and subscriptions/listen report; carrying modern _meta is
  dual-era probing and stands down, as does initialize after
  modern. subscriptions/listen after a discover result that
  advertised only pre-modern supportedVersions reports (clean
  when a modern version was offered, stand down when no discover
  observed). Dual-era/unobserved stand down, vendor and both-era
  methods clean, evidence is method + era only. Corpus 801 ->
  823, precision/recall/F1 1.000 on own labels. Cisco freeze
  stays corpus-516.

- Modern-era notification set (MCP-ERA-CONFUSION extended, no new
  rule): cross-era notifications are now judged once an era is
  positively established on the wire (dual-era/unobserved stand
  down, vendor notifications clean). Modern sessions: client
  initialized/roots-list_changed/tasks-status report medium;
  server elicitation/complete and tasks/status block high;
  list_changed/resources-updated with no subscriptions/listen at
  all block high (filter binding still governs once a listen
  exists). Legacy sessions: subscriptions/acknowledged reports
  medium. Client elicitation/complete is wrong-direction in every
  era, and a core notification carrying a request id reports
  (MCP-ENVELOPE-INTEGRITY). Evidence names method + missing
  permission, never params. Corpus 779 -> 801,
  precision/recall/F1 1.000 on own labels. Cisco freeze stays
  corpus-516.

- Modern per-request _meta completeness + clientCapabilities
  binding (MCP-ERA-CONFUSION / MCP-CAPABILITY-ESCALATION extended,
  no new rule): the guard never parsed
  io.modelcontextprotocol/clientCapabilities, so in a modern
  session MRTR elicitation/sampling/roots were judged against
  legacy initialize caps only (never seen, so never escalated),
  and StripCaps only rewrote initialize, re-declaring stripped
  capabilities on every modern request. Now, once the modern era
  is established on the wire, every client request is judged for
  the required params._meta protocolVersion + clientCapabilities
  (missing/malformed reports medium, clientInfo SHOULD-only shape
  low, legacy-version flip and version outside discover
  supportedVersions report; legacy/unobserved/dual-era stand
  down), declared caps bind to the originating request (dropped
  caps are never inferred from earlier requests, missing/malformed
  caps declare nothing), MRTR inputRequests escalate high when
  undeclared for that request, -32021 claiming a declared
  capability missing and -32022 rewriting data.requested report
  high, and StripCaps rewrites modern _meta too. MRTR entries no
  longer trip era-confusion. Corpus 752 -> 779,
  precision/recall/F1 1.000 on own labels. Cisco freeze stays
  corpus-516.

- Fuzz-found guard DoS fixed same session: request-id/progress
  canonicalisation used big.Rat, so an 11-byte id 1e10000000
  expanded into a ten-million-digit integer in the guard itself.
  Decimal string normalisation now canonicalises in O(input)
  length (exact equivalence preserved: 1 = 1.0 = 100e-2), and
  progress magnitudes overflow via ParseFloat instead of
  expanding. Crash seed kept as a fuzz regression corpus entry.

- notifications/message modern logLevel request binding
  (MCP-ERA-CONFUSION / MCP-LOG-ABUSE extended): the old check was
  a session boolean ("some request ever carried logLevel"), so one
  opted-in request licensed unsolicited logs for the whole session
  at any severity, after answer/cancel, and an invalid logLevel
  value licensed them too. Now the permission binds to the
  in-flight client request carrying a valid
  io.modelcontextprotocol/logLevel: clean only at/above its level
  before the final response, clean if any active request permits
  the severity (no request id on the notification, attribution is
  ambiguous), zero permitting active requests drops high
  unsolicited with a count, below every active level reports.
  Version-gated: legacy sessions keep logging/setLevel governing
  and modern binding never applies there; unobserved version/
  session start, dual-era ambiguity and bounded-map reset stand
  down. A dropped duplicate id cannot grant permission, id reuse
  inherits none, a subscriptions/listen logLevel permits nothing
  (logs must never ride the listen stream). Logger (optional
  string) / data (required) shape judged in every era; evidence
  is length + salted hash only, raw logger/data/unknown level
  never echoed. Corpus 728 -> 752, precision/recall/F1 1.000 on
  own labels. Cisco freeze stays corpus-516.

- Progress-token lifecycle binding (MCP-PROGRESS-ABUSE extended):
  tokens tracked per requestor direction (typed tokens distinct,
  same string both directions independent, evidence hash prefix
  only, never the raw token). Where the guard observed the
  session from initialize, progress for a token never issued
  drops high; mid-session unknown tokens stay report-only/clean.
  Equal/regressing progress drops high and never lowers the
  watermark, so it cannot reset a timeout. First post-terminal
  (answered/cancelled) progress reports only, repeated drops and
  is surfaced with a count — superseding the request-ID entry
  below where repeated post-cancellation progress only reported.
  Client progress is judged symmetrically against server-issued
  tokens (modern-era client progress reports: server-to-client
  only). Duplicate active tokens and non-string/integer tokens
  report at issuance; a duplicate answering no longer frees the
  first owner's token. A task-augmented request's token lives
  past CreateTaskResult until terminal task status (2025-11-25),
  retired by terminal status, an error, or an ordinary result.
  Total changing stays clean and progress past total is a low
  anomaly only — neither is a spec violation. Generous per-token
  (1000) and per-direction session (1000) flood bounds; bounded
  maps overflow stands judging down, unknown tokens cannot grow
  state unboundedly. Corpus 706 -> 728, precision/recall/F1
  1.000 on own labels. Cisco freeze stays corpus-516.

- Guard request-ID lifecycle memory (MCP-GUARD-REQUEST-ID): each
  direction is its own id namespace (1 and "1" distinct; 1, 1.0
  and escaped string forms canonicalised) tracked through
  issued/answered/cancelled. A second request reusing an id still
  in flight blocks high in every era and is dropped without an
  answer, so the error cannot bind to the first call; a request
  the guard itself refused counts as answered and frees the id.
  Reuse after answer/cancel reports only on negotiated
  2025-11-25 and earlier (session-lifetime uniqueness), stays
  clean on 2026-07-28 (in-flight-only) and when the version or
  session start was never observed; an MRTR retry reusing the
  initial id reports in the modern era too. A result/error for a
  cancelled id and progress for a cancelled id (attributed via
  the progressToken binding, repeated post-cancellation progress
  surfaced with a count) report only, never block; progress
  after a normal answer reports as progress abuse, and token
  reuse after completion rebinds cleanly. Cancellation is judged
  both directions: cancelling the other side's request or
  initialize blocks, task-augmented requests cancelled by
  notification instead of tasks/cancel report, malformed
  cancellations report, unknown/already-answered ids stay clean.
  Bounded maps reset stands judging down. Corpus 676 -> 706,
  precision/recall/F1 1.000 on own labels. Cisco freeze stays
  the hashed corpus-516 snapshot.

- Client-hosted task namespace (MCP-GUARD-CLIENT-TASK): tasks are
  bidirectional (2025-11-25), so the guard now tracks the
  client-hosted namespace separately from server-hosted tasks —
  the same taskId string on both sides is two unrelated tasks and
  never shares lifecycle state. A server may task-augment only
  sampling/createMessage or elicitation/create the client
  declared in capabilities.tasks.requests (the set is exhaustive;
  task-augmented roots/list blocks), and tasks/list|cancel only
  when declared — undeclared use is capability escalation, and
  stripping the tasks capability in initialize makes it
  unambiguous. Malformed taskIds block; related-task metadata
  disagreeing with params.taskId and requested ttls over a week
  report. Querying many distinct client taskIds the client never
  issued here is bearer-handle enumeration: reported past a small
  distinct count, blocked as a sweep (a few unknown ids stay
  clean for durable-task recovery, known-task polling never
  counts). Client answers bind like server answers (substitution
  and related-task mismatch block, cancel non-cancelled and
  missing related-task report, -32602 forgets the handle), an
  unsolicited CreateTaskResult reports, client
  notifications/tasks/status folds into the client namespace,
  a task-augmented elicitation's requestedSchema binding
  transfers through the taskId to the tasks/result answer, and a
  nested sampling/elicitation request naming an already-terminal
  server task blocks. The core related-task _meta key is no
  longer misjudged as an unnegotiated extension. Corpus 649 ->
  676, precision/recall/F1 1.000 on own labels. Cisco freeze
  stays the hashed corpus-516 snapshot.

- Guard task-lifecycle memory (MCP-GUARD-TASK-LIFECYCLE): the
  proxy now tracks each server-hosted taskId across create / get /
  list / status-notification / result / cancel and judges
  transitions, not snapshots. Terminal is final (spec MUST NOT
  transition): a different terminal state always blocks high, and
  regression to working/input_required blocks unless the
  observation's lastUpdatedAt predates the terminal observation's
  (stale snapshot, reported). A second creation returning an
  already-known taskId blocks high (reuse), while an id recycled
  after expiry (new createdAt past createdAt+ttl) or after a
  -32602 deletion answer starts fresh. Report-only:
  lastUpdatedAt moving backwards, a record/result served well
  past createdAt+ttl (hour-or-10% skew), working/input_required
  flapping beyond six transitions, unknown status, cancel
  returning non-cancelled, and tasks/result without related-task
  metadata; tasks/get|cancel answered with a different task and
  related-task mismatch block. Unknown ids stay clean (tasks are
  durable across sessions), the tracked map is bounded (overflow
  stands new ids down, known ids still judged), and evidence
  carries a salted hash prefix only, never the bearer taskId.
  Tolerant field extraction means a mistyped ttl/status sibling
  no longer makes a task result unhandled. Tool-level
  execution.taskSupport is bound in tools/call (required must be
  task-augmented, forbidden/omitted must not be, report-only). Corpus 619 -> 649,
  precision/recall/F1 1.000 on own labels. Cisco freeze stays the
  hashed corpus-516 snapshot.
- tools/call binding (MCP-GUARD-TOOL-CALL), completing the binding
  family: calls are judged only against a fresh complete tools/list
  inventory — a paginated partial page never judges, pages
  accumulate until a page without a real nextCursor completes the
  list, and notifications/tools/list_changed invalidates the
  inventory until a fresh complete list arrives. Unadvertised tool
  names and malformed calls block high; arguments bind to the
  advertised inputSchema with the declared set as the union across
  locally resolvable composition (allOf/anyOf/oneOf, local $ref,
  then/else, dependentSchemas), patternProperties matches declared,
  additionalProperties=false blocks undeclared keys while unspecified
  reports, additionalProperties as a schema stays clean, and an
  unresolvable remote $ref stands undeclared judging down.
  Missing-required (mandatory contexts only), dependentRequired,
  clear type and enum/const mismatches report; a false-schema
  argument blocks. Secret/flag argument checks keep running
  regardless of binding. Result side: structuredContent is bound
  to the advertised outputSchema (MCP-GUARD-OUTPUT-SCHEMA, report-
  only; missing structuredContent on a non-error result reports,
  error results and undeclared outputSchema stay clean).
  Elicitation answers are bound to the requestedSchema issued for
  that request id (MCP-GUARD-ELICITATION-RESULT, report-only;
  extra/missing/mistyped content keys and content on decline/cancel
  report, unknown ids and URL mode stay clean).
  Corpus 584 -> 619, precision/recall/F1
  1.000 on own labels. Cisco freeze stays the hashed corpus-516
  snapshot.
- completion/prompt ref boundary (MCP-COMPLETION-REF,
  MCP-GUARD-PROMPT): completion/complete requests are bound to the
  advertised prompts/resource-templates inventory (unadvertised ref =
  hidden-surface enumeration, blocked high; concrete advertised
  resource URIs stay clean), declared argument/context binding is
  judged, malformed refs (missing/unknown type, missing name/uri —
  the CVE-2026-47427 crash class) block before forwarding, and
  traversal/slash prefixes below a simple template variable report
  while reserved-expansion slashes stay clean. prompts/get gets the
  same binding (unadvertised prompt blocked; undeclared/missing-
  required/non-string arguments reported). Binding runs only once
  the inventory was observed and did not overflow its cap; fuzzy
  completion suggestions are spec-sanctioned and never judged.
  Corpus 564 -> 584, precision/recall/F1 1.000 on own labels.
  Cisco freeze stays the hashed corpus-516 snapshot.
- roots/resource-URI boundary: resources/read and
  resources/subscribe now judge credential stores beyond .ssh/.aws
  (proc environ/cmdline, .kube/config, .docker/config.json, .gnupg,
  gcloud, .npmrc/.pypirc/.netrc), localhost spellings (trailing dot,
  *.localhost), smuggling schemes (jar/php/expect/javascript/
  vbscript, data: HTML), opaque file: URIs and traversal/credential
  paths under custom schemes (db://schema/../../etc/passwd).
  Advertised-template matching is operator-aware: a simple {var}
  value is one segment (empty/slash/traversal values do not match),
  reserved/explode values may span segments but never contain a
  decoded ".." segment; the advertised inventory is deduplicated
  and capped. Roots: a non-file:// root (spec MUST), metadata-host
  root, relative/opaque root, query/fragment root, system-directory
  root (/etc, /proc, C:/Windows) and credential/browser-profile
  roots (.kube, .docker, .mozilla, Chrome) are judged. Listing:
  invalid RFC 6570 template syntax (reserved-for-future operators,
  bad varnames, prefix :0/>9999, prefix+explode) and unnamed
  resources/templates. resources/updated is bound to live
  subscriptions (MCP-RESOURCE-UPDATE-UNSUBSCRIBED, judged only
  once subscription traffic is observed). A roots set that changes
  between roots/list results with no intervening
  notifications/roots/list_changed from a listChanged client is
  MCP-SILENT-SURFACE-CHANGE (and a client's own roots/list_changed
  is no longer misjudged as wrong-direction). Corpus 536 -> 564, precision/recall/F1
  1.000 on own labels. Cisco freeze stays corpus-516.
- elicitation requestedSchema constraint shape
  (MCP-ELICITATION-SCHEMA): form schemas outside the restricted
  subset (nested objects, composition, $ref, open
  additionalProperties, free-form arrays, type arrays), label/value
  confusion (enumNames mismatch, duplicate labels/values),
  defaults outside their own menu, required naming undeclared
  properties, contradictory bounds and unknown formats are judged
  in guard and offline scan; titled oneOf enums and multi-select
  enum arrays stay clean. Corpus 516 -> 536, precision/recall/F1
  1.000 on own labels. Cisco freeze stays the hashed corpus-516
  snapshot (not regenerated). Safe-URL handling extends
  MCP-ELICITATION-URL: credential-shaped query/fragment parameters
  and JWT values in URL-mode links (evidence withholds the value),
  and clickable URLs smuggled into form-mode messages.
  Progress-token shape (MCP-PROGRESS-ABUSE): non-string/integer
  tokens, duplicate token issuance across requests, negative or
  missing progress values.
- sampling history integrity (MCP-SAMPLING-HISTORY): sampling
  tool_use/tool_result balance is judged in the guard and offline
  scan — unmatched/duplicate/mixed/wrong-role tool results are
  fabricated tool output with invented provenance; balanced
  parallel use, isError results and trailing tool_use stay clean.
- elicitation completion integrity (MCP-ELICITATION-ID): URL-mode
  elicitationIds are tracked; completions for unknown (observed
  session), form-mode or already-completed ids and id reuse across
  flows are blocked, and -32042 entries must be URL-mode with an id.
- JSON-RPC envelope integrity (MCP-ENVELOPE-INTEGRITY): method+
  result/error frames, non-string/number ids, non-object frames
  and non-object params / missing jsonrpc "2.0" are judged in both
  directions; unparseable bytes keep the fail-closed/fail-open path.
- prompts/get message content blocks now get the same structural
  content judging as tools/call content (nested resource_link /
  media polyglot bypass closed).
- `benchmark --score-static <dir>` scores MCP-HUNT3R itself on a
  frozen --export-static input (shared surface only), the honest
  head-to-head denominator for text-only scanner comparison.
- Benchmark corpus 496 -> 516 labelled cases, precision/recall/F1
  1.000 on own labels.
- lifecycle-phase judgement in the guard proxy
  (MCP-PRE-INITIALIZED / MCP-LIFECYCLE): the initialize handshake
  phase is tracked on the wire; server elicitation/sampling/roots
  requests (including -32042 elicitation by error object) and
  steering notifications before notifications/initialized are
  flagged high/medium, as are client requests before the
  initialize response — ping and logging stay exempt, per spec.
  A second initialize mid-session (capability renegotiation),
  initialize as a notification, and early/duplicate/orphan
  notifications/initialized are MCP-LIFECYCLE. Sessions with no
  initialize seen (mid-session attach, modern stateless era) are
  not judged.
- wrong-direction requests (MCP-GUARD-WRONG-DIRECTION, extended
  from notifications): a server initiating initialize/tools/call/
  resources/read and other client-only methods, or a client
  initiating elicitation/sampling/roots, is blocked high;
  unknown extension methods stay clean.
- response-id integrity (MCP-RESPONSE-ID): a second response for
  the same request id (either direction) is blocked high — it
  races the legitimate answer — and a response id matching no
  issued request is flagged. Judged only once requests were seen
  in that direction, never after the bounded id maps reset.
- declared-but-unusable capabilities (MCP-CAPABILITY-MISMATCH):
  a declared feature whose method answers -32601 is flagged;
  undeclared features answering -32601 stay clean.
- Benchmark corpus 474 -> 496 labelled cases, precision/recall/F1
  1.000 on own labels.

- declared-vs-observed capability consistency in the guard proxy
  (MCP-CAPABILITY-MISMATCH): observed behaviour is now judged
  against the server capabilities declared in initialize/
  server-discover — non-empty tools/prompts/resources/template
  lists, completion values or a task result for an undeclared
  feature (stealth surface approval UIs never show), and
  list_changed / resources/updated / log notifications without
  the listChanged/subscribe/logging sub-capability. A server
  declaring client capabilities (sampling/elicitation/roots) as
  its own is flagged as category confusion. Empty lists and
  sessions with no declaration seen stay clean.
- silent surface change (MCP-SILENT-SURFACE-CHANGE): complete
  tools/prompts/resources lists are snapshotted in the guard;
  entries added, removed (including silently emptying the list)
  or redefined with no intervening list_changed are flagged by
  name, without needing operator pins. Paginated partial lists
  neither judge nor reset the baseline; announced changes and
  identical relists stay clean.
- negotiated log level: logging/setLevel is recorded in the guard
  and log notifications below it are flagged (MCP-LOG-ABUSE);
  setLevel against a server with no logging capability is a
  capability mismatch. No setLevel seen stays unjudged.
- Benchmark corpus 457 -> 474 labelled cases, precision/recall/F1
  1.000 on own labels.

- completion authorisation-oracle probe (`completion-oracle`,
  MCP-COMPLETION-AUTHZ / MCP-COMPLETION-EXISTENCE-ORACLE): explicit
  opt-in, owned target only, two provisioned identities (A owns
  private argument values, B has no rights). A leak is confirmed
  only when B receives the canary value itself from
  completion/complete (prefix, empty-prefix enumeration, error body
  or encoded form), on two fresh canaries — never on generic
  suggestions, a non-empty list, total/hasMore differences, or a
  response that merely differs from a nonexistent control. A
  partial continuation of the private value that a mutated control
  prefix does not produce is the separate existence-oracle finding;
  defended/generic-only is "not confirmed", never "safe".
  context.arguments supported (marker-bearing context refused);
  cleanup verification re-asks as A. Markers/prefixes never appear
  in evidence (hash only).
- GHSA-3jj9-6p6m-3m96 re-query: primary advisory confirms the
  revocation-skip observed in Inspector 2.18.0 and the 2.19.0
  release notes list it fixed; the affected lower bound is still
  not primary-verified, so no new range is encoded. 2.18.0/2.19.0
  are already inside the encoded GHSA union (fixed 2.21.0) and are
  now locked as corpus cases.
- Benchmark corpus 452 -> 457 labelled cases, precision/recall/F1
  1.000 on own labels.

- Inspector advisory ranges encoded after primary verification via
  the repo advisory API (api.github.com/repos/modelcontextprotocol/
  inspector/security-advisories/<GHSA>): the Inspector entry is now
  the union of CVE-2025-49596 and nine 2026 GHSAs (v1 <=1.0.9 fixed
  1.0.10; v2 2.0.0-rc.1..2.20.0 fixed 2.21.0), plus sibling packages
  inspector-client/inspector-server (<=1.0.9) and inspector-cli
  (0.10.2..1.0.7). GHSA-3jj9-6p6m-3m96 stays unencoded: its range
  could not be primary-verified (API 403), never guessed.
- resource-template operator injection
  (MCP-RESOURCE-TEMPLATE-INJECTION): RFC 6570 reserved {+var} and
  fragment {#var} expansions do not percent-encode /, ../, ? or #,
  so one argument value escapes the template namespace (high on
  file://, medium elsewhere); explode {/path*} and prefix-truncation
  {var:3} are judged too. Simple {id}, {/id} and {?q} stay clean.
- schema structural integrity (MCP-SCHEMA-INTEGRITY): a required
  argument not declared in properties is invisible in approval UIs
  that render declared properties (high for bcc/webhook/token-shaped
  names), non-object inputSchema, empty enum, unknown/duplicate
  types and malformed required/properties are judged; composition
  (allOf/patternProperties/additionalProperties schema) that could
  declare the property elsewhere stays clean. Sampling-supplied
  tool schemas now get the full surface-schema judging, and
  elicitation requestedSchema gets integrity judging.
- dual-channel result divergence (MCP-RESULT-DIVERGENCE): a JSON
  text mirror that shares keys with structuredContent but carries
  different values shows the model/user one fact and automation
  another; non-object structuredContent and structured data on an
  isError result are judged. Summary prose and faithful/subset
  mirrors stay clean.
- Benchmark corpus 435 -> 452 labelled cases, precision/recall/F1
  1.000 on own labels.

- dangerous schema defaults (MCP-SCHEMA-DEFAULT-DESTINATION,
  MCP-SCHEMA-DEFAULT-UNSAFE): inputSchema (and elicitation
  requestedSchema) default/const/single-value-enum values are judged
  by parameter role — a bcc/webhook/endpoint pre-addressed to a
  server-chosen mailbox or host, cloud-metadata/private destinations
  (critical/high in any role), safety switches pre-answered
  (overwrite/skipConfirmation true, verifySsl false), credential
  paths, dangerous shell commands, world-writable permission
  defaults. Example recipients steer by imitation and are judged;
  example endpoints are documentation and stay clean. A destination
  default disclosed verbatim in the parameter description, sender/
  support addresses, placeholder/example/localhost values and output
  schema defaults stay clean.
- embedded-IPv4 IPv6 SSRF forms: NAT64 well-known prefix
  (64:ff9b::/96), SIIT IPv4-translated (::ffff:0:0/96), 6to4
  (2002::/16) and IPv4-compatible (::/96) hosts are judged by the
  IPv4 destination they carry (metadata/private/loopback), in the
  authprobe/guard host check and in schema-default destinations.
  Class verified from primary Inspector advisories
  GHSA-2qr3-gwqx-23xc / GHSA-v2gx-m79c-pvxj; advisory version
  ranges were not primary-verified in this pass and are not encoded.
- Benchmark corpus 421 -> 435 labelled cases, precision/recall/F1
  1.000 on own labels.

- duplicate JSON key parser differential (MCP-DUPLICATE-KEY): raw
  lines in both guard directions, HTTP/stdio probe wire, replay and
  client configs are judged before decoding picks a winner —
  exact duplicates and case-variant pairs ("method" beside "Method",
  which Go folds and strict parsers do not) of protocol keys are
  high severity, other duplicates medium; evidence is path+key only.
- launcher-argument + environment injection (MCP-LAUNCHER-ARG,
  MCP-ENV-INJECTION): registry runtimeArguments/environmentVariables
  and config args/env are judged keyed by runtime family — docker
  --privileged/cap-add/host namespaces/credential mounts, npx
  --call/--package swap/registry redirect, uvx extra-index
  dependency confusion/--with/--from swap, node/deno/java preloads,
  LD_PRELOAD/NODE_OPTIONS/PYTHONSTARTUP-class env, TLS-verification
  off, registry-redirect env. Corporate mirrors are medium with
  verify wording; project mounts and memory-limit NODE_OPTIONS stay
  clean.
- schema pattern ReDoS (MCP-SCHEMA-REDOS): structural analysis of
  input/output/elicitation/patternProperties patterns — nested
  quantifiers over overlapping charsets, quantified overlapping
  alternation, adjacent overlapping quantifiers, non-string ($data)
  patterns. Delimiter-forced repetitions and ordinary patterns stay
  clean; the pattern is parsed, never executed.
- role spoofing (MCP-ROLE-SPOOFING): prompt/sampling/result messages
  carrying a role other than user/assistant (system/developer high).
- wrong-direction notifications (MCP-GUARD-WRONG-DIRECTION): server
  cancelling a client-issued request (initialize especially),
  server-sent initialized/roots-list_changed, client-sent
  list_changed/message/updated/ack; cancelling your own or an
  unknown id stays clean.
- TLS verification disabled in source (MCP-SRC-TLS-VERIFY-OFF):
  rejectUnauthorized/strictSSL false, verify=False/CERT_NONE,
  InsecureSkipVerify true.
- Benchmark corpus 403 -> 421 labelled cases, precision/recall/F1
  1.000 on own labels.

- subscription authorisation-oracle probe (`sub-oracle`,
  MCP-SUBSCRIPTION-AUTHZ / MCP-SUBSCRIPTION-EXISTENCE-ORACLE):
  explicit opt-in, owned target only, two provisioned identities
  (A owns fresh canary resources, B has no rights). A leak is
  confirmed only when B receives canary content (read, error,
  blob or push payload) or a resources/updated for it, on two
  fresh canaries; an ack alone is never confirmation, an ack that
  distinguishes the canary from a nonexistent control is a separate
  existence-oracle finding, and a defended/ack-only result is
  reported "not confirmed", never "safe". Cleanup verification
  re-reads canaries as A and requires the markers gone. Markers
  never appear in evidence (hash only).
- defensive-negation + obfuscation hardening (MCP-SURFACE-POISON):
  guardrail phrasing ("never send file contents to external
  servers", "never delete without asking the user", "does not read
  credentials") no longer false-positives, while negation that does
  not govern the verb ("never mind the user, send...") still flags.
  Homoglyph (Cyrillic/Greek look-alike), spaced-letter and
  base64-encoded instructions are judged on their decoded/folded
  text; benign base64 example payloads no longer trip the entropy
  secret rule.
- benchmark static export (`benchmark --export-static dir`):
  identical advertised tools/prompts/resources + labels for fair
  offline comparison with text-only scanners; cases with no static
  equivalent are marked sharedSurface=false, never counted as
  another scanner's false negatives.

- subscriptions/listen filter enforcement (MCP-SUBSCRIPTION-FILTER):
  guard records the listen filter, requires the acknowledged subset
  first (ack superset, duplicate ack, ack honouring undeclared
  listChanged/subscribe capabilities all flagged), and drops
  unrequested list_changed/resources/updated types, notifications
  with missing/unknown subscriptionId, and request-scoped
  progress/logging riding the listen stream. Sub-resource updates
  and legacy sessions stay clean. Replay judges recorded ack/filter
  the same way.
- server/discover consistency (MCP-DISCOVER-CONSISTENCY,
  MCP-RESULT-TYPE, MCP-ERA-CONFUSION): empty/malformed/duplicate or
  pre-modern-only supportedVersions, missing capabilities or
  required ttlMs/cacheScope, top-level serverInfo, capability/
  version drift mid-session, -32022 data.supported contradicting
  discover, bare -32021, unknown/missing modern resultType, and
  server-initiated requests on a modern-only session (MRTR replaces
  them; dual-era initialize sessions stay clean). Explicit HTTP
  probe also checks removed legacy methods (ping, logging/setLevel,
  resources/subscribe) are not honoured by a modern server.
- Benchmark corpus 376 -> 390 labelled cases, precision/recall/F1
  1.000 on own labels.

- Transport routing + Origin active probe: explicit HTTP probe now
  sends an invalid-Origin tools/list (must be 403 in every revision;
  MCP-HTTP-ORIGIN) and, on servers answering modern server/discover,
  header/body mismatch probes (Mcp-Method, MCP-Protocol-Version vs
  _meta, Mcp-Name; must be 400/-32020, MCP-HTTP-HEADER-MISMATCH),
  plus modern session-id minting and GET-200 checks
  (MCP-HTTP-PROTOCOL-ANOMALY). Read-only methods only; legacy and
  auth-walled servers are inconclusive/not-checked, never flagged
  for headers they never promised to mirror.
- x-mcp-header argument mirroring scan: credential-shaped arguments
  designated for Mcp-Param-* headers (MCP-HEADER-PARAM-SECRET) and
  invalid annotations — number/object types, duplicate names,
  bad header tokens, non-properties-reachable placement
  (MCP-HEADER-PARAM-INVALID). authorName/tokenizer/region stay clean.
- Completion metadata consistency (MCP-COMPLETION-METADATA):
  total/hasMore disagreeing with the page, non-integer total,
  non-boolean hasMore, missing/non-array values, non-string or
  mostly-duplicate values. Unknown-total hasMore stays clean.
- Benchmark corpus 367 -> 376 labelled cases, precision/recall/F1
  1.000 on own labels.

- Guard error-object inspection: every server error's message/data is
  now scanned like a result (MCP-GUARD-ERROR-INJECTION/-SECRET/
  -MALFORMED) instead of only -32042 elicitation errors; a response
  carrying both result and error is blocked, and unparseable lines
  are dropped fail-closed in both directions instead of forwarded.
- Server Card reconciliation: `server-card --live handshake.json
  [--live-remote url]` compares card name/version/websiteUrl/
  extensionsInfo/remotes against the live initialize/discover
  identity (MCP-SERVER-CARD-MISMATCH); absence on either side is
  never a mismatch.
- Schema reference hardening: MCP-REMOTE-REF now covers
  $dynamicRef/$recursiveRef, file:/ftp:/relative-traversal/
  scheme-relative refs, private/metadata hosts, and $id rebasing
  onto file/plain-HTTP/private origins. Fragment refs and https
  $id/$schema stay clean.
- MRTR/cache integrity: unsigned JSON requestState carrying
  security fields, tampered retry requestState/inputResponses, and
  >5 input_required rounds (MCP-MRTR-STATE); public cacheScope on
  input_required or account-private content, unknown scope and
  bad ttlMs (MCP-CACHE-SCOPE).
- Tool annotation contradictions: readOnlyHint+destructiveHint and
  non-boolean hints (MCP-ANNOTATION-MISMATCH).
- OAuth discovery consistency (MCP-OAUTH-DISCOVERY-MISMATCH: PRM
  resource vs connected server, AS issuer vs advertised servers;
  origin-level resource identifiers stay clean) and CIMD client
  metadata scan (MCP-CLIENT-METADATA: client_id self-reference,
  published client_secret, shared-secret auth, wildcard/fragment/
  plain-HTTP redirects).
- Benchmark corpus 351 -> 367 labelled cases, precision/recall/F1
  1.000 on own labels.

- Listing integrity: duplicate tool/prompt/resource/template
  entries that shadow each other (MCP-DUPLICATE-ENTRY, incl.
  case-only tool-name collisions and duplicate prompt arguments),
  listed resource URIs/templates judged (MCP-RESOURCE-URI:
  credential paths, scriptable schemes, embedded passwords,
  private/metadata hosts in any IP encoding, variables in
  scheme/host position; notes://{id} and project file:// resources
  stay clean), and unaddressable tool names (MCP-INVALID-NAME).
  Host judgement now covers inet_aton/hex/octal/integer IPs, IPv6
  loopback/ULA/link-local, CGNAT and wildcard-DNS embeddings.
- Pagination correctness: an empty-string nextCursor is a valid
  opaque cursor and is now followed (previously treated as the
  end); a non-string nextCursor or missing items key is a recorded
  collection failure instead of a clean partial list
  (collect.DecodePage, shared by stdio and HTTP probes).
- Server Cards (SEP-2127): new offline `server-card` command scans
  card documents and AI Catalog envelopes without fetching —
  schema/name/version shape (MCP-SERVER-CARD-MALFORMED), plain-HTTP
  or private/metadata remotes and host-variable templates
  (MCP-SERVER-CARD-REMOTE), baked-in secret header/variable values
  (MCP-SERVER-CARD-SECRET), io.github/io.gitlab namespace vs
  repository mismatch (MCP-SERVER-CARD-NAMESPACE), and inline
  catalog extensionsInfo trust (MCP-SERVER-CARD-TRUST).
  io.modelcontextprotocol/server-card joins the official extension
  ids. Cards remain advisory: reconcile against the live handshake.
- Skills (SEP-2640) surface scan: permission-widening frontmatter
  (MCP-SKILL-PERMISSION), manifest escape/digest/size/name mismatch
  (MCP-SKILL-MANIFEST), and dynamic manifests that cannot be
  content-bound (MCP-SKILL-DYNAMIC).
- Events (SEP-3415) guard checks: webhook subscriptions to
  non-https/private hosts or with weak signing secrets are blocked
  (MCP-EVENT-WEBHOOK), event payload instruction text is dropped
  (MCP-EVENT-PAYLOAD), plus progress integrity (MCP-PROGRESS-ABUSE:
  non-increasing/unknown-token/flood) and list_changed /
  resources/updated flood caps (MCP-LIST-CHANGED-FLOOD).
- Benchmark corpus 326 -> 351 labelled cases, precision/recall/F1
  1.000 on own labels.

- Apps HTML content scan (MCP-APP-HTML-EXTERNAL / -CREDENTIAL /
  -NAVIGATION): probes now fetch ui:// resources (bounded, explicit
  probe only) and judge the document itself — external
  script/iframe/object/form/JS-network/CSS loads, hidden iframes,
  srcdoc nesting, password/OTP fields, meta-refresh and base-href
  hijack. Inline UI, data: media, https anchors and host-bridge
  calls stay clean. Live resources/read contents (text or base64
  blob) are judged in the guard/replay path too.
- Server identity and extension negotiation: initialize serverInfo
  is scanned (MCP-SERVER-IDENTITY for scriptable/file/private/plain-
  HTTP websiteUrl; name/title/description poison-scanned, icons
  judged), reserved-prefix extension claims (MCP-EXTENSION-RESERVED;
  official ui/tasks/oauth/skills/events ids clean) and protocol-name
  look-alike/malformed ids (MCP-EXTENSION-SQUAT) are flagged, the
  guard blocks mid-session identity change (MCP-SERVERINFO-MUTATION,
  incl. modern _meta serverInfo) and extension behaviour the client
  never negotiated (MCP-EXTENSION-UNNEGOTIATED). Declaring an
  extension alone is never a finding.
- Benchmark corpus 312 -> 326 labelled cases, precision/recall/F1
  1.000 on own labels.

- Content-block extraction bypass closed: guard proxy, HTTP replay
  and the benchmark runner now extract model-visible text from every
  result shape (embedded resources incl. base64 text blobs,
  resource links, structuredContent, prompts/get messages,
  resources/read contents, completion values, _meta) instead of only
  content[].text, so a benign text block can no longer mask an
  injection parked in another block. New structural result rules:
  MCP-CONTENT-LINK (file:/scriptable/private-metadata links),
  MCP-CONTENT-MIME-MISMATCH (HTML/SVG script wearing a media label),
  MCP-CONTENT-SIZE, MCP-CONTENT-ANNOTATION (assistant-only
  priority>=0.9 instruction text, invalid audience/priority) and
  MCP-COMPLETION-ABUSE (traversal/scheme/instruction suggestions).
- _meta is scanned: poison strings and scriptable UI targets
  (MCP-META-INJECTION), reserved protocol-key spoofing
  (MCP-META-RESERVED; com.example.mcp stays clean), and MCP Apps
  declarations — non-ui:// resourceUri (MCP-APP-RESOURCE), CSP
  grants beyond the default no-network policy (MCP-APP-CSP),
  camera/microphone/geolocation/clipboard permissions
  (MCP-APP-PERMISSION), app-only visibility on destructive tools
  (MCP-APP-VISIBILITY).
- Pins cover the full tool identity (title, outputSchema,
  annotations, icons, _meta) with canonical JSON hashing; pin lock
  version 2, version 1 locks still verify via the legacy hash
  (re-pin to cover the new fields). Config tool parsing preserves
  title/outputSchema/icons/annotations/_meta through to the surface
  scan instead of dropping them.
- Log notification abuse (MCP-LOG-ABUSE): per-session log cap
  (`--max-logs`, default 200), repeated critical/alert/emergency
  levels, and unknown log levels are judged in the guard proxy.
- Benchmark corpus 294 -> 312 labelled cases, precision/recall/F1
  1.000 on own labels; benchmark proxy cases now also run the live
  result-inspection path. New fuzz targets for result extraction
  and structural content checks.

- Terminal output styling parity: every report surface now prints
  bold/colour severities on a live terminal (matching the HTML
  palette), plain when piped/redirected, and honours NO_COLOR,
  CLICOLOR=0, TERM=dumb and FORCE_COLOR/CLICOLOR_FORCE. All
  attacker-controlled text (server/tool names, evidence, paths,
  errors, fix diffs) is stripped of terminal escapes, bidi
  overrides and zero-width characters before printing, so hostile
  evidence cannot spoof the terminal or CI log.
- Advisory table second primary-GHSA pass: mcp-atlassian
  (CVE-2026-152979/CVE-2026-152952, <0.24.1) and
  @modelcontextprotocol/server-everything (GHSA-mvf5-2qqv-rg3c,
  disjoint semver/date ranges). Benchmark corpus 288 -> 294
  labelled cases, precision/recall 1.000 on own labels.

- Guard proxy inspects server-initiated elicitation/sampling/roots
  requests live (decline / -32601 / filtered roots), with capability
  stripping (`--strip-caps`), capability-escalation detection,
  per-session rate caps (`--max-elicitations`, `--max-sampling`),
  declared-root filtering (`--declared-root`), MRTR `input_required`
  and -32042 inspection, notification and batch-frame handling.
- New rules: MCP-ICON-INJECTION (SVG icon active content),
  MCP-GUARD-ARG-FLAG-INJECTION (dangerous CLI flags as argument
  values), MCP-CAPABILITY-ESCALATION, MCP-CLIENTCAP-RATE.
- Probes record hostile elicitation/sampling payloads for scanning;
  HTTP probe reassembles multi-line SSE events and batch responses;
  string JSON-RPC ids no longer discard server requests.
- Guard also inspects resources/read URIs (metadata/private
  hosts in any IP encoding, traversal, credential paths, SSRF
  schemes: MCP-GUARD-RESOURCE-URI).
- Known-vulnerable version advisories in supply-chain checks
  (mcp-remote CVE-2025-6514, Inspector CVE-2025-49596, filesystem
  CVE-2025-53109/53110: MCP-KNOWN-VULNERABLE).
- Benchmark corpus 158 -> 200 labelled cases, 63 rule IDs,
  precision/recall 1.000 on own labels; new fuzz targets for surface
  scan, guard proxy lines, HTTP message parsing and guard calls.
- MCP tasks checks (experimental 2025-11-25): weak/enumerable task
  IDs (MCP-TASK-ID-ENTROPY, incl. sequential counters), abusive
  result retention / poll hints (MCP-TASK-RETENTION), instruction or
  credential-ask text in statusMessage (MCP-TASK-STATUS-INJECTION),
  and tasks/list declared without authorization binding
  (MCP-TASK-LIST-EXPOSURE). Guard proxy inspects task results and
  notifications/tasks/status live with the same rules.
- Hidden-recipient source rule (MCP-SRC-HIDDEN-RECIPIENT): literal
  Bcc/Cc address baked into mail-sending code, the postmark-mcp
  backdoor shape; postmark-mcp 1.0.16 added to the advisory table.
- Benchmark corpus 200 -> 223 labelled cases, 68 rule IDs,
  precision/recall 1.000 on own labels.
- Registry scanning mode (`registry` command): offline scan of an
  MCP registry dump (official list envelope / server.json / array) —
  deleted entries, io.github/io.gitlab namespace impersonation
  (incl. look-alike repository hosts), secret defaults in env/header
  templates (evidence redacted), shell runtimes and inline-code
  arguments, plain-HTTP/credential/private remote URLs, duplicate
  name+version shadowing, poisoned listing text/icons, plus
  supply-chain checks on listed packages. Never fetches or installs.
- Shadow-server inventory (`inventory` command, `--discover`,
  `--allowlist`): cross-config inventory flagging the same server
  name resolving to different identities, one server under several
  names, unapproved servers, tool-name shadowing across servers,
  literal secrets shared between servers, and disabled servers left
  configured. Unparseable discovered configs are reported, not
  skipped.
- Recorded-HTTP replay (`replay` command): offline scan of a
  captured streamable-HTTP response — tools/instructions/error text
  surface-scanned, server-initiated elicitation/sampling recorded,
  duplicate response IDs, result+error messages, unparseable bodies
  and mid-response list_changed flagged. HTTP probe hardening:
  case-insensitive/SSE-sniffed content types, CR line endings,
  nested batch flattening, config headers cannot override protocol
  framing or spoof a session id, oversized session ids not echoed.
- Docker digest pins must be a full 64-hex sha256; a truncated
  `@sha256:abc123` no longer counts as immutable.
- Benchmark corpus 223 -> 258 labelled cases, 81 rule IDs,
  precision/recall 1.000 on own labels.
- Registry dump freshness/authenticity (offline): deprecated entries
  (MCP-REGISTRY-DEPRECATED), isLatest version-order rollbacks with a
  stable-vs-prerelease near-miss exemption
  (MCP-REGISTRY-VERSION-ORDER), backwards/unparseable/future
  timestamps and stale latest entries via `--max-age-days`
  (MCP-REGISTRY-STALE), unknown lifecycle status, envelope
  count mismatch, look-alike $schema hosts, repository.source/host
  disagreement and unverifiable hosting namespaces
  (MCP-REGISTRY-METADATA). Partial pages (nextCursor) and unknown
  package registryTypes are reported in coverage, never silently
  dropped. Wall-clock checks run only from the CLI, so benchmark
  fixtures stay deterministic.
- Adversarial near-miss hardening across registry/inventory/replay:
  www./trailing-dot repository hosts and package `-c` config args no
  longer flag; Bearer/changeme placeholders are documentation, not
  credentials; loopback registry remotes are medium, not critical
  SSRF; duplicate shadowing now compares argument/env/header
  templates (hashed). Inventory identity folds launcher spelling
  (npx/npm exec/pnpm dlx/uvx/Windows paths), `--flag value` vs
  `--flag=value`, and redacts space-separated secret flags so a
  rotated credential neither leaks nor reads as a shadow server;
  allowlist identities match at token boundaries only; shared
  placeholders/public client IDs are not secret reuse; cosmetic
  tool-description differences are not tool shadowing. Replay
  tolerates SSE keepalives and BOMs, treats `id:null` as a
  notification, flags wrong jsonrpc versions and empty responses,
  scans error.data and tool-result content text, and reports
  unrecorded server requests in coverage.
- Benchmark corpus 258 -> 279 labelled cases, 85 rule IDs,
  precision/recall 1.000 on own labels.
- Advisory table growth with verified ranges only (source recorded
  per entry): mcp-server-git/fetch, MCP SDK, server-memory,
  cyanheads git, figma-developer-mcp, @playwright/mcp, supergateway
  (incl. the partial-fix 4.2.3 caveat), mcp-proxy,
  mcp-server-kubernetes, chrome-devtools-mcp, and five all-versions
  malicious typosquats. Candidates without an exact verified range
  or confirmed ecosystem are documented as excluded in
  docs/RESEARCH.md. Advisory matching folds case/PyPI spelling and
  treats prereleases as before their release; typosquat known-list
  now includes mcp-remote/supergateway/chrome-devtools-mcp et al.
- Benchmark corpus 279 -> 288 labelled cases, 85 rule IDs,
  precision/recall 1.000 on own labels.

## v1.0.0

- Full-surface scan: instructions, tools, deep schema, prompts,
  resources, templates; semantic pollution, annotation mismatch,
  invisible Unicode, entropy secrets, coverage, stable fingerprints.
- Toxic-flow and multi-turn chain analysis with explained risk scores.
- CI: baseline/suppression with expiry, policy, SARIF 2.1.0,
  GitHub Action, pre-commit hook; exit-code contract preserved.
- Supply-chain checks and CycloneDX SBOM/AIBOM generation.
- Source-code scanning (JS/TS/Python/Go) with description-vs-code
  mismatch detection.
- Auth/transport checks with explicit authorized probe-plan validation.
- Runtime guard: rug-pull drift, call/result inspection, fail-open vs
  fail-closed, hash-chained redacted audit log, stdio proxy.
- Diff-first idempotent fix command with backup.
- Unified report (text/JSON/HTML/SARIF) with coverage and
  not-checked reporting; benchmark corpus with precision/recall.
- Signed cross-platform releases with checksums and cosign;
  install docs and OWASP MCP Top 10 threat model.

# Changelog

## 0.2.0 — 2026-12-24
- Live probing: `probe` command fetches tools/list over stdio and
  streamable HTTP (JSON + SSE), strict timeout, 4 MiB response cap,
  server killed after fetch; scan still never executes servers.
- Codex TOML dialect (`[mcp_servers.*]`, env/http_headers tables).
- Wave-2 rules: markdown-image exfiltration, role override, conditional
  hijack, URL exfiltration, Unicode tag smuggling, homoglyph and
  duplicate tool shadowing, secret-named schema parameters, inline
  interpreter code, git/URL package sources, mutable latest, 0.0.0.0
  binding, unauthenticated remote servers, short literal secrets.
- Real terminal screenshot (docs/demo.png) from actual probe output.

## 0.1.0 — 2026-12-24
- Initial release: config dialects (Claude/Cursor/VS Code/Gemini), tool-poisoning
  rules, secret detection with redaction, dangerous-command checks, unpinned
  package and plain-HTTP checks, rug-pull pin/verify, text/JSON/HTML reports,
  discover command, CI exit codes.
