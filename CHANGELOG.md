# Changelog

## Unreleased (post-v1.0.0 extra work)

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
