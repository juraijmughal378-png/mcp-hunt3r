# Changelog

## Unreleased (post-v1.0.0 extra work)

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
