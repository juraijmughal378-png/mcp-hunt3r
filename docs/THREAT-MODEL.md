# MCP-HUNT3R threat model

## What we defend

AI agents read everything an MCP server shows them — tool descriptions,
schemas, prompts, resources, server instructions and tool results —
while users usually see only names. MCP-HUNT3R finds the ways that
surface can be abused, mapped to the OWASP MCP Top 10:

| Threat | Where it is caught |
| --- | --- |
| Tool poisoning (MCP03) | surface scan: instructions, descriptions, deep schema text, semantic parameter pollution |
| Prompt injection via contextual payloads (MCP06) | fetched resource/prompt content scan, guard result inspection |
| Rug pulls | pin/verify, guard tools/list drift detection |
| Parser differentials | duplicate/case-variant JSON keys judged on raw bytes in guard, probes, replay, configs (MCP-DUPLICATE-KEY) |
| Launcher-layer injection | registry runtimeArguments/env + config args/env keyed by runtime: package swap, registry redirect, preload, host mount, TLS off (MCP-LAUNCHER-ARG, MCP-ENV-INJECTION) |
| Schema pre-addressing | dangerous inputSchema/elicitation defaults: server-chosen bcc/webhook/endpoint, metadata/private hosts, pre-answered safety switches, credential paths/commands (MCP-SCHEMA-DEFAULT-DESTINATION, MCP-SCHEMA-DEFAULT-UNSAFE) |
| Hidden parameters / template escape | required arguments not declared in properties (invisible in approval UIs), non-object inputSchema, empty enum (MCP-SCHEMA-INTEGRITY); RFC 6570 reserved/fragment/explode template expansion escaping the resource namespace (MCP-RESOURCE-TEMPLATE-INJECTION); text mirror vs structuredContent divergence (MCP-RESULT-DIVERGENCE) |
| Client validation DoS | schema pattern ReDoS structural analysis (MCP-SCHEMA-REDOS); role spoofing (MCP-ROLE-SPOOFING); wrong-direction cancellation/notifications (MCP-GUARD-WRONG-DIRECTION) |
| Toxic combinations | toxic-flow analysis incl. multi-turn chaining, cross-server confused deputy |
| Token mismanagement (MCP01) | config secret rules, entropy scanning, guard argument inspection, evidence redaction everywhere |
| Privilege escalation via scope creep (MCP02) | auth probe scope checks, annotation mismatch, roots scope checks, capability stripping/escalation detection |
| Supply chain (MCP04) | typosquat, pinning, integrity/provenance, registry mismatch, SBOM/AIBOM |
| Command injection (MCP05) | source scanning, shell-launcher and dangerous-command config rules |
| Insufficient auth (MCP07) | auth/transport checks: no-auth, audience, token passthrough, PKCE, confused deputy, session handling |
| Lack of audit (MCP08) | guard hash-chained audit log, coverage reporting |
| Shadow servers (MCP09) | discover, allowlist policy, cross-config inventory (`inventory`): same name → different identity, aliases, unapproved servers, tool shadowing, shared secrets |
| Registry-listing abuse (MCP04/MCP09) | offline dump scan (`registry`): deleted/deprecated entries, namespace impersonation, secret defaults, shell runtimes, duplicate shadowing, stale/rolled-back `isLatest`, tampered dump metadata |
| Hostile HTTP responses | recorded-response replay (`replay`) + probe parser hardening: duplicate IDs, result+error, poisoned error/content text, mid-response list_changed |
| Context over-sharing (MCP10) | context-exhaustion caps, semantic pollution, result size caps, sampling includeContext checks |
| Listing shadowing / discovery identity | duplicate-entry, resource-URI and invalid-name rules; offline Server Card/catalog scan (namespace, secret defaults, private remotes, inline extensionsInfo); skills manifest/permission rules |
| Event/webhook abuse | guard blocks webhook subscriptions to non-https/private hosts or weak secrets, drops instruction-bearing event payloads, caps progress/list_changed/updated floods |
| Client-capability abuse | elicitation/sampling/roots rules offline and live in the guard proxy (decline / -32601 / filtered roots), capability-escalation and rate caps, MRTR and -32042 inspection |
| Icon injection | SVG icon active-content scan (script/handlers/external refs), scriptable-scheme rejection |
| Argument/flag injection (CWE-88) | guard dangerous-flag argument check |
| Content-block smuggling | guard/replay extraction of every result shape (embedded resource/blob, resource_link, structuredContent, prompt messages, completion, _meta); MCP-CONTENT-LINK / -MIME-MISMATCH / -SIZE / -ANNOTATION, MCP-COMPLETION-ABUSE |
| _meta / MCP Apps abuse | _meta poison + reserved-key spoofing scan; Apps resourceUri/CSP/permissions/visibility rules (MCP-APP-*); fetched ui:// HTML content scan (external loads, credential fields, navigation hijack) |
| Identity / extension abuse | serverInfo scan + mid-session mutation block; reserved/look-alike extension ids; unnegotiated extension behaviour in the guard |
| Error-channel injection | guard scans every error message/data like a result (MCP-GUARD-ERROR-*), blocks result+error responses, drops unparseable lines fail-closed |
| Card-vs-live impersonation | `server-card --live` reconciliation of name/version/website/extensionsInfo/remotes against the handshake (MCP-SERVER-CARD-MISMATCH) |
| Schema-ref dereference | $ref/$dynamicRef/$id judgement: file/relative/private/plain-HTTP refs flagged, fragment refs clean, never fetched |
| Header/body routing + DNS rebinding | explicit probe: invalid-Origin must 403 (MCP-HTTP-ORIGIN); modern Mcp-Method/Mcp-Name/version header-body mismatch must 400/-32020 (MCP-HTTP-HEADER-MISMATCH); x-mcp-header credential mirroring (MCP-HEADER-PARAM-SECRET/-INVALID); completion total/hasMore consistency (MCP-COMPLETION-METADATA) |
| Subscription push-channel abuse | guard enforces listen filter + ack-first subset, drops unrequested/mis-tagged notifications and progress/logging on the listen stream (MCP-SUBSCRIPTION-FILTER); replay same |
| Completion authorisation oracle | explicit `completion-oracle` probe on an owned target: two identities, fresh canary argument values, confirmed only when the unauthorised identity receives the value itself from completion/complete (prefix/empty-prefix/error/encoded), never on generic suggestions or metadata differences (MCP-COMPLETION-AUTHZ); partial continuation vs mutated control is MCP-COMPLETION-EXISTENCE-ORACLE; not-confirmed is never reported as safe |
| Subscription authorisation oracle | explicit `sub-oracle` probe on an owned target: two identities, fresh canaries, confirmed only on content/update delivery to the unauthorised identity (MCP-SUBSCRIPTION-AUTHZ); ack differential vs nonexistent control is MCP-SUBSCRIPTION-EXISTENCE-ORACLE; not-confirmed is never reported as safe |
| Stealth surface / silent rug pull | declared-vs-observed capability judgement (MCP-CAPABILITY-MISMATCH) and complete-list snapshots flagging unannounced redefinition/removal (MCP-SILENT-SURFACE-CHANGE) in the guard proxy |
| Pre-initialization / renegotiation | handshake-phase tracking (MCP-PRE-INITIALIZED / MCP-LIFECYCLE): elicitation/sampling/roots before notifications/initialized, re-initialize capability renegotiation |
| Duplicate / unsolicited responses | response-id integrity (MCP-RESPONSE-ID): second answers blocked, unmatched ids flagged; request-ID lifecycle (MCP-GUARD-REQUEST-ID): in-flight id reuse blocks per direction, legacy post-completion reuse and post-cancellation results/progress report, cross-direction/initialize cancellation blocks; progress-token lifecycle (MCP-PROGRESS-ABUSE): per-direction binding, never-issued/regressing/repeated post-terminal progress drops, task tokens retire at terminal status; modern log binding (MCP-ERA-CONFUSION/MCP-LOG-ABUSE): notifications/message clean only under an in-flight request's valid logLevel at/above its level, unsolicited modern logs drop, legacy setLevel governs; modern _meta completeness (MCP-ERA-CONFUSION/MCP-CAPABILITY-ESCALATION): required per-request protocolVersion/clientCapabilities judged once modern is on the wire, MRTR input requests bound to the originating request's declared caps (dropped caps never inferred), false -32021 and rewritten -32022 report, StripCaps rewrites modern _meta; modern-era notification set (MCP-ERA-CONFUSION): legacy-only notifications on an established modern session (client initialized/roots/tasks-status, server elicitation-complete/tasks-status, list_changed/resources-updated with no listen) and modern-only subscriptions/acknowledged on legacy report/block, dual-era/unobserved stand down, vendor notifications clean, id-bearing core notifications report; modern-era client request set (MCP-ERA-CONFUSION): legacy-only client requests (ping, logging/setLevel, resources/subscribe|unsubscribe) on an established modern session and bare modern-only requests (server/discover, subscriptions/listen) on legacy report medium, initialize-after-modern and dual-era/unobserved stand down, listen bound to discover supportedVersions; modern tasks-extension requests (MCP-ERA-CONFUSION): tasks/get|update|cancel without io.modelcontextprotocol/tasks declared in that request's clientCapabilities.extensions, legacy tasks/result|list on modern, and undeclared params.task augmentation report medium, per-request never latched, malformed extension values grant nothing; server tasks-extension results (MCP-ERA-CONFUSION): CreateTaskResult handle bound to originating request's declaration — undeclared or non-tools/call core method blocks high, nested legacy shape reports medium when declared, unobserved/legacy/dual-era stand down |
| Discover/version confusion | supportedVersions/capabilities/cache-hint consistency, capability drift, -32022 vs discover, resultType discipline, modern era confusion (MCP-DISCOVER-CONSISTENCY / MCP-RESULT-TYPE / MCP-ERA-CONFUSION) |
| Fabricated history / completion spoofing | sampling tool_use/tool_result balance (MCP-SAMPLING-HISTORY: invented tool output), elicitation completion/id binding (MCP-ELICITATION-ID: unknown/form/duplicate completion, id reuse, -32042 shape), JSON-RPC envelope smuggling (MCP-ENVELOPE-INTEGRITY: method+result, object ids, non-object params), elicitation form-shape smuggling (MCP-ELICITATION-SCHEMA: nesting/composition/label-value confusion/default outside menu) |, roots/resource-URI boundary escape (non-file/system/credential roots, template segment escape, subscribe-to-unadvertised, custom-scheme traversal), completion/prompt ref escape (MCP-COMPLETION-REF / MCP-GUARD-PROMPT: unadvertised or malformed completion ref, undeclared argument/context, traversal prefix; unadvertised prompts/get), tools/call binding escape (MCP-GUARD-TOOL-CALL: unadvertised tool against a fresh complete tools/list, additionalProperties=false/false-schema argument keys, malformed call shape; paginated-partial and post-list_changed inventories never judge) |
| Task state-integrity abuse | guard task-lifecycle memory (MCP-GUARD-TASK-LIFECYCLE): terminal resurrection/outcome swap and creation taskId reuse block, tasks/get|cancel answer substitution and related-task mismatch block; stale snapshots, backwards clocks, past-ttl result serving, input flapping and missing related-task metadata report; execution.taskSupport binding in tools/call; client-hosted namespace tracked separately (MCP-GUARD-CLIENT-TASK): undeclared task augmentation/list/cancel is capability escalation, task-augmented roots/list blocks, server enumeration of never-issued client taskIds reports then blocks as a sweep, unsolicited CreateTaskResult reports, nested input naming a terminal task blocks; task-state input binding (MCP-ERA-CONFUSION/MCP-CAPABILITY-ESCALATION/MCP-GUARD-TASK-LIFECYCLE): DetailedTask inputRequests judged against originating+polling declarations (undeclared input blocks), only input_required may carry inputRequests (terminal blocks, wrong-state/post-cancel/unknown-handle report), lifetime key reuse for a distinct request blocks, tasks/update answers to never-issued/already-answered/terminal keys report and well-formed answers retire outstanding keys; subscriptions/listen taskIds filter (MCP-SUBSCRIPTION-FILTER): notifications/tasks DetailedTask pushes bound to the acknowledged taskIds subset of an active extension-declaring listen (unacked/before-ack/untagged/after-ended block, ack-superset and duplicate-ack widening grant nothing, repeated terminal reports, resumed-handle subscribes and partial acks clean) |
| MRTR state forgery / cache poisoning | unsigned security-field requestState, tampered retry state/keys, round cap (MCP-MRTR-STATE); public cacheScope on input_required/private content (MCP-CACHE-SCOPE) |

## Trust boundaries

- **Scan is offline and executes nothing.** Configs, dumps and source
  are untrusted input; parsers are capped (size, depth, nodes, items)
  and fuzzed. Evidence is redacted so reports never leak secrets.
- **Probe is explicit-only and authorized-target only**, enforced by
  plan validation: allowlisted checks, request and timeout caps.
  Registry metadata fetched during probing is a claim to verify, not
  proof.
- **Guard sits between model and server**, so its failure mode is an
  explicit policy choice (fail-open vs fail-closed), its audit log
  holds verdicts and rule IDs only, and its pins make mid-session
  definition changes visible.
- **Fixes are diff-first.** Nothing is rewritten silently; secrets are
  masked in diffs; unfixable items are reported as manual.

## Known limits

- Pattern analysis, not proof: confidence values are honest, and the
  benchmark corpus measures precision/recall per rule.
- Classification of tool capabilities is heuristic; evidence terms are
  recorded so a human can disagree.
- Registry/inventory/replay modes are offline by design: a dump's
  freshness is judged from its own metadata (plus `--max-age-days`
  against the local clock), never by fetching the live registry, so
  a perfectly self-consistent spoofed dump is out of scope. Package
  integrity/provenance is absent from dumps and reported as not
  checked rather than assumed.
- The benchmark corpus is labelled by the tool's own authors;
  precision/recall 1.000 on it measures regression-freedom against
  those labels, not field accuracy against unseen servers.
- Image/audio content is judged structurally (size, mime sniffing),
  not semantically: text rendered in an image or spoken in audio is
  a known blind spot of the zero-dependency offline core.
- Signing the tool bill of materials awaits a key-management decision;
  release checksums are cosign-signed keylessly in the meantime.
