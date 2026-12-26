# Extra research notes (post-v1.0.0)

Living notes from continuous improvement sessions. Each item states
the attack/spec change, whether MCP-HUNT3R already covers it, and
the next concrete step.

## Covered and verified by corpus cases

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
