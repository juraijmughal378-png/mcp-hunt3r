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
on own labels. Not yet encoded, with reasons: Apps HTML content
scanning (needs fetched ui:// resources in the surface; the
declaration is judged, the HTML is not), extension-negotiation
squatting (no authoritative official extension-ID registry to
allowlist against), serverInfo impersonation (FP-prone without a
known-vendor list), image/audio semantic injection (OCR/ASR is
outside the zero-dependency core; structural checks only).

## Next candidates

1. **Apps HTML content scan**: fetch ui:// resources in the probe
   and scan the HTML (external scripts, credential forms, baked
   secrets) — declaration rules exist, content rules do not.
2. **Extension negotiation**: reserved-prefix extension claims and
   extension behaviour without client negotiation, once an official
   extension-ID allowlist can be maintained honestly.
3. **serverInfo identity**: mid-session identity mutation in the
   guard; impersonation heuristics only with a defensible
   known-vendor list.
4. **Logging flood/severity abuse**: notifications/message rate and
   fake emergency/alert social engineering in the guard.
5. **Live Snyk head-to-head**: still blocked on token + consent.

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
