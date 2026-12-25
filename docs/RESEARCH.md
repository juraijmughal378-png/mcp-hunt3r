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

## Next candidates

1. **Tool name shadowing across servers** at runtime: same tool
   name from two servers, one poisoned. Toxic-flow already sees
   cross-server capability; add explicit shadowing finding.
2. **Benchmark growth**: httpprobe offline corpus via recorded
   SSE/JSON responses; keep precision measured per rule.
3. **Registry scanning mode**: scan public MCP registry listings
   offline from a supplied dump, treating metadata as claims.

4. **Known-vulnerable versions + shadow servers** (OWASP MCP09):
   embedded advisory table for pinned packages (mcp-remote,
   Inspector, filesystem, git) and inventory of known client config
   paths against an allowlist.
5. **Tasks** (SEP-1686): guessable task IDs, tasks/list enumeration,
   unbounded TTL — guard/probe checks once tasks leave experimental.
6. **Advertised-resource inventory in the guard**: resources/read
   URIs are now checked for metadata/private hosts, traversal and
   credential paths; checking against the advertised resource/
   template list needs the proxy to track resources/list results.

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

Excluded, with reasons (no invented ranges): @upstash/context7-mcp
(server-side flaw, no fixed package version/range in OSV);
exa-mcp-server (no published advisory); mcp-use npm + Python
(contradictory fixed version / ambiguous ecosystem);
@modelcontextprotocol/server-everything GHSA-mvf5-2qqv-rg3c
(disjoint semver+date ranges, severity unstated in source);
mcp-atlassian CVEs (registry/ecosystem and one low bound not
confirmed in sources consulted; 30+ advisories need primary GHSA
verification); whatsapp-mcp and isaacgounton/sqlite-mcp-server
(ecosystem not verified; the latter is not the reference
mcp-server-sqlite); chrome-devtools-mcp later GHSAs and the Dec 2026
reference-server GHSA batches (secondary sources only, ranges not
individually primary-verified). Next advisory pass should verify
those on their GHSA pages before adding.
