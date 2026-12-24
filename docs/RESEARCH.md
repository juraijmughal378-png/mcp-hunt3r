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
