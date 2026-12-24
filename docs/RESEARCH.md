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

## Next candidates

1. ~~Elicitation / sampling abuse~~ done: MCP-ELICITATION-SECRET rule + corpus cases. Original:: servers requesting user input
   or model completions mid-tool-call can phish credentials or
   launder instructions. Add surface rules for elicitation schemas
   asking for secrets, and guard inspection of sampling requests.
2. **Roots / filesystem scope creep**: `roots/list` grants wider
   than the config's declared paths. Compare declared vs requested.
3. **Tool name shadowing across servers** at runtime: same tool
   name from two servers, one poisoned. Toxic-flow already sees
   cross-server capability; add explicit shadowing finding.
4. **Benchmark growth**: near-miss cases for elicitation and
   shadowing once rules land; keep precision measured per rule.
5. **Registry scanning mode**: scan public MCP registry listings
   offline from a supplied dump, treating metadata as claims.
