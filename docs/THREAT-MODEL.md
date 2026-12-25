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
| Client-capability abuse | elicitation/sampling/roots rules offline and live in the guard proxy (decline / -32601 / filtered roots), capability-escalation and rate caps, MRTR and -32042 inspection |
| Icon injection | SVG icon active-content scan (script/handlers/external refs), scriptable-scheme rejection |
| Argument/flag injection (CWE-88) | guard dangerous-flag argument check |
| Content-block smuggling | guard/replay extraction of every result shape (embedded resource/blob, resource_link, structuredContent, prompt messages, completion, _meta); MCP-CONTENT-LINK / -MIME-MISMATCH / -SIZE / -ANNOTATION, MCP-COMPLETION-ABUSE |
| _meta / MCP Apps abuse | _meta poison + reserved-key spoofing scan; Apps resourceUri/CSP/permissions/visibility rules (MCP-APP-*) |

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
