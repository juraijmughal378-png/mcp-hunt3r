# Piece 7: runtime guard mode

New package `internal/guard`, Go stdlib only, no I/O. Proxy transport
wiring is the caller's step; this is the decision core.

## Threat model

The guard sits between model and server, so its own failures matter:
fail-open vs fail-closed is an explicit policy choice, evidence is
always redacted so the audit log never becomes a secret store, result
size is capped against context exhaustion, and the audit log is
hash-chained so tampering is detectable.

## What it does

- **Drift / rug-pull detection**: `Pin(tools)` hashes canonical tool
  definitions (schema key order does not create false drift);
  `CheckDrift` reports changed definitions as critical
  `MCP-RUG-PULL`, unapproved new tools as `MCP-TOOL-ADDED`, and
  removals as `MCP-TOOL-REMOVED`.
- **Call inspection**: `InspectCall` blocks recognizable credentials
  and high-entropy tokens in arguments (`MCP-GUARD-ARG-SECRET`) and
  sensitive credential paths (`MCP-GUARD-ARG-SENSITIVE-PATH`).
- **Result inspection**: `InspectResult` blocks instruction-like text
  in tool results (`MCP-GUARD-RESULT-INJECTION`), credentials in
  results (`MCP-GUARD-RESULT-SECRET`), and caps result size
  (`MCP-GUARD-RESULT-SIZE`).
- **Policy**: `FailClosed`, `BlockOn` severity, `MaxResultBytes`,
  `AuditMaxEntries`. Guard errors follow the stated failure mode.
- **Audit log**: append-only, hash-chained, size-capped with a chain
  anchor preserved across trimming; entries hold verdicts and rule IDs
  only, never payloads. `Verify()` recomputes the chain.

## Deliberately left out

- Proxy transport (stdio/HTTP interception), persistence of pins and
  audit log, and CLI wiring.
- Semantic/LLM-based injection classification; patterns here are the
  deterministic floor, benchmark-tuned later.
