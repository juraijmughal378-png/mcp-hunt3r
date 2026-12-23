# Piece 6: auth and transport probing hardening

New package `internal/authprobe`, Go stdlib only. It analyses collected
observations and validates probe plans; it performs no network access.

## Safety contract

Active probing is explicit-only and authorized-target only, enforced in
code by `ValidateProbePlan`: authorization must be confirmed, checks
must be on the allowlist (`initialize`, `tools-list`, `prompts-list`,
`resources-list`, `oauth-discovery`, `auth-required`,
`origin-host-headers`), max 50 requests, timeout capped at 30s. The
prober cannot be turned into a general scanner.

## Checks over an Observation

Pointer booleans distinguish "checked, false" from "not checked";
unknown posture is reported in `notChecked`, never as safe or unsafe.

| Rule | Catches |
| --- | --- |
| `MCP-HTTP` / `MCP-NO-AUTH` / `MCP-BIND-ALL` | plain HTTP remote, unauthenticated remote, all-interfaces bind |
| `MCP-DNS-REBINDING` | local HTTP server without Origin/Host validation |
| `MCP-OAUTH-SSRF` | discovery URLs that are non-https or point at private/link-local/metadata addresses |
| `MCP-PKCE` | missing S256, or `plain` offered |
| `MCP-TOKEN-PASSTHROUGH` / `MCP-TOKEN-AUDIENCE` | forwarded client tokens, missing audience validation |
| `MCP-CONFUSED-DEPUTY` | dynamic registration + static upstream client ID + no per-client consent |
| `MCP-SCOPE-CREEP` | wildcard/admin/full-access scopes, oversized scope sets |
| `MCP-SESSION` | handle-as-auth, predictable handles, handles not bound to user |
| `MCP-REDIRECT-URI` | wildcard, plain-HTTP non-loopback, or fragment redirect URIs |

## Deliberately left out

- The network collector itself and DNS resolution/pinning during
  discovery fetches; that is the explicit probe step, bounded by the
  validated plan.
- CLI/report wiring, as before.
