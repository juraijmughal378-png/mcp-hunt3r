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
