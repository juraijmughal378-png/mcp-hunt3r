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
