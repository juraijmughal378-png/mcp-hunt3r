# Piece 8: GitHub Action, pre-commit hook, fix command core

## Fix core (`internal/fix`, Go stdlib only)

`fix.Plan(configJSON, Options)` computes safe fixes and returns the
proposed config, a redacted diff and a change list. It writes nothing;
the caller shows the diff, gets approval, writes, and keeps a backup.

- **secret-to-env**: literal secrets in `env` become `${NAME}`
  references, with a rotate-the-exposed-value note. Secrets never
  appear in diffs or change descriptions.
- **pin-version**: unpinned package args are pinned to an exact version
  only when the caller supplies a known version; otherwise the change
  is reported as `manual` rather than invented.
- **narrow-filesystem**: whole-filesystem/home grants (`/`, `~`,
  `$HOME`, `/home`, `/Users`, `C:\`) are removed, with a note to add
  the specific directory intended. No narrower path is guessed.

Fixes are idempotent: planning over an already-fixed config is a
no-op with an empty diff, covered by tests.

## GitHub Action (`action.yml`)

Composite action: builds MCP-HUNT3R from source, scans the config with
`--fail-on`, optional `--sarif`, `--baseline` and `--policy`, and
exposes the scanner exit code. `.github/workflows/example-mcp-scan.yml`
shows the full loop: scan on PRs touching MCP configs, upload SARIF to
code scanning, then fail the job on exit code 2. Note the CLI flags
(`--fail-on`, `--sarif`, `--baseline`, `--policy`) are the integration
surface for pieces 2 and 8; the action is ready for them.

## Pre-commit (`.pre-commit-hooks.yaml`)

Hook id `mcp-hunt3r`, Go language, runs `mcp-hunt3r scan` over
`.mcp.json` / `mcp*.json` files. Consumer example:

```yaml
repos:
  - repo: https://github.com/juraijmughal378-png/mcp-hunt3r
    rev: main
    hooks:
      - id: mcp-hunt3r
```

## Deliberately left out

- CLI flag wiring and file writing/backup in the fix command; the
  plan/diff core is here, integration applies it.
- Publishing the Action to the marketplace; that follows the first
  pushed release.
