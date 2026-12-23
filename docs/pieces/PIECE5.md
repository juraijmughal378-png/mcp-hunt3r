# Piece 5: source-code scanning

New package `internal/sourcescan`, Go stdlib only. Line-oriented pattern
analysis with evidence, line numbers and confidence; no I/O, scanned
code is never executed. Callers supply file contents.

## Rules

| Rule | Catches |
| --- | --- |
| `MCP-SRC-SHELL-EXEC` | child_process exec/spawn, `shell:true`, eval/Function, os.system, subprocess shell=True, Go exec through sh/bash/powershell/cmd |
| `MCP-SRC-SSRF` | fetch/axios/requests/urllib/http.Get to a non-literal URL |
| `MCP-SRC-PATH-TRAVERSAL` | file access built from input-shaped paths without a visible containment check |
| `MCP-SRC-HARDCODED-SECRET` | credential assignments and recognizable live-key formats; evidence always redacted |
| `MCP-SRC-SQL-INJECTION` | SQL built by interpolation instead of parameters |
| `MCP-SRC-UNSAFE-DESERIALIZE` | pickle/marshal/unsafe yaml, JS unserialize |
| `MCP-DESC-CODE-MISMATCH` | description/annotation claims (read-only, offline, does-not-send) contradicted by code capabilities |

Safe shapes are suppressed on the same line: execFile with argument
arrays, shell:false / shell=False, literal https URLs, parameterized
queries, env-var secrets, yaml.safe_load, basename/containment checks.
Test files are scanned at reduced confidence/severity rather than
skipped, since secrets in tests still leak.

## Description vs code

`CheckMismatch(tools, files)` is deliberately conservative: it fires on
explicit claims contradicted by implementation capabilities (executes
commands, writes/deletes, reaches network, sends messages), including
`readOnlyHint: true` against mutating code. It does not fire merely
because a description fails to mention a capability.

## Deliberately left out

- Full AST/dataflow taint tracking; this is pattern analysis with
  honest confidence values, and the benchmark corpus is where precision
  gets measured and tuned.
- Dependency vulnerability lookup (supply-chain piece covers pinning
  and provenance) and CLI/report wiring.
