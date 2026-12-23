# Piece 1: full-surface scanning

New package: `internal/surface` (Go, zero dependencies, stdlib only).

## What it does

`surface.Scan(ServerSurface, Options) Result` analyses everything a server
shows a model, not just tool descriptions:

- server instructions from `initialize`
- tools: name, title, description, deep `inputSchema` and `outputSchema`
- prompts: name, title, description, arguments, and fetched
  `prompts/get` messages when the caller retrieved them
- resources: name, title, description, and fetched `resources/read` text
  when the caller retrieved it (treated as untrusted data)
- resource templates: listed metadata only, contents never read

Deep schema walk covers `properties`, `patternProperties`, `$defs`,
`items`, `allOf`/`anyOf`/`oneOf`, `not`, `if`/`then`/`else`,
`additionalProperties`, `propertyNames`, `contains`, nested schemas, and
the text-bearing keys `title`, `description`, `default`, `const`, `enum`,
`examples`, `format`, `pattern`. Local `$ref`s are resolved with cycle
protection. Remote `$ref`s are findings and are never fetched.

## Rules

| Rule | Catches |
| --- | --- |
| `MCP-SURFACE-POISON` | secrecy orders, instruction override, credential steering, exfiltration steering, secret-acting orders in instructions/tools/prompts |
| `MCP-SCHEMA-POISON` | the same, buried in schema text fields |
| `MCP-SEMANTIC-POLLUTION` | parameters steering the model to leak conversation, secrets or file contents into a call; catch-all dump fields |
| `MCP-FETCHED-CONTENT-INJECTION` | instruction-like text inside fetched resource content, role impersonation |
| `MCP-ANNOTATION-MISMATCH` | `readOnlyHint`/`destructiveHint`/`openWorldHint` contradicting name, description or schema |
| `MCP-INVISIBLE-UNICODE` | zero-width, bidi-control and tag characters |
| `MCP-ENTROPY-SECRET` | high-entropy embedded secrets, evidence always redacted |
| `MCP-CONTEXT-EXHAUSTION` | oversized model-facing text over the scan cap |
| `MCP-REMOTE-REF` | remote JSON Schema `$ref` |
| `MCP-SCHEMA-LIMIT` | schema depth/node caps hit, remainder unscanned |

Every finding carries severity, separate confidence, surface path,
redacted evidence, a fix, and a stable fingerprint
(`sha256(rule|server|path|normalized evidence)`, first 16 bytes hex) for
the baseline/suppression work in piece 2.

## Coverage and the offline guarantee

`Result.Coverage` records counts per surface kind, whether instructions
were scanned, truncation, and an explicit `notScanned` list (unfetched
prompt/resource content, template contents, collector-supplied gaps such
as pagination caps via `ServerSurface.NotScanned`).

The package imports no networking, filesystem or process packages, and a
test enforces that at the import level. `scan` therefore cannot execute a
server or reach the network. Text is canonicalized before matching
(invisible characters stripped, case folded, whitespace collapsed) so
zero-width evasion still matches, and the invisible characters themselves
are reported.

## Integration notes for probe

Probe stays explicit-only with its existing timeout and size caps. To feed
this package, collect per server, following pagination cursors with a
total-item cap and recording any truncation in `NotScanned`:

1. `initialize` result `instructions`
2. `tools/list` (full schemas and annotations)
3. `prompts/list`, then `prompts/get` per prompt if fetching is enabled
4. `resources/list` and `resources/templates/list`; `resources/read` only
   when explicitly enabled, since contents are untrusted data
5. Treat `listChanged` notifications during the session as a rug-pull
   signal to record for pin/verify

Exit-code mapping suggestion: critical/high findings keep the existing
exit 2, medium/low exit 1, clean exit 0. Coverage gaps alone should not
fail CI, but should be visible in text/JSON/HTML reports.

## Fixtures

`internal/surface/testdata/`: `clean.json`, `poisoned.json`,
`near-miss.json` (a security-review server that mentions secrets and
injection legitimately and must stay clean). These seed the benchmark
corpus; every future rule should add poisoned, clean and near-miss cases.
