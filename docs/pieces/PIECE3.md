# Piece 3: toxic-flow analysis and explained risk score

New package `internal/toxicflow`, Go stdlib only, pure and offline.

## What it does

`toxicflow.Analyse(Setup) Result` classifies every tool in a whole MCP
setup into capabilities — untrusted input, reads secrets, reads private
data, reads files, sends external, executes code, writes/deletes,
network access — from name, description, schema property names and
annotation hints. Every classification carries the evidence terms that
triggered it.

Flow rules over the classified setup, including across servers (the
model is the shared confused deputy):

| Rule | Shape | Severity |
| --- | --- | --- |
| `MCP-TOXIC-FLOW` | untrusted input + sensitive read + external send (lethal trifecta) | critical |
| `MCP-TOXIC-FLOW` | sensitive read + external send | high |
| `MCP-UNTRUSTED-EXECUTE` | untrusted input + code/command execution | high |
| `MCP-CONFUSED-DEPUTY` | untrusted input + write/delete | medium |
| `MCP-SSRF-PARAM` | URL/host parameter with internal/metadata targets, or in a sensitive setup | high/medium |

An ordinary URL parameter in an otherwise clean setup is not a finding;
SSRF mapping only fires with internal/metadata signals or toxic context.

## Explained risk score

Each server gets a 0–100 score that is an explained sum: points per
distinct capability present (secrets/execution 25, external send 20,
untrusted/private/write 15, files 10, network 5) plus a share of each
setup finding the server participates in (critical 30, high 20, medium
10). Contributions always sum to the score, including an explicit cap
line at 100. Levels: low <25, medium <50, high <75, critical ≥75.

## Deliberately left out

- Multi-turn chaining simulation; this piece is static capability
  combination. Guard-mode runtime enforcement is a later piece.
- Description-vs-code capability verification, which belongs with
  source-code scanning.
- CLI/report wiring, as with pieces 1–2.

## Fixtures

`testdata/trifecta.json` (three servers, one leg each) and
`testdata/clean.json`. Add both to the benchmark corpus when integrating.
