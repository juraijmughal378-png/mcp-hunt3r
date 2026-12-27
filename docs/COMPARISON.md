# Comparison and real-world testing notes

Honest status, no invented numbers.

## Real-world configs

`examples/real-world/` holds offline config fixtures modelled on
widely used servers: official filesystem server (pinned npm),
GitHub MCP server (Docker, token via env reference), fetch and
memory reference servers (unpinned launchers — expected findings:
unpinned package, no integrity record). These are config-shape
fixtures from public documentation, not captured live traffic.
Live probing third-party servers is out of scope; explicit local
probe only, with authorization.

Expected behaviour to verify on each run: pinned filesystem config
should produce at most integrity/provenance notes; unpinned
fetch/memory should flag MCP-UNPINNED; GitHub Docker image without
digest should flag mutable source. Any critical/high on the pinned
filesystem fixture is a false positive to fix.

## Snyk Agent Scan / Cisco MCP Scanner

Not run head-to-head yet, plainly: Snyk Agent Scan requires an
account token and sends tool descriptions to their API, which is a
data-sharing decision for the operator, not something to do
silently. Cisco's scanner was not installed in this environment.

Documented scope comparison on the same labelled corpus
(`internal/benchmark/testdata/corpus.json`, 419 cases):

| Area | MCP-HUNT3R | Snyk Agent Scan | Cisco MCP Scanner |
| --- | --- | --- | --- |
| Offline config scan | yes, zero network | API-backed analysis | local + optional API |
| Tool poisoning / injection | deterministic rules + corpus | LLM-assisted detection | rules + optional LLM |
| Toxic flow / chaining | yes, cross-server | partial (flow analysis) | partial |
| Supply chain / SBOM | yes, signed inventory | package checks | package checks |
| Runtime guard | yes, drift + audit | no | no |
| Baseline/policy/SARIF | yes | platform findings | reports |
| Benchmark P/R published | corpus in repo, 1.000 on own labels | vendor-reported | vendor-reported |

MCP-HUNT3R's 1.000 is on its own labelled corpus and is not
comparable to vendor numbers on different ground truth. The fair
next step is running all three on this corpus with operator
consent for any API submission, then publishing per-rule
precision/recall from `benchmark.Run` actualRules.

## Cisco YARA-only: comparison harness ready, run still pending

Cisco's scanner was still not run here — no third-party code was
installed in this environment, and no corpus data was sent anywhere.
What is ready is the fair input: `benchmark --export-static <dir>`
writes the identical advertised tools/prompts/resources from the
labelled corpus plus `labels.json`. Only 60/452 cases have a shared
advertised-text surface; the rest (guard, live protocol, auth,
subscription, supply-chain envelopes) have no static equivalent and
are marked `sharedSurface=false` so they are never scored as Cisco
false negatives. Honest run protocol when an operator does it:
pin Cisco version/commit, install once, then run
`mcp-scanner --analyzers yara static --tools tools.json` (and
prompts/resources) offline/network-none with prompt-defense,
readiness and schema analyzers verified off or reported separately;
score only the shared surface per category, publish FP/FN lists,
and state plainly it is YARA-only, not Cisco's full API/LLM product.
The corpus now includes defensive-negation near-misses (the known
YARA false-positive class) and homoglyph/spaced/base64 obfuscation
cases, labelled before any Cisco run — no tuning on its results.
