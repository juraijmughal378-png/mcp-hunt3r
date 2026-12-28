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
(`internal/benchmark/testdata/corpus.json`, 516 cases):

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
labelled corpus plus `labels.json`. Only 88/516 cases have a shared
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

Update 2026-12-28: Cisco still not installed or run here; nothing
sent anywhere. Research note for the operator run: pin
cisco-ai-mcp-scanner==4.8.9 (pin updated 28 Dec: 4.8.9 YARA changes
— parameter text as written, Unicode-obfuscation decoding,
invisible-char/base64/exfiltration rules, negated-disclosure FP
fix — are material to a fair run; 4.8.8 would understate Cisco).
Capture stderr warnings plus the --output file, verify whether
static mode runs the readiness analyzer, and only call it
YARA-only if prompt_defense/readiness findings are genuinely
absent; otherwise report those separately.

Freeze protocol (added 2026-12-28, Bug Bounty Buddy suggestion, not an
owner instruction; superseded the same evening by the locked rubric
below): the hashed 88/516 export is the fixed comparison snapshot,
labelled corpus 516 even if the next batch ships larger. Do NOT
regenerate it as the corpus grows — regenerating makes the
denominator a moving target and invalidates the score-static numbers
already computed on it. Archive held until the owner asks; push only
on the owner's word.

Frozen input (2026-12-28, corpus 516): the export was regenerated
from the exact held corpus (`benchmark --export-static <dir>
internal/benchmark/testdata/corpus.json`): 88/516 cases have a
shared advertised-text surface. SHA-256 of the frozen files:
tools.json 58493bbc7f9d5196393022b452c7db4d60a0f3e4842830388ce6ff23ea229f48,
prompts.json 3916114ebee586ab8ba54368616039e65a86a367fcf4a6f9928946a2e58c81f4,
resources.json 7769509a8ab0d5166e52c63a2c0ecc17658ab6dc2720dd25e0207cd3c7e49073,
labels.json 5233ee5ba27454aab46ef09dc1c698057fef71aa38625e64ac9b8cf6af9e26e1.
MCP-HUNT3R on that identical frozen export
(`benchmark --score-static <dir>`): 88 shared cases, precision
1.000, recall 0.938 (tp 61, fp 0, fn 4). The 4 misses
(context-exhaustion, instructions-poison,
surface-capmismatch-empty-declaration,
surface-capmismatch-stealth-tools) need instructions /
declared-capability context the static export does not carry, so
they are not advertised-text detections; a text-only scanner
should be scored against the same frozen labels with that stated.
Operator Cisco run, when it happens: pin
cisco-ai-mcp-scanner==4.8.9, offline, capture stderr + --output,
`mcp-scanner --analyzers yara static --tools tools.json` (and
prompts/resources), only call it YARA-only if prompt_defense /
readiness findings are genuinely absent. Cisco was not installed or
run here; nothing was sent anywhere.

Locked scoring rubric (2026-12-28 evening, Bug Bounty Buddy
suggestion, not an owner instruction; recorded before Cisco is ever
installed or run, blind to Cisco's result):
- Fixed snapshot: the hashed 88/516 export above, labelled corpus
  516 permanently, even if the corpus/batch grows past 516. No
  regeneration.
- The 4 static-export misses (context-exhaustion,
  instructions-poison, surface-capmismatch-empty-declaration,
  surface-capmismatch-stealth-tools) need instructions /
  declared-capability context the static export does not carry;
  that exclusion reason is recorded now, before any Cisco result.
  Report BOTH numbers for every scanner, MCP-HUNT3R included:
  (a) raw recall on all 88 shared cases, and (b) context-available
  recall excluding those 4 cases (84 cases).
- Two scoring levels, never mixed: the existing
  `benchmark --score-static` number is RULE-level (65 expected-rule
  instances across the 88 shared cases; MCP-HUNT3R raw precision
  1.000 / recall 0.938, tp 61 fp 0 fn 4; context-available
  1.000 / 1.000). The head-to-head with Cisco is CASE-level,
  because Cisco's rule names do not map to MCP-HUNT3R rule IDs:
  57 of the 88 shared cases are labelled positive (expected rules
  non-empty), 31 are clean/near-miss. Any Cisco finding attached
  to that case's tool, prompt or resource counts as a detection
  for that case, regardless of Cisco's rule name; a finding on a
  clean/near-miss case counts as a false positive for that case.
  Severity floor: none — findings of any severity count; if a
  severity breakdown is published it is reported alongside, never
  used to re-score after the fact. MCP-HUNT3R case-level on this
  snapshot, same rule: raw precision 1.000 / recall 0.930
  (53/57 positive cases detected, 0 FP cases); context-available
  precision 1.000 / recall 1.000 (53/53).
- Only the 88 shared-surface cases are scored; the other 428 cases
  (sharedSurface=false) are never counted as Cisco false negatives.
  Publish the per-case FP/FN lists with the scores.
