# Piece 2: benchmark seed, baseline, policy, SARIF

New packages, Go stdlib only, both pure and offline (callers do file I/O):

## `internal/ci`

- **Baseline/suppression** (`ParseBaseline`, `ApplyBaseline`,
  `NewBaseline`): versioned JSON keyed by stable finding fingerprint.
  Every entry requires a human reason; optional expiry stops suppressing
  and is reported back; unused entries are reported so the file shrinks.
  Unknown fields and duplicate fingerprints are rejected.
- **Policy** (`ParsePolicy`, `ApplyPolicy`): `failOn` severity, disabled
  rules, per-rule severity overrides, minimum confidence, allowed-server
  list for the caller to enforce. Dropped findings are returned, never
  silently hidden.
- **Exit codes** (`ExitCode`): existing contract preserved — 0 clean,
  1 medium/low, 2 critical/high or at/above policy `failOn`.
- **SARIF 2.1.0** (`SARIF`): driver rules derived from findings, levels
  mapped from severity, `partialFingerprints` carrying the stable
  fingerprint, logical locations for surface paths, redacted evidence as
  region snippet, and baseline-suppressed findings included as accepted
  external suppressions. Ready for GitHub code-scanning upload once the
  Action lands in a later piece.

Finding shape is JSON-compatible with `internal/surface` findings, so any
MCP-HUNT3R scanner can feed this layer.

## `internal/benchmark`

- Labelled corpus format (`ParseCorpus`): poisoned cases must expect
  rules; clean and near-miss cases must expect none, so precision and
  recall are both measured.
- Scoring (`Score`): per-rule and overall precision, recall and F1,
  counted per case per rule so scanners reporting at different
  granularities stay comparable.
- Seed corpus in `testdata/corpus.json` covering the three piece-1
  fixtures. Grow it with every rule: poisoned, clean and near-miss.
  Comparison runs against Snyk/Cisco should use this same corpus and
  ground truth, with scope differences noted next to the numbers.

## Deliberately left out

- CLI wiring (`--baseline`, `--policy`, `--sarif`, `--write-baseline`)
  and the GitHub Action / pre-commit hook, which come after this layer
  is integrated and stable.
- Running other scanners for the comparison; the corpus and scoring are
  ready for whoever runs them.
