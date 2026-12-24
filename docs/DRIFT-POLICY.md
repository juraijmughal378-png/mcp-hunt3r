# Drift policy: when the guard blocks vs warns

The runtime guard pins approved tool definitions by canonical hash.
When a live `tools/list` differs from the pin, the decision depends
on whether the change can affect what the model does or what the
tool can reach.

| Drift | Example | Default | Why |
| --- | --- | --- | --- |
| Tool added | new tool appears | Block (fail closed) | New capability was never approved; classic rug-pull shape. |
| Tool removed | approved tool gone | Warn | Availability issue, not a trust escalation; calls to it fail naturally. |
| Description changed | wording/instructions differ | Block | Description is model-facing instruction text; small edits can poison behaviour. |
| Input/output schema changed | new parameter, widened type | Block | Changes what data the tool can request or return; semantic pollution hides here. |
| Annotations changed | readOnlyHint flips | Block | Capability claim changed; annotations are untrusted hints, so a flip needs re-approval. |
| Title/metadata only | display title, icon, docs link | Warn, allow re-approval | No model-facing instruction or capability change. |
| Ordering only | same tools, different order | Allow | Canonical hash is order-independent; not drift. |

Fail-open mode (`--fail-open`) downgrades every block above to a
warning with an audit entry; it exists for evaluation, not
production. Every decision, block or warn, is written to the
hash-chained audit log with rule ID and verdict only, never
payloads. Re-approval means updating the pin file after reviewing
the diff; there is no silent auto-approve path.
