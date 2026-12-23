# Piece 4: supply chain

New package `internal/supplychain`, Go stdlib only, offline by design:
registry metadata is passed in by the caller, never fetched here, so
`scan` keeps its no-network guarantee. Registry metadata is treated as
a claim to verify, not proof.

## Checks

| Rule | Catches |
| --- | --- |
| `MCP-TYPOSQUAT` | edit distance 1–2, homoglyph (0/o, 1/l, rn/m) and separator look-alikes, and scope-stripped names of known MCP packages |
| `MCP-UNPINNED` | `latest`, ranges (`^`, `~`, `>=`), or missing versions; fix suggests the exact registry latest when metadata is supplied |
| `MCP-NO-INTEGRITY` | registry packages with no recorded integrity hash |
| `MCP-NO-PROVENANCE` | missing provenance attestation, when policy requires it |
| `MCP-MUTABLE-SOURCE` | git sources not pinned to a full commit SHA, container images not pinned by digest, bare-URL artifacts |
| `MCP-REGISTRY-MISMATCH` | publisher or integrity disagreement between config and registry metadata |

Known-package list is embedded and extensible via `Options`.

## SBOM / AIBOM

`SBOM(pkgs, version, aiBOM)` renders CycloneDX 1.5 with package URLs
and hashes; with `aiBOM` each component carries MCP properties (server,
ecosystem, provenance, pinned). `InventoryHash` gives the canonical
hash of a package inventory for the tool bill of materials.

## Deliberately left out

- Signing the tool bill of materials: it needs a key-management story
  (who signs, where the key lives, how verification fails) and is not
  faked here. The canonical inventory hash is ready to sign.
- Fetching registry metadata (caller's explicit step), vulnerability
  database lookups, and CLI/report wiring.
