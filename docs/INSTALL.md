# Installing MCP-HUNT3R

## From a release (recommended)

Download the binary for your platform from the GitHub release, then
verify it before running:

```sh
sha256sum -c checksums.txt --ignore-missing
cosign verify-blob \
  --signature checksums.txt.sig \
  --certificate checksums.txt.pem \
  --certificate-identity-regexp 'https://github.com/juraijmughal378-png/mcp-hunt3r/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
```

## From source

Requires Go (stable). Zero dependencies beyond the standard library.

```sh
git clone https://github.com/juraijmughal378-png/mcp-hunt3r.git
cd mcp-hunt3r
go build -o mcp-hunt3r ./cmd/mcp-hunt3r
./mcp-hunt3r discover
./mcp-hunt3r scan .mcp.json
```

## In CI

Use the GitHub Action or the pre-commit hook; see `action.yml`,
`.github/workflows/example-mcp-scan.yml` and `.pre-commit-hooks.yaml`.

## Safety notes

- `scan` never executes servers and makes no network calls.
- `probe` connects only when you explicitly run it, with strict
  timeouts and size caps, and only against targets you are authorized
  to test.
- The runtime guard's fail-open vs fail-closed behaviour is an explicit
  policy choice; read `docs/THREAT-MODEL.md` before enabling it.
