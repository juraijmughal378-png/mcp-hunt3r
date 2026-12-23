<p align="center"><img src="https://capsule-render.vercel.app/api?type=waving&color=0:0f2027,50:203a43,100:2c5364&height=170&section=header&text=MCP-HUNT3R&fontSize=46&fontColor=00ff9d&animation=fadeIn&fontAlignY=38&desc=Verification-first%20MCP%20security%20scanner&descAlignY=58&descColor=ffffff" alt="MCP-HUNT3R"></p>

<p align="center"><img src="https://readme-typing-svg.demolab.com?font=Fira+Code&size=18&duration=2600&pause=900&color=00FF9D&center=true&vCenter=true&width=640&lines=The+agent+trusts+its+tools.;Prove+they+deserve+it.;Hunt+the+monsters%2C+become+the+dragon." alt="Typing SVG"></p>

<p align="center">
<img src="https://img.shields.io/badge/Go-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go">
<img src="https://img.shields.io/badge/MCP-Security-00ff9d?style=for-the-badge" alt="MCP Security">
<img src="https://img.shields.io/badge/OWASP-MCP03-red?style=for-the-badge" alt="OWASP">
<img src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge" alt="MIT">
</p>

## 🐉 What is this?

AI agents read every MCP tool description — you usually see only a name.
A malicious server hides instructions in that description (**tool poisoning**),
changes it after you approve (**rug pull**), or your config leaks secrets and
grants whole-filesystem access. MCP-HUNT3R finds all of it, with evidence
and a fix for every finding. No noisy guesses.

## ⚡ Quick start

```bash
go build -o mcp-hunt3r ./cmd/mcp-hunt3r
./mcp-hunt3r discover
./mcp-hunt3r scan .mcp.json
./mcp-hunt3r scan --html report.html --json report.json examples/poisoned.mcp.json
./mcp-hunt3r probe examples/probe-demo.mcp.json   # live tools/list fetch + scan
```

<p align="center"><img src="docs/demo.png" width="900" alt="MCP-HUNT3R probe catching a poisoned tool"></p>

> [!WARNING]
> `scan` never executes servers. `probe` connects only because you explicitly
> asked — strict timeout, response-size cap, server killed after tools/list.

## 🔒 Rug-pull protection

```bash
./mcp-hunt3r pin    --lock tools.lock.json tools.json   # approve + hash
./mcp-hunt3r verify --lock tools.lock.json tools.json   # changed? exit 2
```

## 🎯 What it catches

| Rule | Threat |
|---|---|
| `MCP-POISON` | Hidden instructions, secrecy orders, secret-file reads, invisible Unicode |
| `MCP-SECRET` | Literal API keys/tokens in env, headers, args (redacted in report) |
| `MCP-DANGEROUS-CMD` | `curl \| sh`, `--privileged`, docker.sock, `rm -rf`, base64 payloads |
| `MCP-SHELL` | Server launched through bash/powershell |
| `MCP-BROAD-FS` | Whole filesystem / home granted to a server |
| `MCP-UNPINNED` | `npx -y pkg` fetching unpinned latest (supply-chain rug pull) |
| `MCP-HTTP` | Remote server over plain HTTP |
| `MCP-SHADOW` / `MCP-HOMOGLYPH` | Duplicate or look-alike tool names across servers |
| `MCP-INLINE-CODE` / `MCP-GIT-SOURCE` | Inline interpreter payloads, git/URL package sources |
| `MCP-NO-AUTH` / `MCP-BIND-ALL` | Unauthenticated remote server, 0.0.0.0 binding |

Supports Claude Code, Claude Desktop, Cursor, VS Code (`servers`),
Gemini (`httpUrl`), Codex (`~/.codex/config.toml`) dialects, raw
`tools/list` dumps, and live stdio + streamable-HTTP probing.

> [!IMPORTANT]
> Exit codes are CI-friendly: `0` clean, `1` medium/low, `2` critical/high or rug pull.

## 👥 Author

<p align="center">🐉 <b><a href="https://github.com/juraijmughal378-png">Juraij Sadaqat</a></b> — Dr4g0n J, Web Application Penetration Tester | CEH</p>

<p align="center"><img src="https://streak-stats.demolab.com/?user=juraijmughal378-png&theme=tokyonight&hide_border=true" alt="Contribution streak"></p>

<p align="center"><img src="https://capsule-render.vercel.app/api?type=waving&color=0:2c5364,50:203a43,100:0f2027&height=90&section=footer" alt="footer"></p>
