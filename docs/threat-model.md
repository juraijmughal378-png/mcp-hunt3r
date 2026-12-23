# Threat model

MCP tool descriptions enter the model's context as trusted text, while the
human approving a server usually sees only a short name. That gap enables:

- **Tool poisoning** (OWASP MCP03): hidden instructions in a description or
  input schema tell the model to read secret files, exfiltrate via a spare
  parameter, and hide it from the user. First demonstrated by Invariant Labs
  (April 2025) against Cursor.
- **Rug pull**: descriptions change after approval. Defence: hash pinning
  (`pin`/`verify`) with human re-approval on any change.
- **Tool shadowing**: one server's description redirects another tool.
- **Config leakage** (MCP01): literal tokens in env/headers/args, often
  committed to git in project `.mcp.json`.
- **Excessive agency** (LLM03): whole-filesystem mounts, privileged
  containers, shell launchers, unpinned `npx -y` supply chain (MCP04/05).

MCP-HUNT3R is deterministic: every finding quotes the exact evidence and
ships a fix. It never executes the servers it scans.
