#!/usr/bin/env bash
# MCP-HUNT3R installer for Kali / Debian / Ubuntu
set -e
echo "======================================"
echo "        MCP-HUNT3R  v1.0.0"
echo "  Verification-first MCP scanner"
echo "======================================"
echo "Select an option:"
echo "  1) Install MCP-HUNT3R"
echo "  2) Run demo scan (poisoned example)"
echo "  3) Exit"
read -rp "Enter choice [1-3]: " choice
case "$choice" in
  1)
    if ! command -v go >/dev/null; then
      echo "[*] Installing Go..."
      sudo apt update && sudo apt install -y golang-go
    fi
    go build -o mcp-hunt3r ./cmd/mcp-hunt3r
    sudo install -m 0755 mcp-hunt3r /usr/local/bin/mcp-hunt3r
    echo "[+] Installed. Run: mcp-hunt3r version"
    ;;
  2)
    go build -o mcp-hunt3r ./cmd/mcp-hunt3r
    ./mcp-hunt3r scan examples/poisoned.mcp.json || true
    ;;
  3) echo "Bye." ;;
  *) echo "Invalid choice."; exit 1 ;;
esac
