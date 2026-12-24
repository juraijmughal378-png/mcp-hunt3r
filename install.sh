#!/usr/bin/env bash
# MCP-HUNT3R installer for Kali / Debian / Ubuntu
set -e
echo -e "\033[31m\033[1m======================================\033[0m"
echo -e "\033[36m\033[1m        MCP-HUNT3R  v1.0.0\033[0m"
echo -e "\033[32m\033[1m  Verification-first MCP scanner\033[0m"
echo -e "\033[31m\033[1m======================================\033[0m"
echo -e "\033[33m\033[1mSelect an option:\033[0m"
echo -e "\033[36m\033[1m  1) Install MCP-HUNT3R\033[0m"
echo -e "\033[35m\033[1m  2) Run demo scan (poisoned example)\033[0m"
echo -e "\033[31m\033[1m  3) Exit\033[0m"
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
