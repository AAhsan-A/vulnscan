#!/usr/bin/env bash
# One-shot installer for Kali / Debian / Ubuntu. Installs every scanner plus
# vulnscan itself, then tells you how to launch the dashboard.
set -e

echo "[*] vulnscan installer"

if ! command -v apt-get >/dev/null 2>&1; then
  echo "    This script targets Debian-based systems (Kali/Ubuntu)."
  echo "    On other systems install the scanners manually and run: pip install -e ."
  exit 1
fi

echo "[*] Installing scanners and libraries (sudo required)..."
sudo apt-get update
sudo apt-get install -y \
  nmap nikto sslscan whatweb \
  openssl dnsutils bsdextrautils git python3-pip \
  libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf-2.0-0

# nuclei is in the Kali repos; best effort elsewhere.
sudo apt-get install -y nuclei 2>/dev/null || echo "    (nuclei not in apt here; install from projectdiscovery if you want it)"

# testssl.sh
if [ ! -x "$HOME/tools/testssl/testssl.sh" ]; then
  echo "[*] Fetching testssl.sh ..."
  mkdir -p "$HOME/tools"
  git clone --depth 1 https://github.com/testssl/testssl.sh "$HOME/tools/testssl"
fi

echo "[*] Installing vulnscan (Python package)..."
pip install -e . 2>/dev/null || pip install -e . --break-system-packages

echo
echo "[*] Done."
echo "    Launch the dashboard with:   python3 -m vulnscan.web"
echo "    Then open  http://127.0.0.1:8000"
echo "    Check tools with:            vulnscan list-tools"
