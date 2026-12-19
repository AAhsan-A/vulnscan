#!/usr/bin/env bash
# One-command setup and launch for Linux and macOS.
#   chmod +x run.sh && ./run.sh
set -e
cd "$(dirname "$0")"

PY=python3
command -v "$PY" >/dev/null 2>&1 || PY=python

echo "[*] Installing vulnscan and its dependencies..."
$PY -m pip install -e . --quiet --disable-pip-version-check 2>/dev/null \
  || $PY -m pip install -e . --break-system-packages --quiet --disable-pip-version-check

echo "[*] Starting the vulnscan console..."
exec $PY -m vulnscan.web "$@"
