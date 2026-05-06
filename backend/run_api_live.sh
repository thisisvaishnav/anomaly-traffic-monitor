#!/usr/bin/env bash
# Run API with live Wi‑Fi/NIC capture. Uses backend/venv so sudo sees the same
# packages as a normal `pip install -r requirements.txt` (sudo plain `python`
# often points at system Python without numpy).
set -euo pipefail
BACKEND_ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$BACKEND_ROOT"
PY="${BACKEND_ROOT}/venv/bin/python"
if [[ ! -x "$PY" ]]; then
  echo "Missing ${PY}. Create the venv and install deps:" >&2
  echo "  python3 -m venv venv && ./venv/bin/pip install -r requirements.txt" >&2
  exit 1
fi
export USE_LIVE_WIFI_CAPTURE="${USE_LIVE_WIFI_CAPTURE:-1}"
exec sudo -E "$PY" src/api_server.py "$@"
