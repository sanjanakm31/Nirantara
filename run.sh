#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
command -v python3 >/dev/null 2>&1 || { echo "Python 3.11+ is required."; exit 1; }
python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,11) else 1)' || { echo "Python 3.11+ is required."; exit 1; }
if [[ ! -x .venv/bin/python ]]; then python3 -m venv .venv; fi
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
export NIRANTARA_HOST=127.0.0.1
export NIRANTARA_PORT=8765
export NIRANTARA_DEMO_MODE=true
export NIRANTARA_COOKIE_SECURE=false
export NIRANTARA_SECRET_KEY="${NIRANTARA_SECRET_KEY:-local-development-only-change-before-deployment}"
python_cmd=".venv/bin/python"
if command -v xdg-open >/dev/null 2>&1; then (sleep 2; xdg-open http://127.0.0.1:8765 >/dev/null 2>&1 || true) &
elif command -v open >/dev/null 2>&1; then (sleep 2; open http://127.0.0.1:8765 >/dev/null 2>&1 || true) & fi
exec "$python_cmd" -m uvicorn app:app --host 127.0.0.1 --port 8765
