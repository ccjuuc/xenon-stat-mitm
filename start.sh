#!/usr/bin/env bash
# One-shot on macOS/Linux (browser path still Windows-style by default —
# pass --browser=/path/to/app if needed).
set -euo pipefail
cd "$(dirname "$0")"
if command -v python3 >/dev/null 2>&1; then PY=python3
elif command -v python >/dev/null 2>&1; then PY=python
else echo "[ERROR] python3 not found" >&2; exit 1
fi
exec "$PY" xl_stat_mitm.py start "$@"
