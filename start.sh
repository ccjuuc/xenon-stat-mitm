#!/usr/bin/env bash
# One-shot on macOS/Linux (browser path still Windows-style by default —
# pass --browser=/path/to/app if needed).
set -euo pipefail
cd "$(dirname "$0")"
check_python() {
  "$1" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)' >/dev/null 2>&1
}

PY="${XL_STAT_PYTHON:-}"
if [[ -n "$PY" ]]; then
  : # Honor an explicit interpreter; validation below reports an invalid choice.
elif [[ -x .venv/bin/python ]]; then
  PY=.venv/bin/python
elif [[ -x .venv/Scripts/python.exe ]]; then
  PY=.venv/Scripts/python.exe
else
  for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 && check_python "$candidate"; then
      PY="$candidate"
      break
    fi
  done
fi

if [[ -z "$PY" ]] || ! check_python "$PY"; then
  echo '[ERROR] Need Python 3.12+. Install it, set XL_STAT_PYTHON, or recreate .venv.' >&2
  exit 1
fi
echo "Using: $PY"
exec "$PY" xl_stat_mitm.py start "$@"
