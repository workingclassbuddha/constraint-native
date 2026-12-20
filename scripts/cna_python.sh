#!/usr/bin/env sh
set -eu

if [ -n "${CNA_PYTHON:-}" ]; then
  exec "$CNA_PYTHON" "$@"
fi

if [ -f "scripts/embedded-python" ]; then
  IFS= read -r embedded < scripts/embedded-python
  export PYTHONDONTWRITEBYTECODE=1
  exec "$embedded" "$@"
fi

if [ -x ".venv/bin/python" ]; then
  exec ".venv/bin/python" "$@"
fi

if command -v python3 >/dev/null 2>&1; then
  exec python3 "$@"
fi

if command -v python >/dev/null 2>&1; then
  exec python "$@"
fi

echo "No Python runtime found. Set CNA_PYTHON or install python3." >&2
exit 127
