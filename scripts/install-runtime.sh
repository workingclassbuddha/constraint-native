#!/usr/bin/env bash
# Install the Constraint Native runtime for the current macOS user.
#
# The packaged app ships the runtime's Python sources but not a Python interpreter or its packages.
# This script creates a private virtual environment with the pinned dependencies in
#   ~/Library/Application Support/ConstraintNative Runtime/.venv
# which the app uses on its next launch. It changes nothing outside that folder, needs no admin
# rights, and is safe to run again (it rebuilds the environment from scratch each time).
#
# Prerequisite: Python 3.11 or newer (python.org installer or Homebrew). Apple's /usr/bin/python3 is 3.9
# and is not supported.
#
# Overrides: CNA_PYTHON=<python3.11+>, CNA_RUNTIME_HOME=<folder>.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Inside the app bundle this script sits in Contents/Resources next to services/; in a checkout it is in scripts/.
if [[ -f "$HERE/services/runtime/requirements-runtime.lock" ]]; then
  SOURCE="$HERE"
else
  SOURCE="$(cd "$HERE/.." && pwd)"
fi
LOCK="$SOURCE/services/runtime/requirements-runtime.lock"
RUNTIME_HOME="${CNA_RUNTIME_HOME:-$HOME/Library/Application Support/ConstraintNative Runtime}"

if [[ ! -f "$LOCK" ]]; then
  echo "error: cannot find services/runtime/requirements-runtime.lock next to this script ($HERE)" >&2
  exit 2
fi

find_python() {
  local candidate
  for candidate in "${CNA_PYTHON:-}" \
    /opt/homebrew/bin/python3 \
    /usr/local/bin/python3 \
    /Library/Frameworks/Python.framework/Versions/Current/bin/python3 \
    "$(command -v python3 2>/dev/null || true)"; do
    [[ -n "$candidate" && -x "$candidate" ]] || continue
    if "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
      echo "$candidate"
      return 0
    fi
  done
  return 1
}

if ! PYTHON="$(find_python)"; then
  echo "error: Python 3.11 or newer was not found." >&2
  echo "Install it from https://www.python.org/downloads/macos/ or with 'brew install python@3.11', then run this again." >&2
  echo "(Apple's /usr/bin/python3 is 3.9 and is not supported.)" >&2
  exit 3
fi

echo "Python:        $PYTHON ($("$PYTHON" -c 'import platform; print(platform.python_version())'))"
echo "Runtime home:  $RUNTIME_HOME"

mkdir -p "$RUNTIME_HOME"
chmod 700 "$RUNTIME_HOME"

# Stage the sources the same way the app does on launch, so the runtime can also be checked from Terminal.
for name in services plugins bin; do
  if [[ -d "$SOURCE/$name" ]]; then
    /usr/bin/rsync -a --delete --exclude '__pycache__' --exclude '.pytest_cache' --exclude 'tests' --exclude '*.egg-info' \
      "$SOURCE/$name/" "$RUNTIME_HOME/$name/"
  fi
done
# bin/constraint-native needs scripts/cna_python.sh beside it (in a checkout, scripts/ also holds release tooling).
mkdir -p "$RUNTIME_HOME/scripts"
cp "$SOURCE/scripts/cna_python.sh" "$RUNTIME_HOME/scripts/cna_python.sh"
chmod 755 "$RUNTIME_HOME/scripts/cna_python.sh"

"$PYTHON" -m venv --clear "$RUNTIME_HOME/.venv"
"$RUNTIME_HOME/.venv/bin/python" -m pip install --quiet --disable-pip-version-check --no-input \
  --only-binary=:all: --require-virtualenv --no-deps -r "$LOCK"
"$RUNTIME_HOME/.venv/bin/python" -m pip check

"$RUNTIME_HOME/.venv/bin/python" -c 'import cryptography, fastapi, pydantic, uvicorn; print("Dependencies: ok (cryptography", cryptography.__version__ + ", fastapi", fastapi.__version__ + ", uvicorn", uvicorn.__version__ + ")")'
echo "Runtime installed. Open Constraint Native (or click Start Runtime, the play button, if it is already open)."
