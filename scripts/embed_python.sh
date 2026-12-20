#!/usr/bin/env bash
# Run on an Apple silicon build machine, before signing the containing app.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
target="$root/dist/Constraint Native.app/Contents/Resources/python"
[[ "$(uname -s)" == Darwin && "$(uname -m)" == arm64 ]] || { echo "Build on Apple silicon." >&2; exit 1; }
command -v uv >/dev/null || { echo "Install uv on the build machine first." >&2; exit 1; }
cache="$root/dist/python-build"
version="${CNA_PYTHON_VERSION:-3.12.14}"
uv python install --no-bin --install-dir "$cache" "$version"
source_dir="$cache/cpython-$version-macos-aarch64-none"
[[ -x "$source_dir/bin/python3" && ! -e "$target" ]] || { echo "Expected a standalone interpreter at $source_dir and a fresh app bundle." >&2; exit 1; }
ditto "$source_dir" "$target"
export PYTHONDONTWRITEBYTECODE=1
packages="$("$target/bin/python3" -Is -c 'import sysconfig; print(sysconfig.get_path("purelib"))')"
[[ "$packages" == "$target/"* ]] || { echo "Interpreter is not relocatable." >&2; exit 1; }
uv pip install --python "$target/bin/python3" --target "$packages" --only-binary :all: --no-deps \
  -r "$root/services/runtime/requirements-runtime.lock"
identity="${CNA_DEVELOPER_ID_APPLICATION:--}"
while IFS= read -r -d '' item; do
  if /usr/bin/file -b "$item" | grep -q 'Mach-O'; then
    if [[ "$identity" == "-" ]]; then
      codesign --force --sign - "$item"
    else
      codesign --force --options runtime --timestamp --sign "$identity" "$item"
    fi
  fi
done < <(find "$target" -type f -print0)
PYTHONPATH="$root/dist/Constraint Native.app/Contents/Resources/services/runtime" \
  "$target/bin/python3" -Ps -c 'import runtime.pilot.launcher, fastapi, cryptography, uvicorn'
