#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP="$ROOT/dist/Constraint Native.app"
ENTITLEMENTS="$ROOT/apps/macos/ConstraintNative/Support/ConstraintNative.entitlements"
IDENTITY="${CNA_DEVELOPER_ID_APPLICATION:-}"

"$ROOT/script/build_and_run.sh" --bundle-only >/dev/null

if [[ "${CNA_EMBED_PYTHON:-0}" == 1 ]]; then
  "$ROOT/scripts/embed_python.sh"
fi

if [[ ! -x "$APP/Contents/MacOS/ConstraintNativeStrictRunner" ]]; then
  echo "ConstraintNativeStrictRunner missing from app bundle" >&2
  exit 1
fi

if [[ -n "$IDENTITY" ]]; then
  codesign --force --options runtime --timestamp --sign "$IDENTITY" "$APP/Contents/MacOS/ConstraintNativeStrictRunner"
  codesign --force --options runtime --timestamp --entitlements "$ENTITLEMENTS" --sign "$IDENTITY" "$APP"
else
  codesign --force --sign - "$APP/Contents/MacOS/ConstraintNativeStrictRunner"
  codesign --force --sign - "$APP"
fi

codesign -dvvv --entitlements :- "$APP"
spctl -a -vv "$APP" || true
echo "$APP"
