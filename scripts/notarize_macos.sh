#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP="$ROOT/dist/Constraint Native.app"
ZIP="$ROOT/dist/ConstraintNative.zip"

if [[ ! -d "$APP" ]]; then
  "$ROOT/scripts/package_macos.sh" >/dev/null
fi

ditto -c -k --keepParent "$APP" "$ZIP"

if [[ -z "${CNA_NOTARY_PROFILE:-}" ]]; then
  echo "Created $ZIP"
  echo "Set CNA_NOTARY_PROFILE to submit with notarytool."
  exit 0
fi

xcrun notarytool submit "$ZIP" --keychain-profile "$CNA_NOTARY_PROFILE" --wait
xcrun stapler staple "$APP"
spctl -a -vv "$APP"
