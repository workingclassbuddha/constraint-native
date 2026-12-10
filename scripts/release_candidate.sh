#!/usr/bin/env bash
# Build a versioned macOS release candidate: dist/ConstraintNative-<version>-<commit>-macos.zip + .sha256.
#
#   CNA_VERSION=0.1.1 CNA_BUILD_NUMBER=2 ./scripts/release_candidate.sh
#
# Signs with CNA_DEVELOPER_ID_APPLICATION when set (Developer ID + hardened runtime), otherwise ad-hoc.
# Submits for notarization and staples when CNA_NOTARY_PROFILE is also set. Records the Gatekeeper
# verdict of the exact app that went into the zip. Refuses a dirty working tree so the zip maps to a commit.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -n "$(git status --porcelain --untracked-files=no)" && "${CNA_ALLOW_DIRTY:-}" != "1" ]]; then
  echo "error: tracked files have uncommitted changes; commit first (or CNA_ALLOW_DIRTY=1 for a throwaway build)" >&2
  exit 2
fi

export CNA_VERSION="${CNA_VERSION:-0.1.1}"
export CNA_BUILD_NUMBER="${CNA_BUILD_NUMBER:-1}"
export CNA_GIT_COMMIT="$(git rev-parse --short=12 HEAD)"
APP="$ROOT/dist/Constraint Native.app"
NAME="ConstraintNative-${CNA_VERSION}-b${CNA_BUILD_NUMBER}-${CNA_GIT_COMMIT}-macos"
ZIP="$ROOT/dist/$NAME.zip"
REPORT="$ROOT/dist/$NAME.release.txt"

"$ROOT/scripts/package_macos.sh" >/dev/null

if [[ -n "${CNA_DEVELOPER_ID_APPLICATION:-}" && -n "${CNA_NOTARY_PROFILE:-}" ]]; then
  ditto -c -k --keepParent "$APP" "$ZIP"
  xcrun notarytool submit "$ZIP" --keychain-profile "$CNA_NOTARY_PROFILE" --wait
  xcrun stapler staple "$APP"
  rm -f "$ZIP"
fi

ditto -c -k --keepParent "$APP" "$ZIP"
(cd "$ROOT/dist" && shasum -a 256 "$NAME.zip" > "$NAME.zip.sha256")

{
  echo "artifact:   $NAME.zip"
  echo "sha256:     $(cut -d' ' -f1 "$ZIP.sha256")"
  echo "commit:     $(git rev-parse HEAD)"
  echo "version:    $CNA_VERSION (build $CNA_BUILD_NUMBER)"
  echo "built:      $(date -u +%Y-%m-%dT%H:%M:%SZ) on macOS $(sw_vers -productVersion) $(uname -m)"
  echo "signing:    ${CNA_DEVELOPER_ID_APPLICATION:-ad-hoc (no Developer ID)}"
  echo "notarized:  $([[ -n "${CNA_NOTARY_PROFILE:-}" && -n "${CNA_DEVELOPER_ID_APPLICATION:-}" ]] && echo yes || echo no)"
  echo "--- codesign --verify --deep --strict"
  codesign --verify --deep --strict --verbose=2 "$APP" 2>&1 || true
  echo "--- spctl --assess --type execute"
  spctl --assess --type execute -vv "$APP" 2>&1 || true
} | tee "$REPORT"
echo "$ZIP"
