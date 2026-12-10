#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

cd "$ROOT"

echo "== Constraint Native release acceptance =="
npm run release:check
"$ROOT/scripts/notarize_macos.sh"

APP="$ROOT/dist/Constraint Native.app"
echo "== Acceptance complete =="
echo "App bundle: $APP"
echo "Strict runner: $APP/Contents/MacOS/ConstraintNativeStrictRunner"
echo "Proof smoke artifacts: $ROOT/.cna/release-smoke.*"
