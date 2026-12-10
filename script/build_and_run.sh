#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_NAME="ConstraintNative"
APP_BUNDLE="$ROOT/dist/Constraint Native.app"
PACKAGE_DIR="$ROOT/apps/macos/ConstraintNative"
MODE="${1:-}"
# Release metadata (scripts/release_candidate.sh sets these; local builds keep the defaults).
CNA_VERSION="${CNA_VERSION:-0.1.1}"
CNA_BUILD_NUMBER="${CNA_BUILD_NUMBER:-1}"
CNA_GIT_COMMIT="${CNA_GIT_COMMIT:-$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)}"
RUNTIME_URL="http://127.0.0.1:8765/health"

start_runtime_fallback() {
  if /usr/bin/curl -fsS "$RUNTIME_URL" >/dev/null 2>&1; then
    return
  fi
  local python="$ROOT/.venv/bin/python"
  if [[ ! -x "$python" ]]; then
    python="$(command -v python3)"
  fi
  CNA_SQLITE_PATH="$ROOT/.cna/runtime.sqlite3" \
  CNA_WORKSPACE_ROOT="$ROOT" \
  PYTHONPATH="$ROOT/services/runtime" \
  "$python" -m uvicorn runtime.api:app --app-dir "$ROOT/services/runtime" --host 127.0.0.1 --port 8765 \
    >/tmp/constraint-native-runtime.log 2>&1 &
}

if [[ "$MODE" != "--bundle-only" ]]; then
  pkill -x "$APP_NAME" >/dev/null 2>&1 || true
  pkill -f "uvicorn runtime.api:app.*--port 8765" >/dev/null 2>&1 || true
fi

cd "$PACKAGE_DIR"
swift build

BIN="$(swift build --show-bin-path)/$APP_NAME"
STRICT_RUNNER_BIN="$(swift build --show-bin-path)/ConstraintNativeStrictRunner"
rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"
cp "$BIN" "$APP_BUNDLE/Contents/MacOS/$APP_NAME"
cp "$STRICT_RUNNER_BIN" "$APP_BUNDLE/Contents/MacOS/ConstraintNativeStrictRunner"
printf "Constraint Native runtime sidecar bundle placeholder.\n" > "$APP_BUNDLE/Contents/Resources/RuntimeSidecar.txt"
/usr/bin/rsync -a --delete --exclude '__pycache__' --exclude '.pytest_cache' --exclude 'tests' --exclude '*.egg-info' "$ROOT/services/runtime" "$APP_BUNDLE/Contents/Resources/services/"
/usr/bin/rsync -a --delete --exclude '__pycache__' "$ROOT/plugins/" "$APP_BUNDLE/Contents/Resources/plugins/"
cp "$ROOT/scripts/install-runtime.sh" "$APP_BUNDLE/Contents/Resources/install-runtime.sh"
chmod 755 "$APP_BUNDLE/Contents/Resources/install-runtime.sh"
# The app's "Launch Behind Firewall" opens Terminal at the runtime root and runs ./bin/constraint-native,
# which needs scripts/cna_python.sh beside it.
mkdir -p "$APP_BUNDLE/Contents/Resources/bin" "$APP_BUNDLE/Contents/Resources/scripts"
cp "$ROOT/bin/constraint-native" "$APP_BUNDLE/Contents/Resources/bin/constraint-native"
cp "$ROOT/scripts/cna_python.sh" "$APP_BUNDLE/Contents/Resources/scripts/cna_python.sh"
chmod 755 "$APP_BUNDLE/Contents/Resources/bin/constraint-native" "$APP_BUNDLE/Contents/Resources/scripts/cna_python.sh"
cat > "$APP_BUNDLE/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key>
  <string>ConstraintNative</string>
  <key>CFBundleIdentifier</key>
  <string>app.constraintnative.agentos</string>
  <key>CFBundleName</key>
  <string>Constraint Native</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${CNA_VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${CNA_BUILD_NUMBER}</string>
  <key>CNAGitCommit</key>
  <string>${CNA_GIT_COMMIT}</string>
  <key>NSAppleEventsUsageDescription</key>
  <string>Constraint Native opens protected agent sessions in Terminal.</string>
  <key>LSMinimumSystemVersion</key>
  <string>14.0</string>
  <key>NSPrincipalClass</key>
  <string>NSApplication</string>
</dict>
</plist>
PLIST

if [[ "$MODE" == "--bundle-only" ]]; then
  echo "$APP_BUNDLE"
elif [[ "$MODE" == "--verify" ]]; then
  /usr/bin/open -n "$APP_BUNDLE"
  sleep 2
  start_runtime_fallback
  sleep 1
  pgrep -x "$APP_NAME" >/dev/null
  /usr/bin/curl -fsS "$RUNTIME_URL" >/dev/null
  echo "Constraint Native launched."
elif [[ "$MODE" == "--logs" || "$MODE" == "--telemetry" ]]; then
  /usr/bin/open -n "$APP_BUNDLE"
  /usr/bin/log stream --style compact --predicate 'process == "ConstraintNative"'
else
  /usr/bin/open -n "$APP_BUNDLE"
  sleep 2
  start_runtime_fallback
fi
