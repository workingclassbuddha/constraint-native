#!/usr/bin/env bash
# Local testing only. Production packages use pilot_installer.sh and Developer ID.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
export CNA_EMBED_PYTHON=1
unset CNA_DEVELOPER_ID_APPLICATION
./scripts/package_macos.sh
stage="$(mktemp -d "${TMPDIR:-/tmp}/constraint-preview.XXXXXX")"
mkdir "$stage/image" "$stage/empty home"
app="$stage/image/Constraint Native.app"
ditto "dist/Constraint Native.app" "$app"
resources="$app/Contents/Resources"
# Use only the relocated bundle, with an empty home, no developer PATH or virtualenv.
(
  cd "$stage/empty home"
  clean=(/usr/bin/env -i "HOME=$PWD" PATH=/usr/bin:/bin PYTHONDONTWRITEBYTECODE=1
    "PYTHONPATH=$resources/services/runtime" "$resources/python/bin/python3" -Ps)
  "${clean[@]}" -m runtime.pilot status <<< '{}'
  "${clean[@]}" -m runtime.cli demo first-proof
  "${clean[@]}" -m runtime.pilot demo > demo.json
  "${clean[@]}" -c 'import json; r = json.load(open("demo.json")); assert r["demo"]["unchanged"] == r["demo"]["total"] == 6 and len(r["blocked"]) == 1'
)
codesign --verify --deep --strict "$app"
ln -s /Applications "$stage/image/Applications"
cat > "$stage/image/Read me.txt" <<'EOF'
Constraint Native • Apple silicon developer preview

Drag Constraint Native to Applications. This preview is ad-hoc signed and has
not been notarized by Apple. Gatekeeper may prevent it from opening. For a
managed Mac, use the signed installer approved by your administrator.

Keep real business data out of pilot testing.
EOF
name=Constraint-Native-Preview-arm64
hdiutil create -ov -volname 'Constraint Native Preview' -fs HFS+ -format UDZO -srcfolder "$stage/image" "dist/$name.dmg"
hdiutil verify "dist/$name.dmg"
(cd dist && shasum -a 256 "$name.dmg" > "$name.dmg.sha256")
