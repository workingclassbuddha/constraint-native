#!/usr/bin/env bash
# Signed distribution only. Do not fall back to an ad-hoc build or unsigned installer.
set -euo pipefail
: "${CNA_DEVELOPER_ID_APPLICATION:?Set the Developer ID Application identity}"
: "${CNA_DEVELOPER_ID_INSTALLER:?Set the Developer ID Installer identity}"
: "${CNA_NOTARY_PROFILE:?Set a notarytool Keychain profile}"
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
export CNA_EMBED_PYTHON=1
./scripts/release_candidate.sh
app="$root/dist/Constraint Native.app"
pkg="$root/dist/ConstraintNative-$(git rev-parse --short=12 HEAD).pkg"
codesign --verify --deep --strict "$app"
xcrun stapler validate "$app"
pkgbuild --component "$app" --install-location /Applications --sign "$CNA_DEVELOPER_ID_INSTALLER" "$pkg"
xcrun notarytool submit "$pkg" --keychain-profile "$CNA_NOTARY_PROFILE" --wait
xcrun stapler staple "$pkg"
xcrun stapler validate "$pkg"
spctl --assess --type install -vv "$pkg"
shasum -a 256 "$pkg" > "$pkg.sha256"
echo "$pkg"
