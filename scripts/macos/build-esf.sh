#!/usr/bin/env bash
# Build, sign, and (optionally) notarize the StealerShield EndpointSecurity sensor.
#
# Prerequisites:
#   - Xcode command line tools (swift build)
#   - An Apple Developer account with the EndpointSecurity client entitlement GRANTED
#     for your Team ID, and a matching provisioning profile installed.
#   - A "Developer ID Application" signing identity in your keychain.
#
# Usage:
#   SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" \
#   PROFILE=/path/to/StealerShieldESF.provisionprofile \
#   ./scripts/macos/build-esf.sh [--notarize --keychain-profile AC_PROFILE]
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PKG_DIR="$HERE/native/StealerShieldESF"
ENTITLEMENTS="$PKG_DIR/StealerShieldESF.entitlements"
BUILD_CONFIG="release"
OUT_DIR="$HERE/artifacts/macos"
BIN_NAME="stealershield-esf"

: "${SIGN_IDENTITY:?Set SIGN_IDENTITY to your 'Developer ID Application' identity}"

echo "==> Building ($BUILD_CONFIG)"
( cd "$PKG_DIR" && swift build -c "$BUILD_CONFIG" )
BUILT="$(cd "$PKG_DIR" && swift build -c "$BUILD_CONFIG" --show-bin-path)/StealerShieldESF"

mkdir -p "$OUT_DIR"
cp "$BUILT" "$OUT_DIR/$BIN_NAME"

echo "==> Embedding provisioning profile (if provided)"
if [[ -n "${PROFILE:-}" ]]; then
  # For a bare executable the profile is embedded via the __TEXT,__info_plist / codesign; most teams
  # ship ES as a system extension inside an app bundle instead. See README.md "Packaging options".
  echo "    NOTE: bare-executable profile embedding is limited; prefer the app+system-extension bundle."
fi

echo "==> Codesigning with hardened runtime + entitlements"
codesign --force --options runtime --timestamp \
  --sign "$SIGN_IDENTITY" \
  --entitlements "$ENTITLEMENTS" \
  "$OUT_DIR/$BIN_NAME"

echo "==> Verifying signature"
codesign --verify --verbose=2 "$OUT_DIR/$BIN_NAME"
codesign --display --entitlements - "$OUT_DIR/$BIN_NAME" | sed -n '1,40p'

if [[ "${1:-}" == "--notarize" ]]; then
  KEYCHAIN_PROFILE="${3:-AC_PROFILE}"
  echo "==> Notarizing (keychain profile: $KEYCHAIN_PROFILE)"
  ZIP="$OUT_DIR/$BIN_NAME.zip"
  ditto -c -k --keepParent "$OUT_DIR/$BIN_NAME" "$ZIP"
  xcrun notarytool submit "$ZIP" --keychain-profile "$KEYCHAIN_PROFILE" --wait
  echo "    A bare executable cannot be stapled; notarization is validated online at launch."
fi

echo "==> Done: $OUT_DIR/$BIN_NAME"
echo "    Install to /usr/local/stealershield/bin/ and load the LaunchDaemon (see native/StealerShieldESF/README.md)."
