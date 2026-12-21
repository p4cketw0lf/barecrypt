#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="$ROOT_DIR/build"
DIST_DIR="$ROOT_DIR/dist"
APP_BUNDLE="$BUILD_DIR/BareCrypt.app"
VERSION="${1:-1.0.0}"
DMG_NAME="BareCrypt-${VERSION}-arm64.dmg"
DMG_PATH="$DIST_DIR/$DMG_NAME"
SIGN_IDENTITY="${SIGN_IDENTITY:-Developer ID Application: Thomas Johnston (W37SLDEZAK)}"
NOTARY_PROFILE="${NOTARY_PROFILE:-FolioRunNotary}"
SKIP_NOTARIZE="${SKIP_NOTARIZE:-0}"

"$ROOT_DIR/scripts/build_app.sh"

echo "==> Staging drag-and-drop DMG layout..."
STAGING="$BUILD_DIR/dmg-staging"
rm -rf "$STAGING" "$DMG_PATH"
mkdir -p "$STAGING" "$DIST_DIR"

cp -R "$APP_BUNDLE" "$STAGING/BareCrypt.app"
ln -s /Applications "$STAGING/Applications"

echo "==> Creating $DMG_NAME..."
hdiutil create \
    -volname "BareCrypt ${VERSION}" \
    -srcfolder "$STAGING" \
    -ov \
    -format UDZO \
    "$DMG_PATH"

echo "==> Signing DMG..."
codesign --force --timestamp --sign "$SIGN_IDENTITY" "$DMG_PATH"

if [[ "$SKIP_NOTARIZE" != "1" ]]; then
    echo "==> Submitting DMG for Apple notarization (profile: $NOTARY_PROFILE)..."
    xcrun notarytool submit "$DMG_PATH" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$DMG_PATH"
    xcrun stapler validate "$DMG_PATH"
else
    echo "==> Skipping notarization (SKIP_NOTARIZE=1)."
fi

rm -rf "$STAGING"
echo "==> Packaged: $DMG_PATH"
