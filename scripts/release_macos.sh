#!/usr/bin/env bash
set -euo pipefail
mkdir -p release-assets
if [[ -z "$MACOS_CERTIFICATE_BASE64" ]]; then
    [[ "${RELEASE_PUBLISH:-}" != true ]] || { echo "macOS signing required" >&2; exit 1; }
    ALLOW_ADHOC_DEV=1 SIGN_IDENTITY=- bash build_app.sh
else
    : "${MACOS_CERTIFICATE_PASSWORD:?}" "${MACOS_SIGN_IDENTITY:?}" "${MACOS_NOTARY_KEY_BASE64:?}" "${MACOS_NOTARY_KEY_ID:?}" "${MACOS_NOTARY_ISSUER:?}"
    signing_dir="$(mktemp -d)"
    keychain="$signing_dir/release.keychain-db"
    cleanup() {
        security delete-keychain "$keychain" >/dev/null 2>&1 || true
        rm -rf "$signing_dir"
    }
    trap cleanup EXIT
    chmod 700 "$signing_dir"
    printf %s "$MACOS_CERTIFICATE_BASE64" | base64 -D > "$signing_dir/signing.p12"
    printf %s "$MACOS_NOTARY_KEY_BASE64" | base64 -D > "$signing_dir/notary.p8"
    password="$(openssl rand -hex 32)"
    security create-keychain -p "$password" "$keychain"
    security set-keychain-settings -lut 21600 "$keychain"
    security unlock-keychain -p "$password" "$keychain"
    security import "$signing_dir/signing.p12" -k "$keychain" -P "$MACOS_CERTIFICATE_PASSWORD" -T /usr/bin/codesign
    security set-key-partition-list -S apple-tool:,apple: -s -k "$password" "$keychain" >/dev/null
    security list-keychains -d user -s "$keychain"
    SIGN_IDENTITY="$MACOS_SIGN_IDENTITY" bash build_app.sh
    dmg=(build/TunvireoVPN-*.dmg)
    [[ ${#dmg[@]} -eq 1 ]]
    xcrun notarytool submit "${dmg[0]}" --key "$signing_dir/notary.p8" --key-id "$MACOS_NOTARY_KEY_ID" --issuer "$MACOS_NOTARY_ISSUER" --wait
    xcrun stapler staple "${dmg[0]}"
    xcrun stapler validate "${dmg[0]}"
    codesign --verify --strict "${dmg[0]}"
fi
cp build/TunvireoVPN-*.dmg release-assets/
cp build/TunvireoVPN.app.spdx.json release-assets/macos-arm64.spdx.json
