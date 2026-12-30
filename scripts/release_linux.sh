#!/usr/bin/env bash
set -euo pipefail
mkdir -p release-assets
cp build/tunvireo-vpn_*.deb release-assets/
cd release-assets
packages=(*.deb)
[[ ${#packages[@]} -eq 1 ]]
cp "../build/deb/${packages[0]%.deb}/usr/share/doc/tunvireo-vpn/SBOM.spdx.json" "linux-$(dpkg --print-architecture).spdx.json"
sha256sum "${packages[0]}" > "${packages[0]}.sha256"
if [[ -z "$RELEASE_GPG_KEY_BASE64" ]]; then
    [[ "${REQUIRE_RELEASE_SIGNING:-}" != true ]] || { echo "Linux signing required" >&2; exit 1; }
else
    export GNUPGHOME="$(mktemp -d)"
    trap 'gpgconf --kill gpg-agent || true; rm -rf "$GNUPGHOME"' EXIT
    chmod 700 "$GNUPGHOME"
    printf %s "$RELEASE_GPG_KEY_BASE64" | base64 -d | gpg --batch --import
    printf '%s\n' "$RELEASE_GPG_PASSPHRASE" | gpg --batch --pinentry-mode loopback --passphrase-fd 0 --armor --detach-sign "${packages[0]}.sha256"
    gpg --verify "${packages[0]}.sha256.asc" "${packages[0]}.sha256"
fi
