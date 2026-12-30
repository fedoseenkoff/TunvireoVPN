#!/usr/bin/env bash
set -euo pipefail

# Builds a compressed, verified macOS .dmg installer for Tunvireo VPN.
# Usage: bash Packaging/macos/build_dmg.sh [path/to/TunvireoVPN.app]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "Error: build_dmg.sh must run on macOS." >&2
    exit 1
fi

for tool in hdiutil ditto codesign lipo shasum; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "Error: required build tool '${tool}' is not installed." >&2
        exit 1
    fi
done

APP_BUNDLE="${1:-${REPO_ROOT}/build/TunvireoVPN.app}"
if [[ ! -d "${APP_BUNDLE}" ]]; then
    echo "Error: app bundle not found: ${APP_BUNDLE}" >&2
    exit 1
fi

APP_NAME="$(basename "${APP_BUNDLE}" .app)"
APP_EXEC="${APP_BUNDLE}/Contents/MacOS/${APP_NAME}"
INFO_PLIST="${APP_BUNDLE}/Contents/Info.plist"

if [[ ! -f "${APP_EXEC}" ]]; then
    echo "Error: app executable not found: ${APP_EXEC}" >&2
    exit 1
fi

if [[ -z "${APP_VERSION:-}" ]]; then
    if [[ -f "${INFO_PLIST}" && -x /usr/libexec/PlistBuddy ]]; then
        APP_VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "${INFO_PLIST}" 2>/dev/null || true)"
    fi
fi
if [[ -z "${APP_VERSION:-}" && -f "${REPO_ROOT}/VERSION" ]]; then
    APP_VERSION="$(tr -d '[:space:]' < "${REPO_ROOT}/VERSION")"
fi
APP_VERSION="${APP_VERSION:-1.0.0}"

ARCH_LIST="$(lipo -archs "${APP_EXEC}" | xargs)"
ARCH_COUNT="$(wc -w <<< "${ARCH_LIST}" | tr -d '[:space:]')"
if [[ "${ARCH_COUNT}" -gt 1 ]]; then
    DMG_ARCH="universal"
elif [[ -n "${ARCH_LIST}" ]]; then
    DMG_ARCH="${ARCH_LIST}"
else
    DMG_ARCH="$(uname -m)"
fi

VOLUME_NAME="${VOLUME_NAME:-Tunvireo VPN}"
OUT_DMG="${OUT_DMG:-${REPO_ROOT}/build/${APP_NAME}-${APP_VERSION}-${DMG_ARCH}.dmg}"

echo "Verifying source app bundle signature: ${APP_BUNDLE}"
codesign --verify --deep --strict "${APP_BUNDLE}"

# Match build_app.sh signing contract: prefer explicit SIGN_IDENTITY, else detect a valid identity.
SIGN_ID="${SIGN_IDENTITY:-}"
if [[ -z "${SIGN_ID}" ]]; then
    DETECTED="$(security find-identity -v -p codesigning 2>/dev/null | sed -n 's/.*"\(Developer ID Application:[^"]*\)".*/\1/p' | head -n 1 || true)"
    if [[ -z "${DETECTED}" ]]; then
        DETECTED="$(security find-identity -v -p codesigning 2>/dev/null | sed -n 's/.*"\(Apple Development:[^"]*\)".*/\1/p' | head -n 1 || true)"
    fi
    if [[ -n "${DETECTED}" ]]; then
        SIGN_ID="${DETECTED}"
    fi
fi

if [[ -z "${SIGN_ID}" || "${SIGN_ID}" = "-" ]]; then
    if [[ "${ALLOW_ADHOC_DEV:-0}" = "1" ]]; then
        SIGN_ID="-"
        echo "Warning (ALLOW_ADHOC_DEV=1): skipping DMG signing for ad-hoc development build." >&2
    else
        echo "Error: no valid signing identity found for DMG. Set SIGN_IDENTITY or ALLOW_ADHOC_DEV=1 (dev only)." >&2
        exit 1
    fi
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/tunvireo-dmg.XXXXXX")"
STAGE_DIR="${WORK_DIR}/stage"
VERIFY_MNT="${WORK_DIR}/mnt"
MOUNTED=0

unmount_verify() {
    if [[ "${MOUNTED}" -eq 1 ]]; then
        if ! diskutil eject "${VERIFY_MNT}" >/dev/null 2>&1; then
            hdiutil detach "${VERIFY_MNT}" -force >/dev/null 2>&1 || true
        fi
        MOUNTED=0
    fi
}

cleanup() {
    unmount_verify
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

mkdir -p "${STAGE_DIR}"
echo "Staging ${APP_NAME}.app and /Applications symlink..."
ditto "${APP_BUNDLE}" "${STAGE_DIR}/${APP_NAME}.app"
ln -s /Applications "${STAGE_DIR}/Applications"

mkdir -p "$(dirname "${OUT_DMG}")"
rm -f "${OUT_DMG}"

echo "Creating compressed DMG: ${OUT_DMG}"
hdiutil create \
    -volname "${VOLUME_NAME}" \
    -srcfolder "${STAGE_DIR}" \
    -ov \
    -format UDZO \
    -imagekey zlib-level=9 \
    "${OUT_DMG}"

if [[ "${SIGN_ID}" != "-" ]]; then
    echo "Signing DMG with identity: ${SIGN_ID}"
    codesign --force --sign "${SIGN_ID}" "${OUT_DMG}"
    codesign --verify --verbose=2 "${OUT_DMG}"
fi

echo "Verifying DMG integrity..."
hdiutil verify "${OUT_DMG}"

echo "Mounting DMG read-only to verify contents..."
if diskutil image attach --readOnly --nobrowse --mountPoint "${VERIFY_MNT}" "${OUT_DMG}" >/dev/null 2>&1; then
    MOUNTED=1
else
    mkdir -p "${VERIFY_MNT}"
    hdiutil attach -readonly -nobrowse -mountpoint "${VERIFY_MNT}" "${OUT_DMG}" >/dev/null
    MOUNTED=1
fi

if [[ ! -d "${VERIFY_MNT}/${APP_NAME}.app" ]]; then
    echo "Error: ${APP_NAME}.app is missing inside mounted DMG." >&2
    exit 1
fi
if [[ ! -L "${VERIFY_MNT}/Applications" || "$(readlink "${VERIFY_MNT}/Applications")" != "/Applications" ]]; then
    echo "Error: Applications -> /Applications symlink is missing or invalid inside mounted DMG." >&2
    exit 1
fi

echo "Verifying signature of ${APP_NAME}.app inside mounted DMG..."
codesign --verify --deep --strict "${VERIFY_MNT}/${APP_NAME}.app"

SPDX_PATH="${APP_BUNDLE}.spdx.json"
if [[ -f "${SPDX_PATH}" ]] && command -v python3 >/dev/null 2>&1; then
    echo "Verifying package inventory and legal documents inside mounted DMG..."
    python3 "${REPO_ROOT}/scripts/verify_package.py" \
        --stage "${VERIFY_MNT}/${APP_NAME}.app/Contents" \
        --legal "${VERIFY_MNT}/${APP_NAME}.app/Contents/Resources/Legal" \
        --inventory "${SPDX_PATH}" \
        --platform macos
fi

unmount_verify

ls -lh "${OUT_DMG}"
shasum -a 256 "${OUT_DMG}"
echo "Done: ${OUT_DMG}"
