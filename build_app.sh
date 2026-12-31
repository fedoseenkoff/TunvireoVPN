#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "${SCRIPT_DIR}"

APP_NAME="TunvireoVPN"
HELPER_NAME="TunvireoVPNHelper"
HELPER_PLIST="com.fedoseenkoff.TunvireoVPN.helper.plist"
BUNDLE_DIR="build/${APP_NAME}.app"
CONTENTS_DIR="${BUNDLE_DIR}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
FRAMEWORKS_DIR="${CONTENTS_DIR}/Frameworks"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"
DAEMONS_DIR="${CONTENTS_DIR}/Library/LaunchDaemons"
MIN_SUPPORTED_MACOS="27.2"

# NEW-07: Prefer vendored prefix, allow OPENCONNECT_PREFIX override, fallback to Homebrew for dev
if [ -n "${OPENCONNECT_PREFIX:-}" ]; then
    DEP_PREFIX="${OPENCONNECT_PREFIX}"
elif [ -f "$(pwd)/Vendor/libopenconnect/lib/libopenconnect.5.dylib" ]; then
    DEP_PREFIX="$(pwd)/Vendor/libopenconnect"
else
    DEP_PREFIX="/opt/homebrew"
fi

LIBOPENCONNECT_DYLIB="${DEP_PREFIX}/lib/libopenconnect.5.dylib"
VPNC_SCRIPT_SRC="${DEP_PREFIX}/etc/vpnc/vpnc-script"
if [ ! -f "${VPNC_SCRIPT_SRC}" ] && [ -f "/opt/homebrew/etc/vpnc/vpnc-script" ]; then
    VPNC_SCRIPT_SRC="/opt/homebrew/etc/vpnc/vpnc-script"
fi

echo "Using OpenConnect dependency prefix: ${DEP_PREFIX}"
echo "Building ${APP_NAME} and ${HELPER_NAME} (release)..."
OPENCONNECT_PREFIX="${DEP_PREFIX}" swift build -c release --product "${APP_NAME}"
OPENCONNECT_PREFIX="${DEP_PREFIX}" swift build -c release --product "${HELPER_NAME}"

BIN_DIR="$(OPENCONNECT_PREFIX="${DEP_PREFIX}" swift build -c release --show-bin-path)"
APP_BIN="${BIN_DIR}/${APP_NAME}"
HELPER_BIN="${BIN_DIR}/${HELPER_NAME}"

if [ ! -f "${APP_BIN}" ]; then
    echo "Error: built app binary not found at ${APP_BIN}" >&2
    exit 1
fi
if [ ! -f "${HELPER_BIN}" ]; then
    echo "Error: built helper binary not found at ${HELPER_BIN}" >&2
    exit 1
fi

echo "Assembling app bundle at ${BUNDLE_DIR}..."
rm -rf "${BUNDLE_DIR}"
mkdir -p "${MACOS_DIR}" "${FRAMEWORKS_DIR}" "${RESOURCES_DIR}" "${DAEMONS_DIR}"

cp "${APP_BIN}" "${MACOS_DIR}/${APP_NAME}"
chmod 755 "${MACOS_DIR}/${APP_NAME}"

cp "${HELPER_BIN}" "${MACOS_DIR}/${HELPER_NAME}"
chmod 755 "${MACOS_DIR}/${HELPER_NAME}"

if [ -f "${VPNC_SCRIPT_SRC}" ]; then
    cp -L "${VPNC_SCRIPT_SRC}" "${RESOURCES_DIR}/vpnc-script"
    chmod 755 "${RESOURCES_DIR}/vpnc-script"
    python3 scripts/record_macos_dependency.py "${VPNC_SCRIPT_SRC}" vpnc-script "${RESOURCES_DIR}/Legal/DependencyProvenance"
else
    echo "Error: vpnc-script not found at ${VPNC_SCRIPT_SRC}" >&2
    exit 1
fi

if [ ! -f "${LIBOPENCONNECT_DYLIB}" ]; then
    echo "Error: libopenconnect not found at ${LIBOPENCONNECT_DYLIB}" >&2
    exit 1
fi

echo "Bundling libopenconnect and transitive dylibs..."
python3 - "${LIBOPENCONNECT_DYLIB}" "${FRAMEWORKS_DIR}" "${MACOS_DIR}/${HELPER_NAME}" "${DEP_PREFIX}" "${RESOURCES_DIR}/Legal/DependencyProvenance" << 'PYEOF'
import os
import re
import shutil
import subprocess
import sys
from collections import deque
from pathlib import Path
sys.path.insert(0, "scripts")
from record_macos_dependency import record_dependency

root_dylib = sys.argv[1]
frameworks_dir = sys.argv[2]
helper_bin = sys.argv[3]
dep_prefix = sys.argv[4].rstrip("/")
provenance_dir = Path(sys.argv[5])

def get_deps(macho_path):
    out = subprocess.check_output(["otool", "-L", macho_path], text=True)
    deps = []
    for line in out.splitlines()[1:]:
        stripped = line.strip()
        if not stripped:
            continue
        deps.append(stripped.split(" (")[0])
    return deps

def is_non_system_dep(dep):
    return (
        dep.startswith("/opt/homebrew/")
        or dep.startswith("/usr/local/Cellar/")
        or dep.startswith(dep_prefix + "/")
    )

def resolve_dep_path(dep, owner_real):
    if dep.startswith("@loader_path/"):
        return os.path.join(os.path.dirname(owner_real), dep.split("@loader_path/", 1)[1])
    if dep.startswith("@rpath/"):
        candidate = os.path.join(dep_prefix, "lib", dep.split("@rpath/", 1)[1])
        if os.path.exists(candidate):
            return candidate
    return dep

copied = {}
queue = deque()
queue.append((root_dylib, None))
for dep in get_deps(helper_bin):
    if is_non_system_dep(dep):
        queue.append((dep, helper_bin))

while queue:
    dep, owner = queue.popleft()
    resolved = resolve_dep_path(dep, os.path.realpath(owner)) if owner else dep
    if not os.path.exists(resolved):
        raise SystemExit(f"Error: missing dependency {resolved} (referenced as {dep})")
    real = os.path.realpath(resolved)
    base = os.path.basename(dep)
    if base not in copied:
        dst = os.path.join(frameworks_dir, base)
        record_dependency(Path(real), base, provenance_dir)
        shutil.copyfile(real, dst)
        os.chmod(dst, 0o755)
        copied[base] = (dst, real)
        for sub_dep in get_deps(real):
            if is_non_system_dep(sub_dep) or sub_dep.startswith("@loader_path/") or sub_dep.startswith("@rpath/"):
                sub_resolved = resolve_dep_path(sub_dep, real)
                if is_non_system_dep(sub_resolved):
                    queue.append((sub_dep, real))

print(f"Copied {len(copied)} dylib(s) into {frameworks_dir}")

for dep in get_deps(helper_bin):
    if is_non_system_dep(dep):
        base = os.path.basename(dep)
        if base not in copied:
            raise SystemExit(f"Error: helper dep {dep} not copied")
        subprocess.check_call([
            "install_name_tool", "-change", dep, f"@executable_path/../Frameworks/{base}", helper_bin
        ])

for base, (dst, _) in sorted(copied.items()):
    subprocess.check_call(["install_name_tool", "-id", f"@loader_path/{base}", dst])
    for dep in get_deps(dst):
        if is_non_system_dep(dep):
            dep_base = os.path.basename(dep)
            subprocess.check_call([
                "install_name_tool", "-change", dep, f"@loader_path/{dep_base}", dst
            ])

# Verify zero external/non-system absolute refs remain
targets = [helper_bin] + [dst for dst, _ in sorted(copied.values())]
for target in targets:
    bad = [d for d in get_deps(target) if is_non_system_dep(d)]
    if bad:
        raise SystemExit(f"Error: unresolved non-system deps in {target}: {bad}")
print("Verified zero external prefix/Homebrew dylib references in helper and Frameworks.")
PYEOF

# NEW-07: Verify architecture and minimum macOS version for every bundled dylib
echo "Verifying bundled dylib architectures and minOS <= ${MIN_SUPPORTED_MACOS}..."
python3 - "${FRAMEWORKS_DIR}" "${MACOS_DIR}/${HELPER_NAME}" "${MIN_SUPPORTED_MACOS}" "${ALLOW_HOST_MINOS:-0}" << 'PYEOF'
import os
import re
import subprocess
import sys

frameworks_dir = sys.argv[1]
helper_bin = sys.argv[2]
min_supported = tuple(int(x) for x in sys.argv[3].split("."))
allow_host_minos = sys.argv[4] == "1"

def parse_archs(path):
    out = subprocess.check_output(["lipo", "-archs", path], text=True).strip()
    return set(out.split())

def parse_minos(path):
    out = subprocess.check_output(["otool", "-arch", "all", "-l", path], text=True)
    found = []
    cmd_kind = None
    for line in out.splitlines():
        s = line.strip()
        if "cmd LC_BUILD_VERSION" in s:
            cmd_kind = "build"
        elif "cmd LC_VERSION_MIN_MACOSX" in s:
            cmd_kind = "min"
        elif s.startswith("cmd "):
            cmd_kind = None
        elif cmd_kind == "build":
            m = re.match(r"^minos\s+(\d+(?:\.\d+)*)$", s)
            if m:
                parts = [int(x) for x in m.group(1).split(".")]
                while len(parts) < 2:
                    parts.append(0)
                found.append(tuple(parts[:2]))
        elif cmd_kind == "min":
            m = re.match(r"^version\s+(\d+(?:\.\d+)*)$", s)
            if m:
                parts = [int(x) for x in m.group(1).split(".")]
                while len(parts) < 2:
                    parts.append(0)
                found.append(tuple(parts[:2]))
    return found

helper_archs = parse_archs(helper_bin)
incompatible = []
for name in sorted(os.listdir(frameworks_dir)):
    if not name.endswith(".dylib"):
        continue
    path = os.path.join(frameworks_dir, name)
    archs = parse_archs(path)
    if not helper_archs.issubset(archs):
        raise SystemExit(f"Error: architecture mismatch for {name}: has {archs}, helper needs {helper_archs}")
    minos_list = parse_minos(path)
    for m in minos_list:
        if m > min_supported:
            incompatible.append((name, ".".join(str(x) for x in m)))

if incompatible:
    summary = ", ".join(f"{n} (minos {v})" for n, v in incompatible)
    msg = f"Incompatible dylib deployment target(s) > {'.'.join(str(x) for x in min_supported)}: {summary}"
    if allow_host_minos:
        print(f"WARNING (ALLOW_HOST_MINOS=1): {msg}", file=sys.stderr)
    else:
        raise SystemExit(f"Error: {msg}\nRebuild dependencies with MACOSX_DEPLOYMENT_TARGET={'.'.join(str(x) for x in min_supported)} or set ALLOW_HOST_MINOS=1 for local dev testing only.")
else:
    print("All bundled dylibs satisfy minOS and architecture checks.")
PYEOF

if [ -f "Resources/${HELPER_PLIST}" ]; then
    cp "Resources/${HELPER_PLIST}" "${DAEMONS_DIR}/${HELPER_PLIST}"
fi

if [ -f "Resources/AppIcon.icns" ]; then
    cp "Resources/AppIcon.icns" "${RESOURCES_DIR}/AppIcon.icns"
fi

for lproj in Sources/TunvireoVPNCore/Resources/ru.lproj Sources/TunvireoVPNCore/Resources/en.lproj Sources/TunvireoVPNCore/Resources/zh-Hans.lproj Sources/TunvireoVPNCore/Resources/tr.lproj Sources/TunvireoVPNCore/Resources/de.lproj; do
    if [ ! -f "${lproj}/Localizable.strings" ]; then
        echo "Error: missing localization resource ${lproj}/Localizable.strings" >&2
        exit 1
    fi
    cp -R "${lproj}" "${RESOURCES_DIR}/"
done

python3 scripts/check_release_metadata.py
APP_VERSION="$(tr -d '[:space:]' < "${SCRIPT_DIR}/VERSION")"

cat > "${CONTENTS_DIR}/Info.plist" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleLocalizations</key>
    <array>
        <string>en</string>
        <string>ru</string>
        <string>zh-Hans</string>
        <string>tr</string>
        <string>de</string>
    </array>
    <key>CFBundleDisplayName</key>
    <string>Tunvireo VPN</string>
    <key>CFBundleExecutable</key>
    <string>TunvireoVPN</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>com.fedoseenkoff.TunvireoVPN</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Tunvireo VPN</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${APP_VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${APP_VERSION}</string>
    <key>LSMinimumSystemVersion</key>
    <string>27.2</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSHumanReadableCopyright</key>
    <string>© 2026–2027 fedoseenkoff</string>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
</dict>
</plist>
EOF

# Default to ad-hoc signing (`-`) unless an explicit SIGN_IDENTITY is provided.
SIGN_ID="${SIGN_IDENTITY:--}"

if [ "${SIGN_ID}" = "-" ]; then
    echo "Signing with ad-hoc identity (-)."
else
    echo "Signing with identity: ${SIGN_ID}"
fi

if [ "${SIGN_ID}" = "-" ]; then
    for dylib in "${FRAMEWORKS_DIR}"/*.dylib; do
        codesign --force --sign - "${dylib}"
    done
    codesign --force --sign - --identifier "com.fedoseenkoff.TunvireoVPN.helper" "${MACOS_DIR}/${HELPER_NAME}"
    # BTM retains launch constraints for a registered label, including across
    # unregister/register. Give each ad-hoc helper a label tied to its signed code.
    # Keep the plist filename and MachServices endpoint stable for SMAppService/XPC.
    HELPER_CDHASH="$(codesign -dv --verbose=4 "${MACOS_DIR}/${HELPER_NAME}" 2>&1 | sed -n 's/^CDHash=//p')"
    if [[ ! "$HELPER_CDHASH" =~ ^[0-9a-f]{40}$ ]]; then
        echo "Error: could not determine the ad-hoc helper CDHash." >&2
        exit 1
    fi
    /usr/libexec/PlistBuddy -c "Set :Label com.fedoseenkoff.TunvireoVPN.helper.adhoc.${HELPER_CDHASH}" "${DAEMONS_DIR}/${HELPER_PLIST}"
    python3 scripts/package_licenses.py --stage "${CONTENTS_DIR}" --destination "${RESOURCES_DIR}/Legal" --platform macos
    codesign --force --sign - --identifier "com.fedoseenkoff.TunvireoVPN" "${BUNDLE_DIR}"
else
    for dylib in "${FRAMEWORKS_DIR}"/*.dylib; do
        codesign --force --options runtime --sign "${SIGN_ID}" "${dylib}"
    done
    codesign --force --options runtime --sign "${SIGN_ID}" --identifier "com.fedoseenkoff.TunvireoVPN.helper" "${MACOS_DIR}/${HELPER_NAME}"
    python3 scripts/package_licenses.py --stage "${CONTENTS_DIR}" --destination "${RESOURCES_DIR}/Legal" --platform macos
    codesign --force --options runtime --sign "${SIGN_ID}" "${BUNDLE_DIR}"
fi

echo "Verifying signature..."
codesign --verify --deep --strict "${BUNDLE_DIR}"
python3 scripts/package_licenses.py --stage "${CONTENTS_DIR}" --inventory-output "${BUNDLE_DIR}.spdx.json" --platform macos
python3 scripts/verify_package.py --stage "${CONTENTS_DIR}" --legal "${RESOURCES_DIR}/Legal" --inventory "${BUNDLE_DIR}.spdx.json" --platform macos
CODESIGN_INFO="$(codesign -dv --verbose=4 "${BUNDLE_DIR}" 2>&1)"
printf '%s\n' "${CODESIGN_INFO}" | sed -n '1,15p'

echo "Checking binary architectures..."
file "${MACOS_DIR}/${APP_NAME}" "${MACOS_DIR}/${HELPER_NAME}"

echo "Done: $(pwd)/${BUNDLE_DIR}"

if [ "${BUILD_DMG:-1}" = "1" ]; then
    SIGN_IDENTITY="${SIGN_ID}" \
        bash "${SCRIPT_DIR}/Packaging/macos/build_dmg.sh" "${SCRIPT_DIR}/${BUNDLE_DIR}"
fi
