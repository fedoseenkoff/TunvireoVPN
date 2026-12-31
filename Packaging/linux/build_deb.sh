#!/usr/bin/env bash
set -euo pipefail

# Builds Ubuntu 26.04 .deb package for Tunvireo VPN (LNX-11, LNX-12, LNX-13).
# Works with system Swift (/usr/lib/swift/linux), Swiftly (~/.local/share/swiftly/...),
# or any custom Swift toolchain path.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PKG_NAME="tunvireo-vpn"
python3 "${REPO_ROOT}/scripts/check_release_metadata.py"
PKG_VERSION="$(tr -d '[:space:]' < "${REPO_ROOT}/VERSION")"
ARCH="${ARCH:-$(dpkg --print-architecture)}"
STAGE_DIR="${STAGE_DIR:-${REPO_ROOT}/build/deb/${PKG_NAME}_${PKG_VERSION}_${ARCH}}"
OUT_DEB="${OUT_DEB:-${REPO_ROOT}/build/${PKG_NAME}_${PKG_VERSION}_${ARCH}.deb}"
LIB_DEST_REL="usr/lib/tunvireo-vpn"
PROVENANCE_DIR="${STAGE_DIR}/usr/share/doc/${PKG_NAME}/DependencyProvenance"
receipt_args=()
if [[ -n "${TUNVIREO_SWIFT_RECEIPT:-}" ]]; then
    receipt_args=(--receipt "$TUNVIREO_SWIFT_RECEIPT")
fi

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "Error: build_deb.sh must run on Linux." >&2
    exit 1
fi

for tool in swift ldd patchelf readelf dpkg-deb python3; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "Error: required build tool '${tool}' is not installed." >&2
        exit 1
    fi
done

cd "${REPO_ROOT}"

echo "Building release binaries (TunvireoVPNLinux, TunvireoVPNLinuxHelper)..."
swift build -c release -Xswiftc -strict-concurrency=complete

BIN_DIR="$(swift build -c release --show-bin-path)"
GUI_BIN="${BIN_DIR}/TunvireoVPNLinux"
HELPER_BIN="${BIN_DIR}/TunvireoVPNLinuxHelper"

for bin in "${GUI_BIN}" "${HELPER_BIN}"; do
    if [[ ! -x "${bin}" ]]; then
        echo "Error: built binary not found: ${bin}" >&2
        exit 1
    fi
done

rm -rf "${STAGE_DIR}"
mkdir -p \
    "${STAGE_DIR}/DEBIAN" \
    "${STAGE_DIR}/usr/bin" \
    "${STAGE_DIR}/usr/libexec/tunvireo-vpn" \
    "${STAGE_DIR}/${LIB_DEST_REL}" \
    "${STAGE_DIR}/usr/share/tunvireo-vpn/Resources/en.lproj" \
    "${STAGE_DIR}/usr/share/tunvireo-vpn/Resources/ru.lproj" \
    "${STAGE_DIR}/usr/share/tunvireo-vpn/Resources/zh-Hans.lproj" \
    "${STAGE_DIR}/usr/share/tunvireo-vpn/Resources/tr.lproj" \
    "${STAGE_DIR}/usr/share/tunvireo-vpn/Resources/de.lproj" \
    "${STAGE_DIR}/usr/share/applications" \
    "${STAGE_DIR}/usr/share/icons/hicolor/256x256/apps" \
    "${STAGE_DIR}/usr/lib/systemd/system" \
    "${STAGE_DIR}/usr/lib/tmpfiles.d" \
    "${STAGE_DIR}/usr/share/dbus-1/system.d" \
    "${STAGE_DIR}/usr/share/dbus-1/system-services" \
    "${STAGE_DIR}/usr/share/polkit-1/actions"

install -m 0755 "${GUI_BIN}" "${STAGE_DIR}/usr/bin/tunvireo-vpn"
install -m 0755 "${HELPER_BIN}" "${STAGE_DIR}/usr/libexec/tunvireo-vpn/TunvireoVPNLinuxHelper"

# LNX-13: Compute FULL transitive closure of non-system runtime shared libraries
# regardless of Swift installation path (/usr/lib/swift, Swiftly, or custom prefix).
is_system_lib_path() {
    local p="$1"
    case "${p}" in
        /lib/*|/lib64/*|/usr/lib/x86_64-linux-gnu/*|/usr/lib/aarch64-linux-gnu/*|/usr/lib64/*)
            return 0 ;;
        *)
            return 1 ;;
    esac
}

collect_transitive_libs() {
    local -A seen=()
    local -a queue=("$@")
    while [[ ${#queue[@]} -gt 0 ]]; do
        local item="${queue[0]}"
        queue=("${queue[@]:1}")
        while read -r line; do
            if [[ "${line}" == *"not found"* ]]; then
                echo "Error: unresolved shared library while inspecting ${item}: ${line}" >&2
                exit 1
            fi
            local resolved
            resolved="$(awk '{for(i=1;i<=NF;i++) if ($i=="=>") {print $(i+1); exit}}' <<< "${line}")"
            if [[ -z "${resolved}" || "${resolved}" == "not" || "${resolved}" != /* ]]; then
                continue
            fi
            if is_system_lib_path "${resolved}"; then
                continue
            fi
            if [[ ! -f "${resolved}" ]]; then
                echo "Error: resolved library missing on disk: ${resolved}" >&2
                exit 1
            fi
            local base
            base="$(basename "${resolved}")"
            if [[ -z "${seen[${base}]+x}" ]]; then
                seen["${base}"]="${resolved}"
                local dst="${STAGE_DIR}/${LIB_DEST_REL}/${base}"
                python3 "${REPO_ROOT}/scripts/record_linux_dependency.py" "${resolved}" "${base}" "$PROVENANCE_DIR" "${receipt_args[@]}"
                cp -L "${resolved}" "${dst}"
                chmod 0755 "${dst}"
                queue+=("${resolved}")
            fi
        done < <(ldd "${item}")
    done
    echo "Bundled ${#seen[@]} non-system runtime libraries into /${LIB_DEST_REL}"
}

collect_transitive_libs "${GUI_BIN}" "${HELPER_BIN}"

# Set clean RPATH/RUNPATH on binaries and bundled libraries so no build-machine path leaks.
patchelf --set-rpath '/usr/lib/tunvireo-vpn' "${STAGE_DIR}/usr/bin/tunvireo-vpn"
patchelf --set-rpath '/usr/lib/tunvireo-vpn' "${STAGE_DIR}/usr/libexec/tunvireo-vpn/TunvireoVPNLinuxHelper"
for so in "${STAGE_DIR}/${LIB_DEST_REL}"/*.so*; do
    [[ -f "${so}" ]] || continue
    patchelf --set-rpath '$ORIGIN' "${so}"
done

# Verify ELF machine architecture of every packaged binary and bundled shared library.
verify_elf_arch() {
    local expected_machine=""
    case "${ARCH}" in
        amd64) expected_machine="Advanced Micro Devices X86-64" ;;
        arm64) expected_machine="AArch64" ;;
        *)
            echo "Error: unsupported DEB architecture '${ARCH}' for ELF verification." >&2
            exit 1
            ;;
    esac
    local target
    for target in "$@"; do
        [[ -f "${target}" ]] || continue
        local machine
        machine="$(readelf -h "${target}" | awk -F: '/Machine:/{gsub(/^[ \t]+/, "", $2); print $2; exit}')"
        if [[ "${machine}" != "${expected_machine}" ]]; then
            echo "Error: ELF architecture mismatch for ${target}: expected '${expected_machine}', got '${machine}'" >&2
            exit 1
        fi
    done
    echo "Verified ELF architecture '${expected_machine}' for $# artifact(s)."
}

elf_artifacts=(
    "${STAGE_DIR}/usr/bin/tunvireo-vpn"
    "${STAGE_DIR}/usr/libexec/tunvireo-vpn/TunvireoVPNLinuxHelper"
)
for so in "${STAGE_DIR}/${LIB_DEST_REL}"/*.so*; do
    [[ -f "${so}" ]] && elf_artifacts+=("${so}")
done
verify_elf_arch "${elf_artifacts[@]}"

# Fail if any build-machine path leaked into RPATH/RUNPATH
for elf in "${STAGE_DIR}/usr/bin/tunvireo-vpn" "${STAGE_DIR}/usr/libexec/tunvireo-vpn/TunvireoVPNLinuxHelper"; do
    rpath="$(readelf -d "${elf}" | awk '/RPATH|RUNPATH/{print $0}' || true)"
    if [[ "${rpath}" == *".build"* || "${rpath}" == *"/home/"* || "${rpath}" == *"swiftly"* ]]; then
        echo "Error: build-machine RPATH leaked into ${elf}: ${rpath}" >&2
        exit 1
    fi
done

# Bundle single-source localization files
for lproj in en.lproj ru.lproj zh-Hans.lproj tr.lproj de.lproj; do
    install -m 0644 "${REPO_ROOT}/Sources/TunvireoVPNCore/Resources/${lproj}/Localizable.strings" \
        "${STAGE_DIR}/usr/share/tunvireo-vpn/Resources/${lproj}/Localizable.strings"
done

# Bundle desktop entry, icon, systemd unit (/usr/lib/systemd/system for usr-merge), D-Bus policy & activation, polkit
install -m 0644 "${SCRIPT_DIR}/com.fedoseenkoff.TunvireoVPN.desktop" \
    "${STAGE_DIR}/usr/share/applications/com.fedoseenkoff.TunvireoVPN.desktop"
if [[ ! -f "${SCRIPT_DIR}/com.fedoseenkoff.TunvireoVPN.png" ]]; then
    echo "Error: missing Linux icon asset ${SCRIPT_DIR}/com.fedoseenkoff.TunvireoVPN.png" >&2
    exit 1
fi
install -m 0644 "${SCRIPT_DIR}/com.fedoseenkoff.TunvireoVPN.png" \
    "${STAGE_DIR}/usr/share/icons/hicolor/256x256/apps/com.fedoseenkoff.TunvireoVPN.png"
install -m 0644 "${SCRIPT_DIR}/systemd/tunvireo-vpn-helper.service" \
    "${STAGE_DIR}/usr/lib/systemd/system/tunvireo-vpn-helper.service"
install -m 0644 "${SCRIPT_DIR}/tmpfiles/tunvireo-vpn.conf" \
    "${STAGE_DIR}/usr/lib/tmpfiles.d/tunvireo-vpn.conf"
install -m 0644 "${SCRIPT_DIR}/com.fedoseenkoff.TunvireoVPN.Helper.conf" \
    "${STAGE_DIR}/usr/share/dbus-1/system.d/com.fedoseenkoff.TunvireoVPN.Helper.conf"
install -m 0644 "${SCRIPT_DIR}/dbus/com.fedoseenkoff.TunvireoVPN.Helper.dbus.service" \
    "${STAGE_DIR}/usr/share/dbus-1/system-services/com.fedoseenkoff.TunvireoVPN.Helper.service"
install -m 0644 "${SCRIPT_DIR}/com.fedoseenkoff.TunvireoVPN.policy" \
    "${STAGE_DIR}/usr/share/polkit-1/actions/com.fedoseenkoff.TunvireoVPN.policy"

cat > "${STAGE_DIR}/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${PKG_VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Maintainer: fedoseenkoff <noreply@example.test>
Depends: libc6, libcurl4t64, libopenconnect5, libgtk-4-1, libglib2.0-0t64 | libglib2.0-0, libsecret-1-0, libpolkit-gobject-1-0, iproute2, systemd-resolved, policykit-1 | polkitd, pkexec, vpnc-scripts
Description: Tunvireo VPN — Secure Access. Flexible Routing.
 Tunvireo VPN client based on libopenconnect with coexistence split routing,
 systemd-resolved Split DNS, polkit-authorized D-Bus privileged helper, and Secret Service storage.
EOF

# LNX-11: Never restart dbus.service; reload config cleanly and start/restart ONLY our helper unit.
cat > "${STAGE_DIR}/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
UNIT="tunvireo-vpn-helper.service"
if command -v systemd-tmpfiles >/dev/null 2>&1; then
    systemd-tmpfiles --create /usr/lib/tmpfiles.d/tunvireo-vpn.conf
fi
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    systemctl daemon-reload
    # Reload D-Bus policy without restarting the shared system bus.
    if command -v gdbus >/dev/null 2>&1; then
        gdbus call --system --dest org.freedesktop.DBus \
            --object-path /org/freedesktop/DBus \
            --method org.freedesktop.DBus.ReloadConfig >/dev/null 2>&1 || systemctl reload dbus.service || true
    else
        systemctl reload dbus.service || true
    fi
    systemctl enable "${UNIT}"
    if [[ ! -x /usr/sbin/policy-rc.d ]] || /usr/sbin/policy-rc.d "${UNIT}" start >/dev/null 2>&1; then
        if systemctl is-active --quiet "${UNIT}"; then
            systemctl restart "${UNIT}"
        else
            systemctl start "${UNIT}"
        fi
    fi
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1 && [[ -d /usr/share/icons/hicolor ]]; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
EOF

cat > "${STAGE_DIR}/DEBIAN/prerm" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
UNIT="tunvireo-vpn-helper.service"
if [[ "${1:-}" == "remove" || "${1:-}" == "upgrade" || "${1:-}" == "deconfigure" ]]; then
    if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
        if systemctl is-active --quiet "${UNIT}"; then
            systemctl stop "${UNIT}"
        fi
        if [[ "${1:-}" == "remove" ]]; then
            systemctl disable "${UNIT}"
        fi
    fi
fi
EOF

cat > "${STAGE_DIR}/DEBIAN/postrm" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    systemctl daemon-reload
    if command -v gdbus >/dev/null 2>&1; then
        gdbus call --system --dest org.freedesktop.DBus \
            --object-path /org/freedesktop/DBus \
            --method org.freedesktop.DBus.ReloadConfig >/dev/null 2>&1 || true
    fi
fi
# User XDG profiles (~/.config/tunvireo-vpn) and Secret Service items are preserved on remove.
EOF

chmod 0755 "${STAGE_DIR}/DEBIAN/postinst" "${STAGE_DIR}/DEBIAN/prerm" "${STAGE_DIR}/DEBIAN/postrm"

python3 "${REPO_ROOT}/scripts/package_licenses.py" --stage "${STAGE_DIR}" \
    --destination "${STAGE_DIR}/usr/share/doc/${PKG_NAME}" --platform linux
mkdir -p "$(dirname "${OUT_DEB}")"
install -m 0644 "${REPO_ROOT}/VERSION" "${STAGE_DIR}/usr/share/tunvireo-vpn/Resources/VERSION"
python3 "${REPO_ROOT}/scripts/verify_package.py" --stage "${STAGE_DIR}" \
    --legal "${STAGE_DIR}/usr/share/doc/${PKG_NAME}" --platform linux
dpkg-deb --build --root-owner-group "${STAGE_DIR}" "${OUT_DEB}"
echo "Built package: ${OUT_DEB}"
