#!/usr/bin/env bash
# Run inside an MSYS2 MINGW64 environment to build OpenConnect 9.21 and GnuTLS 3.8.14
# from hash-pinned source inputs, verify official Wintun 0.14.1, and capture the complete
# transitive DLL closure, MSYS2 source URLs, and upstream license texts.
# Pass --vendor-dir <path> (e.g. Vendor/windows) to stage build inputs for Windows packaging.
set -euo pipefail
[[ "${MSYSTEM:-}" == MINGW64 ]]

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
vendor_dir=""
work=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --vendor-dir)
            vendor_dir="${2:?Missing argument for --vendor-dir}"
            shift 2
            ;;
        *)
            if [[ -z "$work" ]]; then
                work="$1"
                shift
            else
                echo "Unexpected argument: $1" >&2
                exit 1
            fi
            ;;
    esac
done
: "${work:?Provide a new working directory}"
if [[ -n "$vendor_dir" ]]; then
    mkdir -p "$vendor_dir"
    vendor_dir="$(cd "$vendor_dir" && pwd)"
fi

mkdir -p "$(dirname "$work")"
mkdir "$work"
work="$(cd "$work" && pwd)"
evidence="$repo/build/windows/source-probe-evidence"
rm -rf "$evidence"
mkdir -p "$evidence" "$work/prefix"
cd "$work"

fetch() {
    local file="$1" hash="$2"
    shift 2
    for url in "$@"; do
        if curl --fail --location --silent --show-error --retry 2 --max-time 120 \
            --proto '=https' --proto-redir '=https' --output "$file" "$url"; then
            echo "$hash  $file" | sha256sum --check
            printf '%s  %s  %s\n' "$hash" "$file" "$url" >> "$evidence/source-inputs.txt"
            return 0
        fi
    done
    return 1
}

json_escape() {
    printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

spdx_for_pkg() {
    case "$1" in
        mingw-w64-x86_64-brotli) echo "MIT" ;;
        mingw-w64-x86_64-gettext-runtime) echo "LGPL-2.1-or-later" ;;
        mingw-w64-x86_64-gmp) echo "LGPL-3.0-or-later OR GPL-2.0-or-later" ;;
        mingw-w64-x86_64-libffi) echo "MIT" ;;
        mingw-w64-x86_64-libiconv) echo "LGPL-2.1-or-later" ;;
        mingw-w64-x86_64-libidn2) echo "LGPL-3.0-or-later OR GPL-2.0-or-later" ;;
        mingw-w64-x86_64-libtasn1) echo "LGPL-2.1-or-later" ;;
        mingw-w64-x86_64-libunistring) echo "LGPL-3.0-or-later OR GPL-3.0-or-later" ;;
        mingw-w64-x86_64-libwinpthread) echo "MIT AND BSD-3-Clause" ;;
        mingw-w64-x86_64-libxml2) echo "MIT" ;;
        mingw-w64-x86_64-lz4) echo "BSD-2-Clause" ;;
        mingw-w64-x86_64-nettle) echo "LGPL-3.0-or-later OR GPL-2.0-or-later" ;;
        mingw-w64-x86_64-p11-kit) echo "BSD-3-Clause" ;;
        mingw-w64-x86_64-zlib) echo "Zlib" ;;
        mingw-w64-x86_64-zstd) echo "BSD-3-Clause OR GPL-2.0-or-later" ;;
        *) echo "NOASSERTION" ;;
    esac
}

: > "$evidence/source-inputs.txt"
fetch gnutls.src.tar.zst 8de7a718d0182a34e2628eddb3fed31352275e6639eeab4a5d0959921d61ce5f \
    https://repo.msys2.org/mingw/sources/mingw-w64-gnutls-3.8.14-5.src.tar.zst
fetch openconnect-9.21.tar.gz 5b32369467db6e5f317aa1ed12cfcbb81ed00bdbc765450b6bfcbdc300944a58 \
    https://www.infradead.org/openconnect/download/openconnect-9.21.tar.gz \
    https://deb.debian.org/debian/pool/main/o/openconnect/openconnect_9.21.orig.tar.gz
fetch wintun-0.14.1.zip 07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51 \
    https://www.wintun.net/builds/wintun-0.14.1.zip \
    https://pkgs.netbird.io/wintun/wintun-0.14.1.zip

pacman -Q > "$evidence/msys2-packages.txt"
gcc --version > "$evidence/compiler.txt"

tar -xf gnutls.src.tar.zst
tar -xJf mingw-w64-gnutls/gnutls-3.8.14.tar.xz
# MSYS2's pinned source package contains the exact upstream archive and patches.
echo '7e2d258071f5db9620aa7ff34259331d004f7beafa3eb18560cfaf60acfbf02a  mingw-w64-gnutls/gnutls-3.8.14.tar.xz' | sha256sum -c
cp mingw-w64-gnutls/PKGBUILD "$evidence/gnutls-PKGBUILD.txt"
cd gnutls-3.8.14
for patch_file in ../mingw-w64-gnutls/*.patch; do
    patch -p1 < "$patch_file"
done
chmod u+w m4/*.m4 build-aux/ltmain.sh gtk-doc.make
WANT_AUTOMAKE=latest autoreconf -fiv -I m4
export gl_cv_have_weak=no ac_cv_search___atomic_load_4=no
./configure --prefix="$work/prefix" --enable-cxx --enable-nls \
    --enable-openssl-compatibility --disable-rpath --disable-gtk-doc \
    --with-libiconv-prefix="$MINGW_PREFIX" --without-libintl-prefix \
    --without-default-trust-store-file --disable-libdane --disable-tests \
    --enable-shared --disable-static
make -j"$(nproc)"
make install
cp config.log "$evidence/gnutls-config.log"

cd "$work"
tar -xzf openconnect-9.21.tar.gz
echo '3b3e444845b47653dbcf6aa67f4a82c99ab4603393560e3edc47906f41e6e029  openconnect-9.21/openconnect.h' | sha256sum -c
cp wintun-0.14.1.zip openconnect-9.21/
export PKG_CONFIG_PATH="$work/prefix/lib/pkgconfig:$MINGW_PREFIX/lib/pkgconfig"
export PATH="$work/prefix/bin:$PATH"
cd openconnect-9.21
cp "$repo/Packaging/windows/patches/openconnect-9.21-mingw14-sec-api.patch" "$evidence/"
patch -p1 < "$repo/Packaging/windows/patches/openconnect-9.21-mingw14-sec-api.patch"
# Tunvireo VPN does not use RSA SecurID stoken; disabling it drops an unused
# LGPL dependency and avoids stoken-0.93 incompatibility with Nettle 4.0.
./configure --prefix="$work/prefix" --with-gnutls --without-openssl \
    --without-stoken --without-libpskc --without-libproxy \
    --with-vpnc-script=vpnc-script-win.js --disable-dependency-tracking
cp config.log "$evidence/openconnect-config.log"
make -j"$(nproc)" openconnect.exe .libs/wintun.dll
echo 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce  .libs/wintun.dll' | sha256sum -c
.libs/openconnect.exe --version | tee "$evidence/openconnect-version.txt"
[[ -f .libs/libopenconnect-5.dll && -f "$work/prefix/bin/libgnutls-30.dll" ]]
objdump -p .libs/libopenconnect-5.dll > "$evidence/openconnect-pe.txt"
objdump -p "$work/prefix/bin/libgnutls-30.dll" > "$evidence/gnutls-pe.txt"
sha256sum .libs/libopenconnect-5.dll "$work/prefix/bin/libgnutls-30.dll" .libs/wintun.dll > "$evidence/binary-hashes.txt"

# Verify every libopenconnect symbol used by openconnect_shim_win32.c is exported.
required_symbols=(
    openconnect_get_ifname
    openconnect_get_ip_info
    openconnect_get_version
    openconnect_init_ssl
    openconnect_mainloop
    openconnect_make_cstp_connection
    openconnect_obtain_cookie
    openconnect_parse_url
    openconnect_set_client_cert
    openconnect_set_key_password
    openconnect_set_option_value
    openconnect_set_protocol
    openconnect_set_reconnected_handler
    openconnect_set_reqmtu
    openconnect_set_system_trust
    openconnect_setup_cmd_pipe
    openconnect_setup_tun_device
    openconnect_vpninfo_free
    openconnect_vpninfo_new
)
for sym in "${required_symbols[@]}"; do
    grep -Eq "[[:space:]]${sym}[[:space:]]*$" "$evidence/openconnect-pe.txt" || {
        echo "Missing required OpenConnect export: $sym" >&2
        exit 1
    }
done
printf '%s\n' "${required_symbols[@]}" > "$evidence/verified-openconnect-exports.txt"

# Walk the full transitive non-system DLL closure and map each MSYS2 DLL to its
# owning package, source archive URL and upstream license directory.
declare -A seen_dll=()
declare -A seen_pkg=()
declare -A dll_pkg=()
declare -A dll_ver=()
declare -A dll_spdx=()
declare -A dll_src=()
declare -A dll_sha=()
declare -A dll_path=()
queue=(".libs/libopenconnect-5.dll")
: > "$evidence/transitive-dll-hashes.txt"
: > "$evidence/transitive-msys2-packages.txt"
: > "$evidence/transitive-msys2-sources.txt"
mkdir -p "$evidence/licenses/openconnect" "$evidence/licenses/gnutls" "$evidence/licenses/wintun"
cp COPYING.LGPL json/LICENSE "$evidence/licenses/openconnect/"
for f in "$work/gnutls-3.8.14/LICENSE" "$work/gnutls-3.8.14/doc/COPYING.LESSER" "$work/gnutls-3.8.14/doc/COPYING"; do
    [[ -f "$f" ]] && cp "$f" "$evidence/licenses/gnutls/"
done
cp "$repo/licenses/Wintun-Prebuilt.txt" "$evidence/licenses/wintun/"

resolve_dll() {
    local dll="$1"
    for dir in ".libs" "$work/prefix/bin" "$MINGW_PREFIX/bin"; do
        if [[ -f "$dir/$dll" ]]; then
            printf '%s\n' "$dir/$dll"
            return 0
        fi
    done
    return 1
}

while [[ ${#queue[@]} -gt 0 ]]; do
    current="${queue[0]}"
    queue=("${queue[@]:1}")
    base="$(basename "$current")"
    base_key="${base,,}"
    if [[ -n "${seen_dll[$base_key]+x}" ]]; then
        continue
    fi
    seen_dll["$base_key"]="$current"
    hash_lc="$(sha256sum "$current" | awk '{print $1}')"
    dll_sha["$base"]="$hash_lc"
    dll_path["$base"]="$current"
    sha256sum "$current" >> "$evidence/transitive-dll-hashes.txt"
    if [[ "$base" == "libopenconnect-5.dll" ]]; then
        dll_pkg["$base"]="openconnect"
        dll_ver["$base"]="9.21"
        dll_spdx["$base"]="LGPL-2.1-only"
        dll_src["$base"]="https://www.infradead.org/openconnect/download/openconnect-9.21.tar.gz"
    elif [[ "$base" == "libgnutls-30.dll" ]]; then
        dll_pkg["$base"]="gnutls"
        dll_ver["$base"]="3.8.14-5"
        dll_spdx["$base"]="LGPL-2.1-or-later"
        dll_src["$base"]="https://repo.msys2.org/mingw/sources/mingw-w64-gnutls-3.8.14-5.src.tar.zst"
    elif [[ "$current" == "$MINGW_PREFIX/bin/"* ]]; then
        pkg="$(pacman -Qqo "$current" 2>/dev/null || true)"
        pkgver="$(pacman -Qi "$pkg" | awk -F': ' '/^Version *:/ {print $2; exit}' | tr -d '\r')"
        desc="/var/lib/pacman/local/${pkg}-${pkgver}/desc"
        pkgbase=""
        if [[ -f "$desc" ]]; then
            pkgbase="$(awk '/^%BASE%$/ {getline; print; exit}' "$desc" | tr -d '\r')"
        fi
        [[ -z "$pkgbase" ]] && pkgbase="$pkg"
        shortbase="${pkgbase#mingw-w64-x86_64-}"
        shortbase="${shortbase#mingw-w64-}"
        src_url="https://repo.msys2.org/mingw/sources/mingw-w64-${shortbase}-${pkgver}.src.tar.zst"
        dll_pkg["$base"]="$pkg"
        dll_ver["$base"]="$pkgver"
        dll_spdx["$base"]="$(spdx_for_pkg "$pkg")"
        dll_src["$base"]="$src_url"
        if [[ -n "$pkg" && -z "${seen_pkg[$pkg]+x}" ]]; then
            seen_pkg["$pkg"]=1
            pacman -Qi "$pkg" | awk '/^(Name|Version|Licenses|URL) *:/' >> "$evidence/transitive-msys2-packages.txt"
            printf '\n' >> "$evidence/transitive-msys2-packages.txt"
            printf '%s  %s  %s\n' "$pkg" "$pkgver" "$src_url" >> "$evidence/transitive-msys2-sources.txt"
            shortpkg="${pkg#mingw-w64-x86_64-}"
            if [[ -d "$MINGW_PREFIX/share/licenses/$shortpkg" ]]; then
                cp -R "$MINGW_PREFIX/share/licenses/$shortpkg" "$evidence/licenses/$shortpkg"
            elif [[ -d "$MINGW_PREFIX/share/licenses/$shortbase" ]]; then
                cp -R "$MINGW_PREFIX/share/licenses/$shortbase" "$evidence/licenses/$shortbase"
            fi
        fi
    fi
    while IFS= read -r dep; do
        dep="${dep%$'\r'}"
        [[ -z "$dep" ]] && continue
        if resolved="$(resolve_dll "$dep")"; then
            dep_key="${dep,,}"
            if [[ -z "${seen_dll[$dep_key]+x}" ]]; then
                queue+=("$resolved")
            fi
        fi
    done < <(objdump -p "$current" | awk '/DLL Name:/ {print $3}')
done

# Add verified official Wintun 0.14.1 DLL to the complete bundle.
dll_sha["wintun.dll"]="e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
dll_path["wintun.dll"]=".libs/wintun.dll"
dll_pkg["wintun.dll"]="wintun"
dll_ver["wintun.dll"]="0.14.1"
dll_spdx["wintun.dll"]="LicenseRef-Wintun-Prebuilt-0.14.1"
dll_src["wintun.dll"]="https://www.wintun.net/builds/wintun-0.14.1.zip"

LC_ALL=C sort -k2 -o "$evidence/transitive-dll-hashes.txt" "$evidence/transitive-dll-hashes.txt"
LC_ALL=C sort -o "$evidence/transitive-msys2-sources.txt" "$evidence/transitive-msys2-sources.txt"

# Verify every transitive MSYS2 source archive URL is reachable over HTTPS.
: > "$evidence/transitive-msys2-source-checks.txt"
while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    pkg="$(awk '{print $1}' <<< "$line")"
    ver="$(awk '{print $2}' <<< "$line")"
    url="$(awk '{print $3}' <<< "$line")"
    if curl --head --fail --location --silent --retry 2 --max-time 30 \
        --proto '=https' --proto-redir '=https' "$url" >/dev/null; then
        printf 'OK  %s  %s  %s\n' "$pkg" "$ver" "$url" >> "$evidence/transitive-msys2-source-checks.txt"
    else
        printf 'MISSING  %s  %s  %s\n' "$pkg" "$ver" "$url" >> "$evidence/transitive-msys2-source-checks.txt"
    fi
done < "$evidence/transitive-msys2-sources.txt"

# Write structured provenance.json and SHA256SUMS.txt.
{
    printf '{\n'
    printf '  "build_origin": "controlled-msys2-mingw64-source-build",\n'
    printf '  "openconnect_version": "9.21",\n'
    printf '  "gnutls_version": "3.8.14-5",\n'
    printf '  "wintun_version": "0.14.1",\n'
    printf '  "openconnect_header_sha256": "3b3e444845b47653dbcf6aa67f4a82c99ab4603393560e3edc47906f41e6e029",\n'
    printf '  "dlls": {\n'
    first=1
    while IFS= read -r name; do
        [[ -z "$name" ]] && continue
        if [[ "$first" -eq 0 ]]; then printf ',\n'; fi
        first=0
        printf '    "%s": {\n' "$(json_escape "$name")"
        printf '      "sha256": "%s",\n' "$(json_escape "${dll_sha[$name]}")"
        printf '      "package": "%s",\n' "$(json_escape "${dll_pkg[$name]:-unknown}")"
        printf '      "version": "%s",\n' "$(json_escape "${dll_ver[$name]:-unknown}")"
        printf '      "spdx_license": "%s",\n' "$(json_escape "${dll_spdx[$name]:-NOASSERTION}")"
        printf '      "source_url": "%s"\n' "$(json_escape "${dll_src[$name]:-}")"
        printf '    }'
    done < <(printf '%s\n' "${!dll_sha[@]}" | LC_ALL=C sort)
    printf '\n  }\n}\n'
} > "$evidence/provenance.json"

: > "$evidence/SHA256SUMS.txt"
while IFS= read -r name; do
    [[ -z "$name" ]] && continue
    src="${dll_path[$name]}"
    size="$(wc -c < "$src" | tr -d '[:space:]')"
    hash_uc="${dll_sha[$name]^^}"
    printf '%s  %s  %s\n' "$hash_uc" "$name" "$size" >> "$evidence/SHA256SUMS.txt"
done < <(printf '%s\n' "${!dll_sha[@]}" | LC_ALL=C sort)

if [[ -n "$vendor_dir" ]]; then
    oc_dir="$vendor_dir/openconnect"
    wt_dir="$vendor_dir/wintun"
    rm -rf "$oc_dir/bin" "$oc_dir/include" "$oc_dir/licenses"
    mkdir -p "$oc_dir/bin" "$oc_dir/include" "$oc_dir/lib" "$oc_dir/licenses" "$wt_dir"
    while IFS= read -r name; do
        [[ -z "$name" ]] && continue
        cp -f "${dll_path[$name]}" "$oc_dir/bin/$name"
    done < <(printf '%s\n' "${!dll_sha[@]}" | LC_ALL=C sort)
    cp -f "$work/openconnect-9.21/openconnect.h" "$oc_dir/include/openconnect.h"
    cp -f "$evidence/SHA256SUMS.txt" "$oc_dir/SHA256SUMS.txt"
    cp -f "$evidence/provenance.json" "$oc_dir/provenance.json"
    cp -f "$evidence/transitive-msys2-sources.txt" "$oc_dir/transitive-msys2-sources.txt"
    cp -f "$evidence/transitive-msys2-source-checks.txt" "$oc_dir/transitive-msys2-source-checks.txt"
    cp -R "$evidence/licenses/." "$oc_dir/licenses/"
    cp -f "$oc_dir/bin/wintun.dll" "$wt_dir/wintun.dll"
    echo "Staged ${#dll_sha[@]} verified DLLs and provenance into $vendor_dir"
fi
