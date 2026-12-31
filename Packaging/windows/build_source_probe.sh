#!/usr/bin/env bash
# Run inside an isolated MSYS2 MINGW64 environment. This is a source-build
# compatibility probe; the resulting DLLs are not used in release packaging.
set -euo pipefail
[[ "${MSYSTEM:-}" == MINGW64 ]]
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="${1:?Provide a new working directory}"
mkdir -p "$(dirname "$work")"
mkdir "$work"
work="$(cd "$work" && pwd)"
evidence="$repo/build/windows/source-probe-evidence"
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
queue=(".libs/libopenconnect-5.dll")
: > "$evidence/transitive-dll-hashes.txt"
: > "$evidence/transitive-msys2-packages.txt"
: > "$evidence/transitive-msys2-sources.txt"
mkdir -p "$evidence/licenses"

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
    sha256sum "$current" >> "$evidence/transitive-dll-hashes.txt"
    if [[ "$current" == "$MINGW_PREFIX/bin/"* ]]; then
        pkg="$(pacman -Qqo "$current" 2>/dev/null || true)"
        if [[ -n "$pkg" && -z "${seen_pkg[$pkg]+x}" ]]; then
            seen_pkg["$pkg"]=1
            pacman -Qi "$pkg" | awk '/^(Name|Version|Licenses|URL) *:/' >> "$evidence/transitive-msys2-packages.txt"
            printf '\n' >> "$evidence/transitive-msys2-packages.txt"
            pkgver="$(pacman -Qi "$pkg" | awk -F': ' '/^Version *:/ {print $2; exit}' | tr -d '\r')"
            desc="/var/lib/pacman/local/${pkg}-${pkgver}/desc"
            pkgbase=""
            if [[ -f "$desc" ]]; then
                pkgbase="$(awk '/^%BASE%$/ {getline; print; exit}' "$desc" | tr -d '\r')"
            fi
            [[ -z "$pkgbase" ]] && pkgbase="$pkg"
            shortbase="${pkgbase#mingw-w64-x86_64-}"
            shortbase="${shortbase#mingw-w64-}"
            printf '%s  %s  https://repo.msys2.org/mingw/sources/mingw-w64-%s-%s.src.tar.zst\n' \
                "$pkg" "$pkgver" "$shortbase" "$pkgver" >> "$evidence/transitive-msys2-sources.txt"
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
LC_ALL=C sort -k2 -o "$evidence/transitive-dll-hashes.txt" "$evidence/transitive-dll-hashes.txt"
LC_ALL=C sort -o "$evidence/transitive-msys2-sources.txt" "$evidence/transitive-msys2-sources.txt"
