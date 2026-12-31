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
fetch stoken-0.93.tar.gz 102e2d112b275efcdc20ef438670e4f24f08870b9072a81fda316efcc38aef9c \
    https://github.com/stoken-dev/stoken/archive/refs/tags/v0.93.tar.gz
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
make -j2
make install
cp config.log "$evidence/gnutls-config.log"
cd "$work"
tar -xzf stoken-0.93.tar.gz
cd stoken-0.93
./autogen.sh
./configure --prefix="$work/prefix" --without-tomcrypt --without-gtk --with-nettle --disable-dependency-tracking
make -j2
make install
cp config.log "$evidence/stoken-config.log"
cd "$work"
tar -xzf openconnect-9.21.tar.gz
cp wintun-0.14.1.zip openconnect-9.21/
export PKG_CONFIG_PATH="$work/prefix/lib/pkgconfig:$MINGW_PREFIX/lib/pkgconfig"
export PATH="$work/prefix/bin:$PATH"
cd openconnect-9.21
./configure --prefix="$work/prefix" --with-gnutls --without-openssl \
    --without-libpskc --without-libproxy --with-vpnc-script=vpnc-script-win.js \
    --disable-dependency-tracking
make -j2 openconnect.exe .libs/wintun.dll
cp config.log "$evidence/openconnect-config.log"
echo 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce  .libs/wintun.dll' | sha256sum -c
.libs/openconnect.exe --version | tee "$evidence/openconnect-version.txt"
[[ -f .libs/libopenconnect-5.dll && -f "$work/prefix/bin/libgnutls-30.dll" ]]
objdump -p .libs/libopenconnect-5.dll > "$evidence/openconnect-pe.txt"
objdump -p "$work/prefix/bin/libgnutls-30.dll" > "$evidence/gnutls-pe.txt"
sha256sum .libs/libopenconnect-5.dll "$work/prefix/bin/libgnutls-30.dll" .libs/wintun.dll > "$evidence/binary-hashes.txt"
