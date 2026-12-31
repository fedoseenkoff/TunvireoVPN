# Third-party library attribution

The original Tunvireo VPN code is licensed under MIT (see repository LICENSE).
See [source manifest and verification steps](license-source-manifest.md) for
the current evidence and requirements for public binary distribution.

The About window uses the shared lists in `Sources/TunvireoVPNCore/Localization/AboutInformation.swift`.
The Windows list follows the staged DLL inventory and identifies the Microsoft Visual C++ Redistributable as a separately installed prerequisite. The macOS list follows the
bundled Frameworks in the existing application build. The Ubuntu list includes
its distributed Swift libraries, direct system packages and principal OpenConnect
dependencies found in the Ubuntu build image. Ubuntu supplies further transitive
dependencies through its package manager.

The license names are a summary of the relevant library licenses. The complete
license and notice files for the exact distributed releases remain authoritative.

## References

| Component | Upstream license or source information |
|---|---|
| OpenConnect | [LGPL-2.1 and BSD-3-Clause notices](https://www.infradead.org/openconnect/licence.html) |
| Swift and Swift runtime | [Swift license and runtime library exception](https://www.swift.org/legal/license.html) |
| Foundation | [Foundation license](https://github.com/swiftlang/swift-corelibs-foundation/blob/main/LICENSE) |
| libdispatch and BlocksRuntime | [libdispatch project](https://github.com/swiftlang/swift-corelibs-libdispatch) |
| ICU | [Unicode/ICU license and third-party notices](https://github.com/unicode-org/icu/blob/main/LICENSE) |
| GnuTLS | [GnuTLS project](https://gnutls.org/) |
| Nettle and Hogweed | [Nettle project](https://www.lysator.liu.se/~nisse/nettle/) |
| GMP | [GMP licensing](https://gmplib.org/) |
| libtasn1 | [GNU libtasn1](https://www.gnu.org/software/libtasn1/) |
| p11-kit | [p11-kit project](https://github.com/p11-glue/p11-kit) |
| libidn2 and libunistring | [GNU libidn2](https://www.gnu.org/software/libidn/#libidn2) and [GNU libunistring](https://www.gnu.org/software/libunistring/) |
| stoken | [stoken project](https://github.com/stoken-dev/stoken) |
| libxml2 | [libxml2 project](https://gitlab.gnome.org/GNOME/libxml2) |
| zlib and LZ4 | [zlib license](https://zlib.net/zlib_license.html) and [LZ4 license](https://github.com/lz4/lz4/blob/dev/lib/LICENSE) |
| XZ Utils / liblzma | [XZ licensing summary](https://github.com/tukaani-project/xz/blob/master/COPYING) |
| GNU libiconv and gettext / libintl | [libiconv](https://www.gnu.org/software/libiconv/) and [gettext license information](https://www.gnu.org/software/gettext/manual/html_node/Licenses.html) |
| libffi | [libffi project](https://github.com/libffi/libffi) |
| GCC runtime | [GCC Runtime Library Exception](https://www.gnu.org/licenses/gcc-exception-3.1.html) |
| MinGW-w64 winpthreads | [MSYS2 package license information](https://packages.msys2.org/base/mingw-w64-winpthreads) |
| Wintun | [Wintun signed binary license](https://github.com/WireGuard/wintun/blob/master/prebuilt-binaries-license.txt) and [source license information](https://www.wintun.net/) |
| Microsoft Visual C++ Runtime | [Microsoft redistribution terms](https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files) |
| LibTomCrypt / LibTomMath | [LibTomCrypt](https://github.com/libtom/libtomcrypt) and [LibTomMath](https://github.com/libtom/libtommath) |
| GTK / GLib / libsecret | [GTK](https://gitlab.gnome.org/GNOME/gtk), [GLib](https://gitlab.gnome.org/GNOME/glib), [libsecret](https://gitlab.gnome.org/GNOME/libsecret) |
| Polkit | [polkit project](https://github.com/polkit-org/polkit) |
| glibc / systemd / iproute2 | [glibc](https://www.gnu.org/software/libc/), [systemd](https://github.com/systemd/systemd), [iproute2](https://git.kernel.org/pub/scm/network/iproute2/iproute2.git/) |
| vpnc-scripts | [OpenConnect vpnc-scripts](https://gitlab.com/openconnect/vpnc-scripts) |
| TPM2-TSS / libproxy / libpskc / MIT Kerberos / PC/SC Lite | Ubuntu package copyright files in `/usr/share/doc/<package>/copyright` and respective upstream repositories |

The Windows vendor manifest is in [Packaging/windows/THIRD_PARTY_LICENSES.md](../Packaging/windows/THIRD_PARTY_LICENSES.md).
The text shipped as `Vendor/windows/openconnect/LICENSE.txt` begins with the
GPL version 2; the upstream license page above identifies the OpenConnect
library as LGPL version 2.1. The original vendor file is retained.

## About window verification

- Windows — available from the main overflow menu and notification-area icon
  menu. Release MSI rebuilt and extracted successfully; the English and
  Russian strings were found in the extracted bundle. 153 unit tests passed
  on the repeat run.
- Ubuntu — available from the main window. Built the amd64 Debian package in
  an Ubuntu 24.04 Swift 6.0.3 container. All 217 tests passed. Launched the
  extracted package on an isolated Xvfb display, opened the About dialog,
  scrolled its content and closed it successfully.
- macOS — available through the existing application menu and menu-bar extra.
  The native build and About information tests passed on macOS 27.3.1 arm64.
  Visual verification of the signed app is pending.
