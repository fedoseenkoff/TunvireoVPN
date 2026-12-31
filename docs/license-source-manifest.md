# Third-party source and redistribution manifest

Tunvireo VPN code and original assets are under MIT. Third-party components
retain their own licenses. See [artwork provenance](artwork-provenance.md)
and [component references](third-party-licenses.md).

## Checking a release

Use the Git tag matching the installer. Verify SHA256SUMS.txt, then open
the platform SPDX inventory and the matching third-party-sources archive.
The inventory hashes describe packaged binaries. The macOS inventory inside
the app precedes final signing. Use the external inventory for the signed executable.

The review record in docs/binary-distribution-status.json pins each input
archive and its individual source files. The source URLs identify reusable
input caches. Only the listed sources are imported. The release workflow
builds a fresh archive with the staged licenses and DependencyProvenance
from the same job. SHA256SUMS.txt records the resulting archive hash.
An input cache can contain metadata for a different build. In particular,
the original 1.0.3 Windows source archive recorded two different hashes
for OpenConnect and GnuTLS. Use the MSI provenance for that historical build.

## Windows x64

The source archive includes OpenConnect 9.21, the MinGW patch, GnuTLS
3.8.14-5 and the MSYS2 source packages with their recipes. See
Packaging/windows/dependencies/msys2-source-manifest.json for the version,
license and DLL mapping. Follow Packaging/windows/toolchain.md in the tag
to rebuild. The CI cache is accepted only when DLL hashes, package versions,
license expressions and staged provenance match the review. The p11-kit
0.26.6 AUTHORS and COPYING files accompany the MSI and source bundle.

Swift 6.4.4 uses the notices documented under licenses/swift-6.4.4.
The Microsoft Visual C++ Redistributable is a separate prerequisite from
Microsoft. Clean Windows installation still needs a dedicated test host.

- Wintun 0.14.1 verified. The archive obtained from
  https://pkgs.netbird.io/wintun/wintun-0.14.1.zip matches the SHA-256
  published at https://www.wintun.net/
  (07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51).
  Its amd64 DLL matches both local vendor copies byte for byte
  (e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce).
  The versioned archive's license is included in licenses/Wintun-Prebuilt.txt.

## Ubuntu amd64 and arm64

The DEB bundles Swift 6.4.3 runtime libraries. OpenConnect and other APT
dependencies are provided by Ubuntu. Each architecture has a signed
toolchain receipt, original library hashes before relocation and archived
Swift checkout inputs including Foundation ICU. See the source index and
update-checkout-config.json under sources and the notice files under
DependencyProvenance/toolchain-notices. CI tests installation and removal
in Ubuntu 24.04 without starting the VPN service.

## macOS arm64

The archive includes Homebrew sources, patches, receipts, versioned formulae
and the exact vpnc-script from the application. Use the source tag, Package.swift
and build_app.sh to rebuild against compatible modified libraries.

- A local isolated build on macOS arm64 used the verified OpenConnect 9.21
  source archive. The version marker in `version.c` and `version.sh` was changed
  to `v9.21-tunvireo-relink-test`. Configured with `--with-gnutls --without-openssl`,
  built and installed it under a temporary prefix. Built the app from a separate
  source checkout with `OPENCONNECT_PREFIX` pointing to that prefix, `BUILD_DMG=0`
  and `SIGN_IDENTITY=-`. `codesign --verify --deep --strict` passed. `otool -L`
  confirmed relative links to the bundled OpenConnect and GnuTLS dylibs, and
  directly loading the signed replacement library returned the modified version
  marker. This proves local rebuilding, linking and re-signing. Helper
  registration, XPC health and live VPN checks still require a dedicated Mac.

## Review on dependency changes

Recheck upstream notices, patches, source hashes and build settings when
a binary changes. Refresh the review only after comparing the actual package
with the inputs. The hash checks establish file identity and consistency.
They do not establish independently reproducible builds or exercise live VPNs.
