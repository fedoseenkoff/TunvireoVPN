# Third-party source and redistribution manifest

The MIT license applies to original Tunvireo VPN code and original assets.
Third-party components remain separately licensed. This manifest records
source locations and verification gaps. A source location alone does not
establish that a source archive corresponds to a distributed binary.

| Component | Available version evidence | Source / distribution |
|---|---|---|
| libopenconnect Windows | 9.12 per vendor manifest | https://www.infradead.org/openconnect/download.html |
| GnuTLS Windows | 3.8.5 per vendor manifest | https://gnutls.org/download.html |
| GMP | exact version pending | https://gmplib.org/download/gmp/ |
| Nettle / Hogweed | exact version pending | https://ftp.gnu.org/gnu/nettle/ |
| libtasn1 | exact version pending | https://ftp.gnu.org/gnu/libtasn1/ |
| p11-kit | exact version pending | https://github.com/p11-glue/p11-kit/releases |
| libidn2 | exact version pending | https://ftp.gnu.org/gnu/libidn2/ |
| libunistring | Windows 1.2 PE metadata | https://ftp.gnu.org/gnu/libunistring/ |
| stoken | exact version pending | https://github.com/stoken-dev/stoken |
| libiconv | Windows 1.17 PE metadata | https://ftp.gnu.org/gnu/libiconv/ |
| libintl | Windows 0.22.5 PE metadata | https://ftp.gnu.org/gnu/gettext/ |
| libxml2 | exact version pending | https://gitlab.gnome.org/GNOME/libxml2 |
| zlib | exact version pending | https://zlib.net/ |
| LZ4 | Windows 1.9.4 PE metadata | https://github.com/lz4/lz4 |
| XZ/liblzma | Windows 5.6.2 PE metadata | https://tukaani.org/xz/ |
| libffi | exact version pending | https://github.com/libffi/libffi |
| GCC runtime | exact version and exception pending | https://gcc.gnu.org/releases.html |
| winpthreads | exact version pending | https://github.com/mingw-w64/mingw-w64 |
| Wintun | Windows 0.14.1, binary verified against official archive | https://www.wintun.net/ |
| Swift runtime and Foundation | Windows Swift 6.4.4 PE metadata | https://www.swift.org/download/ |
| Microsoft VC runtime | Windows 14.42.34433.0 PE metadata | https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files |
| libtomcrypt / libtommath | macOS versions pending | https://github.com/libtom |
| vpnc-script | script shipped in macOS app, revision pending | https://gitlab.com/openconnect/vpnc-scripts |

The original Windows vendor manifest identifies OpenConnect-GUI 1.6.2
as its binary source. The upstream releases above are candidates for
identification, not a verified corresponding-source archive. Retain the
vendor hash manifest and original GPL notice until provenance is resolved.

OpenConnect 9.12 upstream source has been downloaded into
`third-party/source-candidates/openconnect-9.12.tar.gz` from
https://www.infradead.org/openconnect/download/openconnect-9.12.tar.gz.
SHA-256: a2bedce3aa4dfe75e36e407e48e8e8bc91d46def5335ac9564fbf91bd4b2413e.
Its public header matches the local vendor header after line-ending
normalization. The original COPYING.LGPL and bundled JSON license are retained in licenses/OpenConnect-9.12-*. The three BSD notices from the archive's `www/licence.xml` are preserved as plain text in [OpenConnect-notices.txt](../licenses/OpenConnect-notices.txt).
The vendor build patches and configuration remain to be established.
The GnuTLS 3.8.5 source download timed out.

## Distribution suspension and remediation

The owner confirmed rights to the original application code and artwork.
Microsoft Visual C++ Redistributable is now a separate Windows prerequisite
obtained directly from Microsoft. The MSI excludes Microsoft's runtime DLLs
and checks the minimum x64 runtime version. Installation on a clean Windows
system remains to be verified.

The published v1.0.0, v1.0.1 and v1.0.2 releases were converted to drafts at
the owner's request. Their Git tags and release assets are preserved. Public
CI archives containing installers were removed. The CI workflow continues
building and testing packages, and uploads only audit metadata. The public
binary release workflow checks `binary-distribution-status.json` before
building. Until the review is complete, source checkouts and local builds
remain available.

macOS packages now preserve the actual input SHA-256, installed Homebrew
formula recipes, installation receipts, available upstream notices and keg
SBOMs under `Legal/DependencyProvenance`. The separately installed
`vpnc-script` has its input hash recorded. Source candidates can be downloaded
from recorded literal HTTPS URLs and checked against the formula hashes:

```sh
python3 scripts/fetch_homebrew_source_candidates.py \
  build/TunvireoVPN.app/Contents/Resources/Legal/DependencyProvenance \
  build/source-candidates/macos
```

This download tool does not evaluate arbitrary Ruby formula logic. Review
resource and patch completeness, conditional branches, the bottle build
environment and correspondence to actual binaries before approval. Local
builds using custom prefixes require their own source evidence.

Assemble a reviewed source archive for each release platform containing the
exact source distributions, applicable patches, build recipes and original
notices. Record the SHA-256 of every archive and its correspondence to the
binary inventory. Publish those archives alongside the matching binary
packages. For Windows, the historical vendor CI log was inaccessible without
upstream authorization. The DLL hash list alone cannot identify its complete
build inputs. Obtain that evidence from the original builder or replace the
vendor binaries with a controlled source build and verify compatibility.

## Release 1.0.3 approval

On December 31, 2026, after maintainer verification of the private Draft test
installers on macOS and Windows (`draft-test-1.0.2`), all four reviewed
corresponding-source archives (`third-party-sources-macos-arm64.tar.xz`,
`third-party-sources-windows-x64.tar.xz`,
`third-party-sources-linux-amd64.tar.xz`,
`third-party-sources-linux-arm64.tar.xz`) were published at immutable HTTPS URLs
under tag `sources-v1.0.3`. Their SHA-256 checksums and exact per-dependency
hashes from CI run `52999721936` are recorded in
`docs/binary-distribution-status.json` for `approved_version: "1.0.3"`.

## Release completion

- Identify exact dependency revisions, patches, build configuration and
  original copyright notices for every binary in the actual package.
- Make the complete corresponding LGPL/GPL sources available alongside the
  relevant downloads, including required build scripts and modifications.
  For Ubuntu dependencies installed by APT, distinguish what is distributed
  by Ubuntu from libraries actually embedded in the DEB.
- Wintun 0.14.1 verified. The archive obtained from
  https://pkgs.netbird.io/wintun/wintun-0.14.1.zip matches the SHA-256
  published at https://www.wintun.net/
  (07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51).
  Its amd64 DLL matches both local vendor copies byte for byte
  (e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce).
  The versioned archive's license is included in licenses/Wintun-Prebuilt.txt.
- Verify the separate Microsoft VC++ Redistributable prerequisite on a clean Windows installation.
- For dynamically linked LGPL libraries, verify replacement with compatible
  modified library builds or provide another applicable relinking mechanism.
  On macOS, validate the signed helper, XPC trust and library validation
  together. Do not weaken production security checks as a shortcut.
  The original MIT application source, Package.swift and build scripts
  should be distributed for each release so recipients can build a separate
  copy against modified compatible libraries. On macOS build_app.sh supports
  OPENCONNECT_PREFIX and SIGN_IDENTITY for that workflow. Test and document
  the resulting helper registration and matching signatures before release.
- Original code and artwork ownership was confirmed by the repository owner. See [artwork provenance](artwork-provenance.md). Confirm rights separately for any new third-party contributions.
- Include full version-specific notices, not only generic license texts.
- The generated SPDX file (`SBOM.spdx.json`) now populates verified
  `licenseConcluded` expressions whenever verified provenance is present
  (GPG-verified Swift 6.4.3 receipt on Ubuntu, Homebrew keg SBOMs and verified
  `vpnc-script` on macOS, and controlled source-build `windows-provenance.json`
  plus Swift 6.4.4 on Windows), while safely retaining `NOASSERTION` for any
  unverified or tampered binary.

Until these checks are completed, the packages are development artifacts.

## Remaining work by platform

The public source tree stays available while installer publication is suspended.
On December 31, 2026, all twelve installer URLs for releases v1.0.0, v1.0.1
and v1.0.2 returned HTTP 404 without authentication. All three release records
are drafts. Git tags and their source archives remain available. Historical
binary artifacts were withdrawn, and any remaining obligations to prior
recipients still need to be satisfied.

### Ubuntu amd64 / arm64

- CI run 52979099533 used Swift 6.4.3 on both architectures. Each inventoried
  package contained two application executables and 16 Swift toolchain shared
  libraries. OpenConnect and GTK-related dependencies were provided by APT.
- Seven upstream license and notice documents were captured from immutable
  Swift 6.4.3 and ICU 76.1 source commits. See the [version-specific notice
  inventory](../licenses/swift-6.4.3/README.md).
- CI and the release workflow now use `Packaging/linux/prepare_swift.sh` to
  select Swift 6.4.3 for Ubuntu 24.04, verify the upstream release signature
  using the published Swift 6.x key fingerprint, and record the archive and
  runtime SHA-256 values. The package builder checks each runtime before
  changing RPATH. Its SBOM records the input hash and candidate source
  components. Local toolchains without the receipt remain unverified.
- Additional tagged notices and the Swift checkout configuration identified
  BlocksRuntime, StringProcessing, Collections 1.1.6, Atomics 1.2.0, System
  1.5.0, Numerics 1.0.2, Syntax and LLVM/CompilerRT. The twelve candidate
  upstream source archives and their SHA-256 values are retained locally under
  `build/source-candidates/swift-6.4.3-review-candidates.tar.xz`. The exact
  per-binary license expression and complete source correspondence remain
  subject to review, including the customized ICU and Unicode data.
- `Packaging/linux/test_clean_install.sh` checks DEB dependencies,
  installation, dynamic loader resolution and removal in an isolated Ubuntu
  24.04 container. Service execution is suppressed. Full systemd helper and
  VPN integration checks require a dedicated VM.
- Complete the two reviewed source archives and confirm clean-system DEB
  installation before approving Ubuntu binary distribution.

### macOS arm64

- The local provenance capture identified all 13 Homebrew dylibs, and 15
  literal source/resource/patch downloads passed the recipe SHA-256 checks.
  The separately packaged vpnc-script matched the hash in the OpenConnect
  9.21 recipe. These inputs are retained locally under
  `build/source-candidates/macos-review-candidates.tar.xz` for review of that
  local build.
- Verify the full build inputs, including conditional patches and all source
  files, against the actual future release build. Include the release-specific
  notices and exact Homebrew recipes, and publish the reviewed
  `third-party-sources-macos-arm64.tar.xz` alongside the DMG.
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

### Windows x64

- The OpenConnect-GUI 1.6.2 upstream tag identifies commit
  `c89e5dc00a2b24e5b1c84855b91bcdda3aee4d86`. Its [MinGW build script](https://gitlab.com/openconnect/openconnect-gui/-/blob/c89e5dc00a2b24e5b1c84855b91bcdda3aee4d86/contrib/build_deps_mingw@msys2.sh)
  selects OpenConnect 9.12 and downloads several MSYS2 packages without
  recording their exact historical versions. The original CI job trace was
  inaccessible. Eleven source candidates and build scripts are retained locally
  in `build/source-candidates/windows-review-candidates.tar.xz`.
- The dependency setup now obtains Wintun 0.14.1 from its separately verified
  ZIP. It no longer extracts Wintun from the GUI installer. The official URL
  has a hash-pinned fallback mirror, and the archive and amd64 DLL are checked
  against the published hashes before copying.
- Windows CI (`ci.yml`) and release (`release.yml`) now build OpenConnect 9.21
  (`--without-stoken`, with
  `Packaging/windows/patches/openconnect-9.21-mingw14-sec-api.patch`), GnuTLS
  3.8.14 (`mingw-w64-gnutls-3.8.14-5.src.tar.zst`) and official Wintun 0.14.1
  directly via `Packaging/windows/build_source_probe.sh --vendor-dir Vendor/windows`
  instead of extracting DLLs from `openconnect-gui-1.6.2-win64.exe`. The legacy
  `distributor-LICENSE.txt` and OpenConnect-GUI `SHA256SUMS.txt` were removed.
  Every staged DLL's SHA-256, package version, SPDX license expression,
  `repo.msys2.org/mingw/sources/*.src.tar.zst` URL and upstream license directory
  are preserved under `Legal/DependencyProvenance/` and verified in
  `Packaging/windows/dependencies/msys2-source-manifest.json`.
- Before clearing Windows binary distribution, assemble and host the complete
  reviewed `third-party-sources-windows-x64.tar.xz` (GnuTLS, OpenConnect +
  patch, all 15 MSYS2 `.src.tar.zst` archives, and Swift 6.4.4 notices) at an
  immutable HTTPS URL, record its SHA-256 and per-DLL hashes in
  `docs/binary-distribution-status.json`, and verify installation/upgrade and
  live VPN compatibility on a clean Windows 11 x64 VM with the separately
  installed Microsoft Visual C++ Redistributable.

The current release workflow requires reviewed evidence for all four platform
builds. To enable Ubuntu releases independently before macOS and Windows are
ready, change the publication workflow to validate and publish only explicitly
approved platform packages and adapt the release updater's available-platform
handling. Keep the existing distribution hold until those checks pass.
