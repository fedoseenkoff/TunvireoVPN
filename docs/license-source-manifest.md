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
normalization. The original COPYING.LGPL, bundled JSON license and licence
documentation are retained in licenses/OpenConnect-9.12-*.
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
- Confirm copyright ownership of original code and artwork, including any
  employer or third-party contributions. Record the provenance of the icons.
- Include full version-specific notices, not only generic license texts.
- The generated SPDX file is a binary inventory with NOASSERTION for
  unverified per-file licenses. Complete the license conclusions once
  evidence is available.

Until these checks are completed, the packages are development artifacts.
