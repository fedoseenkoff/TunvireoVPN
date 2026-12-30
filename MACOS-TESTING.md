# Tunvireo VPN — macOS test handoff

Target: macOS 27.2+ on Apple Silicon. Local development builds have been tested.
Verification with a matching signing identity and a live VPN gateway is pending.

## Build and test

Open Terminal in the root of the source checkout.
Use a Mac with a compatible Apple SDK, Swift, Python 3 and Homebrew.

    sw_vers
    uname -m
    xcodebuild -version
    swift --version
    brew install openconnect
    python3 scripts/check_test_hygiene.py
    python3 scripts/check_release_metadata.py
    swift test -Xswiftc -strict-concurrency=complete

To build an ad-hoc signed app and DMG (default):

    bash build_app.sh

To sign with an Apple Development or Developer ID certificate instead:

    security find-identity -v -p codesigning
    SIGN_IDENTITY="YOUR_SIGNING_IDENTITY" bash build_app.sh

The app is assembled at build/TunvireoVPN.app and packaged as
build/TunvireoVPN-<version>-<arch>.dmg (pass `BUILD_DMG=0` to skip DMG
creation, or run `bash Packaging/macos/build_dmg.sh` separately). The script
expects libopenconnect and vpnc-script under the Homebrew prefix or an explicit
OPENCONNECT_PREFIX.
In ad-hoc builds, XPC mutual verification pins the sibling app/helper binary by
bundle identifier and CDHash; builds signed with an Apple certificate enforce
mutual Team ID verification.

## Verification on a dedicated test Mac

- Build the GUI and helper, check codesign and launchd registration/XPC health.
- Verify five languages (RU, EN, zh-Hans, TR, DE), About, tray/menu-bar behavior,
  automatic connection and the unsaved-password prompt.
- Test no-certificate, file certificate, and macOS Keychain certificate profiles:
  - Select a Keychain client identity, save, reconnect, and restart the app (no repeated app picker prompt).
  - Verify two profiles with different Keychain identities stay isolated.
  - Verify non-extractable keys authenticate without exporting private keys.
  - Verify missing/expired/replaced/locked identity and old helper without `macosKeychainCert` capability fail with clear errors.
  - Verify auto-connect stops cleanly when user interaction or re-selection is required.
- Test Additional server failover, interactive authentication/OTP, and supported
  password-change forms on an authorized test gateway.
- Test simultaneous VPNs, actual selected routes, split DNS, sleep/wake,
  disconnect and crash recovery on a dedicated system.
- Record OS, architecture, toolchain, test totals and sanitized error messages.
  Do not include production passwords, cookies or corporate endpoint data.

See README.md and docs/license-source-manifest.md for distribution checks.
