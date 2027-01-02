# Changelog

## 1.0.5

- Fix false "another active VPN session is already running" errors on Windows by isolating sessions by user SID across Logon LUID changes, reconciling terminated backend sessions, preserving active stop-timeout snapshots, and auto-recovering same-user sessions on conflict.
- Fix Windows `.uncertain` primary button to query session status (`checkUncertainSession`).
- Place "Check for updates" immediately before "About Tunvireo VPN" in Windows main and tray menus.
- Streamline Ubuntu GTK 4 header bar with a single GNOME-native `GtkHeaderBar` menu button, contextual primary connection action, and compact profile bar.

## 1.0.4

- Generate source archives with the provenance and notices staged for each installer.
- Check individual sources, patches, license expressions and build inputs in CI and Release.
- Include p11-kit 0.26.6 attribution and refresh OpenConnect notices for 9.21.

## 1.0.3

- Publish verified corresponding-source archives (`third-party-sources-*.tar.xz`) for macOS arm64, Windows x64, Ubuntu amd64 and Ubuntu arm64.
- Switch Windows dependency builds from OpenConnect-GUI extraction to a controlled MSYS2 source build (OpenConnect 9.21, GnuTLS 3.8.14, verified official Wintun 0.14.1, and 15 mapped MSYS2 packages).
- Conclude verified SPDX license expressions in `SBOM.spdx.json` across all four release platforms.
- Preserve upstream OpenConnect plain-text BSD notices, artwork provenance, and Swift 6.4.3/6.4.4 release notices.
- Fix macOS credential prompt close delegate retention.

## 1.0.2

- Secure temporary certificate file creation and cleanup against filesystem races.
- Centralize application and package versions in VERSION.
- Configure manual Swift CodeQL analysis and verify all supported platforms.

## 1.0.1

- GitHub Releases update checks and installer handoff on macOS, Windows and Ubuntu.
- Fix ad-hoc macOS helper registration with CDHash-specific launchd labels.
- Add a dedicated XPC health check and organize release downloads by platform.

## 1.0.0

- Initial public repository preparation under the Tunvireo VPN name.
- Cross-platform VPN profiles, routing modes, split DNS and native desktop UI.
- Windows system certificate selection, pending live authentication tests.
- macOS Keychain client certificate selection and external signing, pending live VPN tests.
- macOS DMG packaging and updated German, Turkish and Simplified Chinese translations.
- Build dependency verification, license notices and binary inventory.
