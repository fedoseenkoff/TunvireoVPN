# Tunvireo VPN

Native desktop VPN client for connecting to Cisco AnyConnect and other OpenConnect-compatible SSL VPN gateways, based on [OpenConnect](https://www.infradead.org/openconnect/), with a privileged local helper, profile management, secure credential storage, interactive credential and password-change prompts, Additional server failover, split DNS, flexible routing, and five UI languages (`en`, `ru`, `zh-Hans`, `tr`, `de`).

**Release status.** Starting with **1.0.3**, public binary installers for macOS arm64, Windows x64, Ubuntu amd64 and Ubuntu arm64 are published together with verified corresponding-source archives (`third-party-sources-<platform>.tar.xz`), SPDX inventories and SHA-256 checksums. See [the redistribution manifest](docs/license-source-manifest.md) and [binary distribution status](docs/binary-distribution-status.json).

| Platform | Build status | Client certificates |
|---|---|---|
| Windows 11 x64 | Local build and unit tests | File, Windows certificate store (experimental), or none |
| Ubuntu 24.04 amd64 | Container build and unit tests | File or none |
| Ubuntu 24.04 arm64 | Container build and tests | File or none |
| macOS 27.2+ Apple Silicon | Local build, unit tests, and ad-hoc signed DMG | File, macOS Keychain (external signing; live VPN pending), or none |

## Supported protocols

Tunvireo VPN supports the following VPN protocols (`VPNProfile.supportedProtocols`):

- **Cisco AnyConnect** (`anyconnect`, default)
- **GlobalProtect (Palo Alto)** (`gp`)
- **Pulse Connect Secure** (`pulse`)
- **FortiGate SSL VPN** (`fortinet`)
- **F5 BIG-IP** (`f5`)
- **Juniper Network Connect** (`nc`)

The underlying OpenConnect library implements several VPN protocols. See the [upstream protocol list](https://www.infradead.org/openconnect/). Connection and authentication compatibility depend on the VPN gateway.

## Build from source

Use Swift 5.10 or later compatible with the platform SDK. Windows development has been tested with Swift 6.4.4. Ubuntu container builds have used Swift 6.0.3 and 6.4.4. See AGENTS.md for development conventions.

### Windows (x64)

Install Swift from [Swift.org](https://www.swift.org/install/windows/), Visual Studio C++ Build Tools, Windows SDK, MSYS2 (MINGW64), Python 3, PowerShell 7 and WiX 5/7. Run from the repository root.

First build the hash-verified OpenConnect 9.21, GnuTLS 3.8.14, Wintun 0.14.1 and transitive MSYS2 DLLs inside MSYS2 MINGW64:

```bash
bash Packaging/windows/build_source_probe.sh --vendor-dir Vendor/windows "$(mktemp -d)/source-build"
```

Then verify build inputs, run unit tests and package the MSI in PowerShell 7:

```powershell
pwsh -NoProfile -File Packaging/windows/prepare_dependencies.ps1
pwsh -NoProfile -File Packaging/windows/probe.ps1
pwsh -NoProfile -File Packaging/windows/test.ps1 -Suite Unit
pwsh -NoProfile -File Packaging/windows/build.ps1 -Configuration Release -Architecture x64
```

Preparation verifies every staged DLL against the generated SHA-256 manifest, checks the pinned OpenConnect 9.21 header and official Wintun 0.14.1 DLL hashes, and generates the MSVC import library and Win32 resources. The installer will be under `build/windows`. See [Windows toolchain](Packaging/windows/toolchain.md).

### Ubuntu

```sh
sudo apt-get install -y pkg-config patchelf libopenconnect-dev libgnutls28-dev libglib2.0-dev libpolkit-gobject-1-dev libsecret-1-dev libgtk-4-dev python3
swift test -Xswiftc -strict-concurrency=complete
bash Packaging/linux/build_deb.sh
```

Install the generated DEB only on a test system using `sudo apt install "./build/tunvireo-vpn_$(cat VERSION)_$(dpkg --print-architecture).deb"` (adjust for the actual version and architecture). The package installs a systemd/D-Bus helper.

### macOS (Apple Silicon)

Use the compatible Apple SDK and Homebrew OpenConnect dependencies.

```sh
brew install openconnect
swift test -Xswiftc -strict-concurrency=complete
bash build_app.sh
```

By default, `build_app.sh` signs the bundled libraries, privileged helper, and app bundle with an **ad-hoc signature (`-`)** and produces `build/TunvireoVPN.app` and `build/TunvireoVPN-<version>-<arch>.dmg` (set `BUILD_DMG=0` to skip DMG creation, or run `bash Packaging/macos/build_dmg.sh` standalone). To sign with an Apple Developer ID or Apple Development certificate instead, pass `SIGN_IDENTITY="YOUR_SIGNING_IDENTITY" bash build_app.sh`. macOS Keychain client certificates use external signing via `Security.framework` and a GnuTLS custom URL without exporting private keys; live VPN gateway checks remain pending.

## Install on macOS (ad-hoc signed app)

Release macOS builds (`TunvireoVPN-<version>-arm64.dmg`) are signed with an **ad-hoc signature** (not notarized with an Apple Developer ID certificate). Because macOS Gatekeeper marks files downloaded from the internet with a quarantine attribute, follow these steps to install and run the app on your Mac:

1. Download `TunvireoVPN-<version>-arm64.dmg` (and optionally `SHA256SUMS.txt`) from GitHub Releases. Verify the checksum if desired:

   ```sh
   shasum -a 256 TunvireoVPN-*-arm64.dmg
   ```

2. Open the `.dmg` and drag **TunvireoVPN.app** into **Applications** (`/Applications`).
3. Remove the macOS quarantine attribute from the installed app bundle in Terminal (otherwise Gatekeeper will report that Apple could not verify the app or that it is damaged):

   ```sh
   xattr -dr com.apple.quarantine /Applications/TunvireoVPN.app
   ```

4. Optionally verify that the ad-hoc signature of the app bundle is intact:

   ```sh
   codesign --verify --deep --strict /Applications/TunvireoVPN.app
   ```

5. Launch **Tunvireo VPN** from `/Applications`. If macOS still shows a security prompt on first launch, open **System Settings → Privacy & Security**, scroll to **Security**, and click **Open Anyway**.
6. To register the privileged background helper (`SMAppService`), enable it in the app and approve **Tunvireo VPN** under **System Settings → General → Login Items & Extensions** when prompted.
7. *(Optional, only for **Server default** routing mode)* — `Server routes only` and `Custom routes` work without `vpnc-script`. If you use **Server default** mode on macOS, install the bundled `vpnc-script` as root so the privileged helper trusts it:

   ```sh
   sudo mkdir -p /Library/TunvireoVPN/bin
   sudo install -o root -g wheel -m 755 \
     /Applications/TunvireoVPN.app/Contents/Resources/vpnc-script \
     /Library/TunvireoVPN/bin/vpnc-script
   ```

**Updating an ad-hoc build:** Disconnect the VPN and disable the privileged
service in the old app before replacing the bundle. Each new helper CDHash
has a distinct launchd job label, so macOS can request approval for the new
binary. Register the helper in the replacement app and approve its
background item. The Mach service name stays the same. If an earlier
Team ID-signed registration remains, disable that registration using the
old app first.

> **Trust note:** In ad-hoc builds, mutual XPC verification between the GUI app and the privileged helper pins each peer by bundle identifier and sibling binary `cdhash` inside the same `.app` bundle. Builds signed with a Developer ID / Apple Development certificate (`SIGN_IDENTITY=...`) enforce mutual Apple Team ID verification instead.

## Connect

Create a profile with a gateway, protocol, authentication details and certificate source required by the organization. Choose a routing mode:

- **Server default** — apply server policy.
- **Server routes only** — apply server-provided routes while preserving the existing default routing.
- **Custom routes** — specify allowed subnets, exclusions and DNS domains.

- **Auto-connect & background startup** — Windows separates autostart at sign-in (`--start-in-tray`), auto-connect on launch, and minimize-to-tray after connect.
- **Additional server failover** — after repeated temporary network errors on the primary server, Tunvireo VPN can fail over to the configured Additional server when credential reuse is permitted.
- **Interactive authentication** — missing passwords and server auth challenges (including OTP and supported domain password-change forms) open a dedicated modal dialog.

Windows has additional route priority and filtering support for coexistence with a second VPN. Live cross-platform coexistence, live AD password-change gateways, and crash recovery are pending verification. Use the routes and conflict diagnostics before connecting to overlapping networks.

## Updates

The desktop clients check stable GitHub Releases automatically at startup.
Use **Check for updates** in system settings on macOS, the main toolbar on
Ubuntu or the profile/tray menu on Windows to check again. Save profile edits
and disconnect the VPN before installing. The exact platform installer is
downloaded over HTTPS and checked against its GitHub SHA-256 asset digest.
Installation requires confirmation. macOS replaces the app bundle, retains
the previous bundle as a backup and registers the updated helper on launch;
Ubuntu invokes the system package manager with administrator approval,
and Windows launches the MSI installer. The Ubuntu and Windows installers
may require the application to be opened again when installation completes.

## Development

- [macOS testing guide](Tests/MACOS-TESTING.md)
- [Automated releases and signing](docs/releasing.md)
- [Contribution guide](CONTRIBUTING.md)
- [Security reporting](SECURITY.md)
- [Third-party licenses](docs/third-party-licenses.md)
- [Source and redistribution manifest](docs/license-source-manifest.md)

## License

Copyright © 2026–2027 fedoseenkoff. Original application code is licensed under [MIT](LICENSE). Third-party works retain their respective licenses. See [NOTICE](NOTICE), licenses/ and the source manifest. Development packages require the remaining distribution checks documented in the manifest.
