# Tunvireo VPN

Native desktop VPN client for connecting to Cisco AnyConnect and other OpenConnect-compatible SSL VPN gateways, based on [OpenConnect](https://www.infradead.org/openconnect/), with a privileged local helper, profile management, secure credential storage, interactive credential and password-change prompts, Additional server failover, split DNS, flexible routing, and five UI languages (`en`, `ru`, `zh-Hans`, `tr`, `de`).

**Development status.** This repository contains development source code. Binary redistribution checks are pending. Live VPN, clean installer and multi-VPN compatibility tests are still required on the target operating systems.

| Platform | Build status | Client certificates |
|---|---|---|
| Windows 11 x64 | Local build and unit tests | File, Windows certificate store (experimental), or none |
| Ubuntu 24.04 amd64 | Container build and unit tests | File or none |
| Ubuntu 26.04 arm64 | Container build and tests | File or none |
| Ubuntu 26.04 amd64 | Validation pending | File or none |
| macOS 27.2+ Apple Silicon | Local build and unit tests (signed build pending) | File, macOS Keychain (external signing; live VPN pending), or none |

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

Install Swift from [Swift.org](https://www.swift.org/install/windows/), Visual Studio C++ Build Tools, Windows SDK, Python 3, 7-Zip, PowerShell 7 and WiX 7. Run from the repository root.

```powershell
pwsh -NoProfile -File Packaging/windows/prepare_dependencies.ps1
pwsh -NoProfile -File Packaging/windows/probe.ps1
pwsh -NoProfile -File Packaging/windows/test.ps1 -Suite Unit
pwsh -NoProfile -File Packaging/windows/build.ps1 -Configuration Release -Architecture x64
```

Preparation obtains the pinned upstream installer and source header, verifies SHA-256, extracts the required DLLs and generates the import library and Win32 resources. For offline use, pass `-InstallerPath` and `-SourceArchivePath` to prepare_dependencies.ps1. The installer will be under build/windows. See [Windows toolchain](Packaging/windows/toolchain.md).

### Ubuntu

```sh
sudo apt-get install -y pkg-config patchelf libopenconnect-dev libgnutls28-dev libglib2.0-dev libpolkit-gobject-1-dev libsecret-1-dev libgtk-4-dev python3
swift test -Xswiftc -strict-concurrency=complete
bash Packaging/linux/build_deb.sh
```

Install the generated DEB only on a test system using `sudo apt install ./build/tunvireo-vpn_1.0.0_amd64.deb` (adjust for the actual version and architecture). The package installs a systemd/D-Bus helper.

### macOS (Apple Silicon)

Use the compatible Apple SDK and Homebrew OpenConnect dependencies.

```sh
brew install openconnect
swift test -Xswiftc -strict-concurrency=complete
SIGN_IDENTITY="YOUR_SIGNING_IDENTITY" bash build_app.sh
```

The build produces `build/TunvireoVPN.app` and `build/TunvireoVPN-<version>-<arch>.dmg` (set `BUILD_DMG=0` to skip DMG creation, or run `bash Packaging/macos/build_dmg.sh` standalone). A matching signing identity for the app and helper is required for normal XPC operation. macOS Keychain client certificates use external signing via `Security.framework` and a GnuTLS custom URL without exporting private keys; signed-bundle and live VPN gateway checks remain pending.

## Connect

Create a profile with a gateway, protocol, authentication details and certificate source required by the organization. Choose a routing mode:

- **Server default** — apply server policy.
- **Server routes only** — apply server-provided routes while preserving the existing default routing.
- **Custom routes** — specify allowed subnets, exclusions and DNS domains.

- **Auto-connect & background startup** — Windows separates autostart at sign-in (`--start-in-tray`), auto-connect on launch, and minimize-to-tray after connect.
- **Additional server failover** — after repeated temporary network errors on the primary server, Tunvireo VPN can fail over to the configured Additional server when credential reuse is permitted.
- **Interactive authentication** — missing passwords and server auth challenges (including OTP and supported domain password-change forms) open a dedicated modal dialog.

Windows has additional route priority and filtering support for coexistence with a second VPN. Live cross-platform coexistence, live AD password-change gateways, and crash recovery are pending verification. Use the routes and conflict diagnostics before connecting to overlapping networks.

## Development

- [macOS testing guide](MACOS-TESTING.md)
- [Contribution guide](CONTRIBUTING.md)
- [Security reporting](SECURITY.md)
- [Architecture (Windows)](docs/windows/architecture.md)
- [Code signing (Windows)](docs/windows/code-signing.md)
- [Third-party licenses](docs/third-party-licenses.md)
- [Source and redistribution manifest](docs/license-source-manifest.md)

## License

Copyright © 2026–2027 fedoseenkoff. Original application code is licensed under [MIT](LICENSE). Third-party works retain their respective licenses. See [NOTICE](NOTICE), licenses/ and the source manifest. Development packages require the remaining distribution checks documented in the manifest.
