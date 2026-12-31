# Windows x64 toolchain

Validated in CI with Windows 11 / Server x64, Swift 6.4.4, MSVC Build Tools, MSYS2 MINGW64 and WiX 5.0.2 (and locally with WiX 7.0.1). Install the matching Windows SDK and toolchain using the official Swift installation instructions: https://www.swift.org/install/windows/.

GitHub Actions uses WiX 5.0.2 with `WixToolset.UI.wixext` 5.0.2. For local builds, install the UI extension matching the WiX CLI version.

First, build OpenConnect 9.21, GnuTLS 3.8.14 and the verified Wintun 0.14.1 + MSYS2 transitive DLL bundle inside an MSYS2 MINGW64 shell (this replaces the legacy OpenConnect-GUI installer extraction):

```bash
bash Packaging/windows/build_source_probe.sh --vendor-dir Vendor/windows "$(mktemp -d)/source-build"
```

Then run `prepare_dependencies.ps1` in PowerShell 7 to verify every DLL hash, header hash and Wintun hash, generate `Vendor/windows/openconnect/lib/openconnect.lib` using `Packaging/windows/dependencies/openconnect.def` and MSVC `lib.exe`, and generate Win32 resources:

```powershell
pwsh -NoProfile -File Packaging/windows/prepare_dependencies.ps1
pwsh -NoProfile -File Packaging/windows/probe.ps1
pwsh -NoProfile -File Packaging/windows/test.ps1 -Suite Unit
```

If you already built or downloaded a verified `Vendor/windows` bundle elsewhere, pass `-SourceBundleDir <path>` to `prepare_dependencies.ps1`. See `../../docs/license-source-manifest.md` for remaining redistribution checks.

Use a development VM for testing service installation and changes to VPN routing. Record failures from Windows application control rather than changing security settings automatically.

For installation of the MSI, install the current Microsoft Visual C++ v14 Redistributable (x64) directly from [Microsoft](https://aka.ms/vc14/vc_redist.x64.exe). The MSI checks the minimum version derived from the Swift runtime used during the build. Microsoft runtime DLLs are excluded from the package.
