# Windows x64 toolchain

Validated locally with Windows 11, Swift 6.4.4, MSVC 14.44 and WiX 7.0.1. Install the matching Windows SDK and toolchain using the official Swift installation instructions: https://www.swift.org/install/windows/.

GitHub Actions uses WiX 5.0.2 with WixToolset.UI.wixext 5.0.2. For local builds, install the UI extension matching the WiX CLI version.

Run prepare_dependencies.ps1 to prepare verified local dependencies from the original OpenConnect GUI 1.6.2 Windows installer and OpenConnect 9.12 source tarball. The file hashes and original distributor notice are in dependencies/. The import library is generated for x64 using the checked-in export definition and MSVC lib.exe.

```powershell
pwsh -NoProfile -File Packaging/windows/prepare_dependencies.ps1
pwsh -NoProfile -File Packaging/windows/probe.ps1
pwsh -NoProfile -File Packaging/windows/test.ps1 -Suite Unit
```

If the upstream download is unavailable, supply the matching archives via -InstallerPath and -SourceArchivePath. The script verifies their hashes before extraction. It never launches the upstream installer. See ../../docs/license-source-manifest.md for remaining redistribution checks.

Use a development VM for testing service installation and changes to VPN routing. Record failures from Windows application control rather than changing security settings automatically.

For installation of the MSI, install the current Microsoft Visual C++ v14 Redistributable (x64) directly from [Microsoft](https://aka.ms/vc14/vc_redist.x64.exe). The MSI checks the minimum version derived from the Swift runtime used during the build. Microsoft runtime DLLs are excluded from the package.

The dependency setup downloads the original Wintun 0.14.1 ZIP separately and verifies its SHA-256 and amd64 DLL hash. For an offline build, pass `-WintunArchivePath` in addition to the other cached inputs.
