# Tunvireo VPN — Agent instructions

## Getting started

- Respond in Russian unless the user chooses another language. Clarify the scope when needed. For audits without code changes, limit work to reading, safe tests, and requested documents.
- Read README.md, Package.swift, VERSION, and the documentation for the relevant operating system. Verify earlier reports against current files. Local audit materials and archives are excluded from the public repository.
- Check the working tree with `git status --short` and `git diff` when Git is available. In a copy without Git, record the initial state of affected files. Do not overwrite other people's changes.
- Do not include passwords, cookies, tokens, certificate contents, or real corporate addresses in reports. Use temporary directories and fictitious profiles for tests.

## Project map

| Path | Purpose |
|---|---|
| Sources/TunvireoVPNCore | Profiles, localization, IPC contracts, controller, and policy calculation |
| Sources/TunvireoVPNHelperLib, Sources/COpenConnect | Shared lifecycle, network application and rollback, and libopenconnect bindings |
| Sources/TunvireoVPN, Sources/TunvireoVPNHelper | macOS, SwiftUI, XPC, and launchd |
| Sources/TunvireoVPNLinux*, Sources/CLinux* | Ubuntu, GTK, D-Bus, polkit, and Secret Service |
| Sources/TunvireoVPNWindows*, Sources/CWindows* | Windows, Win32, service, Named Pipe, IP Helper, NRPT, and WFP |
| Tests, scripts, .github/workflows | Tests, checks, and CI |
| Packaging, build_app.sh, Resources, Vendor | Building, resources, and bundled dependencies |
| docs, build, .build | Documentation, packaged artifacts, and temporary SwiftPM cache, respectively |

## Changes

- Keep changes focused on the task. Add a regression test when fixing a defect. Keep shared logic in portable modules and system calls in adapters. Check all three Package.swift branches and conditional compilation.
- Preserve compatibility of profiles, logs, and IPC between the GUI and service. Verify session ownership and maintain trust checks when fixing tests.
- In `serverRoutesOnly`, corporate routes must go through OpenConnect. Preserve unrelated rules and ordinary internet routing. Account for IPv4, IPv6, exclusions, and DNS. Report conflicts when the selected route cannot be provided.
- Record intent before modifying network settings, verify the result, and preserve rollback state. Leave recovery retryable after failures. Check cancellation during startup, reconnection, and late callbacks.
- For UI changes, update both localization tables in `Sources/TunvireoVPNCore/Resources/{ru,en}.lproj`. Check labels, icons, scaling, keyboard navigation, and the About dialog. When changing dependencies, review AboutInformation.swift and docs/third-party-licenses.md.
- Verify that package and application versions match the root VERSION file, which is the single source of version information.
- When updating dependencies, review LICENSE, NOTICE, licenses, and docs/license-source-manifest.md. Packaging includes license materials and an SPDX inventory via scripts/package_licenses.py. For public releases, verify the exact sources and redistribution terms of every binary component.

## Checks from the repository root

- General check — `python scripts/check_test_hygiene.py` or `python3 scripts/check_test_hygiene.py`.
- Windows 11 x64, PowerShell 7 — `pwsh -NoProfile -File Packaging/windows/prepare_dependencies.ps1`, then `pwsh -NoProfile -File Packaging/windows/test.ps1 -Suite Unit`. Build with `pwsh -NoProfile -File Packaging/windows/build.ps1 -Configuration Release -Architecture x64`. The Integration, Recovery, and Installer suites currently report a skip with exit code 2.
- Ubuntu and macOS — `swift build -Xswiftc -strict-concurrency=complete` and `swift test -Xswiftc -strict-concurrency=complete`. Check dependencies against README and CI. Build the Ubuntu package with `bash Packaging/linux/build_deb.sh` and the macOS package with `bash build_app.sh` using appropriate signing. Packaging may overwrite previous artifacts.
- Distinguish syntax validation, compilation, tests, packaging, and installed-client verification. Establish platform support through tests on the relevant operating system. Report the OS, architecture, results, skips, and any intermittent failures, even if a retry succeeds.

## Safe environment operations

- Only change VPN, DNS, services, routes, or system security settings when authorized to perform live testing. Conduct failure, installation, and removal tests on a dedicated test system with a way to restore access.
- Store temporary logs outside the repository root. Use a separate temporary directory for probes. Before cleanup, verify absolute paths, ensure there are no links outside the project, and check for active builds. Preserve the build directory, sole copies of packages, reports, archives, Vendor, and build resources.
- In the final report, list changed files, checks, and remaining risks. Update the current plan to reflect actual results.
