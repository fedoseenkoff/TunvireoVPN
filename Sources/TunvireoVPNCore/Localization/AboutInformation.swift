import Foundation

public enum AboutPlatform: Sendable {
    case macOS, ubuntu, windows
}

public struct AboutLibrary: Equatable, Sendable {
    public let name: String
    public let license: String
}

/// Shared attribution list for the three application frontends.
public enum AboutInformation {
    public static let appName = "Tunvireo VPN"
    public static let appVersion: String = {
        var candidates: [URL] = []
        #if os(macOS)
        if Bundle.main.bundleIdentifier == VPNHelperConstants.appBundleIdentifier,
           let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String {
            return version
        }
        #elseif os(Windows)
        if let directory = Bundle.main.executableURL?.deletingLastPathComponent() {
            candidates.append(directory.appendingPathComponent("VERSION"))
        }
        #else
        if let directory = Bundle.main.executableURL?.deletingLastPathComponent().deletingLastPathComponent() {
            candidates.append(directory.appendingPathComponent("share/tunvireo-vpn/Resources/VERSION"))
        }
        #endif
        func readVersion(_ url: URL) -> String? {
            guard let contents = try? String(contentsOf: url, encoding: .utf8) else { return nil }
            let version = contents.trimmingCharacters(in: .whitespacesAndNewlines)
            return version.isEmpty ? nil : version
        }
        for url in candidates {
            if let version = readVersion(url) { return version }
        }
        // Packaged Linux clients use the installed VERSION above and do not
        // need the development SwiftPM resource bundle to be present.
        if let resource = Bundle.module.url(forResource: "VERSION", withExtension: nil),
           let version = readVersion(resource) {
            return version
        }
        return "unknown"
    }()
    public static let copyright = "© 2026–2027 fedoseenkoff"

    public static var currentPlatform: AboutPlatform {
        #if os(macOS)
        return .macOS
        #elseif os(Windows)
        return .windows
        #else
        return .ubuntu
        #endif
    }

    private static let swiftLicense = "Apache-2.0 with Swift Runtime Library Exception"
    private static let gccLicense = "GPL-3.0-or-later with GCC Runtime Library Exception"

    private static let openConnectLibraries: [AboutLibrary] = [
        .init(name: "OpenConnect (libopenconnect)", license: "LGPL-2.1-only; BSD-3-Clause portions"),
        .init(name: "GnuTLS", license: "LGPL-2.1-or-later"),
        .init(name: "Nettle / Hogweed", license: "LGPL-3.0-or-later OR GPL-2.0-or-later"),
        .init(name: "GMP", license: "LGPL-3.0-or-later OR GPL-2.0-or-later"),
        .init(name: "libtasn1", license: "LGPL-2.1-or-later"),
        .init(name: "p11-kit", license: "BSD-3-Clause"),
        .init(name: "libidn2", license: "LGPL-3.0-or-later OR GPL-2.0-or-later"),
        .init(name: "libunistring", license: "LGPL-3.0-or-later OR GPL-2.0-or-later"),
        .init(name: "stoken", license: "LGPL-2.1-or-later")
    ]

    public static func libraries(for platform: AboutPlatform) -> [AboutLibrary] {
        switch platform {
        case .macOS:
            return openConnectLibraries + [
                .init(name: "GNU gettext (libintl)", license: "LGPL-2.1-or-later"),
                .init(name: "LibTomCrypt", license: "Unlicense / public domain (legacy WTFPL-2.0)"),
                .init(name: "LibTomMath", license: "Unlicense / public domain"),
                .init(name: "vpnc-script", license: "GPL-2.0-or-later"),
                .init(name: "Swift", license: swiftLicense),
                .init(name: "SwiftUI / AppKit / Foundation / Security / SystemConfiguration", license: "Apple macOS system frameworks")
            ]
        case .ubuntu:
            return openConnectLibraries + [
                .init(name: "GTK 4", license: "LGPL-2.0-or-later"),
                .init(name: "GLib / GObject / GIO", license: "LGPL-2.1-or-later"),
                .init(name: "libsecret", license: "LGPL-2.1-or-later"),
                .init(name: "libpolkit-gobject", license: "LGPL-2.0-or-later"),
                .init(name: "glibc", license: "LGPL-2.1-or-later (library)"),
                .init(name: "systemd-resolved", license: "LGPL-2.1-or-later; GPL-2.0-or-later portions"),
                .init(name: "iproute2", license: "GPL-2.0-only"),
                .init(name: "vpnc-scripts", license: "GPL-2.0-or-later"),
                .init(name: "libxml2", license: "MIT"),
                .init(name: "zlib", license: "Zlib"),
                .init(name: "LZ4", license: "BSD-2-Clause (library)"),
                .init(name: "libffi", license: "MIT"),
                .init(name: "libproxy", license: "LGPL-2.1-or-later"),
                .init(name: "TPM2-TSS", license: "BSD-2-Clause; TCG portions"),
                .init(name: "libpskc", license: "LGPL-2.1-or-later"),
                .init(name: "MIT Kerberos (GSSAPI)", license: "MIT / Kerberos license notices"),
                .init(name: "PC/SC Lite", license: "BSD-3-Clause; ISC portions"),
                .init(name: "LibTomCrypt", license: "Unlicense / public domain (legacy WTFPL-2.0)"),
                .init(name: "LibTomMath", license: "Unlicense / public domain"),
                .init(name: "liblzma (XZ Utils)", license: "Public domain / 0BSD (release-dependent)"),
                .init(name: "Swift runtime / Foundation / FoundationEssentials / FoundationInternationalization", license: swiftLicense),
                .init(name: "libdispatch / BlocksRuntime", license: swiftLicense),
                .init(name: "FoundationICU / ICU", license: "Apache-2.0 with Swift Runtime Library Exception; Unicode license")
            ]
        case .windows:
            return openConnectLibraries + [
                .init(name: "libxml2", license: "MIT"),
                .init(name: "zlib", license: "Zlib"),
                .init(name: "LZ4", license: "BSD-2-Clause (library)"),
                .init(name: "liblzma (XZ Utils)", license: "Public domain / 0BSD (release-dependent)"),
                .init(name: "GNU libiconv", license: "LGPL-2.1-or-later"),
                .init(name: "GNU gettext (libintl)", license: "LGPL-2.1-or-later"),
                .init(name: "libffi", license: "MIT"),
                .init(name: "GCC (libgcc_s_seh / libstdc++)", license: gccLicense),
                .init(name: "MinGW-w64 winpthreads (libwinpthread)", license: "MIT AND BSD-3-Clause"),
                .init(name: "Wintun", license: "GPL-2.0-only (source); Wintun Prebuilt Binaries License (signed DLL)"),
                .init(name: "Swift runtime / SwiftCRT / SwiftWinSDK", license: swiftLicense),
                .init(name: "Foundation / FoundationEssentials / FoundationInternationalization / FoundationNetworking / FoundationXML", license: swiftLicense),
                .init(name: "libdispatch / BlocksRuntime", license: swiftLicense),
                .init(name: "FoundationICU / ICU", license: "Apache-2.0 with Swift Runtime Library Exception; Unicode license"),
                .init(name: "Microsoft Visual C++ Runtime (MSVCP / VCRUNTIME / CONCRT / VCCORLIB)", license: "Microsoft Visual C++ Redistributable (separately installed prerequisite)")
            ]
        }
    }

    public static func text(for platform: AboutPlatform = currentPlatform) -> String {
        let rows = libraries(for: platform).map { "\($0.name) — \($0.license)" }
        let versionLine = "\(L10n.tr("about.version")) \(appVersion)"
        return ([appName, L10n.tr("app.tagline"), versionLine, copyright, "", L10n.tr("about.libraries"), ""] + rows + ["", L10n.tr("about.licenseNote")]).joined(separator: "\n")
    }
}
