// swift-tools-version: 5.10
import PackageDescription
import Foundation

// The Core target uses the repository root so SwiftPM can bundle VERSION
// directly. Limit discovery to the Core source tree and that one resource.
let repositoryRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let rootEntries = try FileManager.default.contentsOfDirectory(atPath: repositoryRoot.path)
let sourceEntries = try FileManager.default.contentsOfDirectory(
    atPath: repositoryRoot.appendingPathComponent("Sources").path
)
let coreExcludedPaths = rootEntries.filter { $0 != "VERSION" && $0 != "Sources" } +
    sourceEntries.filter { $0 != "TunvireoVPNCore" }.map { "Sources/" + $0 }

#if os(macOS)
let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let vendorPrefix = packageDir + "/Vendor/libopenconnect"
let envPrefix = ProcessInfo.processInfo.environment["OPENCONNECT_PREFIX"]?.trimmingCharacters(in: .whitespacesAndNewlines)

let openConnectPrefix: String = {
    if let envPrefix, !envPrefix.isEmpty {
        return envPrefix
    }
    if FileManager.default.fileExists(atPath: vendorPrefix + "/include/openconnect.h") {
        return vendorPrefix
    }
    return "/opt/homebrew"
}()

let gnutlsPrefix: String = {
    if FileManager.default.fileExists(atPath: openConnectPrefix + "/include/gnutls/gnutls.h") {
        return openConnectPrefix
    }
    if FileManager.default.fileExists(atPath: "/opt/homebrew/opt/gnutls/include/gnutls/gnutls.h") {
        return "/opt/homebrew/opt/gnutls"
    }
    return "/opt/homebrew"
}()

let coConnectCFlags: [String] = {
    var flags = ["-I\(openConnectPrefix)/include"]
    if gnutlsPrefix != openConnectPrefix {
        flags.append("-I\(gnutlsPrefix)/include")
    }
    return flags
}()

let coConnectLinkerFlags: [String] = {
    var flags = ["-L\(openConnectPrefix)/lib", "-lopenconnect"]
    if gnutlsPrefix != openConnectPrefix {
        flags.append("-L\(gnutlsPrefix)/lib")
    }
    flags.append("-lgnutls")
    return flags
}()

let package = Package(
    name: "TunvireoVPN",
    defaultLocalization: "en",
    platforms: [
        .macOS("27.2")
    ],
    products: [
        .library(name: "TunvireoVPNCore", targets: ["TunvireoVPNCore"]),
        .library(name: "TunvireoVPNHelperLib", targets: ["TunvireoVPNHelperLib"]),
        .executable(name: "TunvireoVPNHelper", targets: ["TunvireoVPNHelper"]),
        .executable(name: "TunvireoVPN", targets: ["TunvireoVPN"])
    ],
    targets: [
        .target(
            name: "COpenConnect",
            path: "Sources/COpenConnect",
            publicHeadersPath: "include",
            cSettings: [
                .unsafeFlags(coConnectCFlags)
            ],
            linkerSettings: [
                .unsafeFlags(coConnectLinkerFlags)
            ]
        ),
        .target(
            name: "TunvireoVPNCore",
            path: ".",
            exclude: coreExcludedPaths,
            resources: [
                .process("Sources/TunvireoVPNCore/Resources"),
                .copy("VERSION")
            ],
            linkerSettings: [
                .linkedFramework("Security")
            ]
        ),
        .target(
            name: "TunvireoVPNHelperLib",
            dependencies: ["TunvireoVPNCore", "COpenConnect"],
            path: "Sources/TunvireoVPNHelperLib",
            linkerSettings: [
                .linkedLibrary("bsm"),
                .linkedFramework("Security")
            ]
        ),
        .executableTarget(
            name: "TunvireoVPNHelper",
            dependencies: ["TunvireoVPNCore", "TunvireoVPNHelperLib"],
            path: "Sources/TunvireoVPNHelper"
        ),
        .executableTarget(
            name: "TunvireoVPN",
            dependencies: ["TunvireoVPNCore"],
            path: "Sources/TunvireoVPN"
        ),
        .testTarget(
            name: "TunvireoVPNCoreTests",
            dependencies: ["TunvireoVPNCore", "TunvireoVPNHelperLib", "COpenConnect"],
            path: "Tests/TunvireoVPNCoreTests"
        )
    ]
)
#elseif os(Linux)
let package = Package(
    name: "TunvireoVPN",
    defaultLocalization: "en",
    products: [
        .library(name: "TunvireoVPNCore", targets: ["TunvireoVPNCore"]),
        .library(name: "TunvireoVPNHelperLib", targets: ["TunvireoVPNHelperLib"]),
        .executable(name: "TunvireoVPNLinuxHelper", targets: ["TunvireoVPNLinuxHelper"]),
        .executable(name: "TunvireoVPNLinux", targets: ["TunvireoVPNLinux"])
    ],
    targets: [
        .systemLibrary(
            name: "COpenConnectSystem",
            path: "Sources/COpenConnectSystem",
            pkgConfig: "openconnect",
            providers: [
                .apt(["libopenconnect-dev"])
            ]
        ),
        .systemLibrary(
            name: "CGioPolkit",
            path: "Sources/CGioPolkit",
            pkgConfig: "polkit-gobject-1",
            providers: [
                .apt(["libglib2.0-dev", "libpolkit-gobject-1-dev"])
            ]
        ),
        .systemLibrary(
            name: "CLibSecretSystem",
            path: "Sources/CLibSecretSystem",
            pkgConfig: "libsecret-1",
            providers: [
                .apt(["libsecret-1-dev", "libglib2.0-dev"])
            ]
        ),
        .systemLibrary(
            name: "CGtk4System",
            path: "Sources/CGtk4System",
            pkgConfig: "gtk4",
            providers: [
                .apt(["libgtk-4-dev", "libglib2.0-dev"])
            ]
        ),
        .target(
            name: "COpenConnect",
            dependencies: ["COpenConnectSystem"],
            path: "Sources/COpenConnect",
            publicHeadersPath: "include",
            linkerSettings: [.linkedLibrary("gnutls")]
        ),
        .target(
            name: "CLinuxDBus",
            dependencies: ["CGioPolkit"],
            path: "Sources/CLinuxDBus",
            publicHeadersPath: "include",
            linkerSettings: [
                .linkedLibrary("gio-2.0"),
                .linkedLibrary("gobject-2.0"),
                .linkedLibrary("glib-2.0"),
                .linkedLibrary("polkit-gobject-1")
            ]
        ),
        .target(
            name: "CLinuxSecret",
            dependencies: ["CLibSecretSystem"],
            path: "Sources/CLinuxSecret",
            publicHeadersPath: "include",
            linkerSettings: [
                .linkedLibrary("secret-1"),
                .linkedLibrary("glib-2.0")
            ]
        ),
        .target(
            name: "CLinuxGTK",
            dependencies: ["CGtk4System"],
            path: "Sources/CLinuxGTK",
            publicHeadersPath: "include",
            linkerSettings: [
                .linkedLibrary("gtk-4"),
                .linkedLibrary("gdk_pixbuf-2.0"),
                .linkedLibrary("gio-2.0"),
                .linkedLibrary("gobject-2.0"),
                .linkedLibrary("glib-2.0")
            ]
        ),
        .target(
            name: "TunvireoVPNCore",
            path: ".",
            exclude: coreExcludedPaths,
            resources: [
                .process("Sources/TunvireoVPNCore/Resources"),
                .copy("VERSION")
            ]
        ),
        .target(
            name: "TunvireoVPNHelperLib",
            dependencies: ["TunvireoVPNCore", "COpenConnect"],
            path: "Sources/TunvireoVPNHelperLib",
            exclude: [
                "XPCClientValidator.swift"
            ]
        ),
        .executableTarget(
            name: "TunvireoVPNLinuxHelper",
            dependencies: ["TunvireoVPNCore", "TunvireoVPNHelperLib", "CLinuxDBus"],
            path: "Sources/TunvireoVPNLinuxHelper"
        ),
        .target(
            name: "TunvireoVPNLinuxAppLib",
            dependencies: ["TunvireoVPNCore", "CLinuxDBus", "CLinuxSecret", "CLinuxGTK"],
            path: "Sources/TunvireoVPNLinux",
            exclude: ["main.swift"]
        ),
        .executableTarget(
            name: "TunvireoVPNLinux",
            dependencies: ["TunvireoVPNLinuxAppLib"],
            path: "Sources/TunvireoVPNLinux",
            exclude: ["LinuxDBusSessionClient.swift", "LinuxGTKApp.swift", "LinuxSecretServiceStore.swift"],
            sources: ["main.swift"]
        ),
        .testTarget(
            name: "TunvireoVPNCoreTests",
            dependencies: ["TunvireoVPNCore", "TunvireoVPNHelperLib", "COpenConnect"],
            path: "Tests/TunvireoVPNCoreTests"
        ),
        .testTarget(
            name: "TunvireoVPNLinuxIntegrationTests",
            dependencies: ["TunvireoVPNCore", "TunvireoVPNHelperLib", "TunvireoVPNLinuxAppLib", "CLinuxDBus", "CLinuxSecret", "CLinuxGTK"],
            path: "Tests/TunvireoVPNLinuxIntegrationTests"
        )
    ]
)
#elseif os(Windows)
let winPackageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let winOpenConnectDir = ProcessInfo.processInfo.environment["OPENCONNECT_WINDOWS_DIR"]?.trimmingCharacters(in: .whitespacesAndNewlines)
let resolvedWinOCDir: String = {
    if let winOpenConnectDir, !winOpenConnectDir.isEmpty {
        return winOpenConnectDir
    }
    return winPackageDir + "/Vendor/windows/openconnect"
}()

let package = Package(
    name: "TunvireoVPN",
    defaultLocalization: "en",
    products: [
        .library(name: "TunvireoVPNCore", targets: ["TunvireoVPNCore"]),
        .library(name: "TunvireoVPNHelperLib", targets: ["TunvireoVPNHelperLib"]),
        .library(name: "TunvireoVPNWindowsPlatform", targets: ["TunvireoVPNWindowsPlatform"]),
        .library(name: "TunvireoVPNWindowsAppLib", targets: ["TunvireoVPNWindowsAppLib"]),
        .executable(name: "TunvireoVPNWindows", targets: ["TunvireoVPNWindows"]),
        .executable(name: "TunvireoVPNWindowsHelper", targets: ["TunvireoVPNWindowsHelper"])
    ],
    targets: [
        .target(
            name: "CWindowsPlatform",
            path: "Sources/CWindowsPlatform",
            publicHeadersPath: "include",
            cSettings: [
                .define("UNICODE"),
                .define("_UNICODE"),
                .define("WIN32_LEAN_AND_MEAN")
            ],
            linkerSettings: [
                .linkedLibrary("advapi32"),
                .linkedLibrary("shell32"),
                .linkedLibrary("ole32"),
                .linkedLibrary("iphlpapi"),
                .linkedLibrary("fwpuclnt"),
                .linkedLibrary("ws2_32"),
                .linkedLibrary("wintrust"),
                .linkedLibrary("crypt32"),
                .linkedLibrary("ncrypt"),
                .linkedLibrary("user32"),
                .linkedLibrary("kernel32")
            ]
        ),
        .target(
            name: "CWindowsUI",
            path: "Sources/CWindowsUI",
            publicHeadersPath: "include",
            cSettings: [
                .define("UNICODE"),
                .define("_UNICODE"),
                .define("WIN32_LEAN_AND_MEAN")
            ],
            linkerSettings: [
                .linkedLibrary("user32"),
                .linkedLibrary("gdi32"),
                .linkedLibrary("comctl32"),
                .linkedLibrary("comdlg32"),
                .linkedLibrary("shell32"),
                .linkedLibrary("advapi32"),
                .linkedLibrary("dwmapi"),
                .linkedLibrary("uxtheme"),
                .linkedLibrary("msimg32")
            ]
        ),
        .target(
            name: "COpenConnect",
            path: "Sources/COpenConnect",
            publicHeadersPath: "include",
            cSettings: [
                .define("UNICODE"),
                .define("_UNICODE"),
                .define("WIN32_LEAN_AND_MEAN"),
                .unsafeFlags(["-I\(resolvedWinOCDir)/include"])
            ],
            linkerSettings: [
                .unsafeFlags(["-L\(resolvedWinOCDir)/lib", "-lopenconnect"]),
                .linkedLibrary("ws2_32"),
                .linkedLibrary("iphlpapi"),
                .linkedLibrary("advapi32"),
                .linkedLibrary("kernel32")
            ]
        ),
        .target(
            name: "TunvireoVPNCore",
            path: ".",
            exclude: coreExcludedPaths,
            resources: [
                .process("Sources/TunvireoVPNCore/Resources"),
                .copy("VERSION")
            ]
        ),
        .target(
            name: "TunvireoVPNHelperLib",
            dependencies: ["TunvireoVPNCore", "COpenConnect"],
            path: "Sources/TunvireoVPNHelperLib",
            exclude: [
                "LinuxHelperSessionCoordinator.swift",
                "XPCClientValidator.swift"
            ]
        ),
        .target(
            name: "TunvireoVPNWindowsPlatform",
            dependencies: ["TunvireoVPNCore", "CWindowsPlatform"],
            path: "Sources/TunvireoVPNWindowsPlatform"
        ),
        .target(
            name: "TunvireoVPNWindowsAppLib",
            dependencies: ["TunvireoVPNCore", "TunvireoVPNWindowsPlatform", "CWindowsUI", "CWindowsPlatform"],
            path: "Sources/TunvireoVPNWindowsAppLib"
        ),
        .executableTarget(
            name: "TunvireoVPNWindows",
            dependencies: ["TunvireoVPNCore", "TunvireoVPNWindowsPlatform", "TunvireoVPNWindowsAppLib", "CWindowsPlatform", "CWindowsUI"],
            path: "Sources/TunvireoVPNWindows",
            linkerSettings: [
                .unsafeFlags([
                    "-Xlinker", "/SUBSYSTEM:WINDOWS",
                    "-Xlinker", "/ENTRY:mainCRTStartup",
                    "-Xlinker", winPackageDir + "/Packaging/windows/resources/TunvireoVPN.res"
                ])
            ]
        ),
        .target(
            name: "TunvireoVPNWindowsHelperLib",
            dependencies: ["TunvireoVPNCore", "TunvireoVPNHelperLib", "TunvireoVPNWindowsPlatform", "CWindowsPlatform", "COpenConnect"],
            path: "Sources/TunvireoVPNWindowsHelper",
            exclude: ["main.swift"]
        ),
        .executableTarget(
            name: "TunvireoVPNWindowsHelper",
            dependencies: [
                "TunvireoVPNCore",
                "TunvireoVPNHelperLib",
                "TunvireoVPNWindowsPlatform",
                "TunvireoVPNWindowsHelperLib",
                "CWindowsPlatform",
                "COpenConnect"
            ],
            path: "Sources/TunvireoVPNWindowsHelper",
            exclude: ["WindowsHelperSessionCoordinator.swift"],
            sources: ["main.swift"],
            linkerSettings: [
                .unsafeFlags([
                    "-Xlinker", winPackageDir + "/Packaging/windows/resources/TunvireoVPNHelper.res"
                ])
            ]
        ),
        .testTarget(
            name: "TunvireoVPNCoreTests",
            dependencies: ["TunvireoVPNCore", "TunvireoVPNHelperLib", "COpenConnect"],
            path: "Tests/TunvireoVPNCoreTests"
        ),
        .testTarget(
            name: "TunvireoVPNWindowsTests",
            dependencies: [
                "TunvireoVPNCore",
                "TunvireoVPNHelperLib",
                "TunvireoVPNWindowsPlatform",
                "TunvireoVPNWindowsAppLib",
                "TunvireoVPNWindowsHelperLib",
                "CWindowsPlatform",
                "CWindowsUI"
            ],
            path: "Tests/TunvireoVPNWindowsTests"
        )
    ]
)
#else
fatalError("Unsupported host platform for TunvireoVPN. Supported platforms: macOS, Linux, Windows.")
#endif
