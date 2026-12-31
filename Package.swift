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
    sourceEntries.filter { $0 != "OpenConnectCore" }.map { "Sources/" + $0 }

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
        .library(name: "OpenConnectCore", targets: ["OpenConnectCore"]),
        .library(name: "OpenConnectHelperLib", targets: ["OpenConnectHelperLib"]),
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
            name: "OpenConnectCore",
            path: ".",
            exclude: coreExcludedPaths,
            resources: [
                .process("Sources/OpenConnectCore/Resources"),
                .copy("VERSION")
            ],
            linkerSettings: [
                .linkedFramework("Security")
            ]
        ),
        .target(
            name: "OpenConnectHelperLib",
            dependencies: ["OpenConnectCore", "COpenConnect"],
            path: "Sources/OpenConnectHelperLib",
            linkerSettings: [
                .linkedLibrary("bsm"),
                .linkedFramework("Security")
            ]
        ),
        .executableTarget(
            name: "TunvireoVPNHelper",
            dependencies: ["OpenConnectCore", "OpenConnectHelperLib"],
            path: "Sources/OpenConnectVPNHelper"
        ),
        .executableTarget(
            name: "TunvireoVPN",
            dependencies: ["OpenConnectCore"],
            path: "Sources/OpenConnectVPN"
        ),
        .testTarget(
            name: "OpenConnectCoreTests",
            dependencies: ["OpenConnectCore", "OpenConnectHelperLib", "COpenConnect"],
            path: "Tests/OpenConnectCoreTests"
        )
    ]
)
#elseif os(Linux)
let package = Package(
    name: "TunvireoVPN",
    defaultLocalization: "en",
    products: [
        .library(name: "OpenConnectCore", targets: ["OpenConnectCore"]),
        .library(name: "OpenConnectHelperLib", targets: ["OpenConnectHelperLib"]),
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
            name: "OpenConnectCore",
            path: ".",
            exclude: coreExcludedPaths,
            resources: [
                .process("Sources/OpenConnectCore/Resources"),
                .copy("VERSION")
            ]
        ),
        .target(
            name: "OpenConnectHelperLib",
            dependencies: ["OpenConnectCore", "COpenConnect"],
            path: "Sources/OpenConnectHelperLib",
            exclude: [
                "XPCClientValidator.swift"
            ]
        ),
        .executableTarget(
            name: "TunvireoVPNLinuxHelper",
            dependencies: ["OpenConnectCore", "OpenConnectHelperLib", "CLinuxDBus"],
            path: "Sources/OpenConnectVPNLinuxHelper"
        ),
        .target(
            name: "OpenConnectLinuxAppLib",
            dependencies: ["OpenConnectCore", "CLinuxDBus", "CLinuxSecret", "CLinuxGTK"],
            path: "Sources/OpenConnectVPNLinux",
            exclude: ["main.swift"]
        ),
        .executableTarget(
            name: "TunvireoVPNLinux",
            dependencies: ["OpenConnectLinuxAppLib"],
            path: "Sources/OpenConnectVPNLinux",
            exclude: ["LinuxDBusSessionClient.swift", "LinuxGTKApp.swift", "LinuxSecretServiceStore.swift"],
            sources: ["main.swift"]
        ),
        .testTarget(
            name: "OpenConnectCoreTests",
            dependencies: ["OpenConnectCore", "OpenConnectHelperLib", "COpenConnect"],
            path: "Tests/OpenConnectCoreTests"
        ),
        .testTarget(
            name: "OpenConnectLinuxIntegrationTests",
            dependencies: ["OpenConnectCore", "OpenConnectHelperLib", "OpenConnectLinuxAppLib", "CLinuxDBus", "CLinuxSecret", "CLinuxGTK"],
            path: "Tests/OpenConnectLinuxIntegrationTests"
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
        .library(name: "OpenConnectCore", targets: ["OpenConnectCore"]),
        .library(name: "OpenConnectHelperLib", targets: ["OpenConnectHelperLib"]),
        .library(name: "OpenConnectWindowsPlatform", targets: ["OpenConnectWindowsPlatform"]),
        .library(name: "OpenConnectWindowsAppLib", targets: ["OpenConnectWindowsAppLib"]),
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
            name: "OpenConnectCore",
            path: ".",
            exclude: coreExcludedPaths,
            resources: [
                .process("Sources/OpenConnectCore/Resources"),
                .copy("VERSION")
            ]
        ),
        .target(
            name: "OpenConnectHelperLib",
            dependencies: ["OpenConnectCore", "COpenConnect"],
            path: "Sources/OpenConnectHelperLib",
            exclude: [
                "LinuxHelperSessionCoordinator.swift",
                "XPCClientValidator.swift"
            ]
        ),
        .target(
            name: "OpenConnectWindowsPlatform",
            dependencies: ["OpenConnectCore", "CWindowsPlatform"],
            path: "Sources/OpenConnectWindowsPlatform"
        ),
        .target(
            name: "OpenConnectWindowsAppLib",
            dependencies: ["OpenConnectCore", "OpenConnectWindowsPlatform", "CWindowsUI", "CWindowsPlatform"],
            path: "Sources/OpenConnectWindowsAppLib"
        ),
        .executableTarget(
            name: "TunvireoVPNWindows",
            dependencies: ["OpenConnectCore", "OpenConnectWindowsPlatform", "OpenConnectWindowsAppLib", "CWindowsPlatform", "CWindowsUI"],
            path: "Sources/OpenConnectVPNWindows",
            linkerSettings: [
                .unsafeFlags([
                    "-Xlinker", "/SUBSYSTEM:WINDOWS",
                    "-Xlinker", "/ENTRY:mainCRTStartup",
                    "-Xlinker", winPackageDir + "/Packaging/windows/resources/TunvireoVPN.res"
                ])
            ]
        ),
        .target(
            name: "OpenConnectWindowsHelperLib",
            dependencies: ["OpenConnectCore", "OpenConnectHelperLib", "OpenConnectWindowsPlatform", "CWindowsPlatform", "COpenConnect"],
            path: "Sources/OpenConnectVPNWindowsHelper",
            exclude: ["main.swift"]
        ),
        .executableTarget(
            name: "TunvireoVPNWindowsHelper",
            dependencies: [
                "OpenConnectCore",
                "OpenConnectHelperLib",
                "OpenConnectWindowsPlatform",
                "OpenConnectWindowsHelperLib",
                "CWindowsPlatform",
                "COpenConnect"
            ],
            path: "Sources/OpenConnectVPNWindowsHelper",
            exclude: ["WindowsHelperSessionCoordinator.swift"],
            sources: ["main.swift"],
            linkerSettings: [
                .unsafeFlags([
                    "-Xlinker", winPackageDir + "/Packaging/windows/resources/TunvireoVPNHelper.res"
                ])
            ]
        ),
        .testTarget(
            name: "OpenConnectCoreTests",
            dependencies: ["OpenConnectCore", "OpenConnectHelperLib", "COpenConnect"],
            path: "Tests/OpenConnectCoreTests"
        ),
        .testTarget(
            name: "OpenConnectWindowsTests",
            dependencies: [
                "OpenConnectCore",
                "OpenConnectHelperLib",
                "OpenConnectWindowsPlatform",
                "OpenConnectWindowsAppLib",
                "OpenConnectWindowsHelperLib",
                "CWindowsPlatform",
                "CWindowsUI"
            ],
            path: "Tests/OpenConnectWindowsTests"
        )
    ]
)
#else
fatalError("Unsupported host platform for TunvireoVPN. Supported platforms: macOS, Linux, Windows.")
#endif
