import AppKit
import Foundation
import Security
import OpenConnectCore

enum MacReleaseInstaller {
    static func prepare(package: URL, version: String, destination: URL, teamID: String?) throws -> URL {
        let fm = FileManager.default
        let staging = destination.deletingLastPathComponent().appendingPathComponent(".tunvireo-update-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: staging, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let mount = package.deletingLastPathComponent().appendingPathComponent("mount", isDirectory: true)
        do {
            try fm.createDirectory(at: mount, withIntermediateDirectories: false)
            try run("/usr/bin/hdiutil", ["attach", "-readonly", "-nobrowse", "-mountpoint", mount.path, package.path])
            defer { try? run("/usr/bin/hdiutil", ["detach", mount.path]) }
            let app = mount.appendingPathComponent("TunvireoVPN.app")
            try run("/usr/bin/codesign", ["--verify", "--deep", "--strict", app.path])
            guard let bundle = Bundle(url: app), bundle.bundleIdentifier == VPNHelperConstants.appBundleIdentifier,
                  bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String == version else {
                throw ReleaseUpdateError.invalidDownload
            }
            if let teamID {
                guard let requirement = XPCTrustRequirements.clientRequirement(teamID: teamID) else {
                    throw ReleaseUpdateError.invalidDownload
                }
                try run("/usr/bin/codesign", ["--verify", "--strict", "-R", requirement, app.path])
            }
            let staged = staging.appendingPathComponent("TunvireoVPN.app")
            try run("/usr/bin/ditto", [app.path, staged.path])
            try run("/usr/bin/codesign", ["--verify", "--deep", "--strict", staged.path])
            return staging
        } catch {
            try? fm.removeItem(at: staging)
            throw error
        }
    }

    private static func run(_ executable: String, _ arguments: [String]) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { throw ReleaseUpdateError.installationFailed }
    }

    /// The shell receives only positional arguments. The previous app is kept as
    /// a backup, and restored if the second rename fails.
    static func launchReplacement(staging: URL, destination: URL) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", """
            set -eu
            pid="$1"
            stage="$2"
            target="$3"
            count=0
            while kill -0 "$pid" 2>/dev/null; do
                count=$((count+1))
                [ "$count" -lt 120 ] || exit 1
                sleep 1
            done
            mv "$target" "$stage/previous.app"
            if ! mv "$stage/TunvireoVPN.app" "$target"; then
                mv "$stage/previous.app" "$target"
                exit 1
            fi
            /usr/bin/open "$target"
            """, "tunvireo-update", String(ProcessInfo.processInfo.processIdentifier), staging.path, destination.path]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
    }
}
