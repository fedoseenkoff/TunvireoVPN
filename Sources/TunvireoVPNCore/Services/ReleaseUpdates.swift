import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// The stable public release channel and its exact platform-specific installer.
public enum ReleaseUpdatePlatform: Sendable {
    case macOS, windows, linuxAMD64, linuxARM64

    public static var current: Self? {
        #if os(macOS) && arch(arm64)
        return .macOS
        #elseif os(Windows) && arch(x86_64)
        return .windows
        #elseif os(Linux) && arch(x86_64)
        return .linuxAMD64
        #elseif os(Linux) && arch(arm64)
        return .linuxARM64
        #else
        return nil
        #endif
    }

    public func installerName(version: String) -> String {
        switch self {
        case .macOS: return "TunvireoVPN-\(version)-arm64.dmg"
        case .windows: return "TunvireoVPN-\(version)-x64.msi"
        case .linuxAMD64: return "tunvireo-vpn_\(version)_amd64.deb"
        case .linuxARM64: return "tunvireo-vpn_\(version)_arm64.deb"
        }
    }
}

public struct ReleaseUpdate: Sendable, Equatable {
    public let version: String
    public let name: String
    public let url: URL
    public let byteCount: Int
    public let sha256: String
}

public enum ReleaseUpdateError: Error, LocalizedError {
    case invalidRelease, invalidDownload, checksumMismatch, installationFailed

    public var errorDescription: String? {
        switch self {
        case .invalidRelease: return L10n.tr("update.invalidRelease")
        case .invalidDownload: return L10n.tr("update.invalidDownload")
        case .checksumMismatch: return L10n.tr("update.checksumMismatch")
        case .installationFailed: return L10n.tr("update.installFailed")
        }
    }
}

public struct ReleaseUpdateClient: Sendable {
    public static let repository = "fedoseenkoff/TunvireoVPN"
    private static let maximumPackageSize = 256 * 1024 * 1024
    private let session: URLSession

    public init(session: URLSession = .shared) { self.session = session }

    private struct Release: Decodable {
        let tag_name: String
        let draft: Bool
        let prerelease: Bool
        let assets: [Asset]
    }

    private struct Asset: Decodable {
        let name: String
        let browser_download_url: URL
        let size: Int
        let digest: String?
    }

    public static func versionComponents(_ version: String) -> [Int]? {
        let parts = version.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { return nil }
        let numbers = parts.compactMap { part -> Int? in
            guard !part.isEmpty, part.utf8.allSatisfy({ (48...57).contains($0) }),
                  let number = Int(part), String(number) == part else { return nil }
            return number
        }
        return numbers.count == 3 ? numbers : nil
    }

    public static func select(from data: Data, currentVersion: String, platform: ReleaseUpdatePlatform) throws -> ReleaseUpdate? {
        let release = try JSONDecoder().decode(Release.self, from: data)
        guard !release.draft, !release.prerelease else { return nil }
        guard release.tag_name.hasPrefix("v"),
              let current = versionComponents(currentVersion),
              let remote = versionComponents(String(release.tag_name.dropFirst())) else {
            throw ReleaseUpdateError.invalidRelease
        }
        guard current.lexicographicallyPrecedes(remote) else { return nil }
        let version = String(release.tag_name.dropFirst())
        let filename = platform.installerName(version: version)
        let matching = release.assets.filter { $0.name == filename }
        guard matching.count == 1, let asset = matching.first,
              asset.size > 0, asset.size <= maximumPackageSize,
              let digest = asset.digest, digest.hasPrefix("sha256:"),
              digest.count == 71, digest.dropFirst(7).utf8.allSatisfy({
                  (48...57).contains($0) || (97...102).contains($0)
              }),
              asset.browser_download_url.absoluteString == "https://github.com/\(repository)/releases/download/\(release.tag_name)/\(filename)" else {
            throw ReleaseUpdateError.invalidRelease
        }
        return ReleaseUpdate(version: version, name: filename, url: asset.browser_download_url,
                             byteCount: asset.size, sha256: String(digest.dropFirst(7)))
    }

    public func latest(currentVersion: String = AboutInformation.appVersion, platform: ReleaseUpdatePlatform) async throws -> ReleaseUpdate? {
        let url = URL(string: "https://api.github.com/repos/\(Self.repository)/releases/latest")!
        var request = URLRequest(url: url, timeoutInterval: 30)
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.setValue("TunvireoVPN", forHTTPHeaderField: "User-Agent")
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw ReleaseUpdateError.invalidRelease }
        if http.statusCode == 404 { return nil }
        guard http.statusCode == 200, data.count <= 2 * 1024 * 1024 else { throw ReleaseUpdateError.invalidRelease }
        return try Self.select(from: data, currentVersion: currentVersion, platform: platform)
    }

    public func download(_ update: ReleaseUpdate) async throws -> URL {
        let request = URLRequest(url: update.url, timeoutInterval: 180)
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200,
              http.url?.scheme == "https", data.count == update.byteCount else {
            throw ReleaseUpdateError.invalidDownload
        }
        guard ReleaseSHA256.hex(data) == update.sha256 else { throw ReleaseUpdateError.checksumMismatch }
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("tunvireo-update-\(UUID().uuidString)", isDirectory: true)
        #if os(Windows)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        #else
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        #endif
        let destination = folder.appendingPathComponent(update.name)
        do {
            try data.write(to: destination, options: .withoutOverwriting)
        } catch {
            try? FileManager.default.removeItem(at: folder)
            throw error
        }
        return destination
    }
}

/// Portable SHA-256 for verifying the GitHub asset digest without an extra
/// runtime dependency on OpenSSL or platform-specific shell utilities.
enum ReleaseSHA256 {
    private static let constants: [UInt32] = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    ]

    private static func rotate(_ word: UInt32, _ bits: UInt32) -> UInt32 {
        (word >> bits) | (word << (32 - bits))
    }

    static func hex(_ data: Data) -> String {
        var bytes = Array(data)
        let bitCount = UInt64(bytes.count) * 8
        bytes.append(0x80)
        while bytes.count % 64 != 56 { bytes.append(0) }
        for shift in stride(from: 56, through: 0, by: -8) {
            bytes.append(UInt8(truncatingIfNeeded: bitCount >> shift))
        }
        var state: [UInt32] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]
        var words = [UInt32](repeating: 0, count: 64)
        for offset in stride(from: 0, to: bytes.count, by: 64) {
            for i in 0..<16 {
                let j = offset + 4*i
                words[i] = (UInt32(bytes[j]) << 24) | (UInt32(bytes[j+1]) << 16) |
                           (UInt32(bytes[j+2]) << 8) | UInt32(bytes[j+3])
            }
            for i in 16..<64 {
                let x = words[i-15], y = words[i-2]
                let first = rotate(x, 7) ^ rotate(x, 18) ^ (x >> 3)
                let second = rotate(y, 17) ^ rotate(y, 19) ^ (y >> 10)
                words[i] = words[i-16] &+ first &+ words[i-7] &+ second
            }
            var a = state[0], b = state[1], c = state[2], d = state[3]
            var e = state[4], f = state[5], g = state[6], h = state[7]
            for i in 0..<64 {
                let sum1 = rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25)
                let choice = (e & f) ^ (~e & g)
                let t1 = h &+ sum1 &+ choice &+ constants[i] &+ words[i]
                let sum0 = rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22)
                let majority = (a & b) ^ (a & c) ^ (b & c)
                let t2 = sum0 &+ majority
                h = g; g = f; f = e; e = d &+ t1
                d = c; c = b; b = a; a = t1 &+ t2
            }
            for (index, word) in [a,b,c,d,e,f,g,h].enumerated() { state[index] = state[index] &+ word }
        }
        return state.map { String(format: "%08x", $0) }.joined()
    }
}

/// Shared UI flow. Installation always requires explicit approval and a second
/// idle/profile check after the download has completed.
@MainActor
public final class ReleaseUpdateFlow {
    private var running = false
    public private(set) var isInstalling = false

    public init() {}

    public func check(
        manual: Bool,
        ready: @escaping @MainActor () async -> Bool,
        confirm: @escaping @MainActor (String) async -> Bool,
        install: @escaping @MainActor (URL, ReleaseUpdate) async throws -> Void,
        report: @escaping @MainActor (String, Bool) -> Void
    ) async {
        guard !running, let platform = ReleaseUpdatePlatform.current else { return }
        running = true
        defer { running = false; isInstalling = false }
        let client = ReleaseUpdateClient()
        var approved = false
        do {
            guard let update = try await client.latest(platform: platform) else {
                if manual { report(L10n.tr("update.current"), false) }
                return
            }
            guard await ready() else {
                report(L10n.tr("update.defer", update.version), false)
                return
            }
            guard await confirm(L10n.tr("update.confirm", update.version)) else { return }
            approved = true
            report(L10n.tr("update.downloading", update.version), false)
            let file = try await client.download(update)
            guard await ready() else {
                try? FileManager.default.removeItem(at: file.deletingLastPathComponent())
                report(L10n.tr("update.defer", update.version), false)
                return
            }
            isInstalling = true
            do {
                try await install(file, update)
            } catch {
                try? FileManager.default.removeItem(at: file.deletingLastPathComponent())
                throw error
            }
        } catch {
            if manual || approved { report(L10n.tr("update.error", error.localizedDescription), true) }
        }
    }
}
