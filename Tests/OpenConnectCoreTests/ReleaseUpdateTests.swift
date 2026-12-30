import Foundation
import XCTest
@testable import OpenConnectCore

final class ReleaseUpdateTests: XCTestCase {
    private func release(version: String = "1.0.10", draft: Bool = false, prerelease: Bool = false,
                         platform: ReleaseUpdatePlatform = .macOS, url: String? = nil,
                         digest: String? = "sha256:" + String(repeating: "a", count: 64)) throws -> Data {
        let filename = platform.installerName(version: version)
        var asset: [String: Any] = [
            "name": filename, "size": 42,
            "browser_download_url": url ?? "https://github.com/fedoseenkoff/TunvireoVPN/releases/download/v\(version)/\(filename)"
        ]
        asset["digest"] = digest
        return try JSONSerialization.data(withJSONObject: [
            "tag_name": "v\(version)", "draft": draft, "prerelease": prerelease, "assets": [asset]
        ])
    }

    func testVersionComparisonAndPlatformSelection() throws {
        for platform in [ReleaseUpdatePlatform.macOS, .windows, .linuxAMD64, .linuxARM64] {
            let update = try ReleaseUpdateClient.select(from: release(platform: platform), currentVersion: "1.0.9", platform: platform)
            XCTAssertEqual(update?.version, "1.0.10")
            XCTAssertEqual(update?.name, platform.installerName(version: "1.0.10"))
        }
        XCTAssertNil(try ReleaseUpdateClient.select(from: release(version: "1.0.1"), currentVersion: "1.0.1", platform: .macOS))
        XCTAssertNil(try ReleaseUpdateClient.select(from: release(version: "1.0.0"), currentVersion: "1.0.1", platform: .macOS))
        XCTAssertNil(try ReleaseUpdateClient.select(from: release(prerelease: true), currentVersion: "1.0.0", platform: .macOS))
        XCTAssertNil(try ReleaseUpdateClient.select(from: release(draft: true), currentVersion: "1.0.0", platform: .macOS))
    }

    func testRejectsUntrustedOrInvalidAsset() throws {
        XCTAssertThrowsError(try ReleaseUpdateClient.select(from: release(url: "https://example.test/installer.dmg"), currentVersion: "1.0.0", platform: .macOS))
        XCTAssertThrowsError(try ReleaseUpdateClient.select(from: release(digest: nil), currentVersion: "1.0.0", platform: .macOS))
        XCTAssertThrowsError(try ReleaseUpdateClient.select(from: release(version: ["1.0.0", "1"].joined(separator: ".")), currentVersion: "1.0.0", platform: .macOS))
        XCTAssertThrowsError(try ReleaseUpdateClient.select(from: release(), currentVersion: "1.0.0", platform: .windows))
    }

    func testSHA256Vectors() {
        XCTAssertEqual(ReleaseSHA256.hex(Data()), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        XCTAssertEqual(ReleaseSHA256.hex(Data("abc".utf8)), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        XCTAssertEqual(ReleaseSHA256.hex(Data(repeating: 97, count: 1_000_000)), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")
    }
}
