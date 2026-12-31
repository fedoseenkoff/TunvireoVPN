import XCTest
import TunvireoVPNCore

final class AboutInformationTests: XCTestCase {
    func testPlatformAttributionsContainCopyrightAndRelevantLibraries() {
        let expected: [(AboutPlatform, [String])] = [
            (.macOS, ["OpenConnect", "LibTomCrypt", "vpnc-script"]),
            (.ubuntu, ["OpenConnect", "GTK 4", "libsecret", "Foundation"]),
            (.windows, ["OpenConnect", "Wintun", "libwinpthread", "Microsoft Visual C++ Runtime"])
        ]
        for (platform, components) in expected {
            let list = AboutInformation.libraries(for: platform)
            let text = AboutInformation.text(for: platform)
            XCTAssertTrue(text.contains("Tunvireo VPN"))
            XCTAssertTrue(text.contains(L10n.tr("app.tagline")))
            XCTAssertTrue(text.contains(AboutInformation.appVersion))
            XCTAssertTrue(text.contains("© 2026–2027 fedoseenkoff"))
            XCTAssertTrue(list.allSatisfy { !$0.license.isEmpty })
            XCTAssertEqual(Set(list.map(\.name)).count, list.count)
            for component in components {
                XCTAssertTrue(list.contains { $0.name.contains(component) }, component)
            }
        }
    }

    func testAboutVersionMatchesVersionFile() throws {
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let versionPath = repoRoot.appendingPathComponent("VERSION")
        let version = try String(contentsOf: versionPath, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        XCTAssertEqual(AboutInformation.appVersion, version)
    }
}
