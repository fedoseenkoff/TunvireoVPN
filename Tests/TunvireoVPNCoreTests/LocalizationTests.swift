import XCTest
@testable import TunvireoVPNCore

final class LocalizationTests: XCTestCase {
    private static func repoRoot() -> URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // TunvireoVPNCoreTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // repo root
    }

    private static func extractRawKeys(_ content: String) -> [String] {
        let pattern = #"^"([^"]+)"\s*="#
        guard let regex = try? NSRegularExpression(pattern: pattern, options: [.anchorsMatchLines]) else {
            return []
        }
        let range = NSRange(content.startIndex..<content.endIndex, in: content)
        return regex.matches(in: content, options: [], range: range).compactMap { match in
            guard let keyRange = Range(match.range(at: 1), in: content) else { return nil }
            return String(content[keyRange])
        }
    }

    private static func extractFormatSpecifiers(_ template: String) -> [String] {
        let pattern = #"%(?:\d+\$)?(?:@|d|i|u|f|ld|lld|lu|llu|s)"#
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return [] }
        let range = NSRange(template.startIndex..<template.endIndex, in: template)
        return regex.matches(in: template, options: [], range: range).compactMap { match in
            guard let r = Range(match.range, in: template) else { return nil }
            return String(template[r])
        }
    }

    func testAllFiveLocalesHaveExactKeyAndFormatParityWithoutDuplicates() throws {
        let resourcesDir = Self.repoRoot().appendingPathComponent("Sources/TunvireoVPNCore/Resources")
        let locales = ["en", "ru", "zh-Hans", "tr", "de"]
        XCTAssertEqual(Set(locales), Set(L10n.supportedLanguageCodes))

        var tables: [String: [String: String]] = [:]
        for code in locales {
            let fileURL = resourcesDir.appendingPathComponent("\(code).lproj/Localizable.strings")
            XCTAssertTrue(FileManager.default.fileExists(atPath: fileURL.path), "Missing \(code).lproj/Localizable.strings")
            let raw = try String(contentsOf: fileURL, encoding: .utf8)

            let rawKeys = Self.extractRawKeys(raw)
            let duplicates = Dictionary(grouping: rawKeys, by: { $0 }).filter { $0.value.count > 1 }.keys.sorted()
            XCTAssertTrue(duplicates.isEmpty, "Duplicate keys in \(code): \(duplicates)")

            let parsed = L10n.parseStringsFile(raw)
            XCTAssertEqual(parsed.count, rawKeys.count, "Parsed count mismatch in \(code)")
            for (k, v) in parsed {
                XCTAssertFalse(v.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, "Empty value for \(code).\(k)")
            }
            tables[code] = parsed
        }

        let enTable = try XCTUnwrap(tables["en"])
        let enKeys = Set(enTable.keys)
        XCTAssertGreaterThanOrEqual(enKeys.count, 400)

        for code in locales where code != "en" {
            let table = try XCTUnwrap(tables[code])
            let keys = Set(table.keys)
            XCTAssertEqual(keys, enKeys, "Key mismatch in \(code): missing=\(enKeys.subtracting(keys)) extra=\(keys.subtracting(enKeys))")

            for (key, enValue) in enTable {
                let locValue = try XCTUnwrap(table[key])
                let enSpecs = Self.extractFormatSpecifiers(enValue)
                let locSpecs = Self.extractFormatSpecifiers(locValue)
                XCTAssertEqual(locSpecs.sorted(), enSpecs.sorted(), "Format specifier mismatch in \(code).\(key): expected \(enSpecs), got \(locSpecs)")
                XCTAssertEqual(locSpecs.count, enSpecs.count, "Format specifier count mismatch in \(code).\(key)")
            }
        }
    }

    func testSystemLocaleDetectionAndRawValueCompatibility() {
        // Stable legacy rawValues must never break existing saved preferences.
        XCTAssertEqual(AppLanguage.system.rawValue, "system")
        XCTAssertEqual(AppLanguage.russian.rawValue, "russian")
        XCTAssertEqual(AppLanguage.english.rawValue, "english")
        XCTAssertEqual(AppLanguage.chineseSimplified.rawValue, "zh-Hans")
        XCTAssertEqual(AppLanguage.turkish.rawValue, "tr")
        XCTAssertEqual(AppLanguage.german.rawValue, "de")
        XCTAssertEqual(AppLanguage.allCases.count, 6)

        XCTAssertEqual(L10n.resolveLanguageCode(for: .system, preferredLanguages: ["ru-RU"]), "ru")
        XCTAssertEqual(L10n.resolveLanguageCode(for: .system, preferredLanguages: ["zh-CN"]), "zh-Hans")
        XCTAssertEqual(L10n.resolveLanguageCode(for: .system, preferredLanguages: ["zh-SG"]), "zh-Hans")
        XCTAssertEqual(L10n.resolveLanguageCode(for: .system, preferredLanguages: ["zh-Hans-CN"]), "zh-Hans")
        XCTAssertEqual(L10n.resolveLanguageCode(for: .system, preferredLanguages: ["de-DE"]), "de")
        XCTAssertEqual(L10n.resolveLanguageCode(for: .system, preferredLanguages: ["de-AT"]), "de")
        XCTAssertEqual(L10n.resolveLanguageCode(for: .system, preferredLanguages: ["de-CH"]), "de")
        XCTAssertEqual(L10n.resolveLanguageCode(for: .system, preferredLanguages: ["tr-TR"]), "tr")
        XCTAssertEqual(L10n.resolveLanguageCode(for: .system, preferredLanguages: ["en-US"]), "en")
        // Unknown locale falls back to English.
        XCTAssertEqual(L10n.resolveLanguageCode(for: .system, preferredLanguages: ["fr-FR"]), "en")
        XCTAssertEqual(L10n.resolveLanguageCode(for: .system, preferredLanguages: []), "en")
    }

    func testPackagingScriptsIncludeAllFiveLocales() throws {
        let root = Self.repoRoot()
        let required = ["en.lproj", "ru.lproj", "zh-Hans.lproj", "tr.lproj", "de.lproj"]
        let scripts = [
            "Packaging/windows/build.ps1",
            "build_app.sh",
            "Packaging/linux/build_deb.sh"
        ]
        for rel in scripts {
            let content = try String(contentsOf: root.appendingPathComponent(rel), encoding: .utf8)
            for locale in required {
                XCTAssertTrue(content.contains(locale), "\(rel) is missing \(locale)")
            }
        }
    }
}
