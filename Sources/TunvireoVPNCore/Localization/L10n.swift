import Foundation
#if canImport(Combine)
import Combine

public protocol ObservableObjectCompatible: ObservableObject {}
#else
public protocol ObservableObjectCompatible: AnyObject {}
#endif

public enum AppLanguage: String, Codable, CaseIterable, Equatable, Sendable {
    case system = "system"
    case russian = "russian"
    case english = "english"
    case chineseSimplified = "zh-Hans"
    case turkish = "tr"
    case german = "de"

    public var displayName: String {
        switch self {
        case .system: return L10n.tr("lang.system")
        case .russian: return "Русский"
        case .english: return "English"
        case .chineseSimplified: return "简体中文"
        case .turkish: return "Türkçe"
        case .german: return "Deutsch"
        }
    }
}

private final class L10nState: @unchecked Sendable {
    private let lock = NSLock()
    private var override: AppLanguage = .system
    private var cachedTables: [String: [String: String]] = [:]

    var language: AppLanguage {
        get {
            lock.lock()
            defer { lock.unlock() }
            return override
        }
        set {
            lock.lock()
            override = newValue
            lock.unlock()
        }
    }

    func table(for code: String) -> [String: String] {
        lock.lock()
        if let cached = cachedTables[code] {
            lock.unlock()
            return cached
        }
        lock.unlock()

        let loaded = Self.loadStringsTable(for: code)

        lock.lock()
        if !loaded.isEmpty {
            cachedTables[code] = loaded
        }
        lock.unlock()
        return loaded
    }

    private static func loadStringsTable(for code: String) -> [String: String] {
        guard let url = resolveStringsURL(for: code),
              let content = try? String(contentsOf: url, encoding: .utf8) else {
            return [:]
        }
        return parseStringsFile(content)
    }

    /// Pure-Swift Apple `.strings` parser so RU/EN resources load identically on macOS and Linux
    /// without depending on Objective-C `NSDictionary(contentsOf:)`.
    public static func parseStringsFile(_ content: String) -> [String: String] {
        var result: [String: String] = [:]
        let chars = Array(content.unicodeScalars)
        let count = chars.count
        var i = 0

        func skipWhitespaceAndComments() {
            while i < count {
                let c = chars[i]
                if c == " " || c == "\t" || c == "\r" || c == "\n" || c == "\u{FEFF}" {
                    i += 1
                } else if c == "/" && i + 1 < count && chars[i + 1] == "*" {
                    i += 2
                    while i + 1 < count && !(chars[i] == "*" && chars[i + 1] == "/") {
                        i += 1
                    }
                    i = min(count, i + 2)
                } else if c == "/" && i + 1 < count && chars[i + 1] == "/" {
                    i += 2
                    while i < count && chars[i] != "\n" {
                        i += 1
                    }
                } else {
                    break
                }
            }
        }

        func readQuotedString() -> String? {
            guard i < count && chars[i] == "\"" else { return nil }
            i += 1
            var out = String.UnicodeScalarView()
            while i < count {
                let c = chars[i]
                i += 1
                if c == "\\" && i < count {
                    let esc = chars[i]
                    i += 1
                    switch esc {
                    case "n": out.append("\n")
                    case "r": out.append("\r")
                    case "t": out.append("\t")
                    case "\\": out.append("\\")
                    case "\"": out.append("\"")
                    default: out.append(esc)
                    }
                } else if c == "\"" {
                    return String(out)
                } else {
                    out.append(c)
                }
            }
            return nil
        }

        while i < count {
            skipWhitespaceAndComments()
            if i >= count { break }
            guard let key = readQuotedString() else {
                // Skip malformed line gracefully
                while i < count && chars[i] != "\n" { i += 1 }
                continue
            }
            skipWhitespaceAndComments()
            guard i < count && chars[i] == "=" else {
                while i < count && chars[i] != ";" && chars[i] != "\n" { i += 1 }
                if i < count { i += 1 }
                continue
            }
            i += 1
            skipWhitespaceAndComments()
            guard let value = readQuotedString() else {
                while i < count && chars[i] != ";" && chars[i] != "\n" { i += 1 }
                if i < count { i += 1 }
                continue
            }
            skipWhitespaceAndComments()
            if i < count && chars[i] == ";" {
                i += 1
            }
            result[key] = value
        }
        return result
    }

    private static func resolveStringsURL(for code: String) -> URL? {
        #if os(macOS)
        // 1. Standard app bundle (`TunvireoVPN.app/Contents/Resources/<code>.lproj/Localizable.strings`)
        if let url = Bundle.main.url(forResource: "Localizable", withExtension: "strings", subdirectory: "\(code).lproj") {
            return url
        }

        // 2. Helper daemon running from `TunvireoVPN.app/Contents/MacOS/TunvireoVPNHelper`
        if let execURL = Bundle.main.executableURL {
            let helperResourceURL = execURL
                .deletingLastPathComponent() // Contents/MacOS
                .deletingLastPathComponent() // Contents
                .appendingPathComponent("Resources")
                .appendingPathComponent("\(code).lproj")
                .appendingPathComponent("Localizable.strings")
            if FileManager.default.fileExists(atPath: helperResourceURL.path) {
                return helperResourceURL
            }
        }
        #elseif os(Windows)
        // 1. Executable-adjacent SwiftPM resource bundle or Resources folder
        if let execDir = Bundle.main.executableURL?.deletingLastPathComponent() {
            let candidates = [
                execDir.appendingPathComponent("TunvireoVPN_TunvireoVPNCore.bundle/\(code).lproj/Localizable.strings"),
                execDir.appendingPathComponent("TunvireoVPN_TunvireoVPNCore.resources/\(code).lproj/Localizable.strings"),
                execDir.appendingPathComponent("Resources/\(code).lproj/Localizable.strings")
            ]
            for candidate in candidates where FileManager.default.fileExists(atPath: candidate.path) {
                return candidate
            }
        }
        #else
        // 1. Installed Linux package resources
        let systemPath = "/usr/share/tunvireo-vpn/Resources/\(code).lproj/Localizable.strings"
        if FileManager.default.fileExists(atPath: systemPath) {
            return URL(fileURLWithPath: systemPath)
        }
        // 2. Relocatable binary sibling (`<prefix>/bin/<exe>` -> `<prefix>/share/tunvireo-vpn/Resources/...`)
        if let execURL = Bundle.main.executableURL {
            let siblingURL = execURL
                .deletingLastPathComponent()
                .deletingLastPathComponent()
                .appendingPathComponent("share/tunvireo-vpn/Resources/\(code).lproj/Localizable.strings")
            if FileManager.default.fileExists(atPath: siblingURL.path) {
                return siblingURL
            }
        }
        #endif

        // 3. SwiftPM resource bundle (`swift test` and raw SwiftPM executables)
        if let url = Bundle.module.url(forResource: "Localizable", withExtension: "strings", subdirectory: "\(code).lproj") {
            return url
        }

        return nil
    }
}

/// Thread-safe localization helper backed by `Sources/TunvireoVPNCore/Resources/{en,ru,zh-Hans,tr,de}.lproj/Localizable.strings`.
public enum L10n {
    public static let supportedLanguageCodes: [String] = ["en", "ru", "zh-Hans", "tr", "de"]
    private static let state = L10nState()

    public static var overrideLanguage: AppLanguage {
        get { state.language }
        set { state.language = newValue }
    }

    public static func resolveLanguageCode(for language: AppLanguage, preferredLanguages: [String]) -> String {
        switch language {
        case .russian: return "ru"
        case .english: return "en"
        case .chineseSimplified: return "zh-Hans"
        case .turkish: return "tr"
        case .german: return "de"
        case .system:
            for raw in preferredLanguages {
                let norm = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                    .replacingOccurrences(of: "_", with: "-")
                    .lowercased()
                if norm == "ru" || norm.hasPrefix("ru-") { return "ru" }
                if norm == "zh" || norm.hasPrefix("zh-hans") || norm.hasPrefix("zh-cn") || norm.hasPrefix("zh-sg") {
                    return "zh-Hans"
                }
                if norm == "de" || norm.hasPrefix("de-") { return "de" }
                if norm == "tr" || norm.hasPrefix("tr-") { return "tr" }
                if norm == "en" || norm.hasPrefix("en-") { return "en" }
            }
            return "en"
        }
    }

    public static var activeLanguageCode: String {
        resolveLanguageCode(for: state.language, preferredLanguages: Locale.preferredLanguages)
    }

    public static func table(for languageCode: String) -> [String: String] {
        state.table(for: languageCode)
    }

    public static func parseStringsFile(_ content: String) -> [String: String] {
        L10nState.parseStringsFile(content)
    }

    /// The helper runs outside the GUI locale. Translate known certificate diagnostics
    /// at presentation time while preserving the original backend-specific detail.
    public static func localizeDiagnostic(_ message: String) -> String {
        for key in ["error.certificate.passwordRequired", "error.certificate.loadFailed", "dns.read.failed", "dns.snapshot.applyFailed", "dns.snapshot.reconnectFailed", "dns.resolved.stubRequired"] {
            if supportedLanguageCodes.contains(where: { message == table(for: $0)[key] }) {
                return tr(key)
            }
        }
        let patterns = [
            ("Linux VPN requires an active systemd-resolved service. Enable it and configure the DNS stub before connecting. Details: ", "dns.resolved.required", false),
            ("Для VPN в Linux требуется активный systemd-resolved. Включите службу и настройте DNS stub перед подключением. Подробности: ", "dns.resolved.required", false),
            ("Не удалось расшифровать PKCS#12: проверьте пароль сертификата (", "error.certificate.pkcs12Decrypt", true),
            ("Could not decrypt PKCS#12: check the certificate password (", "error.certificate.pkcs12Decrypt", true),
            ("Не удалось загрузить PKCS#12 в GnuTLS: ", "error.certificate.pkcs12Load", false),
            ("Could not load PKCS#12 in GnuTLS: ", "error.certificate.pkcs12Load", false)
        ]
        for (prefix, key, closingParen) in patterns where message.hasPrefix(prefix) {
            var detail = String(message.dropFirst(prefix.count))
            if closingParen && detail.hasSuffix(")") { detail.removeLast() }
            return tr(key, detail)
        }
        return message
    }

    public static func tr(_ key: String, _ args: CVarArg...) -> String {
        let code = activeLanguageCode
        let template = resolveTemplate(key: key, code: code)
        if args.isEmpty {
            return template
        }
        return String(format: template, locale: Locale(identifier: code), arguments: args)
    }

    private static func resolveTemplate(key: String, code: String) -> String {
        if let value = state.table(for: code)[key] {
            return value
        }
        if code != "en", let fallback = state.table(for: "en")[key] {
            return fallback
        }
        if code != "ru", let fallback = state.table(for: "ru")[key] {
            return fallback
        }
        return key
    }
}

public extension UserDefaults {
    /// Flushes pending writes to persistent storage on non-Apple platforms
    /// (`swift-corelibs-foundation` does not auto-synchronize on write or exit).
    func persistImmediately() {
        #if !os(macOS)
        _ = synchronize()
        #endif
    }
}

@MainActor
public final class LocalizationStore: ObservableObjectCompatible {
    #if canImport(Combine)
    @Published public var language: AppLanguage {
        didSet {
            persistAndApply(language)
        }
    }
    #else
    public var language: AppLanguage {
        didSet {
            persistAndApply(language)
        }
    }
    #endif
    public var onChange: (@MainActor (AppLanguage) -> Void)?

    private let loadLanguage: () -> String?
    private let saveLanguage: (String) -> Void
    private let storageKey = "app.language.v1"

    public init(defaults: UserDefaults = .standard) {
        let key = "app.language.v1"
        self.loadLanguage = { defaults.string(forKey: key) }
        self.saveLanguage = {
            defaults.set($0, forKey: key)
            defaults.persistImmediately()
        }
        let raw = defaults.string(forKey: key) ?? AppLanguage.system.rawValue
        let resolved = AppLanguage(rawValue: raw) ?? .system
        self.language = resolved
        L10n.overrideLanguage = resolved
    }

    public init(loadLanguage: @escaping () -> String?, saveLanguage: @escaping (String) -> Void) {
        self.loadLanguage = loadLanguage
        self.saveLanguage = saveLanguage
        let raw = loadLanguage() ?? AppLanguage.system.rawValue
        let resolved = AppLanguage(rawValue: raw) ?? .system
        self.language = resolved
        L10n.overrideLanguage = resolved
    }

    private func persistAndApply(_ lang: AppLanguage) {
        saveLanguage(lang.rawValue)
        L10n.overrideLanguage = lang
        onChange?(lang)
    }
}
