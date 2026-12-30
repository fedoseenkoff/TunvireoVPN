import Foundation
#if canImport(Combine)
import Combine
#endif

/// Bounded in-memory log buffer that sanitizes sensitive data before storing.
/// Old logs are never re-read from disk after `clear()`.
@MainActor
public final class LogBuffer: ObservableObjectCompatible {
    #if canImport(Combine)
    @Published public private(set) var text: String = ""
    #else
    public private(set) var text: String = "" {
        didSet { onChange?(text) }
    }
    #endif
    public var onChange: (@MainActor (String) -> Void)?

    private var lines: [String] = []
    private let maxLines: Int
    private let maxChars: Int

    public init(maxLines: Int = 500, maxChars: Int = 65_536) {
        self.maxLines = max(1, maxLines)
        self.maxChars = max(256, maxChars)
    }

    public func append(_ raw: String, redacting secrets: [String] = []) {
        let sanitized = SecretSanitizer.sanitize(raw, redacting: secrets)
        let incomingLines = sanitized
            .components(separatedBy: .newlines)
            .filter { !$0.isEmpty }
        guard !incomingLines.isEmpty else { return }

        lines.append(contentsOf: incomingLines)
        trimToBounds()
        text = lines.joined(separator: "\n")
        #if canImport(Combine)
        onChange?(text)
        #endif
    }

    public func clear() {
        lines.removeAll(keepingCapacity: false)
        text = ""
        #if canImport(Combine)
        onChange?(text)
        #endif
    }

    private func trimToBounds() {
        if lines.count > maxLines {
            lines.removeFirst(lines.count - maxLines)
        }
        var total = lines.reduce(0) { $0 + $1.count + 1 }
        while total > maxChars && lines.count > 1 {
            let removed = lines.removeFirst()
            total -= (removed.count + 1)
        }
        if let only = lines.first, lines.count == 1, only.count > maxChars {
            lines[0] = String(only.suffix(maxChars))
        }
    }
}
