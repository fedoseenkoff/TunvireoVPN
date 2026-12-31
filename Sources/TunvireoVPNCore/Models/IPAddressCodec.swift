import Foundation

/// Pure-Swift IPv4/IPv6 binary codec avoiding POSIX `inet_pton`/`inet_ntop` across macOS, Linux, and Windows.
public enum IPAddressCodec {
    /// Parses a strict dotted-quad IPv4 address (no shorthand, no leading zeros ambiguity beyond standard digits)
    /// into a host-order `UInt32` (first octet in bits 24..31).
    public static func parseIPv4(_ raw: String) -> UInt32? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var result: UInt32 = 0
        for part in parts {
            guard !part.isEmpty, part.count <= 3,
                  part.unicodeScalars.allSatisfy({ $0.value >= 0x30 && $0.value <= 0x39 }) else {
                return nil
            }
            if part.count > 1 && part.first == "0" {
                return nil
            }
            guard let val = UInt32(part), val <= 255 else { return nil }
            result = (result << 8) | val
        }
        return result
    }

    public static func formatIPv4(_ hostOrder: UInt32) -> String {
        let a = (hostOrder >> 24) & 0xFF
        let b = (hostOrder >> 16) & 0xFF
        let c = (hostOrder >> 8) & 0xFF
        let d = hostOrder & 0xFF
        return "\(a).\(b).\(c).\(d)"
    }

    /// Parses an RFC 4291 / RFC 5952 IPv6 address (including `::` compression and embedded IPv4 tail)
    /// into 16 big-endian bytes. Strips optional `%zone` suffix if `allowZone` is true.
    public static func parseIPv6(_ raw: String, allowZone: Bool = false) -> [UInt8]? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }
        if let pct = s.firstIndex(of: "%") {
            guard allowZone else { return nil }
            s = String(s[..<pct])
            guard !s.isEmpty else { return nil }
        }

        let doubleColonParts = s.components(separatedBy: "::")
        guard doubleColonParts.count <= 2 else { return nil }

        func parseGroups(_ section: String) -> [UInt16]? {
            guard !section.isEmpty else { return [] }
            let tokens = section.split(separator: ":", omittingEmptySubsequences: false)
            var groups: [UInt16] = []
            for (idx, tok) in tokens.enumerated() {
                guard !tok.isEmpty else { return nil }
                if tok.contains(".") {
                    guard idx == tokens.count - 1, let v4 = parseIPv4(String(tok)) else { return nil }
                    groups.append(UInt16((v4 >> 16) & 0xFFFF))
                    groups.append(UInt16(v4 & 0xFFFF))
                } else {
                    guard tok.count <= 4,
                          tok.unicodeScalars.allSatisfy({
                              ($0.value >= 0x30 && $0.value <= 0x39)
                                  || ($0.value >= 0x41 && $0.value <= 0x46)
                                  || ($0.value >= 0x61 && $0.value <= 0x66)
                          }),
                          let val = UInt16(tok, radix: 16) else {
                        return nil
                    }
                    groups.append(val)
                }
            }
            return groups
        }

        let words: [UInt16]
        if doubleColonParts.count == 2 {
            guard let left = parseGroups(doubleColonParts[0]),
                  let right = parseGroups(doubleColonParts[1]) else {
                return nil
            }
            guard left.count + right.count < 8 else { return nil }
            let missing = 8 - (left.count + right.count)
            words = left + Array(repeating: 0, count: missing) + right
        } else {
            guard let all = parseGroups(s), all.count == 8 else { return nil }
            words = all
        }

        var bytes = [UInt8](repeating: 0, count: 16)
        for i in 0..<8 {
            bytes[i * 2] = UInt8((words[i] >> 8) & 0xFF)
            bytes[i * 2 + 1] = UInt8(words[i] & 0xFF)
        }
        return bytes
    }

    /// Formats 16 big-endian bytes into canonical RFC 5952 IPv6 text.
    public static func formatIPv6(_ bytes: [UInt8]) -> String? {
        guard bytes.count == 16 else { return nil }
        var words = [UInt16](repeating: 0, count: 8)
        for i in 0..<8 {
            words[i] = (UInt16(bytes[i * 2]) << 8) | UInt16(bytes[i * 2 + 1])
        }

        // IPv4-mapped IPv6 (::ffff:a.b.c.d) matches inet_ntop formatting.
        if words[0] == 0 && words[1] == 0 && words[2] == 0 && words[3] == 0 && words[4] == 0 && words[5] == 0xFFFF {
            let v4 = (UInt32(words[6]) << 16) | UInt32(words[7])
            return "::ffff:\(formatIPv4(v4))"
        }

        // Longest run of zeros of length >= 2 (RFC 5952 section 4.2).
        var bestStart = -1
        var bestLen = 0
        var curStart = -1
        var curLen = 0
        for i in 0..<8 {
            if words[i] == 0 {
                if curStart == -1 { curStart = i; curLen = 1 } else { curLen += 1 }
                if curLen > bestLen { bestStart = curStart; bestLen = curLen }
            } else {
                curStart = -1
                curLen = 0
            }
        }
        if bestLen < 2 {
            bestStart = -1
            bestLen = 0
        }

        var parts: [String] = []
        var i = 0
        while i < 8 {
            if i == bestStart {
                if i == 0 { parts.append("") }
                parts.append("")
                i += bestLen
                if i == 8 { parts.append("") }
            } else {
                parts.append(String(words[i], radix: 16))
                i += 1
            }
        }
        return parts.joined(separator: ":")
    }

    public static func canonicalizeIP(_ raw: String, allowIPv6Zone: Bool = true) -> (canonical: String, family: RouteAddressFamily)? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("/") else { return nil }
        if trimmed.contains(":") {
            guard let bytes = parseIPv6(trimmed, allowZone: allowIPv6Zone),
                  let formatted = formatIPv6(bytes) else { return nil }
            return (formatted, .ipv6)
        } else {
            guard let v4 = parseIPv4(trimmed) else { return nil }
            return (formatIPv4(v4), .ipv4)
        }
    }
}
