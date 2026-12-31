import Foundation

/// Wait for an asynchronous controller transition with a monotonic deadline.
@MainActor
func waitForTestCondition(
    timeout: Duration = .seconds(10),
    _ condition: () -> Bool
) async -> Bool {
    let clock = ContinuousClock()
    let deadline = clock.now.advanced(by: timeout)
    while !condition() {
        guard clock.now < deadline, !Task.isCancelled else { return false }
        do {
            try await Task.sleep(nanoseconds: 10_000_000)
        } catch {
            return false
        }
    }
    return true
}

/// PRIV-01..PRIV-03: Shared synthetic network fixtures using only RFC 5737 / RFC 2544 / RFC 3849
/// documentation/benchmarking ranges and reserved synthetic private subnets & domains.
/// Never place real addresses, zones, logins, or certificate contents here.
public enum TestNetworkFixtures {
    // Synthetic domains & identities
    public static let primaryServer = "vpn.example.test"
    public static let backupServer = "backup.example.test"
    public static let backupServerAlt = "backup2.example.test"
    public static let corpDomain = "corp.example.test"
    public static let deptDomain = "dept.corp.example.test"
    public static let shortZone = "unit01"
    public static let altTestZone = "lab01.test"
    public static let mdnsZone = "intranet.local"
    public static let username = "alice"

    // Synthetic tunnel & external peer addresses
    public static let tunnelIPv4 = "198.18.0.2"
    public static let tunnelIPv4Alt = "198.18.0.99"
    public static let tunnelIPv4Reused = "192.0.2.99"
    public static let tunnelIPv6 = "2001:db8:1::2"
    public static let externalPeerIPv4 = "198.51.100.1"
    public static let externalPeerIPv4Alt = "203.0.113.1"
    public static let externalPeerIPv6 = "2001:db8:ffff::1"

    // Synthetic gateways
    public static let lanGatewayIPv4 = "192.0.2.1"
    public static let secondVPNGatewayIPv4 = "198.18.99.1"
    public static let secondVPNGatewayIPv4Alt = "198.18.88.1"
    public static let secondVPNGatewayIPv6 = "2001:db8:99::1"

    // Synthetic corporate private networks (/16, /24, /25, /32) & classful netstat shorthand
    public static let corpNetA = "10.200.0.0/16"
    public static let corpNetAShorthand = "10.200"
    public static let corpNetASlash16 = "10.200/16"
    public static let corpNetB = "10.201.0.0/16"
    public static let corpNetBShorthand = "10.201"
    public static let corpNetC = "10.202.0.0/16"
    public static let corpNetCShorthand = "10.202"

    public static let corpNetASub24 = "10.200.3.0/24"
    public static let corpNetASub25Low = "10.200.3.0/25"
    public static let corpNetASub25High = "10.200.3.128/25"
    public static let corpNetAExclude24 = "10.200.9.0/24"
    public static let corpNetAHost = "10.200.9.9/32"
    public static let corpNetBSub24 = "10.201.5.0/24"
    public static let corpNetBHostPeer = "10.201.9.1"

    public static let corpNet24 = "198.18.24.0/24"
    public static let corpNet24Shorthand = "198.18.24"
    public static let corpHost32 = "203.0.113.25/32"
    public static let corpHost32Bare = "203.0.113.25"

    // Synthetic DNS servers
    public static let corpDNSIPv4 = "198.18.53.10"
    public static let corpDNSRoute = "198.18.53.10/32"
    public static let externalDNSIPv4 = "192.0.2.53"
    public static let rogueDNSIPv4 = "203.0.113.53"

    // Synthetic IPv6 corporate prefixes
    public static let corpIPv6Net = "2001:db8:10::/48"
    public static let corpIPv6Sub = "2001:db8:10:1::/64"
}

/// T49: Allowlist-based hygiene scanner reporting ONLY `(category, filePath, lineNumber)` — never matched literals.
public struct TestHygieneFinding: Equatable, Sendable {
    public let category: String
    public let filePath: String
    public let lineNumber: Int

    public init(category: String, filePath: String, lineNumber: Int) {
        self.category = category
        self.filePath = filePath
        self.lineNumber = lineNumber
    }
}

public enum TestHygieneScanner {
    private static let allowedIPv4Prefixes: [String] = [
        "192.0.2.", "198.51.100.", "203.0.113.",
        "198.18.", "198.19.",
        "10.0.", "10.5.", "10.41.", "10.42.", "10.43.", "10.200.", "10.201.", "10.202.", "10.250.",
        "192.168.1.", "0.0.0.0", "127.0.0.1", "128.0.0.0", "255."
    ]
    private static let allowedIPv4Exact: Set<String> = [
        "10", "10.0", "10.5", "10.42", "10.200", "10.201", "10.202", "10.250",
        "198.18", "198.19", "198.18.24", "192.0.2", "198.51.100", "203.0.113",
        "8.8.8.8", "1.1.1.1", "64.0.0.0", "192.0.0.0"
    ]
    private static let allowedDomainSuffixes: [String] = [
        ".example.test", ".example.com", ".example.org", ".example.net", ".example",
        ".test", ".local"
    ]
    private static let allowedDomainsExact: Set<String> = [
        "example.test", "example.com", "example.org", "example.net", "example",
        "corp.example", "corp.example.test", "dept.corp.example", "dept.corp.example.test",
        "external.test", "vpn.example.test", "backup.example.test", "backup1.example.test", "backup2.example.test",
        "intranet.local", "local", "localhost", "unit01", "lab01.test",
        "apple.com", "developer.apple.com", "infradead.org"
    ]

    private static let ipv4FullRegex = try! NSRegularExpression(pattern: #"(?<![.\d])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![.\d])"#)
    private static let ipv4ShortCIDRRegex = try! NSRegularExpression(pattern: #"(?<![.\d])(\d{1,3}\.\d{1,3}(?:\.\d{1,3})?)(?:/\d{1,2})(?![.\d])"#)
    private static let ipv4ShortQuotedRegex = try! NSRegularExpression(pattern: #"\"(\d{1,3}\.\d{1,3}(?:\.\d{1,3})?)\""#)
    private static let ipv6Regex = try! NSRegularExpression(pattern: #"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b"#)
    private static let localPathRegex = try! NSRegularExpression(pattern: #"/Users/[A-Za-z0-9._-]+"#)
    private static let emailRegex = try! NSRegularExpression(pattern: #"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"#)
    private static let pemKeyRegex = try! NSRegularExpression(pattern: #"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"#)
    private static let domainTokenRegex = try! NSRegularExpression(pattern: #"(?<![A-Za-z0-9_.-])([A-Za-z0-9-]+\.(?:ru|su|local|corp|internal|lan|intra))(?![A-Za-z0-9_.-])"#, options: [.caseInsensitive])
    private static let nonAllowlistedTestNameRegex = try! NSRegularExpression(pattern: #"func\s+test[A-Za-z0-9_]*(?:Solar|Dept\d+|Tusken|Tc\d+)"#, options: [.caseInsensitive])

    public static func scan(text: String, filePath: String) -> [TestHygieneFinding] {
        var findings: [TestHygieneFinding] = []
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false)
        for (idx, rawLine) in lines.enumerated() {
            let lineNo = idx + 1
            let line = String(rawLine)
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            // Skip explicit invalid-parser marker lines or dummy PEM redaction marker lines
            let allowInvalidLiteral = trimmed.contains("hygiene:allow-invalid")
            let allowDummySecret = trimmed.contains("hygiene:allow-dummy-secret")

            let range = NSRange(line.startIndex..., in: line)

            if localPathRegex.firstMatch(in: line, range: range) != nil {
                findings.append(TestHygieneFinding(category: "local_home_path", filePath: filePath, lineNumber: lineNo))
            }
            if emailRegex.firstMatch(in: line, range: range) != nil && !line.contains("@example.") {
                findings.append(TestHygieneFinding(category: "email_address", filePath: filePath, lineNumber: lineNo))
            }
            if !allowDummySecret && pemKeyRegex.firstMatch(in: line, range: range) != nil {
                findings.append(TestHygieneFinding(category: "pem_private_key", filePath: filePath, lineNumber: lineNo))
            }
            if nonAllowlistedTestNameRegex.firstMatch(in: line, range: range) != nil {
                findings.append(TestHygieneFinding(category: "non_synthetic_identifier", filePath: filePath, lineNumber: lineNo))
            }

            if !allowInvalidLiteral {
                for m in ipv4FullRegex.matches(in: line, range: range) {
                    guard let r = Range(m.range(at: 0), in: line) else { continue }
                    let ip = String(line[r])
                    let octets = ip.split(separator: ".").compactMap { Int($0) }
                    if octets.count == 4 && octets.allSatisfy({ $0 <= 255 }) {
                        if !isAllowedIPv4(ip) {
                            findings.append(TestHygieneFinding(category: "unlisted_ipv4", filePath: filePath, lineNumber: lineNo))
                        }
                    }
                }
                for m in ipv4ShortCIDRRegex.matches(in: line, range: range) {
                    guard let r = Range(m.range(at: 1), in: line) else { continue }
                    let prefix = String(line[r])
                    if !isAllowedShortIPv4(prefix) {
                        findings.append(TestHygieneFinding(category: "unlisted_ipv4_shorthand", filePath: filePath, lineNumber: lineNo))
                    }
                }
                for m in ipv4ShortQuotedRegex.matches(in: line, range: range) {
                    guard let r = Range(m.range(at: 1), in: line) else { continue }
                    let prefix = String(line[r])
                    if !isAllowedShortIPv4(prefix) && !isLikelyVersionNumber(prefix, in: line) {
                        findings.append(TestHygieneFinding(category: "unlisted_ipv4_shorthand", filePath: filePath, lineNumber: lineNo))
                    }
                }
                for m in ipv6Regex.matches(in: line, range: range) {
                    guard let r = Range(m.range(at: 0), in: line) else { continue }
                    let ip6 = String(line[r]).lowercased()
                    if ip6.contains("::") && !isAllowedIPv6(ip6) {
                        findings.append(TestHygieneFinding(category: "unlisted_ipv6", filePath: filePath, lineNumber: lineNo))
                    }
                }
            }

            for m in domainTokenRegex.matches(in: line, range: range) {
                guard let r = Range(m.range(at: 1), in: line) else { continue }
                let host = String(line[r]).lowercased()
                if !isAllowedDomain(host) {
                    findings.append(TestHygieneFinding(category: "unlisted_domain", filePath: filePath, lineNumber: lineNo))
                }
            }
        }
        return findings
    }

    private static func isAllowedIPv4(_ ip: String) -> Bool {
        if allowedIPv4Exact.contains(ip) { return true }
        return allowedIPv4Prefixes.contains { ip.hasPrefix($0) }
    }

    private static func isAllowedShortIPv4(_ prefix: String) -> Bool {
        if allowedIPv4Exact.contains(prefix) { return true }
        return allowedIPv4Prefixes.contains { prefix.hasPrefix($0) }
    }

    private static func isLikelyVersionNumber(_ token: String, in line: String) -> Bool {
        let lower = line.lowercased()
        return lower.contains("version") || lower.contains("libopenconnect") || lower.contains("fake-") || lower.contains("macos")
    }

    private static func isAllowedIPv6(_ ip6: String) -> Bool {
        if ip6 == "::" || ip6 == "::1" || ip6.hasPrefix("8000::") { return true }
        if ip6.hasPrefix("2001:db8:") || ip6.hasPrefix("fd00:") || ip6.hasPrefix("fe80:") { return true }
        return false
    }

    private static func isAllowedDomain(_ host: String) -> Bool {
        if allowedDomainsExact.contains(host) { return true }
        return allowedDomainSuffixes.contains { host.hasSuffix($0) && !$0.hasSuffix(".local") }
    }
}
