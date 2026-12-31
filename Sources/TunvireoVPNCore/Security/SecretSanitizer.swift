import Foundation

public enum SecretSanitizer {
    private static let replacement = "[REDACTED]"

    private static let regexPatterns: [String] = [
        #"(?i)(webvpn\s*=\s*)[^\s;&]+"#,
        #"(?i)(DSID\s*=\s*)[^\s;&]+"#,
        #"(?i)(SVPNCOOKIE\s*=\s*)[^\s;&]+"#,
        #"(?i)(Authorization\s*:\s*)(?:Bearer|Basic)?\s*[^\r\n]+"#,
        #"(?i)(Cookie\s*:\s*)[^\r\n]+"#,
        #"(?i)(key-password\s*=\s*)[^\r\n]+"#,
        #"(?i)(password\s*=\s*)[^\r\n]+"#,
        #"(?i)(passwd\s*:\s*)[^\r\n]+"#,
        #"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"#
    ]

    private static let compiledRegexes: [NSRegularExpression] = regexPatterns.compactMap {
        try? NSRegularExpression(pattern: $0)
    }

    public static func sanitize(_ input: String, redacting knownSecrets: [String] = []) -> String {
        var output = input

        // Replace explicit runtime secrets first (longest first to prevent partial leaks)
        let uniqueSecrets = Array(Set(knownSecrets.filter { $0.count >= 2 }))
            .sorted { $0.count > $1.count }
        for secret in uniqueSecrets {
            output = output.replacingOccurrences(of: secret, with: replacement)
        }

        // Apply pattern-based redaction
        for regex in compiledRegexes {
            let range = NSRange(output.startIndex..., in: output)
            if regex.numberOfCaptureGroups >= 1 {
                output = regex.stringByReplacingMatches(
                    in: output,
                    range: range,
                    withTemplate: "$1\(replacement)"
                )
            } else {
                output = regex.stringByReplacingMatches(
                    in: output,
                    range: range,
                    withTemplate: replacement
                )
            }
        }

        return output
    }
}
