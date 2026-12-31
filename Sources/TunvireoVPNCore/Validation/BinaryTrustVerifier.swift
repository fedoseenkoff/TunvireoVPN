import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public enum BinaryTrustVerifier {
    public struct TrustIssue: Equatable, Sendable {
        public let path: String
        public let reason: String

        public init(path: String, reason: String) {
            self.path = path
            self.reason = reason
        }
    }

    /// Verifies that an executable intended to run as root is:
    /// - an existing regular file (no untrusted symlinks)
    /// - owned by root (uid 0)
    /// - not writable by group or others
    /// - inside ancestor directories that are also owned by root and not group/world-writable
    #if canImport(Darwin) || canImport(Glibc)
    public static func verifyTrustedRootExecutable(
        at path: String,
        requiredUID: uid_t = 0
    ) -> Result<String, VPNError> {
        let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("/") else {
            return .failure(.trustVerificationFailed("Путь должен быть абсолютным: \(trimmed)"))
        }

        // Reject Homebrew prefixes outright for root execution
        if trimmed.hasPrefix("/opt/homebrew/") || trimmed.hasPrefix("/usr/local/Cellar/") {
            return .failure(.trustVerificationFailed(
                "Запуск компонента из каталога Homebrew с правами root запрещён: \(trimmed)"
            ))
        }

        var lstatBuf = stat()
        guard lstat(trimmed, &lstatBuf) == 0 else {
            return .failure(.trustVerificationFailed("Файл не найден: \(trimmed)"))
        }

        // Disallow symlinks directly at target path
        if (lstatBuf.st_mode & S_IFMT) == S_IFLNK {
            return .failure(.trustVerificationFailed("Символическая ссылка не допускается для запуска от root: \(trimmed)"))
        }

        // Must be a regular file
        guard (lstatBuf.st_mode & S_IFMT) == S_IFREG else {
            return .failure(.trustVerificationFailed("Указанный путь не является обычным файлом: \(trimmed)"))
        }

        if lstatBuf.st_uid != requiredUID {
            return .failure(.trustVerificationFailed("Файл \(trimmed) не принадлежит доверенному владельцу (uid \(lstatBuf.st_uid))"))
        }

        if (lstatBuf.st_mode & (S_IWGRP | S_IWOTH)) != 0 {
            return .failure(.trustVerificationFailed("Файл \(trimmed) доступен для записи группе или другим пользователям"))
        }

        // Check every ancestor directory up to "/"
        var current = (trimmed as NSString).deletingLastPathComponent
        var seen = Set<String>()
        while !current.isEmpty && !seen.contains(current) {
            seen.insert(current)
            var dirStat = stat()
            guard lstat(current, &dirStat) == 0 else {
                return .failure(.trustVerificationFailed("Не удалось проверить каталог: \(current)"))
            }
            if dirStat.st_uid != requiredUID {
                return .failure(.trustVerificationFailed("Каталог \(current) не принадлежит доверенному владельцу (uid \(dirStat.st_uid))"))
            }
            // Allow sticky bit only on nothing here; strict check forbids group/world write on all ancestors
            if (dirStat.st_mode & (S_IWGRP | S_IWOTH)) != 0 {
                return .failure(.trustVerificationFailed("Каталог \(current) доступен для записи группе или другим пользователям"))
            }
            if current == "/" { break }
            current = (current as NSString).deletingLastPathComponent
        }

        return .success(trimmed)
    }
    #else
    public static func verifyTrustedRootExecutable(
        at path: String,
        requiredUID: UInt32 = 0
    ) -> Result<String, VPNError> {
        _ = path
        _ = requiredUID
        return .failure(.trustVerificationFailed("POSIX root trust verification is unavailable on Windows; use Windows service trust verification"))
    }
    #endif
}
