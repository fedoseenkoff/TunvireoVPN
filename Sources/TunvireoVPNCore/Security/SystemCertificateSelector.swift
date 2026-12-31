import Foundation
#if os(macOS)
import CryptoKit
import Security
#endif

public enum SystemCertificateStoreScope: String, Codable, Equatable, Hashable, Sendable {
    case currentUser
    case localMachine
    case userKeychain
}

/// Non-secret metadata describing a candidate client certificate in the OS store.
/// Never carries private key material, raw file paths, or PIN values.
public struct SystemCertificateCandidate: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String {
        if let persistentRefBase64, !persistentRefBase64.isEmpty {
            return "\(storeScope.rawValue)|\(uri)|\(persistentRefBase64)"
        }
        return "\(storeScope.rawValue)|\(uri)"
    }

    public let uri: String
    public let subjectName: String
    public let issuerName: String
    public let serialHex: String
    public let notBefore: TimeInterval
    public let notAfter: TimeInterval
    public let hasPrivateKey: Bool
    public let hasClientAuthEKU: Bool
    public let hasDigitalSignatureUsage: Bool
    public let isKeyUsableAlgorithm: Bool
    public let storeScope: SystemCertificateStoreScope
    public let requiresUserInteraction: Bool
    public let sha256Hex: String
    public let persistentRefBase64: String?
    public let keyAlgorithmDescription: String
    public let keySizeBits: Int

    private enum CodingKeys: String, CodingKey {
        case uri, subjectName, issuerName, serialHex, notBefore, notAfter
        case hasPrivateKey, hasClientAuthEKU, hasDigitalSignatureUsage, isKeyUsableAlgorithm
        case storeScope, requiresUserInteraction
        case sha256Hex, persistentRefBase64, keyAlgorithmDescription, keySizeBits
    }

    public init(
        uri: String,
        subjectName: String,
        issuerName: String,
        serialHex: String,
        notBefore: TimeInterval,
        notAfter: TimeInterval,
        hasPrivateKey: Bool,
        hasClientAuthEKU: Bool,
        hasDigitalSignatureUsage: Bool,
        isKeyUsableAlgorithm: Bool,
        storeScope: SystemCertificateStoreScope,
        requiresUserInteraction: Bool = false,
        sha256Hex: String = "",
        persistentRefBase64: String? = nil,
        keyAlgorithmDescription: String = "",
        keySizeBits: Int = 0
    ) {
        self.uri = uri
        self.subjectName = subjectName
        self.issuerName = issuerName
        self.serialHex = serialHex
        self.notBefore = notBefore
        self.notAfter = notAfter
        self.hasPrivateKey = hasPrivateKey
        self.hasClientAuthEKU = hasClientAuthEKU
        self.hasDigitalSignatureUsage = hasDigitalSignatureUsage
        self.isKeyUsableAlgorithm = isKeyUsableAlgorithm
        self.storeScope = storeScope
        self.requiresUserInteraction = requiresUserInteraction
        self.sha256Hex = sha256Hex
        self.persistentRefBase64 = persistentRefBase64
        self.keyAlgorithmDescription = keyAlgorithmDescription
        self.keySizeBits = keySizeBits
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.uri = try c.decode(String.self, forKey: .uri)
        self.subjectName = try c.decode(String.self, forKey: .subjectName)
        self.issuerName = try c.decode(String.self, forKey: .issuerName)
        self.serialHex = try c.decode(String.self, forKey: .serialHex)
        self.notBefore = try c.decode(TimeInterval.self, forKey: .notBefore)
        self.notAfter = try c.decode(TimeInterval.self, forKey: .notAfter)
        self.hasPrivateKey = try c.decode(Bool.self, forKey: .hasPrivateKey)
        self.hasClientAuthEKU = try c.decode(Bool.self, forKey: .hasClientAuthEKU)
        self.hasDigitalSignatureUsage = try c.decode(Bool.self, forKey: .hasDigitalSignatureUsage)
        self.isKeyUsableAlgorithm = try c.decode(Bool.self, forKey: .isKeyUsableAlgorithm)
        self.storeScope = try c.decode(SystemCertificateStoreScope.self, forKey: .storeScope)
        self.requiresUserInteraction = try c.decodeIfPresent(Bool.self, forKey: .requiresUserInteraction) ?? false
        self.sha256Hex = try c.decodeIfPresent(String.self, forKey: .sha256Hex) ?? ""
        self.persistentRefBase64 = try c.decodeIfPresent(String.self, forKey: .persistentRefBase64)
        self.keyAlgorithmDescription = try c.decodeIfPresent(String.self, forKey: .keyAlgorithmDescription) ?? ""
        self.keySizeBits = try c.decodeIfPresent(Int.self, forKey: .keySizeBits) ?? 0
    }

    public var shortIdentifier: String {
        if !sha256Hex.isEmpty {
            return String(sha256Hex.prefix(12)).uppercased()
        }
        if let hex = Self.extractMacSHA256Hex(from: uri) {
            return String(hex.prefix(12)).uppercased()
        }
        if !serialHex.isEmpty {
            return String(serialHex.prefix(12)).uppercased()
        }
        return String(uri.suffix(12))
    }

    public var expirationDateString: String {
        let df = DateFormatter()
        df.dateFormat = "yyyy-MM-dd"
        return df.string(from: Date(timeIntervalSince1970: notAfter))
    }

    public var displayLabel: String {
        displayLabel(includeDisambiguator: false)
    }

    public func displayLabel(includeDisambiguator: Bool) -> String {
        let exp = expirationDateString
        let subj = subjectName.isEmpty ? (serialHex.isEmpty ? shortIdentifier : serialHex) : subjectName
        let iss = issuerName.isEmpty ? "" : " — \(issuerName)"
        let scope: String
        switch storeScope {
        case .currentUser: scope = "CurrentUser\\My"
        case .localMachine: scope = "LocalMachine\\My"
        case .userKeychain: scope = "Keychain"
        }
        let extra = includeDisambiguator ? " • #\(shortIdentifier)" : ""
        return "\(subj)\(iss) (\(exp), \(scope)\(extra))"
    }

    /// Produces labels adding a short SHA-256/serial identifier whenever two candidates share
    /// the same display subject and issuer.
    public static func displayLabels(for candidates: [SystemCertificateCandidate]) -> [String] {
        var counts: [String: Int] = [:]
        for c in candidates {
            let key = "\(c.subjectName.lowercased())|\(c.issuerName.lowercased())"
            counts[key, default: 0] += 1
        }
        return candidates.map { c in
            let key = "\(c.subjectName.lowercased())|\(c.issuerName.lowercased())"
            return c.displayLabel(includeDisambiguator: (counts[key] ?? 0) > 1)
        }
    }

    public static func isValidSystemCertificateURI(_ raw: String) -> Bool {
        #if os(Windows)
        return isValidWindowsCertURI(raw)
        #elseif os(macOS)
        return isValidMacCertURI(raw)
        #else
        return false
        #endif
    }

    /// Strict validation for bundled GnuTLS `system:win:id=<8..128 even hex>;type=cert` URIs
    /// (matches Windows `CERT_KEY_IDENTIFIER_PROP_ID` for SHA-1 40-hex and SHA-256 64-hex IDs).
    public static func isValidWindowsCertURI(_ raw: String) -> Bool {
        let prefix = "system:win:id="
        let suffix = ";type=cert"
        guard raw.hasPrefix(prefix), raw.hasSuffix(suffix) else { return false }
        let start = raw.index(raw.startIndex, offsetBy: prefix.count)
        let end = raw.index(raw.endIndex, offsetBy: -suffix.count)
        let hex = raw[start..<end]
        guard hex.count >= 8, hex.count <= 128, hex.count % 2 == 0 else { return false }
        return hex.unicodeScalars.allSatisfy {
            ($0.value >= 0x30 && $0.value <= 0x39) || ($0.value >= 0x61 && $0.value <= 0x66)
        }
    }

    /// Strict validation for macOS Keychain SHA-256 DER URI: `system:mac:sha256=<64 lowercase hex>`.
    public static func isValidMacCertURI(_ raw: String) -> Bool {
        extractMacSHA256Hex(from: raw) != nil
    }

    public static func extractMacSHA256Hex(from raw: String) -> String? {
        let prefix = "system:mac:sha256="
        guard raw.hasPrefix(prefix) else { return nil }
        let hex = raw.dropFirst(prefix.count)
        guard hex.count == 64 else { return nil }
        guard hex.unicodeScalars.allSatisfy({
            ($0.value >= 0x30 && $0.value <= 0x39) || ($0.value >= 0x61 && $0.value <= 0x66)
        }) else {
            return nil
        }
        return String(hex)
    }

    public static func isLegacyMacSerialURI(_ raw: String) -> Bool {
        raw.hasPrefix("system:mac:serial=")
    }
}

/// Non-secret remembered choice of a system-store client certificate bound to a profile's
/// context so the user is not re-prompted on every connection.
/// Never stores private keys, file paths, or PIN values.
public struct SystemCertificatePreference: Codable, Equatable, Hashable, Sendable {
    public let uri: String
    public let subjectName: String
    public let issuerName: String
    public let storeScope: SystemCertificateStoreScope
    public let credentialContextKey: String
    public let serialHex: String?
    public let notAfter: TimeInterval?
    public let persistentRefBase64: String?

    private enum CodingKeys: String, CodingKey {
        case uri, subjectName, issuerName, storeScope, credentialContextKey
        case serialHex, notAfter, persistentRefBase64
    }

    public init(
        uri: String,
        subjectName: String,
        issuerName: String,
        storeScope: SystemCertificateStoreScope,
        credentialContextKey: String,
        serialHex: String? = nil,
        notAfter: TimeInterval? = nil,
        persistentRefBase64: String? = nil
    ) {
        self.uri = uri
        self.subjectName = subjectName
        self.issuerName = issuerName
        self.storeScope = storeScope
        self.credentialContextKey = credentialContextKey
        self.serialHex = serialHex
        self.notAfter = notAfter
        self.persistentRefBase64 = persistentRefBase64
    }

    public init(candidate: SystemCertificateCandidate, credentialContextKey: String) {
        self.init(
            uri: candidate.uri,
            subjectName: candidate.subjectName,
            issuerName: candidate.issuerName,
            storeScope: candidate.storeScope,
            credentialContextKey: credentialContextKey,
            serialHex: candidate.serialHex.isEmpty ? nil : candidate.serialHex,
            notAfter: candidate.notAfter,
            persistentRefBase64: candidate.persistentRefBase64
        )
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.uri = try c.decode(String.self, forKey: .uri)
        self.subjectName = try c.decode(String.self, forKey: .subjectName)
        self.issuerName = try c.decode(String.self, forKey: .issuerName)
        self.storeScope = try c.decode(SystemCertificateStoreScope.self, forKey: .storeScope)
        self.credentialContextKey = try c.decode(String.self, forKey: .credentialContextKey)
        self.serialHex = try c.decodeIfPresent(String.self, forKey: .serialHex)
        self.notAfter = try c.decodeIfPresent(TimeInterval.self, forKey: .notAfter)
        self.persistentRefBase64 = try c.decodeIfPresent(String.self, forKey: .persistentRefBase64)
    }

    public var shortIdentifier: String {
        if let hex = SystemCertificateCandidate.extractMacSHA256Hex(from: uri) {
            return String(hex.prefix(12)).uppercased()
        }
        if let serialHex, !serialHex.isEmpty {
            return String(serialHex.prefix(12)).uppercased()
        }
        return String(uri.suffix(12))
    }

    public var expirationDateString: String? {
        guard let notAfter else { return nil }
        let df = DateFormatter()
        df.dateFormat = "yyyy-MM-dd"
        return df.string(from: Date(timeIntervalSince1970: notAfter))
    }
}

public enum SystemCertificateSelectionMode: Equatable, Sendable {
    case automatic
    case explicitPinned
}

public enum PinnedCertificateUnavailableReason: Equatable, Sendable {
    case notFound
    case expired
    case missingPrivateKey
    case unsuitable
    case legacyFormat
    case contextMismatch

    public var localizedDescription: String {
        switch self {
        case .notFound: return L10n.tr("cert.keychain.status.notFound")
        case .expired: return L10n.tr("cert.keychain.status.expired")
        case .missingPrivateKey: return L10n.tr("cert.keychain.status.missingPrivateKey")
        case .unsuitable: return L10n.tr("cert.keychain.status.unsuitable")
        case .legacyFormat: return L10n.tr("cert.keychain.status.legacyFormat")
        case .contextMismatch: return L10n.tr("cert.keychain.status.contextMismatch")
        }
    }
}

public enum SystemCertificateSelectionResult: Equatable, Sendable {
    case selected(SystemCertificateCandidate)
    case ambiguous([SystemCertificateCandidate])
    case noCandidates(reason: String)
}

public enum ExplicitCertificateResolution: Equatable, Sendable {
    case selected(SystemCertificateCandidate)
    case requiresSelection([SystemCertificateCandidate])
    case pinnedUnavailable(reason: PinnedCertificateUnavailableReason, candidates: [SystemCertificateCandidate])
    case noCandidates(reason: String)
}

public struct KeychainSignOutcome: Equatable, Sendable {
    public let signature: Data?
    public let errorCode: KeychainSignErrorCode?
    public let errorMessage: String?

    public init(signature: Data? = nil, errorCode: KeychainSignErrorCode? = nil, errorMessage: String? = nil) {
        self.signature = signature
        self.errorCode = errorCode
        self.errorMessage = errorMessage
    }

    public static func success(_ signature: Data) -> KeychainSignOutcome {
        KeychainSignOutcome(signature: signature)
    }

    public static func failure(_ code: KeychainSignErrorCode, message: String) -> KeychainSignOutcome {
        KeychainSignOutcome(errorCode: code, errorMessage: message)
    }
}

public struct PreparedKeychainIdentity: Sendable {
    public let candidate: SystemCertificateCandidate
    public let publicChainPEM: Data
    public let sign: @Sendable (KeychainSignAlgorithm, KeychainSignInputKind, Data) -> KeychainSignOutcome

    public init(
        candidate: SystemCertificateCandidate,
        publicChainPEM: Data,
        sign: @escaping @Sendable (KeychainSignAlgorithm, KeychainSignInputKind, Data) -> KeychainSignOutcome
    ) {
        self.candidate = candidate
        self.publicChainPEM = publicChainPEM
        self.sign = sign
    }
}

public protocol SystemCertificateEnumerating: Sendable {
    func enumerateCandidates(includeLocalMachine: Bool) -> Result<[SystemCertificateCandidate], VPNError>
}

public protocol SystemCertificateIdentityResolving: Sendable {
    func prepareIdentity(
        for candidate: SystemCertificateCandidate,
        preference: SystemCertificatePreference?,
        isBackground: Bool
    ) -> Result<PreparedKeychainIdentity, VPNError>
}

public enum SystemCertificateSelector {
    /// Existing automatic selection semantics (used on Windows).
    public static func select(
        from candidates: [SystemCertificateCandidate],
        now: Date = Date(),
        allowedIssuers: [String] = [],
        allowLocalMachine: Bool = false,
        isBackground: Bool = false,
        preferred: SystemCertificatePreference? = nil
    ) -> SystemCertificateSelectionResult {
        let nowSec = now.timeIntervalSince1970
        let normalizedIssuers = allowedIssuers
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { !$0.isEmpty }

        if candidates.isEmpty {
            return .noCandidates(reason: L10n.tr("cert.system.noCandidates"))
        }

        var scopeFiltered = candidates.filter { c in
            if c.storeScope == .localMachine {
                return allowLocalMachine
            }
            return true
        }
        guard !scopeFiltered.isEmpty else {
            return .noCandidates(reason: L10n.tr("cert.system.noCandidatesDetail", "store scope"))
        }

        scopeFiltered = scopeFiltered.filter { $0.hasPrivateKey }
        guard !scopeFiltered.isEmpty else {
            return .noCandidates(reason: L10n.tr("cert.system.noCandidatesDetail", "private key"))
        }

        scopeFiltered = scopeFiltered.filter { $0.hasClientAuthEKU && $0.hasDigitalSignatureUsage }
        guard !scopeFiltered.isEmpty else {
            return .noCandidates(reason: L10n.tr("cert.system.noCandidatesDetail", "client auth EKU"))
        }

        scopeFiltered = scopeFiltered.filter { $0.isKeyUsableAlgorithm }
        guard !scopeFiltered.isEmpty else {
            return .noCandidates(reason: L10n.tr("cert.system.noCandidatesDetail", "algorithm"))
        }

        scopeFiltered = scopeFiltered.filter { $0.notBefore <= nowSec && nowSec <= $0.notAfter }
        guard !scopeFiltered.isEmpty else {
            return .noCandidates(reason: L10n.tr("cert.system.noCandidatesDetail", "validity"))
        }

        if !normalizedIssuers.isEmpty {
            scopeFiltered = scopeFiltered.filter { c in
                let iss = c.issuerName.lowercased()
                return normalizedIssuers.contains(where: { iss.contains($0) })
            }
            guard !scopeFiltered.isEmpty else {
                return .noCandidates(reason: L10n.tr("cert.system.noCandidatesDetail", "issuer"))
            }
        }

        // The same certificate URI may exist in different certificate stores.
        var seen = Set<String>()
        let unique = scopeFiltered
            .filter { seen.insert($0.id).inserted }
            .sorted {
                if $0.notAfter != $1.notAfter { return $0.notAfter > $1.notAfter }
                if $0.uri != $1.uri { return $0.uri < $1.uri }
                return $0.storeScope.rawValue < $1.storeScope.rawValue
            }

        if unique.count == 1 {
            let only = unique[0]
            if isBackground && only.requiresUserInteraction {
                return .noCandidates(reason: L10n.tr("cert.system.backgroundActionRequired"))
            }
            return .selected(only)
        }

        if let preferred {
            // 1. Exact URI match (same previously chosen certificate).
            if let exact = unique.first(where: { $0.uri == preferred.uri && $0.storeScope == preferred.storeScope }) {
                if isBackground && exact.requiresUserInteraction {
                    return .noCandidates(reason: L10n.tr("cert.system.backgroundActionRequired"))
                }
                return .selected(exact)
            }
            // 2. Seamless renewal match (same store scope, subject, and issuer when old URI expired/replaced).
            if !preferred.subjectName.isEmpty && !preferred.issuerName.isEmpty {
                let renewed = unique.filter {
                    $0.storeScope == preferred.storeScope &&
                    $0.subjectName.caseInsensitiveCompare(preferred.subjectName) == .orderedSame &&
                    $0.issuerName.caseInsensitiveCompare(preferred.issuerName) == .orderedSame
                }
                if renewed.count == 1 {
                    let only = renewed[0]
                    if isBackground && only.requiresUserInteraction {
                        return .noCandidates(reason: L10n.tr("cert.system.backgroundActionRequired"))
                    }
                    return .selected(only)
                }
            }
        }

        if isBackground {
            return .noCandidates(reason: L10n.tr("cert.system.backgroundAmbiguous"))
        }
        return .ambiguous(unique)
    }

    /// Strict explicit pinning semantics (used on macOS Keychain).
    /// Always checks the saved preference BEFORE any sole-candidate rule and NEVER silently
    /// substitutes a different or renewed certificate by CN/issuer.
    public static func resolveExplicit(
        from candidates: [SystemCertificateCandidate],
        now: Date = Date(),
        allowedIssuers: [String] = [],
        isBackground: Bool = false,
        preferred: SystemCertificatePreference?,
        expectedBindingContext: String? = nil
    ) -> ExplicitCertificateResolution {
        let nowSec = now.timeIntervalSince1970
        let normalizedIssuers = allowedIssuers
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { !$0.isEmpty }

        let validFiltered = candidates.filter { c in
            guard c.storeScope != .localMachine else { return false }
            guard c.hasPrivateKey else { return false }
            guard c.hasClientAuthEKU && c.hasDigitalSignatureUsage else { return false }
            guard c.isKeyUsableAlgorithm else { return false }
            guard c.notBefore <= nowSec && nowSec <= c.notAfter else { return false }
            if !normalizedIssuers.isEmpty {
                let iss = c.issuerName.lowercased()
                guard normalizedIssuers.contains(where: { iss.contains($0) }) else { return false }
            }
            return true
        }

        var seen = Set<String>()
        let validUnique = validFiltered
            .filter { seen.insert($0.id).inserted }
            .sorted {
                if $0.subjectName != $1.subjectName { return $0.subjectName.localizedCaseInsensitiveCompare($1.subjectName) == .orderedAscending }
                if $0.notAfter != $1.notAfter { return $0.notAfter > $1.notAfter }
                return $0.uri < $1.uri
            }

        if let preferred {
            if SystemCertificateCandidate.isLegacyMacSerialURI(preferred.uri) || !SystemCertificateCandidate.isValidMacCertURI(preferred.uri) {
                return .pinnedUnavailable(reason: .legacyFormat, candidates: validUnique)
            }
            if let expectedBindingContext, preferred.credentialContextKey != expectedBindingContext {
                return .pinnedUnavailable(reason: .contextMismatch, candidates: validUnique)
            }

            let matchingValid = validUnique.filter { $0.uri == preferred.uri && $0.storeScope == preferred.storeScope }
            if let exact = (preferred.persistentRefBase64.flatMap { prefRef in
                matchingValid.first(where: { $0.persistentRefBase64 == prefRef })
            } ?? matchingValid.first) {
                if isBackground && exact.requiresUserInteraction {
                    return .noCandidates(reason: L10n.tr("cert.system.backgroundActionRequired"))
                }
                return .selected(exact)
            }

            // Determine exact failure reason if the pinned identity is still present but unusable.
            let matchingRaw = candidates.filter { $0.uri == preferred.uri && $0.storeScope == preferred.storeScope }
            if let raw = (preferred.persistentRefBase64.flatMap { prefRef in
                matchingRaw.first(where: { $0.persistentRefBase64 == prefRef })
            } ?? matchingRaw.first) {
                if !raw.hasPrivateKey {
                    return .pinnedUnavailable(reason: .missingPrivateKey, candidates: validUnique)
                }
                if !(raw.notBefore <= nowSec && nowSec <= raw.notAfter) {
                    return .pinnedUnavailable(reason: .expired, candidates: validUnique)
                }
                return .pinnedUnavailable(reason: .unsuitable, candidates: validUnique)
            }

            return .pinnedUnavailable(reason: .notFound, candidates: validUnique)
        }

        if validUnique.isEmpty {
            return .noCandidates(reason: L10n.tr("cert.keychain.noCandidates"))
        }
        if isBackground {
            return .noCandidates(reason: L10n.tr("cert.keychain.backgroundSelectionRequired"))
        }
        return .requiresSelection(validUnique)
    }
}

#if os(macOS)
private final class KeychainSearchListBox: @unchecked Sendable {
    let refs: [SecKeychain]
    init(refs: [SecKeychain]) { self.refs = refs }
}

private final class SecKeyBox: @unchecked Sendable {
    let key: SecKey
    init(key: SecKey) { self.key = key }
}

/// Enumerates and signs with client identities from macOS Keychain via Security.framework
/// without ever exporting private keys.
public struct MacSystemCertificateProvider: SystemCertificateEnumerating, SystemCertificateIdentityResolving, Sendable {
    private let searchListBox: KeychainSearchListBox?

    public init(searchList: [SecKeychain]? = nil) {
        self.searchListBox = searchList.map { KeychainSearchListBox(refs: $0) }
    }

    private func baseIdentityQuery() -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassIdentity,
            kSecMatchLimit as String: kSecMatchLimitAll
        ]
        if let refs = searchListBox?.refs {
            query[kSecMatchSearchList as String] = refs
        }
        return query
    }

    private static func mapKeychainError(_ status: OSStatus) -> VPNError {
        switch status {
        case errSecInteractionNotAllowed:
            return .certificateError(L10n.tr("cert.keychain.error.interactionNotAllowed"))
        case errSecAuthFailed:
            return .certificateError(L10n.tr("cert.keychain.error.lockedOrDenied"))
        case errSecUserCanceled:
            return .userCancelled
        case errSecNoSuchKeychain, errSecNotAvailable:
            return .certificateError(L10n.tr("cert.keychain.error.unavailable"))
        default:
            return .certificateError(L10n.tr("cert.keychain.error.queryFailed", Int(status)))
        }
    }

    public func enumerateCandidates(includeLocalMachine: Bool) -> Result<[SystemCertificateCandidate], VPNError> {
        _ = includeLocalMachine
        var query = baseIdentityQuery()
        query[kSecReturnRef as String] = true
        query[kSecReturnPersistentRef as String] = true
        query[kSecReturnAttributes as String] = true

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return .success([])
        }
        guard status == errSecSuccess else {
            return .failure(Self.mapKeychainError(status))
        }

        let items: [[String: Any]]
        if let array = result as? [[String: Any]] {
            items = array
        } else if let single = result as? [String: Any] {
            items = [single]
        } else {
            return .success([])
        }

        var candidates: [SystemCertificateCandidate] = []
        for item in items {
            guard let identityObj = item[kSecValueRef as String] else {
                continue
            }
            let identityCF = identityObj as CFTypeRef
            guard CFGetTypeID(identityCF) == SecIdentityGetTypeID() else {
                continue
            }
            let identity = identityCF as! SecIdentity
            let persistentRefData = item[kSecValuePersistentRef as String] as? Data
            let persistentRefB64 = persistentRefData?.base64EncodedString()
            if let candidate = Self.buildCandidate(from: identity, persistentRefBase64: persistentRefB64) {
                candidates.append(candidate)
            }
        }
        return .success(candidates)
    }

    public func prepareIdentity(
        for candidate: SystemCertificateCandidate,
        preference: SystemCertificatePreference?,
        isBackground: Bool
    ) -> Result<PreparedKeychainIdentity, VPNError> {
        guard SystemCertificateCandidate.isValidMacCertURI(candidate.uri) else {
            return .failure(.certificateError(L10n.tr("cert.keychain.status.legacyFormat")))
        }
        if isBackground && candidate.requiresUserInteraction {
            return .failure(.certificateError(L10n.tr("cert.system.backgroundActionRequired")))
        }

        let targetPersistentRef = candidate.persistentRefBase64 ?? preference?.persistentRefBase64
        guard let identity = findIdentity(matchingURI: candidate.uri, persistentRefBase64: targetPersistentRef) else {
            return .failure(.certificateError(L10n.tr("cert.keychain.status.notFound")))
        }

        var certRef: SecCertificate?
        guard SecIdentityCopyCertificate(identity, &certRef) == errSecSuccess, let leafCert = certRef else {
            return .failure(.certificateError(L10n.tr("cert.keychain.status.notFound")))
        }

        let leafDER = SecCertificateCopyData(leafCert) as Data
        let actualSHA256 = Self.sha256Hex(of: leafDER)
        guard "system:mac:sha256=\(actualSHA256)" == candidate.uri else {
            return .failure(.certificateError(L10n.tr("cert.keychain.status.notFound")))
        }

        guard let refreshedCandidate = Self.buildCandidate(from: identity, persistentRefBase64: targetPersistentRef) else {
            return .failure(.certificateError(L10n.tr("cert.keychain.status.unsuitable")))
        }
        let nowSec = Date().timeIntervalSince1970
        guard refreshedCandidate.hasPrivateKey else {
            return .failure(.certificateError(L10n.tr("cert.keychain.status.missingPrivateKey")))
        }
        guard refreshedCandidate.notBefore <= nowSec && nowSec <= refreshedCandidate.notAfter else {
            return .failure(.certificateError(L10n.tr("cert.keychain.status.expired")))
        }
        guard refreshedCandidate.hasClientAuthEKU && refreshedCandidate.hasDigitalSignatureUsage && refreshedCandidate.isKeyUsableAlgorithm else {
            return .failure(.certificateError(L10n.tr("cert.keychain.status.unsuitable")))
        }

        var keyRef: SecKey?
        let keyStatus = SecIdentityCopyPrivateKey(identity, &keyRef)
        guard keyStatus == errSecSuccess, let privateKey = keyRef else {
            return .failure(Self.mapKeychainError(keyStatus))
        }

        let chainPEM = buildPublicChainPEM(leaf: leafCert)
        guard chainPEM.count <= 256 * 1024 else {
            return .failure(.certificateError(L10n.tr("cert.keychain.error.chainTooLarge")))
        }

        let keyBox = SecKeyBox(key: privateKey)
        let signer: @Sendable (KeychainSignAlgorithm, KeychainSignInputKind, Data) -> KeychainSignOutcome = { alg, inputKind, payload in
            Self.performSign(key: keyBox.key, algorithm: alg, inputKind: inputKind, payload: payload)
        }
        return .success(PreparedKeychainIdentity(
            candidate: refreshedCandidate,
            publicChainPEM: chainPEM,
            sign: signer
        ))
    }

    private func findIdentity(matchingURI uri: String, persistentRefBase64: String?) -> SecIdentity? {
        if let persistentRefBase64,
           let refData = Data(base64Encoded: persistentRefBase64) {
            var q: [String: Any] = [
                kSecValuePersistentRef as String: refData,
                kSecReturnRef as String: true
            ]
            if let refs = searchListBox?.refs {
                q[kSecMatchSearchList as String] = refs
            }
            var item: CFTypeRef?
            if SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess,
               let item,
               CFGetTypeID(item) == SecIdentityGetTypeID() {
                let id = item as! SecIdentity
                var cert: SecCertificate?
                if SecIdentityCopyCertificate(id, &cert) == errSecSuccess, let cert {
                    let sha = Self.sha256Hex(of: SecCertificateCopyData(cert) as Data)
                    if "system:mac:sha256=\(sha)" == uri {
                        return id
                    }
                }
            }
        }

        var query = baseIdentityQuery()
        query[kSecReturnRef as String] = true
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else {
            return nil
        }
        let identities = (result as? [SecIdentity]) ?? (result.map { [$0 as! SecIdentity] } ?? [])
        for identity in identities {
            var cert: SecCertificate?
            guard SecIdentityCopyCertificate(identity, &cert) == errSecSuccess, let cert else { continue }
            let sha = Self.sha256Hex(of: SecCertificateCopyData(cert) as Data)
            if "system:mac:sha256=\(sha)" == uri {
                return identity
            }
        }
        return nil
    }

    private func buildPublicChainPEM(leaf: SecCertificate) -> Data {
        var chain: [SecCertificate] = [leaf]
        var seenSHA = Set<String>([Self.sha256Hex(of: SecCertificateCopyData(leaf) as Data)])

        var current = leaf
        while chain.count < 8 {
            let subjSeq = SecCertificateCopyNormalizedSubjectSequence(current) as Data?
            let issSeq = SecCertificateCopyNormalizedIssuerSequence(current) as Data?
            if let subjSeq, let issSeq, subjSeq == issSeq {
                break // Self-signed root
            }
            guard let issSeq, let nextIssuer = findCertificateBySubject(issSeq) else {
                break
            }
            let sha = Self.sha256Hex(of: SecCertificateCopyData(nextIssuer) as Data)
            guard seenSHA.insert(sha).inserted else { break }
            chain.append(nextIssuer)
            current = nextIssuer
        }

        var pem = Data()
        for cert in chain {
            let der = SecCertificateCopyData(cert) as Data
            let b64 = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
            pem.append(Data("-----BEGIN CERTIFICATE-----\n".utf8))
            pem.append(Data(b64.utf8))
            pem.append(Data("\n-----END CERTIFICATE-----\n".utf8))
        }
        return pem
    }

    private func findCertificateBySubject(_ subjectSequence: Data) -> SecCertificate? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecReturnRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll
        ]
        if let refs = searchListBox?.refs {
            query[kSecMatchSearchList as String] = refs
        }
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else {
            return nil
        }
        let certs = (result as? [SecCertificate]) ?? []
        return certs.first { cert in
            (SecCertificateCopyNormalizedSubjectSequence(cert) as Data?) == subjectSequence
        }
    }

    private static func performSign(
        key: SecKey,
        algorithm: KeychainSignAlgorithm,
        inputKind: KeychainSignInputKind,
        payload: Data
    ) -> KeychainSignOutcome {
        if inputKind == .data {
            guard !payload.isEmpty && payload.count <= KeychainSignRequest.maxPayloadBytes else {
                return .failure(.failed, message: L10n.tr("cert.keychain.error.invalidPayload"))
            }
        } else {
            guard payload.count == algorithm.expectedDigestLength else {
                return .failure(.failed, message: L10n.tr("cert.keychain.error.invalidPayload"))
            }
        }

        let secAlg = mapSecKeyAlgorithm(algorithm: algorithm, inputKind: inputKind)
        guard SecKeyIsAlgorithmSupported(key, .sign, secAlg) else {
            return .failure(.unsupportedAlgorithm, message: L10n.tr("cert.keychain.error.unsupportedAlgorithm"))
        }

        var error: Unmanaged<CFError>?
        guard let sigCF = SecKeyCreateSignature(key, secAlg, payload as CFData, &error) else {
            let nsErr = error?.takeRetainedValue() as Error? as NSError?
            let code = nsErr?.code ?? Int(errSecInternalError)
            switch OSStatus(code) {
            case errSecUserCanceled:
                return .failure(.cancelled, message: L10n.tr("cert.system.userCancelled"))
            case errSecInteractionNotAllowed:
                return .failure(.keychainLocked, message: L10n.tr("cert.keychain.error.interactionNotAllowed"))
            case errSecAuthFailed:
                return .failure(.accessDenied, message: L10n.tr("cert.keychain.error.lockedOrDenied"))
            default:
                return .failure(.failed, message: L10n.tr("cert.keychain.error.signFailed", code))
            }
        }
        let sig = sigCF as Data
        guard !sig.isEmpty && sig.count <= KeychainSignRequest.maxSignatureBytes else {
            return .failure(.failed, message: L10n.tr("cert.keychain.error.invalidSignature"))
        }
        return .success(sig)
    }

    private static func mapSecKeyAlgorithm(algorithm: KeychainSignAlgorithm, inputKind: KeychainSignInputKind) -> SecKeyAlgorithm {
        switch (algorithm, inputKind) {
        case (.rsaPKCS1SHA1, .data): return .rsaSignatureMessagePKCS1v15SHA1
        case (.rsaPKCS1SHA1, .hash): return .rsaSignatureDigestPKCS1v15SHA1
        case (.rsaPKCS1SHA256, .data): return .rsaSignatureMessagePKCS1v15SHA256
        case (.rsaPKCS1SHA256, .hash): return .rsaSignatureDigestPKCS1v15SHA256
        case (.rsaPKCS1SHA384, .data): return .rsaSignatureMessagePKCS1v15SHA384
        case (.rsaPKCS1SHA384, .hash): return .rsaSignatureDigestPKCS1v15SHA384
        case (.rsaPKCS1SHA512, .data): return .rsaSignatureMessagePKCS1v15SHA512
        case (.rsaPKCS1SHA512, .hash): return .rsaSignatureDigestPKCS1v15SHA512
        case (.rsaPSSSHA256, .data): return .rsaSignatureMessagePSSSHA256
        case (.rsaPSSSHA256, .hash): return .rsaSignatureDigestPSSSHA256
        case (.rsaPSSSHA384, .data): return .rsaSignatureMessagePSSSHA384
        case (.rsaPSSSHA384, .hash): return .rsaSignatureDigestPSSSHA384
        case (.rsaPSSSHA512, .data): return .rsaSignatureMessagePSSSHA512
        case (.rsaPSSSHA512, .hash): return .rsaSignatureDigestPSSSHA512
        case (.ecdsaSHA1, .data): return .ecdsaSignatureMessageX962SHA1
        case (.ecdsaSHA1, .hash): return .ecdsaSignatureDigestX962SHA1
        case (.ecdsaSHA256, .data): return .ecdsaSignatureMessageX962SHA256
        case (.ecdsaSHA256, .hash): return .ecdsaSignatureDigestX962SHA256
        case (.ecdsaSHA384, .data): return .ecdsaSignatureMessageX962SHA384
        case (.ecdsaSHA384, .hash): return .ecdsaSignatureDigestX962SHA384
        case (.ecdsaSHA512, .data): return .ecdsaSignatureMessageX962SHA512
        case (.ecdsaSHA512, .hash): return .ecdsaSignatureDigestX962SHA512
        }
    }

    private static func buildCandidate(from identity: SecIdentity, persistentRefBase64: String?) -> SystemCertificateCandidate? {
        var certRef: SecCertificate?
        guard SecIdentityCopyCertificate(identity, &certRef) == errSecSuccess, let cert = certRef else {
            return nil
        }

        let der = SecCertificateCopyData(cert) as Data
        guard !der.isEmpty else { return nil }
        let sha256Hex = sha256Hex(of: der)
        let uri = "system:mac:sha256=\(sha256Hex)"
        let serialData = SecCertificateCopySerialNumberData(cert, nil) as Data?
        let serialHex = serialData?.map { String(format: "%02x", $0) }.joined() ?? ""

        var valuesError: Unmanaged<CFError>?
        guard let vals = SecCertificateCopyValues(cert, [
            kSecOIDX509V1SubjectName,
            kSecOIDX509V1IssuerName,
            kSecOIDX509V1ValidityNotBefore,
            kSecOIDX509V1ValidityNotAfter,
            kSecOIDExtendedKeyUsage,
            kSecOIDKeyUsage
        ] as CFArray, &valuesError) as? [CFString: Any], valuesError == nil else {
            return nil
        }

        var cnRef: CFString?
        SecCertificateCopyCommonName(cert, &cnRef)
        let subject = (cnRef as String?)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let resolvedSubject = !subject.isEmpty ? subject : extractRDNName(from: vals[kSecOIDX509V1SubjectName])
        let issuer = extractRDNName(from: vals[kSecOIDX509V1IssuerName])

        let notBefore: TimeInterval
        let notAfter: TimeInterval
        if let nb = (vals[kSecOIDX509V1ValidityNotBefore] as? [CFString: Any])?[kSecPropertyKeyValue] as? NSNumber,
           let na = (vals[kSecOIDX509V1ValidityNotAfter] as? [CFString: Any])?[kSecPropertyKeyValue] as? NSNumber {
            notBefore = nb.doubleValue + Date.timeIntervalBetween1970AndReferenceDate
            notAfter = na.doubleValue + Date.timeIntervalBetween1970AndReferenceDate
        } else {
            // Missing or unparseable validity dates must never default to "valid forever".
            notBefore = .greatestFiniteMagnitude
            notAfter = 0
        }

        let hasClientAuth: Bool
        if let ekuDict = vals[kSecOIDExtendedKeyUsage] {
            if let ekuItems = (ekuDict as? [CFString: Any])?[kSecPropertyKeyValue] as? [Data] {
                // id-kp-clientAuth (1.3.6.1.5.5.7.3.2) or anyExtendedKeyUsage (2.5.29.37.0)
                let clientAuthOID = Data([0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02])
                let anyEKUOID = Data([0x55, 0x1D, 0x25, 0x00])
                hasClientAuth = ekuItems.contains(clientAuthOID) || ekuItems.contains(anyEKUOID)
            } else {
                hasClientAuth = false // Extension present but unparseable
            }
        } else {
            hasClientAuth = true // Extension absent -> unrestricted per RFC 5280
        }

        let hasDigitalSig: Bool
        if let kuDict = vals[kSecOIDKeyUsage] {
            if let ku = (kuDict as? [CFString: Any])?[kSecPropertyKeyValue] as? NSNumber {
                // Verified on macOS 27.3.1: SecCertificateCopyValues sets bit 0 (0x0000_0001) for digitalSignature.
                hasDigitalSig = (ku.uint32Value & 0x0000_0001) != 0
            } else {
                hasDigitalSig = false // Extension present but unparseable
            }
        } else {
            hasDigitalSig = true // Extension absent -> unrestricted per RFC 5280
        }

        var keyRef: SecKey?
        let hasKey = (SecIdentityCopyPrivateKey(identity, &keyRef) == errSecSuccess) && (keyRef != nil)
        var isUsableAlg = false
        var keyAlgDesc = ""
        var keyBits = 0
        var requiresUI = false

        let inspectKey = keyRef ?? SecCertificateCopyKey(cert)
        if let inspectKey, let attrs = SecKeyCopyAttributes(inspectKey) as? [CFString: Any] {
            let keyType = attrs[kSecAttrKeyType] as? String
            keyBits = (attrs[kSecAttrKeySizeInBits] as? NSNumber)?.intValue ?? 0
            let rsa = kSecAttrKeyTypeRSA as String
            let ec = kSecAttrKeyTypeECSECPrimeRandom as String
            if keyType == rsa {
                isUsableAlg = (keyBits >= 1024)
                keyAlgDesc = "RSA-\(keyBits)"
            } else if keyType == ec {
                isUsableAlg = (keyBits == 256 || keyBits == 384 || keyBits == 521)
                keyAlgDesc = "ECDSA P-\(keyBits)"
            }
            if let tokenID = attrs[kSecAttrTokenID] as? String, !tokenID.isEmpty {
                requiresUI = true
            }
        }

        return SystemCertificateCandidate(
            uri: uri,
            subjectName: resolvedSubject,
            issuerName: issuer,
            serialHex: serialHex,
            notBefore: notBefore,
            notAfter: notAfter,
            hasPrivateKey: hasKey,
            hasClientAuthEKU: hasClientAuth,
            hasDigitalSignatureUsage: hasDigitalSig,
            isKeyUsableAlgorithm: isUsableAlg,
            storeScope: .userKeychain,
            requiresUserInteraction: requiresUI,
            sha256Hex: sha256Hex,
            persistentRefBase64: persistentRefBase64,
            keyAlgorithmDescription: keyAlgDesc,
            keySizeBits: keyBits
        )
    }

    private static func extractRDNName(from entry: Any?) -> String {
        guard let dict = entry as? [CFString: Any],
              let items = dict[kSecPropertyKeyValue] as? [[CFString: Any]] else {
            return ""
        }
        var cn: String?
        var org: String?
        var email: String?
        var fallback: [String] = []
        for item in items {
            let oid = item[kSecPropertyKeyLabel] as? String ?? ""
            guard let val = item[kSecPropertyKeyValue] as? String else { continue }
            let trimmed = val.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            switch oid {
            case "2.5.4.3": cn = cn ?? trimmed
            case "2.5.4.10": org = org ?? trimmed
            case "1.2.840.113549.1.9.1": email = email ?? trimmed
            default: fallback.append(trimmed)
            }
        }
        if let cn { return cn }
        if let org { return org }
        if let email { return email }
        return fallback.joined(separator: ", ")
    }

    static func sha256Hex(of data: Data) -> String {
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}
#endif
