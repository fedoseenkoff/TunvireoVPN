import Foundation

/// Cross-platform identity of the user owning a privileged VPN session or journal entry.
/// Preserves legacy Unix `ownerUID` JSON encoding/decoding while supporting Windows SIDs
/// without lossy hashing into a 32-bit UID.
public enum SessionOwnerIdentity: Equatable, Hashable, Sendable, Codable {
    case unixUID(UInt32)
    case windowsSID(String)

    private enum CodingKeys: String, CodingKey {
        case kind
        case value
    }

    public init(from decoder: Decoder) throws {
        // Accept legacy bare numeric UID if encountered.
        if let single = try? decoder.singleValueContainer(), let rawUID = try? single.decode(UInt32.self) {
            self = .unixUID(rawUID)
            return
        }
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try c.decode(String.self, forKey: .kind)
        switch kind {
        case "unixUID":
            let v = try c.decode(UInt32.self, forKey: .value)
            self = .unixUID(v)
        case "windowsSID":
            let s = try c.decode(String.self, forKey: .value)
            guard !s.isEmpty else {
                throw DecodingError.dataCorruptedError(forKey: .value, in: c, debugDescription: "Empty Windows SID")
            }
            self = .windowsSID(s)
        default:
            throw DecodingError.dataCorruptedError(forKey: .kind, in: c, debugDescription: "Unknown SessionOwnerIdentity kind: \(kind)")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .unixUID(let uid):
            try c.encode("unixUID", forKey: .kind)
            try c.encode(uid, forKey: .value)
        case .windowsSID(let sid):
            try c.encode("windowsSID", forKey: .kind)
            try c.encode(sid, forKey: .value)
        }
    }

    public var descriptionText: String {
        switch self {
        case .unixUID(let uid): return "uid:\(uid)"
        case .windowsSID(let sid): return "sid:\(sid)"
        }
    }
}

/// Platform-neutral outcome for network policy application performed by a privileged helper.
public struct HelperNetworkApplyFailure: Error, Equatable, Sendable {
    public let error: VPNError
    public let warnings: [String]

    public init(error: VPNError, warnings: [String] = []) {
        self.error = error
        self.warnings = warnings
    }
}

/// Platform-neutral contract decoupling `LibOpenConnectRunner` from concrete macOS/Linux/Windows executors.
public protocol HelperNetworkApplierProtocol: AnyObject, Sendable {
    func applyPolicy(
        sessionID: UUID,
        owner: SessionOwnerIdentity,
        policy: ComputedSessionPolicy
    ) -> Result<Void, HelperNetworkApplyFailure>

    func rollbackSession(
        sessionID: UUID,
        owner: SessionOwnerIdentity
    ) -> [String]

    func recoverAbandonedSessions() -> [String]
}
