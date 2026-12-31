import Foundation

public struct VerifiedSession: Equatable, Sendable {
    public let sessionID: UUID
    public let profileName: String
    public let interfaceName: String
    public let ipAddress: String
    public let ip6Address: String?
    public let routes: [String]
    public let excludeRoutes: [String]
    public let dnsServers: [String]
    public let splitDNSDomains: [String]
    public let routingMode: RoutingMode
    public let serverAddress: String?
    public let isBackupServer: Bool
    public let connectedAt: Date

    public init(
        sessionID: UUID,
        profileName: String,
        interfaceName: String,
        ipAddress: String,
        ip6Address: String? = nil,
        routes: [String],
        excludeRoutes: [String] = [],
        dnsServers: [String] = [],
        splitDNSDomains: [String] = [],
        routingMode: RoutingMode = .serverDefault,
        serverAddress: String? = nil,
        isBackupServer: Bool = false,
        connectedAt: Date
    ) {
        self.sessionID = sessionID
        self.profileName = profileName
        self.interfaceName = interfaceName
        self.ipAddress = ipAddress
        self.ip6Address = ip6Address
        self.routes = routes
        self.excludeRoutes = excludeRoutes
        self.dnsServers = dnsServers
        self.splitDNSDomains = splitDNSDomains
        self.routingMode = routingMode
        self.serverAddress = serverAddress
        self.isBackupServer = isBackupServer
        self.connectedAt = connectedAt
    }
}

public enum VPNError: Error, Equatable, Sendable {
    case validationFailed(String)
    case trustVerificationFailed(String)
    case helperUnavailable(String)
    case authenticationFailed(String)
    case otpRequired(String)
    case certificateError(String)
    case networkError(String)
    case userCancelled
    case stopFailed(String)
    case unknown(String)

    /// Only confirmed transient network errors are safe to retry automatically.
    public var isRetryable: Bool {
        if case .networkError = self {
            return true
        }
        return false
    }

    public var displayMessage: String {
        switch self {
        case .validationFailed(let msg): return msg
        case .trustVerificationFailed(let msg): return msg
        case .helperUnavailable(let msg): return msg
        case .authenticationFailed(let msg): return msg
        case .otpRequired(let msg): return msg
        case .certificateError(let msg): return L10n.localizeDiagnostic(msg)
        case .networkError(let msg): return msg
        case .userCancelled: return L10n.tr("error.userCancelled")
        case .stopFailed(let msg): return msg
        case .unknown(let msg): return L10n.localizeDiagnostic(msg)
        }
    }
}

public enum ConnectionState: Equatable, Sendable {
    case disconnected
    case connecting
    case connected(VerifiedSession)
    case waitingForNetwork(attempt: Int)
    case waitingForRetry(attempt: Int, nextRetryAt: Date)
    case disconnecting
    /// NEW-02: State could not be verified (e.g. XPC lost, interface/routes missing, or stop failed).
    /// Retains sessionID so user can check or stop it, and blocks duplicate starts.
    case uncertain(sessionID: UUID, reason: String)
    case error(VPNError)

    public var isConnected: Bool {
        if case .connected = self { return true }
        return false
    }

    public var isUncertain: Bool {
        if case .uncertain = self { return true }
        return false
    }

    public var isActiveOrPending: Bool {
        switch self {
        case .connecting, .connected, .waitingForNetwork, .waitingForRetry, .disconnecting, .uncertain:
            return true
        case .disconnected, .error:
            return false
        }
    }

    public var isBusy: Bool {
        switch self {
        case .connecting, .disconnecting:
            return true
        default:
            return false
        }
    }
}
