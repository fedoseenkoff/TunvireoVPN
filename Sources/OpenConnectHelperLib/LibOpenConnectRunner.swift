import Foundation
import COpenConnect
import OpenConnectCore

public struct CertCleanupSummary: Equatable, Sendable {
    public let removedCount: Int32
    public let failedCount: Int32
    public let deferredCount: Int32
    public let lastErrno: Int32
    public let warningMessage: String?

    public init(
        removedCount: Int32,
        failedCount: Int32,
        deferredCount: Int32,
        lastErrno: Int32,
        warningMessage: String?
    ) {
        self.removedCount = removedCount
        self.failedCount = failedCount
        self.deferredCount = deferredCount
        self.lastErrno = lastErrno
        self.warningMessage = warningMessage
    }
}

public struct ShimConnectOutcome: Sendable {
    public let status: Int32
    public let certCleanupFailed: Bool
    public let listsTruncated: Bool
    public let negotiatedMTU: Int?
    public let interfaceName: String?
    public let ipAddress: String?
    public let ip6Address: String?
    public let peerAddress: String?
    public let routes: [String]
    public let excludeRoutes: [String]
    public let dnsServers: [String]
    public let splitDNS: [String]
    public let dnsDomain: String?
    public let errorMessage: String
    public let passwordChangedConfirmed: Bool

    public init(
        status: Int32,
        certCleanupFailed: Bool = false,
        listsTruncated: Bool = false,
        negotiatedMTU: Int? = nil,
        interfaceName: String? = nil,
        ipAddress: String? = nil,
        ip6Address: String? = nil,
        peerAddress: String? = nil,
        routes: [String] = [],
        excludeRoutes: [String] = [],
        dnsServers: [String] = [],
        splitDNS: [String] = [],
        dnsDomain: String? = nil,
        errorMessage: String = "",
        passwordChangedConfirmed: Bool = false
    ) {
        self.status = status
        self.certCleanupFailed = certCleanupFailed
        self.listsTruncated = listsTruncated
        self.negotiatedMTU = negotiatedMTU
        self.interfaceName = interfaceName
        self.ipAddress = ipAddress
        self.ip6Address = ip6Address
        self.peerAddress = peerAddress
        self.routes = routes
        self.excludeRoutes = excludeRoutes
        self.dnsServers = dnsServers
        self.splitDNS = splitDNS
        self.dnsDomain = dnsDomain
        self.errorMessage = errorMessage
        self.passwordChangedConfirmed = passwordChangedConfirmed
    }
}

public enum ShimAuthChallengeDecision: Sendable, Equatable {
    case submitted(AuthFormChallengeResponse)
    case cancelled
    case timedOut
    case unsupported
}

public struct ShimRawAuthField: Sendable, Equatable {
    public let name: String
    public let label: String
    public let type: AuthChallengeFieldType
    public let role: AuthChallengeFieldRole
    public let choices: [String]

    public init(
        name: String,
        label: String,
        type: AuthChallengeFieldType,
        role: AuthChallengeFieldRole,
        choices: [String] = []
    ) {
        self.name = name
        self.label = label
        self.type = type
        self.role = role
        self.choices = choices
    }
}

public struct ShimRawAuthForm: Sendable, Equatable {
    public let sequence: Int
    public let kind: AuthChallengeKind
    public let authID: String
    public let banner: String
    public let message: String
    public let error: String
    public let fields: [ShimRawAuthField]

    public init(
        sequence: Int,
        kind: AuthChallengeKind,
        authID: String = "",
        banner: String = "",
        message: String = "",
        error: String = "",
        fields: [ShimRawAuthField] = []
    ) {
        self.sequence = sequence
        self.kind = kind
        self.authID = authID
        self.banner = banner
        self.message = message
        self.error = error
        self.fields = fields
    }
}

public typealias ShimAuthChallengeHandler = @Sendable (ShimRawAuthForm) -> ShimAuthChallengeDecision
public typealias ShimExternalSignHandler = @Sendable (KeychainSignAlgorithm, KeychainSignInputKind, Data) -> KeychainSignOutcome

public protocol ShimSessionBackend: Sendable {
    func libraryVersion() -> String
    func create(logContext: SessionLogContext) -> OpaquePointer?
    func connect(
        session: OpaquePointer,
        serverURL: String,
        protocolName: String,
        username: String,
        vpnPassword: String,
        authGroup: String,
        certData: Data?,
        certPassword: String,
        otp: String,
        vpncScript: String,
        mtu: Int32,
        skipVpncScript: Bool
    ) -> ShimConnectOutcome
    func connectWithSystemCert(
        session: OpaquePointer,
        serverURL: String,
        protocolName: String,
        username: String,
        vpnPassword: String,
        authGroup: String,
        certData: Data?,
        certPassword: String,
        otp: String,
        vpncScript: String,
        mtu: Int32,
        skipVpncScript: Bool,
        systemCertURI: String?,
        certStoreLocalMachine: Bool,
        impersonationToken: UnsafeMutableRawPointer?
    ) -> ShimConnectOutcome
    func runMainloop(session: OpaquePointer) -> Int32
    func cancel(session: OpaquePointer) -> Int32
    func destroy(session: OpaquePointer, logContext: SessionLogContext)
    func setReconnectHandler(session: OpaquePointer, handler: (@Sendable (ShimConnectOutcome) -> Void)?)
    func setAuthChallengeHandler(session: OpaquePointer, handler: ShimAuthChallengeHandler?)
    func setExternalSignHandler(session: OpaquePointer, handler: ShimExternalSignHandler?)
}

public extension ShimSessionBackend {
    func setReconnectHandler(session: OpaquePointer, handler: (@Sendable (ShimConnectOutcome) -> Void)?) {}
    func setAuthChallengeHandler(session: OpaquePointer, handler: ShimAuthChallengeHandler?) {}
    func setExternalSignHandler(session: OpaquePointer, handler: ShimExternalSignHandler?) {}
    func connectWithSystemCert(
        session: OpaquePointer,
        serverURL: String,
        protocolName: String,
        username: String,
        vpnPassword: String,
        authGroup: String,
        certData: Data?,
        certPassword: String,
        otp: String,
        vpncScript: String,
        mtu: Int32,
        skipVpncScript: Bool,
        systemCertURI: String?,
        certStoreLocalMachine: Bool,
        impersonationToken: UnsafeMutableRawPointer?
    ) -> ShimConnectOutcome {
        connect(
            session: session,
            serverURL: serverURL,
            protocolName: protocolName,
            username: username,
            vpnPassword: vpnPassword,
            authGroup: authGroup,
            certData: certData,
            certPassword: certPassword,
            otp: otp,
            vpncScript: vpncScript,
            mtu: mtu,
            skipVpncScript: skipVpncScript
        )
    }
}

public final class LiveShimBackend: ShimSessionBackend, @unchecked Sendable {
    public init() {}

    public func libraryVersion() -> String {
        guard let cStr = oc_shim_library_version() else { return "unknown" }
        return String(cString: cStr)
    }

    public func create(logContext: SessionLogContext) -> OpaquePointer? {
        let retainedCtx = Unmanaged.passRetained(logContext).toOpaque()
        guard let session = oc_shim_create(shimLogCallback, retainedCtx) else {
            Unmanaged<SessionLogContext>.fromOpaque(retainedCtx).release()
            return nil
        }
        logContext.attachRetainedPointer(retainedCtx)
        return session
    }

    public func connect(
        session: OpaquePointer,
        serverURL: String,
        protocolName: String,
        username: String,
        vpnPassword: String,
        authGroup: String,
        certData: Data?,
        certPassword: String,
        otp: String,
        vpncScript: String,
        mtu: Int32,
        skipVpncScript: Bool
    ) -> ShimConnectOutcome {
        connectWithSystemCert(
            session: session,
            serverURL: serverURL,
            protocolName: protocolName,
            username: username,
            vpnPassword: vpnPassword,
            authGroup: authGroup,
            certData: certData,
            certPassword: certPassword,
            otp: otp,
            vpncScript: vpncScript,
            mtu: mtu,
            skipVpncScript: skipVpncScript,
            systemCertURI: nil,
            certStoreLocalMachine: false,
            impersonationToken: nil
        )
    }

    public func connectWithSystemCert(
        session: OpaquePointer,
        serverURL: String,
        protocolName: String,
        username: String,
        vpnPassword: String,
        authGroup: String,
        certData: Data?,
        certPassword: String,
        otp: String,
        vpncScript: String,
        mtu: Int32,
        skipVpncScript: Bool,
        systemCertURI: String?,
        certStoreLocalMachine: Bool,
        impersonationToken: UnsafeMutableRawPointer?
    ) -> ShimConnectOutcome {
        var result = oc_shim_connect_result()
        let status: Int32 = withShimConfig(
            serverURL: serverURL,
            protocolName: protocolName,
            username: username,
            vpnPassword: vpnPassword,
            authGroup: authGroup,
            certData: certData,
            certPassword: certPassword,
            otp: otp,
            vpncScript: vpncScript,
            mtu: mtu,
            skipVpncScript: skipVpncScript,
            systemCertURI: systemCertURI,
            certStoreLocalMachine: certStoreLocalMachine,
            impersonationToken: impersonationToken
        ) { cfg in
            var copy = cfg
            return oc_shim_connect(session, &copy, &result)
        }

        return ShimConnectOutcome(
            status: status,
            certCleanupFailed: result.cert_cleanup_failed != 0,
            listsTruncated: result.lists_truncated != 0,
            negotiatedMTU: result.negotiated_mtu > 0 ? Int(result.negotiated_mtu) : nil,
            interfaceName: Self.optionalCString(from: &result.ifname),
            ipAddress: Self.optionalCString(from: &result.ip_addr),
            ip6Address: Self.optionalCString(from: &result.ip6_addr),
            peerAddress: Self.optionalCString(from: &result.peer_addr),
            routes: Self.splitLines(Self.cString(from: &result.routes)),
            excludeRoutes: Self.splitLines(Self.cString(from: &result.exclude_routes)),
            dnsServers: Self.splitLines(Self.cString(from: &result.dns_servers)),
            splitDNS: Self.splitLines(Self.cString(from: &result.split_dns)),
            dnsDomain: Self.optionalCString(from: &result.dns_domain),
            errorMessage: Self.cString(from: &result.error_msg),
            passwordChangedConfirmed: result.password_changed_confirmed != 0
        )
    }

    private static func convertShimResult(_ result: inout oc_shim_connect_result, status: Int32) -> ShimConnectOutcome {
        ShimConnectOutcome(
            status: status,
            certCleanupFailed: result.cert_cleanup_failed != 0,
            listsTruncated: result.lists_truncated != 0,
            negotiatedMTU: result.negotiated_mtu > 0 ? Int(result.negotiated_mtu) : nil,
            interfaceName: Self.optionalCString(from: &result.ifname),
            ipAddress: Self.optionalCString(from: &result.ip_addr),
            ip6Address: Self.optionalCString(from: &result.ip6_addr),
            peerAddress: Self.optionalCString(from: &result.peer_addr),
            routes: Self.splitLines(Self.cString(from: &result.routes)),
            excludeRoutes: Self.splitLines(Self.cString(from: &result.exclude_routes)),
            dnsServers: Self.splitLines(Self.cString(from: &result.dns_servers)),
            splitDNS: Self.splitLines(Self.cString(from: &result.split_dns)),
            dnsDomain: Self.optionalCString(from: &result.dns_domain),
            errorMessage: Self.cString(from: &result.error_msg),
            passwordChangedConfirmed: result.password_changed_confirmed != 0
        )
    }

    public func setReconnectHandler(session: OpaquePointer, handler: (@Sendable (ShimConnectOutcome) -> Void)?) {
        let key = Int(bitPattern: session)
        LiveReconnectRegistry.shared.set(key: key, handler: handler)
        if handler != nil {
            let ctx = UnsafeMutableRawPointer(bitPattern: key)
            oc_shim_set_reconnect_handler(session, shimReconnectCallback, ctx)
        } else {
            oc_shim_set_reconnect_handler(session, nil, nil)
        }
    }

    public func setAuthChallengeHandler(session: OpaquePointer, handler: ShimAuthChallengeHandler?) {
        let key = Int(bitPattern: session)
        LiveAuthChallengeRegistry.shared.set(key: key, handler: handler)
        if handler != nil {
            let ctx = UnsafeMutableRawPointer(bitPattern: key)
            oc_shim_set_auth_challenge_handler(session, shimAuthChallengeCallback, ctx)
        } else {
            oc_shim_set_auth_challenge_handler(session, nil, nil)
        }
    }

    public func setExternalSignHandler(session: OpaquePointer, handler: ShimExternalSignHandler?) {
        let key = Int(bitPattern: session)
        LiveExtSignRegistry.shared.set(key: key, handler: handler)
        if handler != nil {
            let ctx = UnsafeMutableRawPointer(bitPattern: key)
            oc_shim_set_ext_sign_handler(session, shimExtSignCallback, ctx)
        } else {
            oc_shim_set_ext_sign_handler(session, nil, nil)
        }
    }

    public func runMainloop(session: OpaquePointer) -> Int32 {
        oc_shim_run_mainloop(session)
    }

    public func cancel(session: OpaquePointer) -> Int32 {
        oc_shim_cancel(session)
    }

    public func destroy(session: OpaquePointer, logContext: SessionLogContext) {
        let key = Int(bitPattern: session)
        LiveReconnectRegistry.shared.set(key: key, handler: nil)
        LiveAuthChallengeRegistry.shared.set(key: key, handler: nil)
        LiveExtSignRegistry.shared.set(key: key, handler: nil)
        oc_shim_destroy(session)
        logContext.releaseRetainedPointerOnce()
    }

    fileprivate static func decodeReconnectPayload(_ ptr: UnsafePointer<oc_shim_connect_result>) -> ShimConnectOutcome {
        var copy = ptr.pointee
        return convertShimResult(&copy, status: copy.status)
    }

    private static func splitLines(_ raw: String) -> [String] {
        raw.split(separator: "\n")
            .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    private static func cString<T>(from tuple: inout T) -> String {
        withUnsafeBytes(of: &tuple) { rawBuf in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: CChar.self) else {
                return ""
            }
            return String(cString: base)
        }
    }

    private static func optionalCString<T>(from tuple: inout T) -> String? {
        let str = cString(from: &tuple)
        return str.isEmpty ? nil : str
    }
}

/// NEW-01: Single owner of a native C session pointer and its callback context.
public final class ManagedSessionHandle: @unchecked Sendable {
    private enum LifecycleState {
        case active
        case closing
        case destroyed
    }

    private let condition = NSCondition()
    private var state: LifecycleState = .active
    private var activeCallers: Int = 0
    private var cancelRequested: Bool = false
    private var sessionPtr: OpaquePointer?
    private let logContext: SessionLogContext
    private let backend: ShimSessionBackend

    public init(
        sessionPtr: OpaquePointer,
        logContext: SessionLogContext,
        backend: ShimSessionBackend
    ) {
        self.sessionPtr = sessionPtr
        self.logContext = logContext
        self.backend = backend
    }

    deinit {
        destroyOnce()
    }

    public func withActiveSession<T>(_ body: (OpaquePointer) -> T) -> T? {
        condition.lock()
        guard state == .active, let ptr = sessionPtr else {
            condition.unlock()
            return nil
        }
        activeCallers += 1
        condition.unlock()

        defer {
            condition.lock()
            activeCallers -= 1
            if activeCallers == 0 {
                condition.broadcast()
            }
            condition.unlock()
        }

        return body(ptr)
    }

    public func cancel() -> Int32 {
        condition.lock()
        cancelRequested = true
        guard state == .active, let ptr = sessionPtr else {
            condition.unlock()
            return 0
        }
        activeCallers += 1
        condition.unlock()

        defer {
            condition.lock()
            activeCallers -= 1
            if activeCallers == 0 {
                condition.broadcast()
            }
            condition.unlock()
        }

        return backend.cancel(session: ptr)
    }

    public var wasCancelled: Bool {
        condition.lock()
        defer { condition.unlock() }
        return cancelRequested
    }

    public func runMainloop() -> Int32 {
        withActiveSession { ptr in
            backend.runMainloop(session: ptr)
        } ?? 0
    }

    public func destroyOnce() {
        condition.lock()
        if state == .destroyed {
            condition.unlock()
            return
        }
        if state == .closing {
            while state != .destroyed {
                condition.wait()
            }
            condition.unlock()
            return
        }
        state = .closing
        while activeCallers > 0 {
            condition.wait()
        }
        let ptrToDestroy = sessionPtr
        sessionPtr = nil
        condition.unlock()

        if let ptrToDestroy {
            backend.destroy(session: ptrToDestroy, logContext: logContext)
        } else {
            logContext.releaseRetainedPointerOnce()
        }

        condition.lock()
        state = .destroyed
        condition.broadcast()
        condition.unlock()
    }
}

/// Runs OpenConnect directly in-process via libopenconnect (C shim COpenConnect).
/// AUD-01: Single source of truth for phase/status across queryStatus and queryActiveSession.
public final class LibOpenConnectRunner: @unchecked Sendable {
    private let lock = NSLock()
    private let networkOpLock = NSLock()
    private let backend: ShimSessionBackend
    private let coexistenceApplier: CoexistenceNetworkApplier
    private let dnsPrerequisite: (@Sendable () -> Result<Void, VPNError>)?
    private let vpncScriptResolver: @Sendable () -> Result<String, VPNError>
    private let onServerDefaultReconnect: (@Sendable (UUID, ComputedSessionPolicy?, ComputedSessionPolicy) -> Result<Void, VPNError>)?
    private let mainloopQueue = DispatchQueue(label: "com.fedoseenkoff.TunvireoVPN.helper.mainloop", qos: .userInitiated)
    private let stopTimeoutSeconds: TimeInterval
    private let transportStopTimeoutSeconds: TimeInterval
    private let cleanupTimeoutSeconds: TimeInterval
    private let authChallengeTimeoutSeconds: TimeInterval
    private let signTimeoutSeconds: TimeInterval

    private let authCondition = NSCondition()
    private var pendingAuthChallenge: AuthFormChallenge?
    private var pendingAuthChallengeResponse: AuthFormChallengeResponse?
    private var authChallengeCancelled = false
    private var lastPasswordChangedConfirmed = false

    private let signCondition = NSCondition()
    private var activeSignSessionID: UUID?
    private var activeSignAttemptID: UUID?
    private var activeSignOwnerUID: uid_t?
    private var activeSignCertURI: String?
    private var signCallCount = 0
    private var pendingSignRequest: KeychainSignRequest?
    private var pendingSignResponse: KeychainSignResponse?
    private var signCancelled = false
    private var signSessionEnded = false
    private var endedSignKeys: Set<String> = []
    private static let maxSignCallsPerSession = 64

    private var activeSessionID: UUID?
    private var activeSessionGeneration: UUID?
    private var activeOwnerUID: uid_t?
    private var activeRoutingMode: RoutingMode = .serverDefault
    private var activeAppliedPolicy: ComputedSessionPolicy?
    private var activeServerOffer: ServerNetworkOffer?
    private var activePhase: HelperSessionPhase = .stopped
    private var activeHandle: ManagedSessionHandle?
    private var activeExitSignal: SessionExitSignal?
    private var activeTerminationCause: VPNError?
    private var activeTerminationConflicts: [String] = []
    private var activeWasManualStop = false
    private var isStopping = false
    private var isShuttingDown = false
    private var cancelledPendingIDs: Set<UUID> = []
    private var lastSnapshot: SessionStatusSnapshot = SessionStatusSnapshot(sessionID: nil, phase: .stopped, isRunning: false)
    private var lastOwnerUID: uid_t?
    private var pendingCleanupWarning: String?
    private var cleanupRetryScheduled = false
    private let cleanupQueue = DispatchQueue(label: "com.fedoseenkoff.TunvireoVPN.helper.cleanup", qos: .utility)
    /// REV-LNX-01 / AUD4-LNX-05: Invoked strictly after releasing `lock` with `(sessionID, sessionGeneration)`
    /// when a session exits or fails to start.
    public var onSessionTerminated: (@Sendable (UUID, UUID) -> Void)?

    #if os(Windows)
    public init(
        backend: ShimSessionBackend = LiveShimBackend(),
        coexistenceApplier: CoexistenceNetworkApplier = CoexistenceNetworkApplier(executor: WindowsFallbackCoexistenceExecutor()),
        stopTimeoutSeconds: TimeInterval = 5.0,
        transportStopTimeoutSeconds: TimeInterval? = nil,
        cleanupTimeoutSeconds: TimeInterval? = nil,
        authChallengeTimeoutSeconds: TimeInterval = 120.0,
        signTimeoutSeconds: TimeInterval = 30.0,
        dnsPrerequisite: (@Sendable () -> Result<Void, VPNError>)? = nil,
        onServerDefaultReconnect: (@Sendable (UUID, ComputedSessionPolicy?, ComputedSessionPolicy) -> Result<Void, VPNError>)? = nil,
        vpncScriptResolver: @escaping @Sendable () -> Result<String, VPNError> = {
            LibOpenConnectRunner.resolveVerifiedVpncScriptPath()
        }
    ) {
        self.backend = backend
        self.coexistenceApplier = coexistenceApplier
        self.stopTimeoutSeconds = stopTimeoutSeconds
        self.transportStopTimeoutSeconds = transportStopTimeoutSeconds ?? stopTimeoutSeconds
        self.cleanupTimeoutSeconds = cleanupTimeoutSeconds ?? stopTimeoutSeconds
        self.authChallengeTimeoutSeconds = max(0.05, authChallengeTimeoutSeconds)
        self.signTimeoutSeconds = max(0.1, signTimeoutSeconds)
        self.onServerDefaultReconnect = onServerDefaultReconnect
        self.vpncScriptResolver = vpncScriptResolver
        self.dnsPrerequisite = dnsPrerequisite
    }
    #else
    public init(
        backend: ShimSessionBackend = LiveShimBackend(),
        coexistenceApplier: CoexistenceNetworkApplier = CoexistenceNetworkApplier(),
        stopTimeoutSeconds: TimeInterval = 5.0,
        transportStopTimeoutSeconds: TimeInterval? = nil,
        cleanupTimeoutSeconds: TimeInterval? = nil,
        authChallengeTimeoutSeconds: TimeInterval = 120.0,
        signTimeoutSeconds: TimeInterval = 30.0,
        dnsPrerequisite: (@Sendable () -> Result<Void, VPNError>)? = nil,
        onServerDefaultReconnect: (@Sendable (UUID, ComputedSessionPolicy?, ComputedSessionPolicy) -> Result<Void, VPNError>)? = nil,
        vpncScriptResolver: @escaping @Sendable () -> Result<String, VPNError> = {
            LibOpenConnectRunner.resolveVerifiedVpncScriptPath()
        }
    ) {
        self.backend = backend
        self.coexistenceApplier = coexistenceApplier
        self.stopTimeoutSeconds = stopTimeoutSeconds
        self.transportStopTimeoutSeconds = transportStopTimeoutSeconds ?? stopTimeoutSeconds
        self.cleanupTimeoutSeconds = cleanupTimeoutSeconds ?? stopTimeoutSeconds
        self.authChallengeTimeoutSeconds = max(0.05, authChallengeTimeoutSeconds)
        self.signTimeoutSeconds = max(0.1, signTimeoutSeconds)
        self.onServerDefaultReconnect = onServerDefaultReconnect
        self.vpncScriptResolver = vpncScriptResolver
        self.dnsPrerequisite = dnsPrerequisite
    }
    #endif

    @discardableResult
    public func recoverAbandonedNetworkJournal() -> [String] {
        let warnings = coexistenceApplier.recoverAbandonedJournalEntries()
        if !warnings.isEmpty {
            lock.lock()
            pendingCleanupWarning = warnings.joined(separator: " ")
            lock.unlock()
        }
        return warnings
    }

    @discardableResult
    public static func cleanupStaleCertFiles(directory: String? = nil) -> CertCleanupSummary {
        var report = oc_shim_cleanup_report()
        if let directory {
            directory.withCString { _ = oc_shim_cleanup_stale_certs_in_dir_ex($0, &report) }
        } else {
            _ = oc_shim_cleanup_stale_certs_ex(&report)
        }
        let warning: String?
        if report.failed_count > 0 {
            warning = "Не удалось удалить устаревшие временные копии сертификатов (ошибок: \(report.failed_count), код: \(report.last_errno)). Повторная очистка запланирована."
        } else {
            warning = nil
        }
        return CertCleanupSummary(
            removedCount: report.removed_count,
            failedCount: report.failed_count,
            deferredCount: report.deferred_count,
            lastErrno: report.last_errno,
            warningMessage: warning
        )
    }

    @discardableResult
    public func runStaleCertCleanup(directory: String? = nil) -> CertCleanupSummary {
        let summary = Self.cleanupStaleCertFiles(directory: directory)
        lock.lock()
        pendingCleanupWarning = summary.warningMessage
        lock.unlock()
        if summary.failedCount > 0 {
            scheduleCleanupRetry()
        }
        return summary
    }

    private func recordConnectCleanupFailure() {
        lock.lock()
        pendingCleanupWarning = "Не удалось немедленно удалить временную копию сертификата. Повторная очистка запланирована."
        lock.unlock()
        scheduleCleanupRetry()
    }

    private func scheduleCleanupRetry() {
        lock.lock()
        guard !cleanupRetryScheduled else {
            lock.unlock()
            return
        }
        cleanupRetryScheduled = true
        lock.unlock()

        cleanupQueue.asyncAfter(deadline: .now() + 15.0) { [weak self] in
            guard let self else { return }
            self.lock.lock()
            self.cleanupRetryScheduled = false
            self.lock.unlock()
            _ = self.runStaleCertCleanup()
        }
    }

    public func libraryVersion() -> String {
        backend.libraryVersion()
    }

    public func startSession(
        request: TypedConnectRequest,
        credentials: TypedCredentials,
        ownerUID: uid_t,
        sessionGeneration: UUID = UUID(),
        impersonationToken: UnsafeMutableRawPointer? = nil
    ) -> (ok: Bool, snapshot: SessionStatusSnapshot, errorMessage: String?) {
        // 1. Validate typed parameters & UTF-8 byte lengths (AUD-11)
        let validated: ValidatedConnectParameters
        switch ConnectionValidator.validate(request) {
        case .success(let params):
            validated = params
        case .failure(let err):
            return (false, makeErrorSnapshot(sessionID: request.sessionID, error: err), err.displayMessage)
        }
        switch ConnectionValidator.validateSecrets(
            vpnPassword: credentials.vpnPassword,
            certPassword: credentials.certPassword,
            otp: credentials.otp
        ) {
        case .success:
            break
        case .failure(let err):
            return (false, makeErrorSnapshot(sessionID: request.sessionID, error: err), err.displayMessage)
        }

        // NEW-05: Require certificate data bytes when a file certificate is configured,
        // or a valid session-only system store URI when systemStoreAuto is selected.
        var shimCertData: Data? = credentials.certificateData
        var shimCertPassword: String = credentials.certPassword
        if validated.clientCertificateSource == .systemStoreAuto {
            guard let sysURI = request.systemCertificateURI,
                  SystemCertificateCandidate.isValidSystemCertificateURI(sysURI) else {
                let err = VPNError.certificateError(L10n.tr("cert.system.noCandidates"))
                return (false, makeErrorSnapshot(sessionID: request.sessionID, error: err), err.displayMessage)
            }
            #if os(macOS)
            guard !request.allowLocalMachineCertificateStore else {
                let err = VPNError.validationFailed(L10n.tr("cert.error.localMachineUnsupportedOnMac"))
                return (false, makeErrorSnapshot(sessionID: request.sessionID, error: err), err.displayMessage)
            }
            guard request.keychainAttemptID != nil else {
                let err = VPNError.validationFailed("Missing Keychain attempt identifier")
                return (false, makeErrorSnapshot(sessionID: request.sessionID, error: err), err.displayMessage)
            }
            guard credentials.certificateData == nil, credentials.certPassword.isEmpty else {
                let err = VPNError.validationFailed("File certificate data and password must be empty in Keychain mode")
                return (false, makeErrorSnapshot(sessionID: request.sessionID, error: err), err.displayMessage)
            }
            guard let chainPEM = request.clientCertificateChainPEM,
                  !chainPEM.isEmpty,
                  chainPEM.count <= Int(OC_SHIM_MAX_PUBLIC_CHAIN_BYTES) else {
                let err = VPNError.certificateError("Invalid public certificate chain for Keychain authentication")
                return (false, makeErrorSnapshot(sessionID: request.sessionID, error: err), err.displayMessage)
            }
            if let text = String(data: chainPEM, encoding: .utf8), text.contains("PRIVATE KEY") {
                let err = VPNError.certificateError("Private key material is forbidden in public certificate chain")
                return (false, makeErrorSnapshot(sessionID: request.sessionID, error: err), err.displayMessage)
            }
            shimCertData = chainPEM
            shimCertPassword = ""
            #endif
        } else if request.systemCertificateURI != nil || request.keychainAttemptID != nil || request.clientCertificateChainPEM != nil {
            let err = VPNError.validationFailed("Unexpected system certificate URI")
            return (false, makeErrorSnapshot(sessionID: request.sessionID, error: err), err.displayMessage)
        } else if !validated.certificatePath.isEmpty {
            guard let certData = credentials.certificateData, !certData.isEmpty else {
                let err = VPNError.certificateError("Данные клиентского сертификата не переданы через защищённый канал IPC")
                return (false, makeErrorSnapshot(sessionID: request.sessionID, error: err), err.displayMessage)
            }
            if certData.count > CertificateLoader.maxCertificateBytes {
                let err = VPNError.certificateError("Размер сертификата превышает допустимый лимит")
                return (false, makeErrorSnapshot(sessionID: request.sessionID, error: err), err.displayMessage)
            }
        }

        if let dnsPrerequisite, case .failure(let error) = dnsPrerequisite() {
            return (false, makeErrorSnapshot(sessionID: request.sessionID, error: error, routingMode: validated.routingMode), error.displayMessage)
        }

        // 2. Verify trusted root-owned space-free vpnc-script (only for legacy serverDefault mode;
        //    coexistence mode NEVER invokes vpnc-script — VPN-05).
        let isCoexistence = validated.routingMode.isCoexistence
        let scriptPath: String
        let skipVpncScript: Bool
        #if os(Windows)
        // Windows never executes vpnc-script; Wintun IP, routes, and DNS are configured via native IP Helper / NRPT APIs.
        scriptPath = ""
        skipVpncScript = true
        #else
        if isCoexistence {
            scriptPath = ""
            skipVpncScript = true
        } else {
            switch vpncScriptResolver() {
            case .success(let p):
                scriptPath = p
                skipVpncScript = false
            case .failure(let err):
                return (false, makeErrorSnapshot(sessionID: request.sessionID, error: err, routingMode: validated.routingMode), err.displayMessage)
            }
        }
        #endif

        // 3. Reserve session slot with phase = .starting (AUD-01)
        let exitSignal = SessionExitSignal()
        lock.lock()
        if isShuttingDown {
            lock.unlock()
            let err = VPNError.helperUnavailable("Служба VPN завершает работу")
            return (false, makeErrorSnapshot(sessionID: request.sessionID, error: err, routingMode: validated.routingMode), err.displayMessage)
        }
        if activeSessionID != nil {
            lock.unlock()
            let err = VPNError.unknown("Другой управляемый сеанс VPN уже запущен")
            return (false, makeErrorSnapshot(sessionID: request.sessionID, error: err, routingMode: validated.routingMode), err.displayMessage)
        }
        if cancelledPendingIDs.remove(request.sessionID) != nil {
            lock.unlock()
            return (false, makeErrorSnapshot(sessionID: request.sessionID, error: .userCancelled, routingMode: validated.routingMode), VPNError.userCancelled.displayMessage)
        }
        activeSessionID = request.sessionID
        activeSessionGeneration = sessionGeneration
        activeOwnerUID = ownerUID
        activeRoutingMode = validated.routingMode
        activeAppliedPolicy = nil
        activeServerOffer = nil
        activePhase = .starting
        activeExitSignal = exitSignal
        activeTerminationCause = nil
        activeTerminationConflicts = []
        activeWasManualStop = false
        isStopping = false
        lastSnapshot = SessionStatusSnapshot(sessionID: request.sessionID, phase: .starting, isRunning: true, routingMode: validated.routingMode)
        lastOwnerUID = ownerUID
        lock.unlock()

        let logCtx = SessionLogContext(redacting: [
            credentials.vpnPassword,
            credentials.certPassword,
            credentials.otp
        ])

        guard let rawSession = backend.create(logContext: logCtx) else {
            let err = VPNError.helperUnavailable("Не удалось инициализировать libopenconnect")
            finishUnusedSession(sessionID: request.sessionID, sessionGeneration: sessionGeneration, ownerUID: ownerUID, error: err, exitSignal: exitSignal)
            return (false, makeErrorSnapshot(sessionID: request.sessionID, error: err), err.displayMessage)
        }

        let handle = ManagedSessionHandle(sessionPtr: rawSession, logContext: logCtx, backend: backend)

        var cancelledBeforeConnect = false
        lock.lock()
        activeHandle = handle
        if isStopping || cancelledPendingIDs.remove(request.sessionID) != nil {
            cancelledBeforeConnect = true
            activePhase = .stopping
            lastSnapshot = SessionStatusSnapshot(sessionID: request.sessionID, phase: .stopping, isRunning: true)
        } else {
            activePhase = .authenticating
            lastSnapshot = SessionStatusSnapshot(sessionID: request.sessionID, phase: .authenticating, isRunning: true)
        }
        lock.unlock()

        if cancelledBeforeConnect {
            _ = handle.cancel()
            clearAndDestroy(handle: handle, sessionID: request.sessionID, sessionGeneration: sessionGeneration, ownerUID: ownerUID, error: .userCancelled, exitCode: nil, exitSignal: exitSignal)
            return (false, makeErrorSnapshot(sessionID: request.sessionID, error: .userCancelled), VPNError.userCancelled.displayMessage)
        }

        authCondition.lock()
        pendingAuthChallenge = nil
        pendingAuthChallengeResponse = nil
        authChallengeCancelled = false
        lastPasswordChangedConfirmed = false
        authCondition.unlock()

        let activeKeychainAttemptID: UUID? = (validated.clientCertificateSource == .systemStoreAuto) ? request.keychainAttemptID : nil
        let activeKeychainURI: String? = (validated.clientCertificateSource == .systemStoreAuto) ? request.systemCertificateURI : nil
        if let attemptID = activeKeychainAttemptID, let certURI = activeKeychainURI {
            signCondition.lock()
            activeSignSessionID = request.sessionID
            activeSignAttemptID = attemptID
            activeSignOwnerUID = ownerUID
            activeSignCertURI = certURI
            signCallCount = 0
            pendingSignRequest = nil
            pendingSignResponse = nil
            signCancelled = false
            signSessionEnded = false
            signCondition.broadcast()
            signCondition.unlock()
        }

        let capturedSessionID = request.sessionID
        let capturedGeneration = sessionGeneration
        let challengeTimeout = authChallengeTimeoutSeconds
        let currentSignTimeout = signTimeoutSeconds
        let serverURL = Self.buildServerURL(server: validated.server, port: validated.port)
        let outcomeOpt = handle.withActiveSession { ptr -> ShimConnectOutcome in
            if let attemptID = activeKeychainAttemptID, let certURI = activeKeychainURI {
                backend.setExternalSignHandler(session: ptr) { [weak self] alg, inputKind, payload in
                    guard let self else {
                        return .failure(.cancelled, message: "Session unavailable")
                    }
                    return self.waitForKeychainSignature(
                        sessionID: capturedSessionID,
                        attemptID: attemptID,
                        certificateURI: certURI,
                        algorithm: alg,
                        inputKind: inputKind,
                        payload: payload,
                        timeout: currentSignTimeout
                    )
                }
            }
            backend.setAuthChallengeHandler(session: ptr) { [weak self] rawForm in
                guard let self else { return .cancelled }
                return self.waitForAuthChallenge(
                    sessionID: capturedSessionID,
                    attemptID: capturedGeneration,
                    rawForm: rawForm,
                    timeout: challengeTimeout
                )
            }
            defer {
                backend.setAuthChallengeHandler(session: ptr, handler: nil)
                self.authCondition.lock()
                self.pendingAuthChallenge = nil
                self.pendingAuthChallengeResponse = nil
                self.authCondition.unlock()
            }
            return backend.connectWithSystemCert(
                session: ptr,
                serverURL: serverURL,
                protocolName: validated.protocolName,
                username: validated.username,
                vpnPassword: credentials.vpnPassword,
                authGroup: validated.authGroup,
                certData: shimCertData,
                certPassword: shimCertPassword,
                otp: credentials.otp,
                vpncScript: scriptPath,
                mtu: Int32(validated.mtu ?? 0),
                skipVpncScript: skipVpncScript,
                systemCertURI: request.systemCertificateURI,
                certStoreLocalMachine: request.allowLocalMachineCertificateStore,
                impersonationToken: impersonationToken
            )
        }

        logCtx.clearRedactedSecrets()

        guard let outcome = outcomeOpt else {
            clearAndDestroy(handle: handle, sessionID: request.sessionID, sessionGeneration: sessionGeneration, ownerUID: ownerUID, error: .userCancelled, exitCode: nil, exitSignal: exitSignal)
            return (false, makeErrorSnapshot(sessionID: request.sessionID, error: .userCancelled, routingMode: validated.routingMode), VPNError.userCancelled.displayMessage)
        }

        if outcome.passwordChangedConfirmed {
            lock.lock()
            lastPasswordChangedConfirmed = true
            lock.unlock()
        }

        if outcome.certCleanupFailed {
            recordConnectCleanupFailure()
        }

        lock.lock()
        let stopRequested = isStopping || handle.wasCancelled
        var currentCleanupWarning = pendingCleanupWarning
        lock.unlock()

        if outcome.status != OC_SHIM_STATUS_OK || stopRequested {
            let err: VPNError = stopRequested ? .userCancelled : Self.mapShimError(status: outcome.status, rawMessage: outcome.errorMessage)
            clearAndDestroy(handle: handle, sessionID: request.sessionID, sessionGeneration: sessionGeneration, ownerUID: ownerUID, error: err, exitCode: nil, exitSignal: exitSignal, passwordChangedConfirmed: outcome.passwordChangedConfirmed)
            return (false, makeErrorSnapshot(sessionID: request.sessionID, error: err, routingMode: validated.routingMode, passwordChangedConfirmed: outcome.passwordChangedConfirmed), err.displayMessage)
        }

        // VPN-02..VPN-12 / VPN-19: Compute and apply policy safely; store serverOffer for 3-tier UI comparison.
        let offer = ServerNetworkOffer(
            interfaceName: outcome.interfaceName,
            ipv4Address: outcome.ipAddress,
            ipv6Address: outcome.ip6Address,
            peerAddress: outcome.peerAddress,
            includeRoutes: outcome.routes,
            excludeRoutes: outcome.excludeRoutes,
            dnsServers: outcome.dnsServers,
            splitDNSDomains: outcome.splitDNS,
            dnsDomain: outcome.dnsDomain,
            mtu: validated.mtu ?? outcome.negotiatedMTU,
            isTruncated: outcome.listsTruncated
        )
        var appliedPolicy: ComputedSessionPolicy? = nil
        var policyStatusText: String? = nil
        if isCoexistence {
            let customCfg: CustomRoutingConfig? = (validated.routingMode == .customRoutes)
                ? CustomRoutingConfig(
                    includeRoutes: validated.customIncludeRoutes,
                    excludeRoutes: validated.customExcludeRoutes,
                    dnsDomains: validated.customDNSDomains
                )
                : nil
            let computed: ComputedSessionPolicy
            switch SessionPolicyCalculator.compute(
                mode: validated.routingMode,
                offer: offer,
                customConfig: customCfg,
                allowExtraDNSServerRoutes: validated.allowExtraDNSServerRoutes
            ) {
            case .success(let p):
                computed = p
            case .failure(let err):
                _ = handle.cancel()
                clearAndDestroy(handle: handle, sessionID: request.sessionID, sessionGeneration: sessionGeneration, ownerUID: ownerUID, error: err, exitCode: nil, exitSignal: exitSignal)
                return (false, makeErrorSnapshot(sessionID: request.sessionID, error: err, routingMode: validated.routingMode, conflictDetails: [err.displayMessage]), err.displayMessage)
            }

            let isCancelledClosure: @Sendable () -> Bool = { [weak self, handle] in
                guard let self else { return true }
                self.lock.lock()
                let cancelled = self.isStopping || handle.wasCancelled
                self.lock.unlock()
                return cancelled
            }

            networkOpLock.lock()
            let applyResult = coexistenceApplier.apply(
                sessionID: request.sessionID,
                ownerUID: ownerUID,
                policy: computed,
                isCancelled: isCancelledClosure
            )
            networkOpLock.unlock()

            switch applyResult {
            case .success(let res):
                appliedPolicy = res.appliedPolicy
                policyStatusText = "Совместный режим активен (основной маршрут сохранён)"
                if !res.warnings.isEmpty {
                    let w = res.warnings.joined(separator: " ")
                    currentCleanupWarning = currentCleanupWarning.map { "\($0) \(w)" } ?? w
                }
            case .failure(let failure):
                if !failure.warnings.isEmpty {
                    let w = failure.warnings.joined(separator: " ")
                    lock.lock()
                    pendingCleanupWarning = pendingCleanupWarning.map { "\($0) \(w)" } ?? w
                    currentCleanupWarning = pendingCleanupWarning
                    lock.unlock()
                }
                _ = handle.cancel()
                clearAndDestroy(handle: handle, sessionID: request.sessionID, sessionGeneration: sessionGeneration, ownerUID: ownerUID, error: failure.error, exitCode: nil, exitSignal: exitSignal)
                return (false, makeErrorSnapshot(sessionID: request.sessionID, error: failure.error, routingMode: validated.routingMode, conflictDetails: [failure.error.displayMessage]), failure.error.displayMessage)
            }
        } else {
            switch SessionPolicyCalculator.compute(mode: .serverDefault, offer: offer) {
            case .success(let computedDefault):
                appliedPolicy = computedDefault
                policyStatusText = "Режим по настройкам сервера активен"
            case .failure(let err):
                _ = handle.cancel()
                clearAndDestroy(handle: handle, sessionID: request.sessionID, sessionGeneration: sessionGeneration, ownerUID: ownerUID, error: err, exitCode: nil, exitSignal: exitSignal)
                return (false, makeErrorSnapshot(sessionID: request.sessionID, error: err, routingMode: validated.routingMode, conflictDetails: [err.displayMessage]), err.displayMessage)
            }
        }

        let connectedSnap = SessionStatusSnapshot(
            sessionID: request.sessionID,
            phase: .connected,
            isRunning: true,
            interfaceName: outcome.interfaceName,
            ipAddress: outcome.ipAddress,
            ip6Address: outcome.ip6Address,
            routes: appliedPolicy?.allIncludeRoutes ?? outcome.routes,
            excludeRoutes: appliedPolicy?.allExcludeRoutes ?? outcome.excludeRoutes,
            dnsServers: appliedPolicy?.dnsServers ?? outcome.dnsServers,
            splitDNS: appliedPolicy?.splitDNSDomains ?? outcome.splitDNS,
            dnsDomain: outcome.dnsDomain,
            cleanupWarning: currentCleanupWarning,
            routingMode: validated.routingMode,
            appliedPolicy: appliedPolicy,
            serverOffer: offer,
            policyStatus: policyStatusText,
            passwordChangedConfirmed: outcome.passwordChangedConfirmed
        )

        lock.lock()
        let cancelledBeforePublish = isStopping || handle.wasCancelled
        if !cancelledBeforePublish {
            activePhase = .connected
            activeAppliedPolicy = appliedPolicy
            activeServerOffer = offer
            lastSnapshot = connectedSnap
            lastOwnerUID = ownerUID
        }
        lock.unlock()

        if cancelledBeforePublish {
            if isCoexistence {
                networkOpLock.lock()
                let rbWarnings = coexistenceApplier.rollback(sessionID: request.sessionID, ownerUID: ownerUID)
                networkOpLock.unlock()
                if !rbWarnings.isEmpty {
                    let w = rbWarnings.joined(separator: " ")
                    lock.lock()
                    pendingCleanupWarning = pendingCleanupWarning.map { "\($0) \(w)" } ?? w
                    lock.unlock()
                }
            }
            _ = handle.cancel()
            clearAndDestroy(handle: handle, sessionID: request.sessionID, sessionGeneration: sessionGeneration, ownerUID: ownerUID, error: .userCancelled, exitCode: nil, exitSignal: exitSignal)
            return (false, makeErrorSnapshot(sessionID: request.sessionID, error: .userCancelled, routingMode: validated.routingMode), VPNError.userCancelled.displayMessage)
        }

        let sessionID = request.sessionID
        let sessionRoutingMode = validated.routingMode
        let rollbackApplier = isCoexistence ? self.coexistenceApplier : nil

        // AUD2-03 / T34: Observe internal libopenconnect reconnects and re-validate/re-apply policy.
        #if os(Windows)
        let watchReconnect = true
        #else
        let watchReconnect = isCoexistence || onServerDefaultReconnect != nil
        #endif
        if watchReconnect {
            let capturedCustomCfg: CustomRoutingConfig? = (validated.routingMode == .customRoutes)
                ? CustomRoutingConfig(
                    includeRoutes: validated.customIncludeRoutes,
                    excludeRoutes: validated.customExcludeRoutes,
                    dnsDomains: validated.customDNSDomains
                )
                : nil
            let allowExtraDNS = validated.allowExtraDNSServerRoutes
            _ = handle.withActiveSession { ptr in
                backend.setReconnectHandler(session: ptr) { [weak self, handle] updatedOutcome in
                    self?.handleInternalReconnect(
                        sessionID: sessionID,
                        ownerUID: ownerUID,
                        routingMode: sessionRoutingMode,
                        customConfig: capturedCustomCfg,
                        allowExtraDNSServerRoutes: allowExtraDNS,
                        updatedOutcome: updatedOutcome,
                        handle: handle
                    )
                }
            }
        }

        mainloopQueue.async { [weak self, handle, exitSignal] in
            let rc = handle.runMainloop()
            exitSignal.markTransportExited()

            // VPN-13: Roll back ONLY journal-owned coexistence routes & DNS before destroying session
            let rollbackWarnings: [String]
            if let rollbackApplier, let self {
                self.networkOpLock.lock()
                rollbackWarnings = rollbackApplier.rollback(sessionID: sessionID, ownerUID: ownerUID)
                self.networkOpLock.unlock()
            } else {
                rollbackWarnings = rollbackApplier?.rollback(sessionID: sessionID, ownerUID: ownerUID) ?? []
            }

            // Destroy native handle (closing TUN fd) strictly BEFORE clearing activeSessionID,
            // firing onSessionTerminated, or signaling exitSignal so a rapid reconnect cannot open
            // a duplicate tun device before the previous one is closed.
            self?.finishKeychainSignSession(sessionID: sessionID, attemptID: activeKeychainAttemptID)
            handle.destroyOnce()

            if let self {
                self.lock.lock()
                let manualDisconnect = self.activeSessionID == sessionID && self.activeWasManualStop
                self.lock.unlock()
                if manualDisconnect {
                    rollbackApplier?.finishManualDisconnect(sessionID: sessionID)
                }
                self.lock.lock()
                if !rollbackWarnings.isEmpty {
                    let w = rollbackWarnings.joined(separator: " ")
                    self.pendingCleanupWarning = self.pendingCleanupWarning.map { "\($0) \(w)" } ?? w
                }
                // AUD3-07: Preserve explicit policy/conflict termination cause over internal handle cancellation.
                let explicitCause = self.activeTerminationCause
                let explicitConflicts = self.activeTerminationConflicts
                let wasManual = self.activeWasManualStop
                let finalPhase: HelperSessionPhase
                let finalError: VPNError?
                if let cause = explicitCause {
                    finalPhase = .failed
                    finalError = cause
                } else if wasManual || (self.isStopping && !handle.wasCancelled) {
                    finalPhase = .stopped
                    finalError = nil
                } else if handle.wasCancelled {
                    finalPhase = .stopped
                    finalError = .userCancelled
                } else {
                    finalPhase = .failed
                    finalError = .networkError("Соединение VPN завершено (код \(rc))")
                }

                if self.activeSessionID == sessionID && self.activeSessionGeneration == sessionGeneration {
                    self.activeHandle = nil
                    self.activeSessionID = nil
                    self.activeSessionGeneration = nil
                    self.activeOwnerUID = nil
                    self.activeAppliedPolicy = nil
                    self.activeServerOffer = nil
                    self.activeRoutingMode = .serverDefault
                    self.activePhase = finalPhase
                    self.activeExitSignal = nil
                    self.activeTerminationCause = nil
                    self.activeTerminationConflicts = []
                    self.activeWasManualStop = false
                    self.isStopping = false
                }
                self.lastSnapshot = SessionStatusSnapshot(
                    sessionID: sessionID,
                    phase: finalPhase,
                    isRunning: false,
                    interfaceName: nil,
                    ipAddress: nil,
                    ip6Address: nil,
                    routes: [],
                    excludeRoutes: [],
                    dnsServers: [],
                    splitDNS: [],
                    dnsDomain: nil,
                    exitCode: rc,
                    errorCategory: finalError.map(Self.categoryString),
                    errorMessage: finalError?.displayMessage,
                    cleanupWarning: self.pendingCleanupWarning,
                    routingMode: sessionRoutingMode,
                    conflictDetails: explicitConflicts
                )
                self.lastOwnerUID = ownerUID
                let terminatedCB = self.onSessionTerminated
                self.lock.unlock()
                terminatedCB?(sessionID, sessionGeneration)
            }

            exitSignal.signalAll()
        }

        return (true, connectedSnap, nil)
    }

    public func stopSession(sessionID: UUID, callerUID: uid_t) -> (ok: Bool, errorMessage: String?) {
        lock.lock()
        guard let currentID = activeSessionID else {
            if lastSnapshot.sessionID == sessionID && lastOwnerUID != nil && lastOwnerUID != callerUID {
                lock.unlock()
                return (false, "Доступ к чужому сеансу запрещён")
            }
            cancelledPendingIDs.insert(sessionID)
            if cancelledPendingIDs.count > 64 {
                cancelledPendingIDs.removeFirst()
            }
            lock.unlock()
            return (true, nil)
        }
        guard activeOwnerUID == callerUID else {
            lock.unlock()
            return (false, "Доступ к чужому сеансу запрещён")
        }
        guard currentID == sessionID else {
            lock.unlock()
            return (false, "Запрошенный сеанс не совпадает с активным")
        }
        activeWasManualStop = true
        isStopping = true
        activePhase = .stopping
        lastSnapshot = SessionStatusSnapshot(
            sessionID: currentID,
            phase: .stopping,
            isRunning: true,
            interfaceName: lastSnapshot.interfaceName,
            ipAddress: lastSnapshot.ipAddress,
            ip6Address: lastSnapshot.ip6Address,
            routes: lastSnapshot.routes,
            excludeRoutes: lastSnapshot.excludeRoutes,
            dnsServers: lastSnapshot.dnsServers,
            splitDNS: lastSnapshot.splitDNS,
            dnsDomain: lastSnapshot.dnsDomain
        )
        let handle = activeHandle
        let exitSignal = activeExitSignal
        lock.unlock()

        // Wake any auth-form callback blocked waiting for user input before cancelling transport.
        cancelPendingAuthChallenge()
        cancelPendingKeychainSign(sessionID: sessionID)

        let cancelRet = handle?.cancel() ?? 0

        if let exitSignal {
            if !exitSignal.waitForTransportExit(timeout: transportStopTimeoutSeconds) {
                if cancelRet != 0 {
                    return (false, "Не удалось отправить сигнал отмены в libopenconnect (код \(cancelRet))")
                }
                return (false, "Сеанс libopenconnect не завершился за \(Int(transportStopTimeoutSeconds)) с")
            }
            if !exitSignal.wait(timeout: cleanupTimeoutSeconds) {
                return (false, "Туннель остановлен, но очистка сетевых настроек не завершилась за \(Int(cleanupTimeoutSeconds)) с")
            }
        } else if cancelRet != 0 {
            return (false, "Не удалось отправить сигнал отмены в libopenconnect (код \(cancelRet))")
        }
        return (true, nil)
    }

    public struct ServiceShutdownResult: Equatable, Sendable {
        public let hadActiveSession: Bool
        public let sessionID: UUID?
        public let ok: Bool
        public let warnings: [String]
        public let errorMessage: String?

        public init(
            hadActiveSession: Bool,
            sessionID: UUID?,
            ok: Bool,
            warnings: [String],
            errorMessage: String?
        ) {
            self.hadActiveSession = hadActiveSession
            self.sessionID = sessionID
            self.ok = ok
            self.warnings = warnings
            self.errorMessage = errorMessage
        }
    }

    /// AUD-LNX-02: Service-exit shutdown invoked strictly from helper process SIGTERM/SIGINT handler.
    /// Blocks new starts, cancels any active session regardless of caller UID without adding a UID-0
    /// bypass to public IPC methods, and waits for libopenconnect exit + rollback verification.
    public func shutdownActiveSessionForServiceExit(timeoutSeconds: TimeInterval = 8.0) -> ServiceShutdownResult {
        lock.lock()
        isShuttingDown = true
        guard let currentID = activeSessionID else {
            let warnings = pendingCleanupWarning.map { [$0] } ?? []
            lock.unlock()
            return ServiceShutdownResult(hadActiveSession: false, sessionID: nil, ok: true, warnings: warnings, errorMessage: nil)
        }
        activeWasManualStop = true
        isStopping = true
        activePhase = .stopping
        lastSnapshot = SessionStatusSnapshot(
            sessionID: currentID,
            phase: .stopping,
            isRunning: true,
            interfaceName: lastSnapshot.interfaceName,
            ipAddress: lastSnapshot.ipAddress,
            ip6Address: lastSnapshot.ip6Address,
            routes: lastSnapshot.routes,
            excludeRoutes: lastSnapshot.excludeRoutes,
            dnsServers: lastSnapshot.dnsServers,
            splitDNS: lastSnapshot.splitDNS,
            dnsDomain: lastSnapshot.dnsDomain,
            routingMode: activeRoutingMode
        )
        let handle = activeHandle
        let exitSignal = activeExitSignal
        lock.unlock()

        cancelPendingAuthChallenge()

        var cancelError: String? = nil
        if let handle {
            let cancelRet = handle.cancel()
            if cancelRet != 0 {
                cancelError = "Не удалось отправить сигнал отмены в libopenconnect при остановке службы (код \(cancelRet))"
            }
        }

        let boundedTimeout = max(0.2, timeoutSeconds)
        let exited: Bool
        if let exitSignal {
            exited = exitSignal.wait(timeout: boundedTimeout)
        } else {
            exited = true
        }

        lock.lock()
        let warnings = pendingCleanupWarning.map { [$0] } ?? []
        lock.unlock()

        if !exited {
            let msg = "Сеанс \(currentID.uuidString) не завершился при остановке службы за \(Int(ceil(boundedTimeout))) с"
            return ServiceShutdownResult(hadActiveSession: true, sessionID: currentID, ok: false, warnings: warnings, errorMessage: msg)
        }
        return ServiceShutdownResult(
            hadActiveSession: true,
            sessionID: currentID,
            ok: cancelError == nil,
            warnings: warnings,
            errorMessage: cancelError
        )
    }

    private func waitForAuthChallenge(
        sessionID: UUID,
        attemptID: UUID,
        rawForm: ShimRawAuthForm,
        timeout: TimeInterval
    ) -> ShimAuthChallengeDecision {
        if rawForm.kind == .unsupported {
            return .unsupported
        }
        let deadline = Date().addingTimeInterval(timeout)
        let formID = "\(attemptID.uuidString)#\(rawForm.sequence)"
        let fields = rawForm.fields.map {
            AuthChallengeField(name: $0.name, label: $0.label, type: $0.type, role: $0.role, choices: $0.choices)
        }
        let challenge = AuthFormChallenge(
            sessionID: sessionID,
            attemptID: attemptID,
            formID: formID,
            sequence: rawForm.sequence,
            authID: rawForm.authID,
            kind: rawForm.kind,
            banner: rawForm.banner,
            message: rawForm.message,
            error: rawForm.error,
            fields: fields,
            expiresAt: deadline
        )

        authCondition.lock()
        if authChallengeCancelled {
            authCondition.unlock()
            return .cancelled
        }
        pendingAuthChallenge = challenge
        pendingAuthChallengeResponse = nil
        while !authChallengeCancelled && pendingAuthChallengeResponse == nil {
            if !authCondition.wait(until: deadline) {
                pendingAuthChallenge = nil
                pendingAuthChallengeResponse = nil
                authCondition.unlock()
                return .timedOut
            }
        }
        if authChallengeCancelled {
            pendingAuthChallenge = nil
            pendingAuthChallengeResponse = nil
            authCondition.unlock()
            return .cancelled
        }
        let resp = pendingAuthChallengeResponse
        pendingAuthChallenge = nil
        pendingAuthChallengeResponse = nil
        authCondition.unlock()

        guard let resp else { return .timedOut }
        return resp.cancelled ? .cancelled : .submitted(resp)
    }

    private func cancelPendingAuthChallenge() {
        authCondition.lock()
        authChallengeCancelled = true
        pendingAuthChallenge = nil
        pendingAuthChallengeResponse = nil
        authCondition.broadcast()
        authCondition.unlock()
    }

    public func submitAuthChallenge(response: AuthFormChallengeResponse, callerUID: uid_t) -> (ok: Bool, errorMessage: String?) {
        lock.lock()
        guard let currentID = activeSessionID, currentID == response.sessionID else {
            lock.unlock()
            return (false, "Сеанс не найден или уже завершён")
        }
        guard activeOwnerUID == callerUID else {
            lock.unlock()
            return (false, "Доступ к чужому сеансу запрещён")
        }
        lock.unlock()

        authCondition.lock()
        defer { authCondition.unlock() }
        guard let challenge = pendingAuthChallenge,
              challenge.sessionID == response.sessionID,
              challenge.attemptID == response.attemptID,
              challenge.formID == response.formID else {
            return (false, "Запрос аутентификации устарел или не найден")
        }
        guard Date() <= challenge.expiresAt else {
            return (false, "Срок действия формы аутентификации истёк")
        }
        if !response.cancelled {
            let allowedNames = Set(challenge.fields.map { $0.name.lowercased() })
            for (key, value) in response.fieldValues {
                guard allowedNames.contains(key.lowercased()) else {
                    return (false, "Недопустимое поле формы аутентификации: \(key)")
                }
                if value.utf8.count > Int(OC_SHIM_MAX_PASSWORD_BYTES) || value.contains("\0") {
                    return (false, "Некорректное значение поля формы аутентификации")
                }
            }
            if let group = response.selectedAuthGroup {
                if group.utf8.count > Int(OC_SHIM_MAX_GROUP_BYTES) || group.contains("\0") {
                    return (false, "Некорректная группа аутентификации")
                }
            }
        }
        pendingAuthChallengeResponse = response
        authCondition.broadcast()
        return (true, nil)
    }

    private func waitForKeychainSignature(
        sessionID: UUID,
        attemptID: UUID,
        certificateURI: String,
        algorithm: KeychainSignAlgorithm,
        inputKind: KeychainSignInputKind,
        payload: Data,
        timeout: TimeInterval
    ) -> KeychainSignOutcome {
        let deadline = Date().addingTimeInterval(timeout)
        signCondition.lock()
        guard activeSignSessionID == sessionID,
              activeSignAttemptID == attemptID,
              activeSignCertURI == certificateURI,
              !signCancelled,
              !signSessionEnded else {
            signCondition.unlock()
            return .failure(.cancelled, message: L10n.tr("cert.system.userCancelled"))
        }
        guard signCallCount < Self.maxSignCallsPerSession else {
            signCondition.unlock()
            return .failure(.failed, message: "Keychain signing operation limit exceeded")
        }
        signCallCount += 1
        let req = KeychainSignRequest(
            sessionID: sessionID,
            attemptID: attemptID,
            requestID: UUID(),
            certificateURI: certificateURI,
            algorithm: algorithm,
            inputKind: inputKind,
            payload: payload,
            expiresAt: deadline
        )
        pendingSignRequest = req
        pendingSignResponse = nil
        signCondition.broadcast()

        while !signCancelled && !signSessionEnded && pendingSignResponse == nil {
            if !signCondition.wait(until: deadline) {
                if pendingSignRequest?.requestID == req.requestID {
                    pendingSignRequest = nil
                }
                pendingSignResponse = nil
                signCondition.unlock()
                return .failure(.timedOut, message: L10n.tr("cert.keychain.error.signTimeout"))
            }
        }
        if signCancelled || signSessionEnded {
            pendingSignRequest = nil
            pendingSignResponse = nil
            signCondition.unlock()
            return .failure(.cancelled, message: L10n.tr("cert.system.userCancelled"))
        }
        let resp = pendingSignResponse
        pendingSignRequest = nil
        pendingSignResponse = nil
        signCondition.unlock()

        guard let resp,
              resp.sessionID == sessionID,
              resp.attemptID == attemptID,
              resp.requestID == req.requestID else {
            return .failure(.cancelled, message: L10n.tr("cert.system.userCancelled"))
        }
        if let sig = resp.signature, !sig.isEmpty, sig.count <= KeychainSignRequest.maxSignatureBytes {
            return .success(sig)
        }
        return .failure(resp.errorCode ?? .failed, message: resp.errorMessage ?? L10n.tr("cert.keychain.error.signFailed", -1))
    }

    public func awaitKeychainSignRequest(
        sessionID: UUID,
        attemptID: UUID,
        callerUID: uid_t,
        waitTimeoutSeconds: TimeInterval = 15.0
    ) -> (request: KeychainSignRequest?, errorMessage: String?) {
        let key = "\(sessionID.uuidString)|\(attemptID.uuidString)"
        let deadline = Date().addingTimeInterval(max(0.05, waitTimeoutSeconds))

        signCondition.lock()
        defer { signCondition.unlock() }

        while true {
            if endedSignKeys.contains(key) {
                return (nil, nil)
            }
            if let activeSID = activeSignSessionID, let activeAID = activeSignAttemptID {
                if activeSID == sessionID && activeAID == attemptID {
                    guard activeSignOwnerUID == callerUID else {
                        return (nil, "Доступ к чужому сеансу запрещён")
                    }
                    if signCancelled || signSessionEnded {
                        return (nil, nil)
                    }
                    if let pending = pendingSignRequest, pendingSignResponse == nil {
                        return (pending, nil)
                    }
                } else {
                    return (nil, nil)
                }
            } else {
                lock.lock()
                let isDifferentActive = (activeSessionID != nil && activeSessionID != sessionID)
                lock.unlock()
                if isDifferentActive {
                    return (nil, nil)
                }
            }
            if !signCondition.wait(until: deadline) {
                return (nil, nil)
            }
        }
    }

    public func submitKeychainSignResponse(
        response: KeychainSignResponse,
        callerUID: uid_t
    ) -> (ok: Bool, errorMessage: String?) {
        signCondition.lock()
        defer { signCondition.unlock() }

        guard activeSignSessionID == response.sessionID,
              activeSignAttemptID == response.attemptID else {
            return (false, "Запрос подписи устарел или не найден")
        }
        guard activeSignOwnerUID == callerUID else {
            return (false, "Доступ к чужому сеансу запрещён")
        }
        guard !signCancelled && !signSessionEnded else {
            return (false, "Сеанс подписи отменён")
        }
        guard let pending = pendingSignRequest,
              pending.sessionID == response.sessionID,
              pending.attemptID == response.attemptID,
              pending.requestID == response.requestID else {
            return (false, "Идентификатор запроса подписи не совпадает")
        }
        guard Date() <= pending.expiresAt else {
            return (false, "Срок действия запроса подписи истёк")
        }
        if let sig = response.signature {
            guard !sig.isEmpty && sig.count <= KeychainSignRequest.maxSignatureBytes else {
                return (false, "Некорректный размер подписи")
            }
        } else if response.errorCode == nil {
            return (false, "Отсутствует подпись и код ошибки")
        }
        pendingSignResponse = response
        pendingSignRequest = nil
        signCondition.broadcast()
        return (true, nil)
    }

    private func cancelPendingKeychainSign(sessionID: UUID) {
        signCondition.lock()
        if activeSignSessionID == sessionID {
            signCancelled = true
            pendingSignRequest = nil
            pendingSignResponse = nil
            signCondition.broadcast()
        }
        signCondition.unlock()
    }

    private func finishKeychainSignSession(sessionID: UUID, attemptID: UUID?) {
        signCondition.lock()
        let effectiveAttempt = attemptID ?? (activeSignSessionID == sessionID ? activeSignAttemptID : nil)
        if let effectiveAttempt {
            let key = "\(sessionID.uuidString)|\(effectiveAttempt.uuidString)"
            endedSignKeys.insert(key)
            if endedSignKeys.count > 128 {
                endedSignKeys.removeFirst()
            }
        }
        if activeSignSessionID == sessionID {
            signSessionEnded = true
            signCancelled = true
            pendingSignRequest = nil
            pendingSignResponse = nil
            activeSignSessionID = nil
            activeSignAttemptID = nil
            activeSignOwnerUID = nil
            activeSignCertURI = nil
            signCondition.broadcast()
        }
        signCondition.unlock()
    }

    /// AUD-01 / REV-09 / VPN-03: Unified snapshot builder guaranteeing queryStatus and queryActiveSession agree.
    private func makeCurrentSnapshotLocked(sessionID: UUID) -> SessionStatusSnapshot {
        authCondition.lock()
        let activeChallenge = (activePhase == .authenticating && pendingAuthChallenge?.sessionID == sessionID)
            ? pendingAuthChallenge
            : nil
        authCondition.unlock()
        if lastSnapshot.sessionID == sessionID {
            return SessionStatusSnapshot(
                sessionID: sessionID,
                phase: activePhase,
                isRunning: activePhase.isActive,
                interfaceName: lastSnapshot.interfaceName,
                ipAddress: lastSnapshot.ipAddress,
                ip6Address: lastSnapshot.ip6Address,
                routes: lastSnapshot.routes,
                excludeRoutes: lastSnapshot.excludeRoutes,
                dnsServers: lastSnapshot.dnsServers,
                splitDNS: lastSnapshot.splitDNS,
                dnsDomain: lastSnapshot.dnsDomain,
                exitCode: lastSnapshot.exitCode,
                errorCategory: lastSnapshot.errorCategory,
                errorMessage: lastSnapshot.errorMessage,
                cleanupWarning: pendingCleanupWarning,
                routingMode: activeRoutingMode,
                appliedPolicy: activeAppliedPolicy,
                serverOffer: activeServerOffer,
                policyStatus: lastSnapshot.policyStatus,
                conflictDetails: lastSnapshot.conflictDetails,
                passwordChangedConfirmed: lastPasswordChangedConfirmed || lastSnapshot.passwordChangedConfirmed,
                pendingAuthChallenge: activeChallenge
            )
        }
        return SessionStatusSnapshot(
            sessionID: sessionID,
            phase: activePhase,
            isRunning: activePhase.isActive,
            cleanupWarning: pendingCleanupWarning,
            routingMode: activeRoutingMode,
            appliedPolicy: activeAppliedPolicy,
            serverOffer: activeServerOffer,
            passwordChangedConfirmed: lastPasswordChangedConfirmed,
            pendingAuthChallenge: activeChallenge
        )
    }

    public func queryStatus(sessionID: UUID, callerUID: uid_t) -> (snapshot: SessionStatusSnapshot?, errorMessage: String?) {
        lock.lock()
        defer { lock.unlock() }
        if let currentID = activeSessionID {
            guard activeOwnerUID == callerUID else {
                return (nil, "Доступ к чужому сеансу запрещён")
            }
            guard currentID == sessionID else {
                return (nil, "Сеанс не найден")
            }
            return (makeCurrentSnapshotLocked(sessionID: currentID), nil)
        }
        if lastSnapshot.sessionID == sessionID {
            guard lastOwnerUID == callerUID else {
                return (nil, "Доступ к чужому сеансу запрещён")
            }
            return (lastSnapshot, nil)
        }
        return (SessionStatusSnapshot(sessionID: sessionID, phase: .stopped, isRunning: false), nil)
    }

    public func queryActiveSession(callerUID: uid_t) -> (snapshot: SessionStatusSnapshot?, errorMessage: String?) {
        lock.lock()
        defer { lock.unlock() }
        guard let currentID = activeSessionID else {
            return (nil, nil)
        }
        guard activeOwnerUID == callerUID else {
            return (nil, "Активный сеанс принадлежит другому пользователю")
        }
        return (makeCurrentSnapshotLocked(sessionID: currentID), nil)
    }

    /// Executes the ownership commit while the runner identity is stable.
    /// Termination callbacks run after releasing this lock.
    func withActiveSession<T>(
        sessionID: UUID, generation: UUID, callerUID: uid_t,
        _ commit: (SessionStatusSnapshot) -> T
    ) -> T? {
        lock.lock()
        defer { lock.unlock() }
        guard activeSessionID == sessionID, activeSessionGeneration == generation,
              activeOwnerUID == callerUID, !isStopping else { return nil }
        return commit(makeCurrentSnapshotLocked(sessionID: sessionID))
    }

    private func finishUnusedSession(
        sessionID: UUID,
        sessionGeneration: UUID,
        ownerUID: uid_t,
        error: VPNError,
        exitSignal: SessionExitSignal
    ) {
        lock.lock()
        if activeSessionID == sessionID && activeSessionGeneration == sessionGeneration {
            activeSessionID = nil
            activeSessionGeneration = nil
            activeOwnerUID = nil
            activePhase = (error == .userCancelled) ? .stopped : .failed
            activeHandle = nil
            activeExitSignal = nil
            isStopping = false
        }
        lastSnapshot = makeErrorSnapshotLocked(sessionID: sessionID, error: error)
        lastOwnerUID = ownerUID
        let terminatedCB = onSessionTerminated
        lock.unlock()
        exitSignal.signalAll()
        terminatedCB?(sessionID, sessionGeneration)
    }

    private func clearAndDestroy(
        handle: ManagedSessionHandle,
        sessionID: UUID,
        sessionGeneration: UUID,
        ownerUID: uid_t,
        error: VPNError,
        exitCode: Int32?,
        exitSignal: SessionExitSignal,
        passwordChangedConfirmed: Bool = false
    ) {
        let phase: HelperSessionPhase = (error == .userCancelled) ? .stopped : .failed
        cancelPendingAuthChallenge()
        finishKeychainSignSession(sessionID: sessionID, attemptID: nil)
        // Destroy native handle (closing TUN fd) strictly BEFORE releasing the active session slot
        // and invoking onSessionTerminated.
        handle.destroyOnce()

        lock.lock()
        let confirmedChange = passwordChangedConfirmed || lastPasswordChangedConfirmed
        if activeSessionID == sessionID && activeSessionGeneration == sessionGeneration {
            activeHandle = nil
            activeSessionID = nil
            activeSessionGeneration = nil
            activeOwnerUID = nil
            activePhase = phase
            activeExitSignal = nil
            isStopping = false
        }
        lastSnapshot = SessionStatusSnapshot(
            sessionID: sessionID,
            phase: phase,
            isRunning: false,
            exitCode: exitCode,
            errorCategory: Self.categoryString(error),
            errorMessage: error.displayMessage,
            cleanupWarning: pendingCleanupWarning,
            passwordChangedConfirmed: confirmedChange
        )
        lastOwnerUID = ownerUID
        let terminatedCB = onSessionTerminated
        lock.unlock()

        exitSignal.signalAll()
        terminatedCB?(sessionID, sessionGeneration)
    }

    private func makeErrorSnapshot(
        sessionID: UUID,
        error: VPNError,
        routingMode: RoutingMode = .serverDefault,
        conflictDetails: [String] = [],
        passwordChangedConfirmed: Bool = false
    ) -> SessionStatusSnapshot {
        lock.lock()
        defer { lock.unlock() }
        return makeErrorSnapshotLocked(
            sessionID: sessionID,
            error: error,
            routingMode: routingMode,
            conflictDetails: conflictDetails,
            passwordChangedConfirmed: passwordChangedConfirmed
        )
    }

    private func makeErrorSnapshotLocked(
        sessionID: UUID,
        error: VPNError,
        routingMode: RoutingMode = .serverDefault,
        conflictDetails: [String] = [],
        passwordChangedConfirmed: Bool = false
    ) -> SessionStatusSnapshot {
        let phase: HelperSessionPhase = (error == .userCancelled) ? .stopped : .failed
        return SessionStatusSnapshot(
            sessionID: sessionID,
            phase: phase,
            isRunning: false,
            errorCategory: Self.categoryString(error),
            errorMessage: error.displayMessage,
            cleanupWarning: pendingCleanupWarning,
            routingMode: routingMode,
            conflictDetails: conflictDetails,
            passwordChangedConfirmed: passwordChangedConfirmed
        )
    }

    /// AUD2-03 / AUD3-03 / AUD3-07 / T34, T40–T41: Handles internal `libopenconnect` reconnect events
    /// via diff-based reconciliation (preserving shared routes & DNS) and preserving exact termination cause on conflict.
    public func handleInternalReconnect(
        sessionID: UUID,
        ownerUID: uid_t,
        routingMode: RoutingMode,
        customConfig: CustomRoutingConfig?,
        allowExtraDNSServerRoutes: Bool,
        updatedOutcome: ShimConnectOutcome,
        handle: ManagedSessionHandle? = nil
    ) {
        lock.lock()
        guard activeSessionID == sessionID, !isStopping else {
            lock.unlock()
            return
        }
        let targetHandle = handle ?? activeHandle
        let previousPolicy = activeAppliedPolicy
        let capturedGen = activeSessionGeneration
        lock.unlock()

        let offer = ServerNetworkOffer(
            interfaceName: updatedOutcome.interfaceName,
            ipv4Address: updatedOutcome.ipAddress,
            ipv6Address: updatedOutcome.ip6Address,
            peerAddress: updatedOutcome.peerAddress,
            includeRoutes: updatedOutcome.routes,
            excludeRoutes: updatedOutcome.excludeRoutes,
            dnsServers: updatedOutcome.dnsServers,
            splitDNSDomains: updatedOutcome.splitDNS,
            dnsDomain: updatedOutcome.dnsDomain,
            mtu: updatedOutcome.negotiatedMTU,
            isTruncated: updatedOutcome.listsTruncated
        )

        if !routingMode.isCoexistence {
            let computed: ComputedSessionPolicy
            switch SessionPolicyCalculator.compute(mode: .serverDefault, offer: offer) {
            case .success(let p):
                computed = p
            case .failure(let err):
                lock.lock()
                if activeSessionID == sessionID && activeSessionGeneration == capturedGen {
                    activeTerminationCause = err
                    activeTerminationConflicts = [err.displayMessage]
                    lastSnapshot = makeErrorSnapshotLocked(sessionID: sessionID, error: err, routingMode: routingMode, conflictDetails: [err.displayMessage])
                }
                lock.unlock()
                _ = targetHandle?.cancel()
                return
            }

            if computed != previousPolicy {
                guard let handler = onServerDefaultReconnect else {
                    let err = VPNError.networkError("Параметры сервера изменились при переподключении, безопасное повторное применение недоступно.")
                    lock.lock()
                    if activeSessionID == sessionID && activeSessionGeneration == capturedGen {
                        activeTerminationCause = err
                        activeTerminationConflicts = [err.displayMessage]
                        lastSnapshot = makeErrorSnapshotLocked(sessionID: sessionID, error: err, routingMode: routingMode, conflictDetails: [err.displayMessage])
                    }
                    lock.unlock()
                    _ = targetHandle?.cancel()
                    return
                }
                networkOpLock.lock()
                let applyRes = handler(sessionID, previousPolicy, computed)
                networkOpLock.unlock()
                if case .failure(let err) = applyRes {
                    lock.lock()
                    if activeSessionID == sessionID && activeSessionGeneration == capturedGen {
                        activeTerminationCause = err
                        activeTerminationConflicts = [err.displayMessage]
                        lastSnapshot = makeErrorSnapshotLocked(sessionID: sessionID, error: err, routingMode: routingMode, conflictDetails: [err.displayMessage])
                    }
                    lock.unlock()
                    _ = targetHandle?.cancel()
                    return
                }
            }

            lock.lock()
            if activeSessionID == sessionID && activeSessionGeneration == capturedGen && !isStopping {
                activeAppliedPolicy = computed
                activeServerOffer = offer
                lastSnapshot = SessionStatusSnapshot(
                    sessionID: sessionID,
                    phase: .connected,
                    isRunning: true,
                    interfaceName: updatedOutcome.interfaceName,
                    ipAddress: updatedOutcome.ipAddress,
                    ip6Address: updatedOutcome.ip6Address,
                    routes: computed.allIncludeRoutes,
                    excludeRoutes: computed.allExcludeRoutes,
                    dnsServers: computed.dnsServers,
                    splitDNS: computed.splitDNSDomains,
                    dnsDomain: updatedOutcome.dnsDomain,
                    cleanupWarning: pendingCleanupWarning,
                    routingMode: .serverDefault,
                    appliedPolicy: computed,
                    serverOffer: offer,
                    policyStatus: "Параметры режима сервера обновлены после переподключения"
                )
            }
            lock.unlock()
            return
        }

        // AUD3-03: Compute & validate new policy FIRST (NO upfront rollback of active routes!).
        let computed: ComputedSessionPolicy
        switch SessionPolicyCalculator.compute(
            mode: routingMode,
            offer: offer,
            customConfig: customConfig,
            allowExtraDNSServerRoutes: allowExtraDNSServerRoutes
        ) {
        case .success(let p):
            computed = p
        case .failure(let err):
            lock.lock()
            if activeSessionID == sessionID && activeSessionGeneration == capturedGen {
                activeTerminationCause = err
                activeTerminationConflicts = [err.displayMessage]
                lastSnapshot = makeErrorSnapshotLocked(sessionID: sessionID, error: err, routingMode: routingMode, conflictDetails: [err.displayMessage])
            }
            lock.unlock()
            _ = targetHandle?.cancel()
            return
        }

        networkOpLock.lock()
        let reconcileResult = coexistenceApplier.reconcileReconnect(
            sessionID: sessionID,
            ownerUID: ownerUID,
            previousPolicy: previousPolicy,
            newPolicy: computed,
            isCancelled: { [weak self] in
                guard let self else { return true }
                self.lock.lock()
                let stop = self.isStopping || self.activeSessionID != sessionID || self.activeSessionGeneration != capturedGen
                self.lock.unlock()
                return stop
            }
        )
        networkOpLock.unlock()

        switch reconcileResult {
        case .success(let res):
            lock.lock()
            if activeSessionID == sessionID && activeSessionGeneration == capturedGen && !isStopping {
                if !res.warnings.isEmpty {
                    let w = res.warnings.joined(separator: " ")
                    pendingCleanupWarning = pendingCleanupWarning.map { "\($0) \(w)" } ?? w
                }
                activeAppliedPolicy = res.appliedPolicy
                activeServerOffer = offer
                lastSnapshot = SessionStatusSnapshot(
                    sessionID: sessionID,
                    phase: .connected,
                    isRunning: true,
                    interfaceName: updatedOutcome.interfaceName,
                    ipAddress: updatedOutcome.ipAddress,
                    ip6Address: updatedOutcome.ip6Address,
                    routes: res.appliedPolicy.allIncludeRoutes,
                    excludeRoutes: res.appliedPolicy.allExcludeRoutes,
                    dnsServers: res.appliedPolicy.dnsServers,
                    splitDNS: res.appliedPolicy.splitDNSDomains,
                    dnsDomain: updatedOutcome.dnsDomain,
                    cleanupWarning: pendingCleanupWarning,
                    routingMode: routingMode,
                    appliedPolicy: res.appliedPolicy,
                    serverOffer: offer,
                    policyStatus: "Совместный режим перепроверен после переподключения"
                )
            }
            lock.unlock()
        case .failure(let failure):
            lock.lock()
            if !failure.warnings.isEmpty {
                let w = failure.warnings.joined(separator: " ")
                pendingCleanupWarning = pendingCleanupWarning.map { "\($0) \(w)" } ?? w
            }
            if activeSessionID == sessionID && activeSessionGeneration == capturedGen {
                activeTerminationCause = failure.error
                activeTerminationConflicts = [failure.error.displayMessage]
                lastSnapshot = makeErrorSnapshotLocked(sessionID: sessionID, error: failure.error, routingMode: routingMode, conflictDetails: [failure.error.displayMessage])
            }
            lock.unlock()
            _ = targetHandle?.cancel()
        }
    }

    public static func resolveVerifiedVpncScriptPath() -> Result<String, VPNError> {
        let execURL = Bundle.main.executableURL ?? URL(fileURLWithPath: CommandLine.arguments[0])
        let dir = execURL.deletingLastPathComponent()
        let bundled = dir.deletingLastPathComponent()
            .appendingPathComponent("Resources")
            .appendingPathComponent("vpnc-script")
            .path

        #if os(macOS) || os(Linux)
        #if os(macOS)
        let candidates = [VPNHelperConstants.trustedVpncScriptPath, bundled]
        #else
        let candidates = ["/usr/share/vpnc-scripts/vpnc-script", "/etc/vpnc/vpnc-script", bundled]
        #endif
        var lastError: VPNError = .trustVerificationFailed("Доверенный vpnc-script не найден")
        for candidate in candidates {
            if candidate.contains(where: \.isWhitespace) {
                lastError = .trustVerificationFailed("Путь к vpnc-script не должен содержать пробелы: \(candidate)")
                continue
            }
            switch BinaryTrustVerifier.verifyTrustedRootExecutable(at: candidate) {
            case .success(let verified):
                return .success(verified)
            case .failure(let err):
                lastError = err
            }
        }
        return .failure(lastError)
        #else
        _ = bundled
        return .failure(.trustVerificationFailed("vpnc-script is not used on Windows"))
        #endif
    }

    private static func buildServerURL(server: String, port: Int?) -> String {
        if server.hasPrefix("https://") || server.hasPrefix("http://") {
            return server
        }
        let host: String
        if server.contains(":") && !server.hasPrefix("[") {
            host = "[\(server)]"
        } else {
            host = server
        }
        if let port {
            return "https://\(host):\(port)"
        }
        return "https://\(host)"
    }

    private static func mapShimError(status: Int32, rawMessage: String) -> VPNError {
        let msg = rawMessage.isEmpty ? "Неизвестная ошибка libopenconnect (\(status))" : rawMessage
        switch status {
        case OC_SHIM_STATUS_AUTH_FAILED:
            return .authenticationFailed(msg)
        case OC_SHIM_STATUS_OTP_REQUIRED:
            return .otpRequired(msg)
        case OC_SHIM_STATUS_CERT_ERROR:
            return .certificateError(msg)
        case OC_SHIM_STATUS_NETWORK_ERROR:
            return .networkError(msg)
        case OC_SHIM_STATUS_CANCELLED:
            return .userCancelled
        case OC_SHIM_STATUS_VALIDATION:
            return .validationFailed(msg)
        default:
            return .unknown(msg)
        }
    }

    private static func categoryString(_ error: VPNError) -> String {
        switch error {
        case .validationFailed: return "validationFailed"
        case .trustVerificationFailed: return "trustVerificationFailed"
        case .helperUnavailable: return "helperUnavailable"
        case .authenticationFailed: return "authenticationFailed"
        case .otpRequired: return "otpRequired"
        case .certificateError: return "certificateError"
        case .networkError: return "networkError"
        case .userCancelled: return "userCancelled"
        case .stopFailed: return "stopFailed"
        case .unknown: return "unknown"
        }
    }
}

private func withShimConfig<R>(
    serverURL: String,
    protocolName: String,
    username: String,
    vpnPassword: String,
    authGroup: String,
    certData: Data?,
    certPassword: String,
    otp: String,
    vpncScript: String,
    mtu: Int32,
    skipVpncScript: Bool,
    systemCertURI: String? = nil,
    certStoreLocalMachine: Bool = false,
    impersonationToken: UnsafeMutableRawPointer? = nil,
    body: (oc_shim_config) -> R
) -> R {
    func withOptionalCString(_ value: String?, _ inner: (UnsafePointer<CChar>?) -> R) -> R {
        guard let value, !value.isEmpty else { return inner(nil) }
        return value.withCString { inner($0) }
    }
    return serverURL.withCString { cServer in
        protocolName.withCString { cProto in
            username.withCString { cUser in
                vpnPassword.withCString { cPass in
                    authGroup.withCString { cGroup in
                        certPassword.withCString { cCertPass in
                            otp.withCString { cOtp in
                                vpncScript.withCString { cScript in
                                    withOptionalCString(systemCertURI) { cSysCert in
                                        let skipFlag: Int32 = skipVpncScript ? 1 : 0
                                        let lmFlag: Int32 = certStoreLocalMachine ? 1 : 0
                                        if let certData, !certData.isEmpty {
                                            return certData.withUnsafeBytes { rawCert in
                                                let certPtr = rawCert.bindMemory(to: UInt8.self).baseAddress
                                                let cfg = oc_shim_config(
                                                    server_url: cServer,
                                                    protocol_name: cProto,
                                                    username: cUser,
                                                    vpn_password: cPass,
                                                    auth_group: cGroup,
                                                    cert_path: nil,
                                                    cert_data: certPtr,
                                                    cert_data_len: certData.count,
                                                    cert_password: cCertPass,
                                                    otp: cOtp,
                                                    vpnc_script: cScript,
                                                    mtu: mtu,
                                                    skip_vpnc_script: skipFlag,
                                                    system_cert_uri: cSysCert,
                                                    cert_store_local_machine: lmFlag,
                                                    impersonation_token: impersonationToken
                                                )
                                                return body(cfg)
                                            }
                                        } else {
                                            let cfg = oc_shim_config(
                                                server_url: cServer,
                                                protocol_name: cProto,
                                                username: cUser,
                                                vpn_password: cPass,
                                                auth_group: cGroup,
                                                cert_path: nil,
                                                cert_data: nil,
                                                cert_data_len: 0,
                                                cert_password: cCertPass,
                                                otp: cOtp,
                                                vpnc_script: cScript,
                                                mtu: mtu,
                                                skip_vpnc_script: skipFlag,
                                                system_cert_uri: cSysCert,
                                                cert_store_local_machine: lmFlag,
                                                impersonation_token: impersonationToken
                                            )
                                            return body(cfg)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

private final class SessionExitSignal: @unchecked Sendable {
    private let condition = NSCondition()
    private var completed = false
    private var transportExited = false

    var didTransportExit: Bool {
        condition.lock()
        defer { condition.unlock() }
        return transportExited
    }

    func markTransportExited() {
        condition.lock()
        transportExited = true
        condition.broadcast()
        condition.unlock()
    }

    func waitForTransportExit(timeout: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        condition.lock()
        defer { condition.unlock() }
        while !transportExited && !completed {
            if !condition.wait(until: deadline) {
                return transportExited || completed
            }
        }
        return true
    }

    func signalAll() {
        condition.lock()
        completed = true
        condition.broadcast()
        condition.unlock()
    }

    func wait(timeout: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        condition.lock()
        defer { condition.unlock() }
        while !completed {
            if !condition.wait(until: deadline) {
                return completed
            }
        }
        return true
    }
}

public final class SessionLogContext: @unchecked Sendable {
    private let lock = NSLock()
    private var redactedSecrets: [String]
    private var buffer = ""
    private let maxBytes = 32_768
    private var retainedPointer: UnsafeMutableRawPointer?

    public init(redacting secrets: [String]) {
        self.redactedSecrets = secrets.filter { !$0.isEmpty }
    }

    public func attachRetainedPointer(_ ptr: UnsafeMutableRawPointer) {
        lock.lock()
        retainedPointer = ptr
        lock.unlock()
    }

    public func releaseRetainedPointerOnce() {
        lock.lock()
        let ptr = retainedPointer
        retainedPointer = nil
        lock.unlock()
        if let ptr {
            Unmanaged<SessionLogContext>.fromOpaque(ptr).release()
        }
    }

    public func append(level: Int32, message: String) {
        lock.lock()
        let secrets = redactedSecrets
        lock.unlock()

        let sanitized = SecretSanitizer.sanitize(message, redacting: secrets)
        lock.lock()
        buffer.append(sanitized)
        buffer.append("\n")
        if buffer.utf8.count > maxBytes {
            buffer = String(buffer.suffix(maxBytes))
        }
        lock.unlock()
    }

    public func clearRedactedSecrets() {
        lock.lock()
        redactedSecrets = []
        lock.unlock()
    }
}

private final class LiveReconnectRegistry: @unchecked Sendable {
    static let shared = LiveReconnectRegistry()
    private let lock = NSLock()
    private var handlers: [Int: @Sendable (ShimConnectOutcome) -> Void] = [:]

    func set(key: Int, handler: (@Sendable (ShimConnectOutcome) -> Void)?) {
        lock.lock()
        if let handler {
            handlers[key] = handler
        } else {
            handlers.removeValue(forKey: key)
        }
        lock.unlock()
    }

    func get(key: Int) -> (@Sendable (ShimConnectOutcome) -> Void)? {
        lock.lock()
        defer { lock.unlock() }
        return handlers[key]
    }
}

private let shimReconnectCallback: oc_shim_reconnect_fn = { ctx, updatedPtr in
    guard let ctx, let updatedPtr else { return }
    let key = Int(bitPattern: ctx)
    guard let handler = LiveReconnectRegistry.shared.get(key: key) else { return }
    let outcome = LiveShimBackend.decodeReconnectPayload(updatedPtr)
    handler(outcome)
}

private final class LiveAuthChallengeRegistry: @unchecked Sendable {
    static let shared = LiveAuthChallengeRegistry()
    private let lock = NSLock()
    private var handlers: [Int: ShimAuthChallengeHandler] = [:]

    func set(key: Int, handler: ShimAuthChallengeHandler?) {
        lock.lock()
        if let handler {
            handlers[key] = handler
        } else {
            handlers.removeValue(forKey: key)
        }
        lock.unlock()
    }

    func get(key: Int) -> ShimAuthChallengeHandler? {
        lock.lock()
        defer { lock.unlock() }
        return handlers[key]
    }
}

private final class LiveExtSignRegistry: @unchecked Sendable {
    static let shared = LiveExtSignRegistry()
    private let lock = NSLock()
    private var handlers: [Int: ShimExternalSignHandler] = [:]

    func set(key: Int, handler: ShimExternalSignHandler?) {
        lock.lock()
        if let handler {
            handlers[key] = handler
        } else {
            handlers.removeValue(forKey: key)
        }
        lock.unlock()
    }

    func get(key: Int) -> ShimExternalSignHandler? {
        lock.lock()
        defer { lock.unlock() }
        return handlers[key]
    }
}

private let shimExtSignCallback: oc_shim_ext_sign_fn = { ctx, algRaw, inputKindRaw, payloadPtr, payloadLen, outSigPtr, inoutSigLenPtr, outErrPtr, outErrSize in
    guard let ctx, let payloadPtr, let outSigPtr, let inoutSigLenPtr else {
        return OC_SHIM_SIGN_ERR_FAILED
    }
    let key = Int(bitPattern: ctx)
    guard let handler = LiveExtSignRegistry.shared.get(key: key) else {
        return OC_SHIM_SIGN_ERR_CANCELLED
    }
    guard let alg = KeychainSignAlgorithm(rawValue: Int(algRaw)),
          let inputKind = KeychainSignInputKind(rawValue: Int(inputKindRaw)),
          payloadLen <= KeychainSignRequest.maxPayloadBytes else {
        return OC_SHIM_SIGN_ERR_UNSUPPORTED
    }
    let payload = Data(bytes: payloadPtr, count: payloadLen)
    let outcome = handler(alg, inputKind, payload)
    if let sig = outcome.signature, !sig.isEmpty, sig.count <= inoutSigLenPtr.pointee {
        sig.withUnsafeBytes { raw in
            if let base = raw.baseAddress {
                memcpy(outSigPtr, base, sig.count)
            }
        }
        inoutSigLenPtr.pointee = sig.count
        return OC_SHIM_SIGN_OK
    }
    if let outErrPtr, outErrSize > 0, let msg = outcome.errorMessage {
        let bytes = Array(msg.utf8.prefix(outErrSize - 1))
        for i in 0..<bytes.count {
            outErrPtr[i] = CChar(bitPattern: bytes[i])
        }
        outErrPtr[bytes.count] = 0
    }
    return outcome.errorCode.map { Int32($0.rawValue) } ?? OC_SHIM_SIGN_ERR_FAILED
}

private func writeFixedCString<T>(_ dst: inout T, value: String) {
    withUnsafeMutableBytes(of: &dst) { raw in
        guard let base = raw.baseAddress?.assumingMemoryBound(to: CChar.self), raw.count > 0 else { return }
        memset(base, 0, raw.count)
        let bytes = Array(value.utf8.prefix(raw.count - 1))
        for i in 0..<bytes.count {
            base[i] = CChar(bitPattern: bytes[i])
        }
    }
}

private func readFixedCString<T>(_ src: T) -> String {
    var copy = src
    return withUnsafeBytes(of: &copy) { raw in
        guard let base = raw.baseAddress?.assumingMemoryBound(to: CChar.self) else { return "" }
        return String(cString: base)
    }
}

private let shimAuthChallengeCallback: oc_shim_auth_challenge_fn = { ctx, formPtr, outRespPtr in
    guard let ctx, let formPtr, let outRespPtr else { return -1 }
    let key = Int(bitPattern: ctx)
    guard let handler = LiveAuthChallengeRegistry.shared.get(key: key) else {
        outRespPtr.pointee.outcome = OC_SHIM_CHALLENGE_CANCELLED
        return -1
    }
    let rawInfo = formPtr.pointee
    let kind: AuthChallengeKind
    switch rawInfo.kind {
    case OC_SHIM_FORM_KIND_CREDENTIALS: kind = .credentials
    case OC_SHIM_FORM_KIND_OTP: kind = .otp
    case OC_SHIM_FORM_KIND_PASSWORD_CHANGE: kind = .passwordChange
    default: kind = .unsupported
    }

    var fields: [ShimRawAuthField] = []
    let fieldCount = max(0, min(Int(rawInfo.field_count), Int(OC_SHIM_MAX_FORM_FIELDS)))
    withUnsafeBytes(of: rawInfo.fields) { buf in
        let base = buf.baseAddress!.assumingMemoryBound(to: oc_shim_auth_field.self)
        for i in 0..<fieldCount {
            let f = base[i]
            if f.is_ignored != 0 { continue }
            let fType: AuthChallengeFieldType
            switch f.type {
            case OC_SHIM_FIELD_PASSWORD: fType = .password
            case OC_SHIM_FIELD_SELECT: fType = .select
            case OC_SHIM_FIELD_TOKEN: fType = .token
            default: fType = .text
            }
            let fRole: AuthChallengeFieldRole
            switch f.role {
            case OC_SHIM_ROLE_USERNAME: fRole = .username
            case OC_SHIM_ROLE_PASSWORD: fRole = .password
            case OC_SHIM_ROLE_CURRENT_PASSWORD: fRole = .currentPassword
            case OC_SHIM_ROLE_NEW_PASSWORD: fRole = .newPassword
            case OC_SHIM_ROLE_CONFIRM_PASSWORD: fRole = .confirmPassword
            case OC_SHIM_ROLE_OTP: fRole = .otp
            case OC_SHIM_ROLE_AUTHGROUP: fRole = .authGroup
            default: fRole = .other
            }
            var choices: [String] = []
            let choiceCount = max(0, min(Int(f.choice_count), Int(OC_SHIM_MAX_SELECT_CHOICES)))
            if choiceCount > 0 {
                withUnsafeBytes(of: f.choices) { cbuf in
                    let cStride = MemoryLayout<CChar>.stride * 128
                    for c in 0..<choiceCount {
                        let ptr = cbuf.baseAddress!.advanced(by: c * cStride).assumingMemoryBound(to: CChar.self)
                        let s = String(cString: ptr)
                        if !s.isEmpty { choices.append(s) }
                    }
                }
            }
            fields.append(ShimRawAuthField(
                name: readFixedCString(f.name),
                label: readFixedCString(f.label),
                type: fType,
                role: fRole,
                choices: choices
            ))
        }
    }

    let rawForm = ShimRawAuthForm(
        sequence: Int(rawInfo.sequence),
        kind: kind,
        authID: readFixedCString(rawInfo.auth_id),
        banner: readFixedCString(rawInfo.banner),
        message: readFixedCString(rawInfo.message),
        error: readFixedCString(rawInfo.error),
        fields: fields
    )

    switch handler(rawForm) {
    case .cancelled:
        outRespPtr.pointee.outcome = OC_SHIM_CHALLENGE_CANCELLED
        return 0
    case .timedOut:
        outRespPtr.pointee.outcome = OC_SHIM_CHALLENGE_TIMEOUT
        return -1
    case .unsupported:
        outRespPtr.pointee.outcome = OC_SHIM_CHALLENGE_UNSUPPORTED
        return -1
    case .submitted(let resp):
        if let grp = resp.selectedAuthGroup, !grp.isEmpty {
            outRespPtr.pointee.outcome = OC_SHIM_CHALLENGE_NEWGROUP
            writeFixedCString(&outRespPtr.pointee.selected_auth_group, value: grp)
            return 0
        }
        outRespPtr.pointee.outcome = OC_SHIM_CHALLENGE_SUBMITTED
        let pairs = Array(resp.fieldValues.prefix(Int(OC_SHIM_MAX_FORM_FIELDS)))
        outRespPtr.pointee.value_count = Int32(pairs.count)
        withUnsafeMutableBytes(of: &outRespPtr.pointee.values) { buf in
            let base = buf.baseAddress!.assumingMemoryBound(to: oc_shim_auth_field_value.self)
            for (idx, pair) in pairs.enumerated() {
                writeFixedCString(&base[idx].name, value: pair.key)
                writeFixedCString(&base[idx].value, value: pair.value)
            }
        }
        return 0
    }
}

private let shimLogCallback: oc_shim_log_fn = { ctx, level, message in
    guard let ctx, let message else { return }
    let logCtx = Unmanaged<SessionLogContext>.fromOpaque(ctx).takeUnretainedValue()
    logCtx.append(level: level, message: String(cString: message))
}
