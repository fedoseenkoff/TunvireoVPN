import Foundation
#if canImport(Combine)
import Combine
#endif

public enum SessionRecoveryOutcome: Equatable, Sendable {
    case skipped
    case noActiveSession
    case recovered
    case failed(VPNError)
}

public enum SessionCleanupStatus: Equatable, Sendable {
    case clean
    case warning(String)
    case unconfirmed(String)

    public var isUnconfirmed: Bool {
        if case .unconfirmed = self { return true }
        return false
    }
}

@MainActor
public final class VPNController: ObservableObjectCompatible {
    #if canImport(Combine)
    @Published public private(set) var state: ConnectionState = .disconnected { didSet { onStateDidChange?() } }
    @Published public private(set) var connectedProfileName: String? { didSet { onStateDidChange?() } }
    @Published public private(set) var helperCleanupWarning: String? { didSet { onStateDidChange?() } }
    @Published public private(set) var cleanupStatus: SessionCleanupStatus = .clean { didSet { onStateDidChange?() } }
    @Published public private(set) var upgradeWarnings: [String] = [] { didSet { onStateDidChange?() } }
    @Published public private(set) var isPreviousHelperActive: Bool = false { didSet { onStateDidChange?() } }
    @Published public private(set) var previousHelperStatus: PreviousHelperProbeStatus = .confirmedAbsent { didSet { onStateDidChange?() } }
    @Published public private(set) var appliedPolicy: ComputedSessionPolicy? { didSet { onStateDidChange?() } }
    @Published public private(set) var lastServerOffer: ServerNetworkOffer? { didSet { onStateDidChange?() } }
    @Published public private(set) var lastConflictReport: ConflictPrecheckReport? { didSet { onStateDidChange?() } }
    @Published public private(set) var policyStatusText: String? { didSet { onStateDidChange?() } }
    @Published public private(set) var activeServerAddress: String? { didSet { onStateDidChange?() } }
    @Published public private(set) var isUsingBackupServer: Bool = false { didSet { onStateDidChange?() } }
    @Published public private(set) var loginItemStatus: ServiceRegistrationStatus = .notRegistered { didSet { onStateDidChange?() } }
    @Published public private(set) var helperDaemonStatus: ServiceRegistrationStatus = .notRegistered { didSet { onStateDidChange?() } }
    @Published public private(set) var isNetworkAvailable: Bool = true { didSet { onStateDidChange?() } }
    @Published public var autoConnectOnLaunch: Bool {
        didSet {
            defaults.set(autoConnectOnLaunch, forKey: autoConnectKey)
            defaults.persistImmediately()
            onStateDidChange?()
        }
    }
    @Published public var autoReconnect: Bool {
        didSet {
            defaults.set(autoReconnect, forKey: autoReconnectKey)
            defaults.persistImmediately()
            handleAutoReconnectToggle()
            onStateDidChange?()
        }
    }
    @Published public var minimizeToTrayOnConnect: Bool {
        didSet {
            defaults.set(minimizeToTrayOnConnect, forKey: minimizeToTrayOnConnectKey)
            defaults.persistImmediately()
            onStateDidChange?()
        }
    }
    #else
    public private(set) var state: ConnectionState = .disconnected { didSet { onStateDidChange?() } }
    public private(set) var connectedProfileName: String? { didSet { onStateDidChange?() } }
    public private(set) var helperCleanupWarning: String? { didSet { onStateDidChange?() } }
    public private(set) var cleanupStatus: SessionCleanupStatus = .clean { didSet { onStateDidChange?() } }
    public private(set) var upgradeWarnings: [String] = [] { didSet { onStateDidChange?() } }
    public private(set) var isPreviousHelperActive: Bool = false { didSet { onStateDidChange?() } }
    public private(set) var previousHelperStatus: PreviousHelperProbeStatus = .confirmedAbsent { didSet { onStateDidChange?() } }
    public private(set) var appliedPolicy: ComputedSessionPolicy? { didSet { onStateDidChange?() } }
    public private(set) var lastServerOffer: ServerNetworkOffer? { didSet { onStateDidChange?() } }
    public private(set) var lastConflictReport: ConflictPrecheckReport? { didSet { onStateDidChange?() } }
    public private(set) var policyStatusText: String? { didSet { onStateDidChange?() } }
    public private(set) var activeServerAddress: String? { didSet { onStateDidChange?() } }
    public private(set) var isUsingBackupServer: Bool = false { didSet { onStateDidChange?() } }
    public private(set) var loginItemStatus: ServiceRegistrationStatus = .notRegistered { didSet { onStateDidChange?() } }
    public private(set) var helperDaemonStatus: ServiceRegistrationStatus = .notRegistered { didSet { onStateDidChange?() } }
    public private(set) var isNetworkAvailable: Bool = true { didSet { onStateDidChange?() } }
    public var autoConnectOnLaunch: Bool {
        didSet {
            defaults.set(autoConnectOnLaunch, forKey: autoConnectKey)
            defaults.persistImmediately()
            onStateDidChange?()
        }
    }
    public var autoReconnect: Bool {
        didSet {
            defaults.set(autoReconnect, forKey: autoReconnectKey)
            defaults.persistImmediately()
            handleAutoReconnectToggle()
            onStateDidChange?()
        }
    }
    public var minimizeToTrayOnConnect: Bool {
        didSet {
            defaults.set(minimizeToTrayOnConnect, forKey: minimizeToTrayOnConnectKey)
            defaults.persistImmediately()
            onStateDidChange?()
        }
    }
    #endif
    /// Platform-agnostic callback for GTK 4 (Linux) or non-Combine UI shells.
    public var onStateDidChange: (@MainActor () -> Void)?

    private func handleAutoReconnectToggle() {
        if !autoReconnect {
            cancelPendingRetry()
            // AUD-07: Terminate waiting state cleanly when auto-reconnect is turned off
            if activeSessionID == nil {
                switch state {
                case .waitingForNetwork, .waitingForRetry:
                    shouldStayConnected = false
                    reconnectAttempt = 0
                    clearSecretsInMemory()
                    state = .disconnected
                    logBuffer.append("Ожидание переподключения остановлено (автопереподключение выключено)")
                default:
                    shouldStayConnected = false
                }
            } else {
                shouldStayConnected = false
            }
        }
    }

    public let logBuffer: LogBuffer

    private let sessionClient: VPNSessionClient
    private let tunnelVerifier: TunnelVerifierProtocol
    private let networkMonitor: NetworkMonitorProtocol
    private let loginItemService: LoginItemServiceProtocol
    private let retryPolicy: RetryPolicy
    private let clock: ClockProtocol
    private let defaults: UserDefaults
    private let routeInspector: RouteTableInspecting
    private let dnsInspector: DNSConfigInspecting
    private let certificateLoader: (String) -> Result<Data, VPNError>
    private let systemCertificateProvider: SystemCertificateEnumerating?
    private let systemCertificateIdentityResolver: SystemCertificateIdentityResolving?
    private let systemCertificateChooser: (@MainActor ([SystemCertificateCandidate]) -> SystemCertificateCandidate?)?
    private let previousHelperProbeProvider: () -> PreviousHelperProbeStatus
    private let pollIntervalSeconds: TimeInterval
    private let primaryFailoverThreshold: Int

    private let autoConnectKey = "vpn.autoConnectOnLaunch.v1"
    private let autoReconnectKey = "vpn.autoReconnect.v1"
    private let minimizeToTrayOnConnectKey = "vpn.minimizeToTrayOnConnect.v1"
    private let preferredSystemCertsKey = "vpn.preferredSystemCerts.v1"

    public func clearPreferredSystemCertificate(for profileID: UUID) {
        var map = loadPreferredSystemCertMap()
        guard map.removeValue(forKey: profileID.uuidString) != nil else { return }
        savePreferredSystemCertMap(map)
    }

    private func loadPreferredSystemCertMap() -> [String: SystemCertificatePreference] {
        guard let data = defaults.data(forKey: preferredSystemCertsKey),
              let decoded = try? JSONDecoder().decode([String: SystemCertificatePreference].self, from: data) else {
            return [:]
        }
        return decoded
    }

    private func savePreferredSystemCertMap(_ map: [String: SystemCertificatePreference]) {
        if map.isEmpty {
            defaults.removeObject(forKey: preferredSystemCertsKey)
            defaults.persistImmediately()
            return
        }
        if let encoded = try? JSONEncoder().encode(map) {
            defaults.set(encoded, forKey: preferredSystemCertsKey)
            defaults.persistImmediately()
        }
    }

    private func preferredSystemCertificate(for profile: VPNProfile) -> SystemCertificatePreference? {
        guard let pref = loadPreferredSystemCertMap()[profile.id.uuidString] else { return nil }
        guard pref.credentialContextKey == profile.credentialContextKey else { return nil }
        return pref
    }

    private func savePreferredSystemCertificate(_ candidate: SystemCertificateCandidate, for profile: VPNProfile) {
        var map = loadPreferredSystemCertMap()
        map[profile.id.uuidString] = SystemCertificatePreference(
            candidate: candidate,
            credentialContextKey: profile.credentialContextKey
        )
        savePreferredSystemCertMap(map)
    }

    private var activeGeneration: UUID = UUID()
    private var activeSessionID: UUID?
    private var activeProfile: VPNProfile?
    private var activeCredentials: (vpnPassword: String, certPassword: String)?
    private var shouldStayConnected: Bool = false
    private var reconnectAttempt: Int = 0
    private var primaryFailureCount: Int = 0
    private var useBackupServerForAttempt: Bool = false
    private var retryTask: Task<Void, Never>?
    private var activeSigningTask: Task<Void, Never>?
    private var isPollingInFlight: Bool = false
    /// REV-LNX-11: Coalesces environment events arriving mid-poll into exactly one follow-up check for the same generation.
    private var pendingPollGeneration: UUID? = nil
    nonisolated(unsafe) private var monitorTimer: Timer?
    private var didRunAutoConnect: Bool = false
    public private(set) var updateInstallationInProgress = false

    public var credentialPrompter: (@MainActor (CredentialPromptRequest) async -> CredentialPromptResponse?)?
    public var passwordSaver: (@MainActor (UUID, String) -> Result<Void, VPNError>)?
    public var systemCertificatePreferenceSaver: (@MainActor (UUID, SystemCertificatePreference) -> Result<Void, VPNError>)?
    public var onCancelActivePrompt: (@MainActor () -> Void)?
    public var maxInteractiveAuthPrompts: Int = 3

    private var interactiveAuthPromptCount: Int = 0
    private var pendingPasswordToSave: (profileID: UUID, password: String)?
    private var allowEmptyPasswordForCurrentAttempt: Bool = false
    private var currentAllowSavePassword: Bool = true
    private var currentCertPasswordForAttempt: String = ""

    public init(
        sessionClient: VPNSessionClient? = nil,
        tunnelVerifier: TunnelVerifierProtocol = SystemTunnelVerifier(),
        networkMonitor: NetworkMonitorProtocol? = nil,
        loginItemService: LoginItemServiceProtocol? = nil,
        routeInspector: RouteTableInspecting? = nil,
        dnsInspector: DNSConfigInspecting? = nil,
        retryPolicy: RetryPolicy = RetryPolicy(),
        primaryFailoverThreshold: Int = 3,
        clock: ClockProtocol = SystemClock(),
        logBuffer: LogBuffer? = nil,
        defaults: UserDefaults = .standard,
        pollIntervalSeconds: TimeInterval = 2.0,
        certificateLoader: @escaping (String) -> Result<Data, VPNError> = { CertificateLoader.loadUserCertificate(at: $0) },
        systemCertificateProvider: SystemCertificateEnumerating? = nil,
        systemCertificateIdentityResolver: SystemCertificateIdentityResolving? = nil,
        systemCertificateChooser: (@MainActor ([SystemCertificateCandidate]) -> SystemCertificateCandidate?)? = nil,
        previousHelperActiveProvider: (() -> Bool)? = nil,
        previousHelperProbeProvider: (() -> PreviousHelperProbeStatus)? = nil,
        initialUpgradeWarnings: [String] = []
    ) {
        #if os(macOS)
        self.sessionClient = sessionClient ?? XPCVPNSessionClient()
        self.networkMonitor = networkMonitor ?? SystemNetworkMonitor()
        self.loginItemService = loginItemService ?? SystemLoginItemService()
        #else
        self.sessionClient = sessionClient ?? UnavailableVPNSessionClient()
        self.networkMonitor = networkMonitor ?? StaticNetworkMonitor()
        self.loginItemService = loginItemService ?? NoOpLoginItemService()
        #endif
        self.tunnelVerifier = tunnelVerifier
        self.routeInspector = routeInspector ?? SystemRouteTableInspector()
        self.dnsInspector = dnsInspector ?? SystemDNSConfigInspector()
        self.retryPolicy = retryPolicy
        self.primaryFailoverThreshold = max(1, primaryFailoverThreshold)
        self.clock = clock
        self.logBuffer = logBuffer ?? LogBuffer()
        self.defaults = defaults
        self.pollIntervalSeconds = pollIntervalSeconds
        self.certificateLoader = certificateLoader
        self.systemCertificateProvider = systemCertificateProvider
        #if os(macOS)
        self.systemCertificateIdentityResolver = systemCertificateIdentityResolver ?? (systemCertificateProvider as? SystemCertificateIdentityResolving)
        #else
        self.systemCertificateIdentityResolver = systemCertificateIdentityResolver
        #endif
        self.systemCertificateChooser = systemCertificateChooser
        if let probe = previousHelperProbeProvider {
            self.previousHelperProbeProvider = probe
        } else if let boolCheck = previousHelperActiveProvider {
            self.previousHelperProbeProvider = { boolCheck() ? .active : .confirmedAbsent }
        } else {
            #if os(macOS)
            self.previousHelperProbeProvider = { InstallationUpgradeManager.probePreviousHelperStatus() }
            #else
            self.previousHelperProbeProvider = { .confirmedAbsent }
            #endif
        }
        self.upgradeWarnings = initialUpgradeWarnings

        self.autoConnectOnLaunch = defaults.bool(forKey: autoConnectKey)
        if defaults.object(forKey: autoReconnectKey) == nil {
            self.autoReconnect = true
        } else {
            self.autoReconnect = defaults.bool(forKey: autoReconnectKey)
        }
        self.minimizeToTrayOnConnect = defaults.bool(forKey: minimizeToTrayOnConnectKey)

        self.isNetworkAvailable = self.networkMonitor.isAvailable
        refreshSystemStatuses()
        startNetworkMonitoring()
        if pollIntervalSeconds > 0 {
            startStatusPolling()
        }
    }

    deinit {
        monitorTimer?.invalidate()
        retryTask?.cancel()
        activeSigningTask?.cancel()
        networkMonitor.cancel()
    }

    public func refreshSystemStatuses() {
        loginItemStatus = loginItemService.mainAppStatus()
        helperDaemonStatus = loginItemService.helperDaemonStatus()
        let probe = previousHelperProbeProvider()
        previousHelperStatus = probe
        isPreviousHelperActive = (probe == .active)
    }

    /// Confirm the service has no active session before an installer can replace it.
    public func beginUpdateInstallation() -> Bool {
        guard !updateInstallationInProgress, !state.isActiveOrPending,
              activeSessionID == nil, !cleanupStatus.isUnconfirmed else { return false }
        updateInstallationInProgress = true
        return true
    }

    public func endUpdateInstallation() {
        updateInstallationInProgress = false
    }

    public func isReadyForUpdate() async -> Bool {
        guard !state.isActiveOrPending, activeSessionID == nil, !cleanupStatus.isUnconfirmed else { return false }
        if loginItemService.helperDaemonStatus() == .notRegistered { return true }
        let generation = activeGeneration
        guard case .success(let snapshot) = await sessionClient.queryActiveSession(),
              generation == activeGeneration, activeSessionID == nil,
              !state.isActiveOrPending, !cleanupStatus.isUnconfirmed else { return false }
        return snapshot?.phase.isActive != true && snapshot?.isRunning != true
    }

    public func checkHelperHealth() async {
        refreshSystemStatuses()
        switch await sessionClient.healthCheck() {
        case .success(let message):
            logBuffer.append(message)
        case .failure(let error):
            logBuffer.append(L10n.tr("log.helperCapCheckFailed", error.displayMessage))
        }
    }

    public func setLoginItemEnabled(_ enabled: Bool) {
        switch loginItemService.setMainAppEnabled(enabled) {
        case .success(let status):
            loginItemStatus = status
        case .failure(let err):
            loginItemStatus = .error(err.displayMessage)
            logBuffer.append("Не удалось изменить автозапуск: \(err.displayMessage)")
        }
    }

    public func setHelperDaemonEnabled(_ enabled: Bool) {
        // AUD2-05 (T31) & AUD3-10 (T48): Permit registration ONLY when previous helper is confirmed absent.
        if enabled {
            let probe = previousHelperProbeProvider()
            previousHelperStatus = probe
            isPreviousHelperActive = (probe == .active)
            switch probe {
            case .confirmedAbsent:
                break
            case .active:
                let msg = L10n.tr("upgrade.previousHelperActive", InstallationUpgradeManager.previousHelperServiceLabel)
                if !upgradeWarnings.contains(msg) { upgradeWarnings.append(msg) }
                helperDaemonStatus = .error(msg)
                logBuffer.append(msg)
                return
            case .unknown(let reason):
                let msg = L10n.tr("upgrade.previousHelperUnknown", InstallationUpgradeManager.previousHelperServiceLabel, reason)
                if !upgradeWarnings.contains(msg) { upgradeWarnings.append(msg) }
                helperDaemonStatus = .error(msg)
                logBuffer.append(msg)
                return
            }
        }
        switch loginItemService.setHelperDaemonEnabled(enabled) {
        case .success(let status):
            helperDaemonStatus = status
            if enabled {
                logBuffer.append("Статус XPC-сервиса: \(status.displayText)")
            } else {
                logBuffer.append("XPC-сервис отключён: \(status.displayText)")
            }
        case .failure(let err):
            helperDaemonStatus = .error(err.displayMessage)
            logBuffer.append("Не удалось зарегистрировать XPC-сервис: \(err.displayMessage)")
        }
    }

    public var hasActiveManagedSession: Bool {
        activeSessionID != nil && state.isActiveOrPending
    }

    public var currentSessionID: UUID? {
        activeSessionID
    }

    public func clearSecretsInMemory() {
        activeCredentials = nil
        pendingPasswordToSave = nil
        allowEmptyPasswordForCurrentAttempt = false
        interactiveAuthPromptCount = 0
        currentCertPasswordForAttempt = ""
    }

    /// AUD3-08 (T45): Single unified comparison used across all branches of conflict precheck.
    private func matchesActiveSessionPolicy(_ active: VPNProfile, _ draft: VPNProfile) -> Bool {
        active.id == draft.id
            && active.routingMode == draft.routingMode
            && active.customIncludeRoutes == draft.customIncludeRoutes
            && active.customExcludeRoutes == draft.customExcludeRoutes
            && active.customDNSDomains == draft.customDNSDomains
            && active.allowExtraDNSServerRoutes == draft.allowExtraDNSServerRoutes
    }

    /// VPN-17 / VPN-18 / AUD3-08: Runs a non-mutating conflict inspection against live routes & DNS off MainActor.
    @discardableResult
    public func runConflictPrecheck(for profile: VPNProfile) async -> ConflictPrecheckReport {
        var currentPolicy: ComputedSessionPolicy? = nil
        if let active = activeProfile,
           state.isConnected,
           matchesActiveSessionPolicy(active, profile) {
            if let livePolicy = appliedPolicy {
                currentPolicy = livePolicy
            } else if case .connected(let session) = state, !session.routingMode.isCoexistence {
                currentPolicy = ComputedSessionPolicy(
                    routingMode: session.routingMode,
                    preservePrimaryDefaultRoute: false,
                    interfaceName: session.interfaceName,
                    ipv4Address: session.ipAddress,
                    ipv6Address: session.ip6Address,
                    ipv4Includes: session.routes.filter { !$0.contains(":") },
                    ipv6Includes: session.routes.filter { $0.contains(":") },
                    ipv4Excludes: session.excludeRoutes.filter { !$0.contains(":") },
                    ipv6Excludes: session.excludeRoutes.filter { $0.contains(":") },
                    dnsServers: session.dnsServers,
                    splitDNSDomains: session.splitDNSDomains
                )
            }
            // AUD3-08: For coexistence sessions with missing `appliedPolicy`, keep `currentPolicy == nil`
            // so the report honestly remains preliminary instead of omitting `dnsServerRoutes`.
        }
        let activeRouteInspector = self.routeInspector
        let activeDNSInspector = self.dnsInspector
        let report = await Task.detached(priority: .utility) { () -> ConflictPrecheckReport in
            guard let routeTable = activeRouteInspector.snapshot() else {
                return ConflictPrecheckReport(
                    isPreliminary: currentPolicy == nil,
                    isCompatible: false,
                    conflicts: [NetworkConflictItem(kind: "policy", target: "routes", detail: "Не удалось прочитать таблицу маршрутов.")],
                    summary: "Диагностика неполна: не удалось прочитать таблицу маршрутов."
                )
            }
            guard let resolvers = activeDNSInspector.resolvers() else {
                return ConflictPrecheckReport(
                    isPreliminary: currentPolicy == nil,
                    isCompatible: false,
                    conflicts: [NetworkConflictItem(kind: "policy", target: "dns", detail: "Не удалось прочитать конфигурацию DNS.")],
                    summary: "Диагностика неполна: не удалось прочитать конфигурацию DNS."
                )
            }

            let primaryV4 = routeTable.entries.first(where: { $0.addressFamily == .ipv4 && ($0.destination == "default" || $0.destination == "0.0.0.0/0") })?.interfaceName
            let primaryV6 = routeTable.entries.first(where: { $0.addressFamily == .ipv6 && ($0.destination == "default" || $0.destination == "::/0") })?.interfaceName

            guard let policy = currentPolicy else {
                let utunList = Array(Set(routeTable.entries.map(\.interfaceName).filter { $0.hasPrefix("utun") })).sorted()
                let utunNote = utunList.isEmpty ? "активных utun-интерфейсов не обнаружено" : "обнаружены интерфейсы: \(utunList.joined(separator: ", ")) (тип клиента не определяется по номеру utun)"
                let summary = "Предварительная проверка неполна до получения маршрутов и DNS от сервера. Основной IPv4: \(primaryV4 ?? "нет"), IPv6: \(primaryV6 ?? "нет"); \(utunNote)."
                return ConflictPrecheckReport(
                    isPreliminary: true,
                    isCompatible: true,
                    conflicts: [],
                    summary: summary,
                    primaryIPv4Interface: primaryV4,
                    primaryIPv6Interface: primaryV6
                )
            }

            var conflicts: [NetworkConflictItem] = []
            if policy.preservePrimaryDefaultRoute, let ifname = policy.interfaceName {
                if routeTable.hasDefaultRoute(forInterface: ifname, ipv6: false) {
                    conflicts.append(NetworkConflictItem(
                        kind: "gateway",
                        target: "0.0.0.0/0",
                        currentInterface: ifname,
                        expectedInterface: primaryV4,
                        detail: "Интерфейс \(ifname) перехватил основной маршрут IPv4."
                    ))
                }
                if routeTable.hasDefaultRoute(forInterface: ifname, ipv6: true) {
                    conflicts.append(NetworkConflictItem(
                        kind: "gateway",
                        target: "::/0",
                        currentInterface: ifname,
                        expectedInterface: primaryV6,
                        detail: "Интерфейс \(ifname) перехватил основной маршрут IPv6."
                    ))
                }
            }

            if let ifname = policy.interfaceName {
                for inc in policy.allIncludeRoutes + policy.dnsServerRoutes {
                    let excludes = inc.contains(":") ? policy.ipv6Excludes : policy.ipv4Excludes
                    if case .failure(let err) = routeTable.verifyIncludeNetwork(inc, expectedInterface: ifname, excluding: excludes) {
                        conflicts.append(NetworkConflictItem(
                            kind: "route",
                            target: inc,
                            currentInterface: routeTable.effectiveInterface(forDestination: inc),
                            expectedInterface: ifname,
                            detail: err.displayMessage
                        ))
                    }
                }
                let dnsSet = Set(policy.dnsServers)
                let unscoped = resolvers.filter { !$0.isScoped && !$0.isMDNS && !$0.nameservers.isEmpty }
                for domain in policy.splitDNSDomains {
                    for res in unscoped {
                        guard let md = res.matchDomain,
                              let cleanMD = SessionPolicyCalculator.normalizeDNSDomain(md),
                              cleanMD == domain || cleanMD.hasSuffix(".\(domain)") else { continue }
                        if res.interfaceName != nil && res.interfaceName != ifname {
                            conflicts.append(NetworkConflictItem(
                                kind: "dns",
                                target: domain,
                                currentInterface: res.interfaceName,
                                expectedInterface: ifname,
                                detail: "DNS-зона \(cleanMD) направлена через \(res.interfaceName ?? "другой интерфейс")."
                            ))
                        } else if !res.nameservers.allSatisfy({ dnsSet.contains($0) }) {
                            conflicts.append(NetworkConflictItem(
                                kind: "dns",
                                target: domain,
                                currentInterface: res.interfaceName,
                                expectedInterface: ifname,
                                detail: "DNS-зона \(cleanMD) использует сторонние серверы: \(res.nameservers.joined(separator: ", "))."
                            ))
                        }
                    }
                }
            }

            let summary = conflicts.isEmpty
                ? "Конфликтов маршрутизации и DNS не обнаружено. Основной IPv4: \(primaryV4 ?? "нет"), IPv6: \(primaryV6 ?? "нет")."
                : "Обнаружено конфликтов: \(conflicts.count). Основной IPv4: \(primaryV4 ?? "нет"), IPv6: \(primaryV6 ?? "нет")."
            return ConflictPrecheckReport(
                isPreliminary: false,
                isCompatible: conflicts.isEmpty,
                conflicts: conflicts,
                summary: summary,
                primaryIPv4Interface: primaryV4,
                primaryIPv6Interface: primaryV6
            )
        }.value
        self.lastConflictReport = report
        return report
    }

    /// AUD-06 / SEC-07: Runs potentially slow route/DNS verification off MainActor and classifies
    /// incomplete diagnostics separately from confirmed policy violations.
    private func verifyClassifiedOffMainActor(
        snapshot: SessionStatusSnapshot,
        retryOnInitialConnect: Bool = false
    ) async -> TunnelVerificationOutcome {
        let verifier = self.tunnelVerifier
        let policy = TunnelPolicyExpectation(snapshot: snapshot)
        let attempts = retryOnInitialConnect ? 4 : 1
        var lastOutcome: TunnelVerificationOutcome = .incompleteDiagnostics(L10n.tr("log.verify.failed"))

        for attempt in 0..<attempts {
            let outcome = await Task.detached(priority: .utility) {
                verifier.verifyTunnelClassified(policy: policy)
            }.value
            if case .verified = outcome {
                return outcome
            }
            lastOutcome = outcome
            if attempt + 1 < attempts {
                try? await Task.sleep(nanoseconds: 250_000_000)
            }
        }
        return lastOutcome
    }

    private func verifyOffMainActor(
        snapshot: SessionStatusSnapshot,
        retryOnInitialConnect: Bool = false
    ) async -> Result<VerifiedTunnelInfo, VPNError> {
        switch await verifyClassifiedOffMainActor(snapshot: snapshot, retryOnInitialConnect: retryOnInitialConnect) {
        case .verified(let info):
            return .success(info)
        case .incompleteDiagnostics(let msg):
            return .failure(.unknown(msg))
        case .policyViolation(let err):
            return .failure(err)
        }
    }

    /// NEW-02 / AUD-01 / REV-08: Recovers ownership/status of an active helper session after GUI restart.
    /// Checks generation and session ID after every suspension point so stale results never overwrite newer state.
    @discardableResult
    public func recoverActiveSessionIfNeeded() async -> SessionRecoveryOutcome {
        guard activeSessionID == nil else { return .skipped }
        guard loginItemService.helperDaemonStatus() == .enabled else { return .skipped }
        let generation = activeGeneration
        let res = await sessionClient.queryActiveSession()
        guard activeGeneration == generation && activeSessionID == nil else { return .skipped }

        switch res {
        case .success(let snapshot):
            guard let snapshot, let sid = snapshot.sessionID, snapshot.phase.isActive else {
                helperCleanupWarning = snapshot?.cleanupWarning
                return .noActiveSession
            }
            // REV-LNX-02: Explicitly claim ownership (on Linux protected by polkit recover action
            // and refused if another live client still owns the session).
            let claimRes = await sessionClient.claimActiveSession(sessionID: sid)
            guard activeGeneration == generation && activeSessionID == nil else { return .skipped }
            let claimedSnapshot: SessionStatusSnapshot
            switch claimRes {
            case .success(let claimed):
                claimedSnapshot = claimed
            case .failure(let claimErr):
                logBuffer.append("Не удалось получить управление активным сеансом: \(claimErr.displayMessage)")
                return .failed(claimErr)
            }

            helperCleanupWarning = claimedSnapshot.cleanupWarning
            appliedPolicy = claimedSnapshot.appliedPolicy
            lastServerOffer = claimedSnapshot.serverOffer
            policyStatusText = claimedSnapshot.policyStatus
            activeSessionID = sid

            if claimedSnapshot.phase.isInProgress {
                state = .uncertain(
                    sessionID: sid,
                    reason: "Сервис выполняет операцию (\(claimedSnapshot.phase.rawValue))"
                )
                logBuffer.append("Обнаружен активный сеанс в процессе (\(claimedSnapshot.phase.rawValue))")
                return .recovered
            }

            let verifyResult = await verifyOffMainActor(snapshot: claimedSnapshot)
            guard activeGeneration == generation && activeSessionID == sid else { return .skipped }

            if case .success(let verified) = verifyResult {
                state = .connected(VerifiedSession(
                    sessionID: sid,
                    profileName: connectedProfileName ?? "Восстановленный сеанс",
                    interfaceName: verified.interfaceName,
                    ipAddress: verified.ipAddress,
                    ip6Address: verified.ip6Address,
                    routes: verified.routes,
                    excludeRoutes: verified.excludeRoutes,
                    dnsServers: verified.dnsServers,
                    splitDNSDomains: verified.splitDNS,
                    routingMode: claimedSnapshot.routingMode,
                    connectedAt: clock.now()
                ))
                logBuffer.append("Восстановлен активный сеанс: \(verified.interfaceName) (\(verified.ipAddress))")
            } else {
                state = .uncertain(
                    sessionID: sid,
                    reason: "Найден активный сеанс в сервисе, но интерфейс/маршруты/DNS не подтверждены"
                )
                logBuffer.append("Обнаружен неподтверждённый активный сеанс в сервисе")
            }
            return .recovered
        case .failure(let err):
            logBuffer.append("Не удалось проверить активный сеанс в сервисе: \(err.displayMessage)")
            return .failed(err)
        }
    }

    /// NEW-02 / AUD-01 / REV-08: Explicit check action for `.uncertain` state.
    public func checkUncertainSession() async {
        guard let sessionID = activeSessionID else {
            state = .disconnected
            return
        }
        let generation = activeGeneration
        let result = await sessionClient.queryStatus(sessionID: sessionID)
        guard activeGeneration == generation && activeSessionID == sessionID else { return }

        switch result {
        case .success(let snapshot):
            helperCleanupWarning = snapshot.cleanupWarning
            appliedPolicy = snapshot.appliedPolicy
            lastServerOffer = snapshot.serverOffer
            policyStatusText = snapshot.policyStatus
            switch snapshot.phase {
            case .stopped, .failed:
                self.stopActiveSigningTask()
                activeSessionID = nil
                connectedProfileName = nil
                appliedPolicy = nil
                lastServerOffer = nil
                policyStatusText = nil
                shouldStayConnected = false
                clearSecretsInMemory()
                if let err = snapshot.mappedError() {
                    state = .error(err)
                    logBuffer.append("Проверка: сеанс завершился с ошибкой: \(err.displayMessage)")
                } else {
                    state = .disconnected
                    logBuffer.append("Проверка: сеанс завершён")
                }
                return

            case .starting, .authenticating, .stopping:
                // AUD-01: Do NOT clear activeSessionID while helper is still working
                state = .uncertain(
                    sessionID: sessionID,
                    reason: "Сервис ещё выполняет операцию (\(snapshot.phase.rawValue))"
                )
                logBuffer.append("Проверка: операция ещё выполняется (\(snapshot.phase.rawValue))")
                return

            case .connected:
                let verifyResult = await verifyOffMainActor(snapshot: snapshot)
                guard activeGeneration == generation && activeSessionID == sessionID else { return }
                if case .success(let verified) = verifyResult {
                    state = .connected(VerifiedSession(
                        sessionID: sessionID,
                        profileName: connectedProfileName ?? activeProfile?.name ?? "VPN",
                        interfaceName: verified.interfaceName,
                        ipAddress: verified.ipAddress,
                        ip6Address: verified.ip6Address,
                        routes: verified.routes,
                        excludeRoutes: verified.excludeRoutes,
                        dnsServers: verified.dnsServers,
                        splitDNSDomains: verified.splitDNS,
                        routingMode: snapshot.routingMode,
                        connectedAt: clock.now()
                    ))
                    logBuffer.append("Соединение подтверждено: \(verified.interfaceName) (\(verified.ipAddress))")
                } else {
                    state = .uncertain(
                        sessionID: sessionID,
                        reason: "Сервис сообщает об активном сеансе, но интерфейс, маршруты или DNS не подтверждены"
                    )
                    logBuffer.append("Проверка: сеанс активен, но политика не подтверждена")
                }
            }
        case .failure(let err):
            state = .uncertain(
                sessionID: sessionID,
                reason: "Связь с XPC-сервисом не восстановлена: \(err.displayMessage)"
            )
            logBuffer.append("Проверка не удалась: \(err.displayMessage)")
        }
    }

    public func performAutoConnectIfNeeded(store: ProfileStore) {
        guard !didRunAutoConnect else { return }
        didRunAutoConnect = true
        Task { [weak self] in
            guard let self else { return }
            var recovery: SessionRecoveryOutcome = .skipped
            let maxAttempts = 3
            for attempt in 1...maxAttempts {
                recovery = await self.recoverActiveSessionIfNeeded()
                guard case .failed = recovery else { break }
                guard self.activeSessionID == nil && !self.state.isActiveOrPending else { return }
                if attempt < maxAttempts {
                    try? await self.clock.sleep(seconds: 2)
                    guard self.activeSessionID == nil && !self.state.isActiveOrPending else { return }
                }
            }
            // REV-08: Only launch auto-connect when absence of an active session is confirmed.
            guard recovery == .noActiveSession else {
                if case .failed(let err) = recovery {
                    self.logBuffer.append("Автоподключение пропущено: не удалось проверить активный сеанс (\(err.displayMessage))")
                }
                return
            }
            guard self.autoConnectOnLaunch else { return }
            guard self.activeSessionID == nil && !self.state.isActiveOrPending else { return }
            guard let profile = store.selectedProfile else { return }
            guard !profile.server.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }

            switch store.loadPasswords(for: profile.id) {
            case .success(let secrets):
                self.connect(
                    profile: profile,
                    vpnPassword: secrets.vpn,
                    certPassword: secrets.cert,
                    otp: "",
                    allowPromptIfMissing: true,
                    isAutomaticLaunch: true
                )
            case .failure(let err):
                let detail = err.displayMessage
                if self.credentialPrompter != nil {
                    self.logBuffer.append(L10n.tr("auth.prompt.reason.secretStoreUnavailable", detail))
                    self.connect(
                        profile: profile,
                        vpnPassword: "",
                        certPassword: "",
                        otp: "",
                        allowPromptIfMissing: true,
                        secretStoreError: detail,
                        isAutomaticLaunch: true
                    )
                } else {
                    let vpnErr = VPNError.unknown("Не удалось загрузить пароль для автоподключения: \(detail)")
                    self.state = .error(vpnErr)
                    self.logBuffer.append(vpnErr.displayMessage)
                }
            }
        }
    }

    public func connect(
        profile: VPNProfile,
        vpnPassword: String,
        certPassword: String,
        otp: String,
        allowPromptIfMissing: Bool = false,
        secretStoreError: String? = nil,
        allowSavePassword: Bool = true,
        isAutomaticLaunch: Bool = false
    ) {
        guard !updateInstallationInProgress else { return }
        if activeSessionID != nil || state.isUncertain {
            let err = VPNError.unknown("Сначала остановите или проверьте текущий сеанс VPN")
            logBuffer.append(err.displayMessage)
            return
        }
        cancelPendingRetry()
        reconnectAttempt = 0
        primaryFailureCount = 0
        useBackupServerForAttempt = false
        isUsingBackupServer = false
        activeServerAddress = nil
        interactiveAuthPromptCount = 0
        pendingPasswordToSave = nil
        allowEmptyPasswordForCurrentAttempt = false
        currentAllowSavePassword = allowSavePassword
        currentCertPasswordForAttempt = certPassword

        let needsPreConnectPrompt = allowPromptIfMissing
            && credentialPrompter != nil
            && vpnPassword.isEmpty
            && (secretStoreError != nil
                || profile.clientCertificateSource == .none
                || !profile.username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

        if needsPreConnectPrompt {
            switch ConnectionValidator.validate(profile, requireCertificateExistence: false) {
            case .failure(let err):
                shouldStayConnected = false
                clearSecretsInMemory()
                state = .error(err)
                logBuffer.append(err.displayMessage)
                return
            case .success:
                break
            }
            let generation = UUID()
            activeGeneration = generation
            activeProfile = profile
            connectedProfileName = profile.name
            activeServerAddress = profile.server
            state = .connecting
            let reason: CredentialPromptReason = secretStoreError != nil ? .secretStoreUnavailable : .missingPassword
            let message = secretStoreError.map { L10n.tr("auth.prompt.reason.secretStoreUnavailable", $0) }
                ?? L10n.tr("auth.prompt.reason.missingPassword")
            let request = CredentialPromptRequest(
                profileID: profile.id,
                profileName: profile.name,
                server: profile.server,
                isAdditionalServer: false,
                username: profile.username,
                authGroup: profile.authGroup,
                mode: .password,
                reason: reason,
                message: message,
                isError: secretStoreError != nil,
                requiresPassword: true,
                requiresOTP: false,
                allowSavePassword: allowSavePassword,
                defaultSavePassword: profile.rememberPasswords,
                attemptNumber: 1,
                maxAttempts: maxInteractiveAuthPrompts
            )
            promptForCredentialsAndConnect(
                generation: generation,
                profile: profile,
                certPassword: certPassword,
                initialOTP: otp,
                request: request
            )
            return
        }

        startConnectAttempt(
            profile: profile,
            vpnPassword: vpnPassword,
            certPassword: certPassword,
            otp: otp,
            isRetry: false,
            isAutomaticLaunch: isAutomaticLaunch
        )
    }

    private func promptForCredentialsAndConnect(
        generation: UUID,
        profile: VPNProfile,
        certPassword: String,
        initialOTP: String,
        request: CredentialPromptRequest
    ) {
        guard let prompter = credentialPrompter else {
            shouldStayConnected = false
            clearSecretsInMemory()
            state = .disconnected
            return
        }
        Task { @MainActor [weak self] in
            let response = await prompter(request)
            guard let self, self.activeGeneration == generation else { return }
            guard let response, !response.cancelled else {
                self.shouldStayConnected = false
                self.clearSecretsInMemory()
                self.connectedProfileName = nil
                self.activeServerAddress = nil
                self.state = .disconnected
                self.logBuffer.append(L10n.tr("log.cancelled"))
                return
            }
            let enteredPassword = response.vpnPassword ?? ""
            if enteredPassword.isEmpty {
                self.allowEmptyPasswordForCurrentAttempt = true
            }
            if response.savePassword && !enteredPassword.isEmpty && request.allowSavePassword {
                self.pendingPasswordToSave = (profile.id, enteredPassword)
            }
            let effectiveOTP = (response.otp?.isEmpty == false) ? (response.otp ?? "") : initialOTP
            self.startConnectAttempt(
                profile: profile,
                vpnPassword: enteredPassword,
                certPassword: certPassword,
                otp: effectiveOTP,
                isRetry: false
            )
        }
    }

    private func startConnectAttempt(
        profile: VPNProfile,
        vpnPassword: String,
        certPassword: String,
        otp: String,
        isRetry: Bool,
        isAutomaticLaunch: Bool = false
    ) {
        switch ConnectionValidator.validate(profile, requireCertificateExistence: false) {
        case .success(let params):
            // AUD-11: Validate UTF-8 lengths & NUL bytes before sending over XPC
            switch ConnectionValidator.validateSecrets(
                vpnPassword: vpnPassword,
                certPassword: certPassword,
                otp: otp
            ) {
            case .success:
                continueConnectAttempt(
                    profile: profile,
                    params: params,
                    vpnPassword: vpnPassword,
                    certPassword: certPassword,
                    otp: otp,
                    isRetry: isRetry,
                    isAutomaticLaunch: isAutomaticLaunch
                )
            case .failure(let err):
                shouldStayConnected = false
                clearSecretsInMemory()
                state = .error(err)
                logBuffer.append(err.displayMessage)
            }
        case .failure(let err):
            shouldStayConnected = false
            clearSecretsInMemory()
            state = .error(err)
            logBuffer.append(err.displayMessage)
        }
    }

    private func continueConnectAttempt(
        profile: VPNProfile,
        params: ValidatedConnectParameters,
        vpnPassword: String,
        certPassword: String,
        otp: String,
        isRetry: Bool,
        isAutomaticLaunch: Bool = false
    ) {
        // NEW-05: Read certificate bytes in the unprivileged GUI process before IPC,
        // or select a session-only system store URI without exporting private keys.
        var effectiveProfile = profile
        var certificateData: Data? = nil
        var effectiveCertPassword = certPassword
        var selectedSystemCertURI: String? = nil
        var selectedSystemCertIsLocalMachine = false
        var keychainAttemptID: UUID? = nil
        var preparedKeychainIdentity: PreparedKeychainIdentity? = nil
        let isBackground = isRetry || isAutomaticLaunch

        switch params.clientCertificateSource {
        case .none:
            #if os(Windows)
            clearPreferredSystemCertificate(for: profile.id)
            #endif
        case .file:
            #if os(Windows)
            clearPreferredSystemCertificate(for: profile.id)
            #endif
            switch certificateLoader(params.certificatePath) {
            case .success(let data):
                certificateData = data
            case .failure(let err):
                shouldStayConnected = false
                clearSecretsInMemory()
                state = .error(err)
                logBuffer.append(err.displayMessage)
                return
            }
        case .systemStoreAuto:
            guard let provider = systemCertificateProvider else {
                shouldStayConnected = false
                clearSecretsInMemory()
                let err = VPNError.certificateError(L10n.tr("cert.system.noCandidates"))
                state = .error(err)
                logBuffer.append(err.displayMessage)
                return
            }
            let candidates: [SystemCertificateCandidate]
            switch provider.enumerateCandidates(includeLocalMachine: params.allowLocalMachineCertificateStore) {
            case .success(let list):
                candidates = list
            case .failure(let err):
                shouldStayConnected = false
                clearSecretsInMemory()
                state = .error(err)
                logBuffer.append(err.displayMessage)
                return
            }
            #if os(macOS)
            let expectedBinding = profile.systemCertificateBindingContextKey
            let storedPref = profile.systemCertificatePreference ?? loadPreferredSystemCertMap()[profile.id.uuidString]
            let resolution = SystemCertificateSelector.resolveExplicit(
                from: candidates,
                isBackground: isBackground,
                preferred: storedPref,
                expectedBindingContext: expectedBinding
            )
            let chosenCandidate: SystemCertificateCandidate
            var chosenPreference: SystemCertificatePreference?
            switch resolution {
            case .selected(let candidate):
                chosenCandidate = candidate
                chosenPreference = storedPref
            case .requiresSelection(let list), .pinnedUnavailable(_, let list):
                let unavailableMessage: String
                if case .pinnedUnavailable(let reason, _) = resolution {
                    unavailableMessage = reason.localizedDescription
                } else {
                    unavailableMessage = L10n.tr("cert.keychain.backgroundSelectionRequired")
                }
                if isBackground || useBackupServerForAttempt {
                    shouldStayConnected = false
                    clearSecretsInMemory()
                    let err = VPNError.certificateError(unavailableMessage)
                    state = .error(err)
                    logBuffer.append(err.displayMessage)
                    return
                }
                guard !list.isEmpty else {
                    shouldStayConnected = false
                    clearSecretsInMemory()
                    let err = VPNError.certificateError(unavailableMessage)
                    state = .error(err)
                    logBuffer.append(err.displayMessage)
                    return
                }
                guard let chooser = systemCertificateChooser else {
                    shouldStayConnected = false
                    clearSecretsInMemory()
                    let err = VPNError.certificateError(unavailableMessage)
                    state = .error(err)
                    logBuffer.append(err.displayMessage)
                    return
                }
                if case .pinnedUnavailable = resolution {
                    logBuffer.append(unavailableMessage)
                }
                guard let picked = chooser(list) else {
                    shouldStayConnected = false
                    clearSecretsInMemory()
                    state = .error(.userCancelled)
                    logBuffer.append(L10n.tr("cert.system.userCancelled"))
                    return
                }
                let newPref = SystemCertificatePreference(
                    candidate: picked,
                    credentialContextKey: expectedBinding
                )
                if let saver = systemCertificatePreferenceSaver {
                    if case .failure(let saveErr) = saver(profile.id, newPref) {
                        shouldStayConnected = false
                        clearSecretsInMemory()
                        state = .error(saveErr)
                        logBuffer.append(saveErr.displayMessage)
                        return
                    }
                }
                effectiveProfile.systemCertificatePreference = newPref
                chosenCandidate = picked
                chosenPreference = newPref
            case .noCandidates(let reason):
                shouldStayConnected = false
                clearSecretsInMemory()
                let err = VPNError.certificateError(reason)
                state = .error(err)
                logBuffer.append(err.displayMessage)
                return
            }

            guard let resolver = systemCertificateIdentityResolver else {
                shouldStayConnected = false
                clearSecretsInMemory()
                let err = VPNError.certificateError(L10n.tr("cert.error.helperUnsupported"))
                state = .error(err)
                logBuffer.append(err.displayMessage)
                return
            }
            switch resolver.prepareIdentity(for: chosenCandidate, preference: chosenPreference, isBackground: isBackground) {
            case .success(let prepared):
                preparedKeychainIdentity = prepared
                selectedSystemCertURI = prepared.candidate.uri
                selectedSystemCertIsLocalMachine = false
                keychainAttemptID = UUID()
                certificateData = nil
                effectiveCertPassword = ""
            case .failure(let err):
                shouldStayConnected = false
                clearSecretsInMemory()
                state = .error(err)
                logBuffer.append(err.displayMessage)
                return
            }
            #else
            let existingPreference = preferredSystemCertificate(for: profile)
            let selection = SystemCertificateSelector.select(
                from: candidates,
                allowLocalMachine: params.allowLocalMachineCertificateStore,
                isBackground: isRetry,
                preferred: existingPreference
            )
            switch selection {
            case .selected(let candidate):
                selectedSystemCertURI = candidate.uri
                selectedSystemCertIsLocalMachine = (candidate.storeScope == .localMachine)
                if let existingPreference, candidate.uri != existingPreference.uri {
                    savePreferredSystemCertificate(candidate, for: profile)
                }
            case .ambiguous(let list):
                guard let chooser = systemCertificateChooser else {
                    shouldStayConnected = false
                    clearSecretsInMemory()
                    let err = VPNError.certificateError(L10n.tr("cert.system.backgroundAmbiguous"))
                    state = .error(err)
                    logBuffer.append(err.displayMessage)
                    return
                }
                guard let picked = chooser(list) else {
                    shouldStayConnected = false
                    clearSecretsInMemory()
                    state = .error(.userCancelled)
                    logBuffer.append(L10n.tr("cert.system.userCancelled"))
                    return
                }
                selectedSystemCertURI = picked.uri
                selectedSystemCertIsLocalMachine = (picked.storeScope == .localMachine)
                savePreferredSystemCertificate(picked, for: profile)
            case .noCandidates(let reason):
                shouldStayConnected = false
                clearSecretsInMemory()
                let err = VPNError.certificateError(reason)
                state = .error(err)
                logBuffer.append(err.displayMessage)
                return
            }
            #endif
        }

        let helperStatus = loginItemService.helperDaemonStatus()
        helperDaemonStatus = helperStatus
        if helperStatus != .enabled {
            shouldStayConnected = false
            clearSecretsInMemory()
            let errMessage: String
            #if os(Windows)
            switch helperStatus {
            case .notFound:
                errMessage = L10n.tr("win.error.helperNotInstalled")
            case .notRegistered:
                errMessage = L10n.tr("win.error.helperStopped")
            default:
                errMessage = L10n.tr("win.error.helperUnavailable", helperStatus.displayText)
            }
            #else
            errMessage = L10n.tr("error.helperUnavailable", helperStatus.displayText)
            #endif
            let err = VPNError.helperUnavailable(errMessage)
            state = .error(err)
            logBuffer.append(err.displayMessage)
            return
        }

        // AUD-07: Do NOT wait indefinitely for network when autoReconnect is disabled on manual connect
        if !isNetworkAvailable {
            if !autoReconnect {
                shouldStayConnected = false
                clearSecretsInMemory()
                let err = VPNError.networkError("Нет подключения к сети")
                state = .error(err)
                logBuffer.append(err.displayMessage)
                return
            }
            shouldStayConnected = true
            activeProfile = effectiveProfile
            activeCredentials = (vpnPassword, effectiveCertPassword)
            state = .waitingForNetwork(attempt: reconnectAttempt)
            logBuffer.append("Нет сети — ожидание подключения...")
            return
        }

        let generation = UUID()
        let sessionID = UUID()
        let hasBackup = !params.backupServer.isEmpty
        let usingBackup = useBackupServerForAttempt && hasBackup
        let effectiveServer = usingBackup ? params.backupServer : params.server
        let effectiveParams = ValidatedConnectParameters(
            server: effectiveServer,
            backupServer: params.backupServer,
            port: params.port,
            protocolName: params.protocolName,
            username: params.username,
            authGroup: params.authGroup,
            certificatePath: params.certificatePath,
            clientCertificateSource: params.clientCertificateSource,
            allowLocalMachineCertificateStore: params.clientCertificateSource == .systemStoreAuto ? selectedSystemCertIsLocalMachine : false,
            mtu: params.mtu,
            routingMode: params.routingMode,
            customIncludeRoutes: params.customIncludeRoutes,
            customExcludeRoutes: params.customExcludeRoutes,
            customDNSDomains: params.customDNSDomains,
            allowExtraDNSServerRoutes: params.allowExtraDNSServerRoutes
        )

        activeGeneration = generation
        activeSessionID = sessionID
        activeProfile = effectiveProfile
        // Retain credentials while reconnect, primary failover, or interactive OTP retry may need them.
        activeCredentials = (autoReconnect || (hasBackup && !usingBackup) || credentialPrompter != nil) ? (vpnPassword, effectiveCertPassword) : nil
        shouldStayConnected = autoReconnect
        connectedProfileName = effectiveProfile.name
        activeServerAddress = effectiveServer
        isUsingBackupServer = usingBackup
        state = .connecting

        let secretsToRedact = [vpnPassword, effectiveCertPassword, otp]
        if isRetry {
            let serverLabel = usingBackup ? L10n.tr("log.connect.backup", effectiveServer) : effectiveServer
            logBuffer.append(L10n.tr("log.connect.retry", serverLabel, reconnectAttempt), redacting: secretsToRedact)
        } else {
            logBuffer.append(L10n.tr("log.connect.start", effectiveServer), redacting: secretsToRedact)
        }

        let request = effectiveParams.toRequest(
            sessionID: sessionID,
            systemCertificateURI: selectedSystemCertURI,
            keychainAttemptID: keychainAttemptID,
            clientCertificateChainPEM: preparedKeychainIdentity?.publicChainPEM
        )
        let credentials = TypedCredentials(
            vpnPassword: vpnPassword,
            certPassword: effectiveCertPassword,
            otp: otp,
            certificateData: certificateData
        )

        Task { [weak self] in
            guard let self else { return }
            // VPN-03: Check helper capability BEFORE starting a coexistence, system-cert, or interactive-auth session.
            let needsSystemCert = (params.clientCertificateSource == .systemStoreAuto)
            let hasPrompter = (self.credentialPrompter != nil)
            var helperSupportsInteractiveAuth = false
            if params.routingMode.isCoexistence || needsSystemCert || hasPrompter {
                let health = await self.sessionClient.healthCheck()
                guard self.activeGeneration == generation else { return }
                switch health {
                case .success(let msg):
                    helperSupportsInteractiveAuth = VPNHelperConstants.supportsInteractiveAuth(healthMessage: msg)
                    #if os(macOS)
                    let supportsCert = VPNHelperConstants.supportsMacOSKeychainCert(healthMessage: msg)
                    #else
                    let supportsCert = VPNHelperConstants.supportsSystemCertStore(healthMessage: msg)
                    #endif
                    if needsSystemCert && !supportsCert {
                        self.activeSessionID = nil
                        self.shouldStayConnected = false
                        self.clearSecretsInMemory()
                        let err = VPNError.helperUnavailable(L10n.tr("cert.error.helperUnsupported"))
                        self.state = .error(err)
                        self.logBuffer.append(err.displayMessage)
                        return
                    }
                    if params.routingMode.isCoexistence {
                        let needsStrictDNS = (params.routingMode == .customRoutes && !params.allowExtraDNSServerRoutes)
                        let supported: Bool
                        if needsStrictDNS {
                            supported = VPNHelperConstants.supportsStrictDNSRoutes(healthMessage: msg)
                        } else if params.routingMode == .customRoutes {
                            supported = VPNHelperConstants.supportsCustomRoutes(healthMessage: msg)
                        } else {
                            supported = VPNHelperConstants.supportsCoexistence(healthMessage: msg)
                        }
                        if !supported {
                            self.activeSessionID = nil
                            self.shouldStayConnected = false
                            self.clearSecretsInMemory()
                            let errKey = needsStrictDNS ? "error.helperStrictDNSUnsupported" : "error.helperIncompatibleMode"
                            let err = VPNError.helperUnavailable(L10n.tr(errKey))
                            self.state = .error(err)
                            self.logBuffer.append(err.displayMessage)
                            return
                        }
                    }
                case .failure(let err):
                    if params.routingMode.isCoexistence || needsSystemCert {
                        self.activeSessionID = nil
                        self.shouldStayConnected = false
                        self.clearSecretsInMemory()
                        self.state = .error(err)
                        self.logBuffer.append(L10n.tr("log.helperCapCheckFailed", err.displayMessage))
                        return
                    }
                    helperSupportsInteractiveAuth = false
                }
            }

            final class PasswordChangeTracker {
                var handledFormIDs: Set<String> = []
                var submitted: (profileID: UUID, newPassword: String, shouldSave: Bool)? = nil
            }
            let changeTracker = PasswordChangeTracker()
            var challengePollTask: Task<Void, Never>? = nil
            if helperSupportsInteractiveAuth, let prompter = self.credentialPrompter {
                challengePollTask = Task { @MainActor [weak self] in
                    while !Task.isCancelled {
                        try? await Task.sleep(nanoseconds: 120_000_000)
                        guard !Task.isCancelled, let self, self.activeGeneration == generation else { break }
                        guard case .success(let snap) = await self.sessionClient.queryStatus(sessionID: sessionID),
                              let challenge = snap.pendingAuthChallenge,
                              !changeTracker.handledFormIDs.contains(challenge.formID) else {
                            continue
                        }
                        changeTracker.handledFormIDs.insert(challenge.formID)
                        if challenge.kind == .unsupported {
                            let cancelResp = AuthFormChallengeResponse(
                                sessionID: sessionID,
                                attemptID: challenge.attemptID,
                                formID: challenge.formID,
                                cancelled: true
                            )
                            _ = await self.sessionClient.submitAuthChallenge(cancelResp)
                            self.logBuffer.append(L10n.tr("auth.prompt.error.unsupportedGatewayForm"))
                            continue
                        }
                        let mode: CredentialPromptMode
                        let reason: CredentialPromptReason
                        switch challenge.kind {
                        case .passwordChange:
                            mode = .passwordChange
                            reason = .passwordChange
                        case .otp:
                            mode = .otp
                            reason = .otpRequired
                        default:
                            mode = .password
                            reason = challenge.error.isEmpty ? .missingPassword : .invalidPassword
                        }
                        let displayMsg = !challenge.error.isEmpty
                            ? challenge.error
                            : (!challenge.message.isEmpty ? challenge.message : challenge.banner)
                        let promptReq = CredentialPromptRequest(
                            profileID: profile.id,
                            profileName: profile.name,
                            server: effectiveServer,
                            isAdditionalServer: usingBackup,
                            username: profile.username,
                            authGroup: profile.authGroup,
                            mode: mode,
                            reason: reason,
                            message: displayMsg.isEmpty ? nil : displayMsg,
                            isError: !challenge.error.isEmpty,
                            requiresPassword: mode != .otp,
                            requiresOTP: mode == .otp,
                            allowSavePassword: mode != .otp && self.currentAllowSavePassword,
                            defaultSavePassword: mode != .otp && profile.rememberPasswords,
                            attemptNumber: challenge.sequence,
                            maxAttempts: self.maxInteractiveAuthPrompts
                        )
                        let reply = await prompter(promptReq)
                        guard !Task.isCancelled, self.activeGeneration == generation else { break }
                        guard let reply, !reply.cancelled else {
                            let cancelResp = AuthFormChallengeResponse(
                                sessionID: sessionID,
                                attemptID: challenge.attemptID,
                                formID: challenge.formID,
                                cancelled: true
                            )
                            _ = await self.sessionClient.submitAuthChallenge(cancelResp)
                            self.cancel()
                            break
                        }
                        var fieldValues: [String: String] = [:]
                        if mode == .passwordChange {
                            let newPw = reply.newPassword ?? ""
                            let confPw = reply.confirmNewPassword ?? ""
                            let currPw = reply.vpnPassword ?? ""
                            guard !newPw.isEmpty, newPw == confPw else {
                                let cancelResp = AuthFormChallengeResponse(
                                    sessionID: sessionID,
                                    attemptID: challenge.attemptID,
                                    formID: challenge.formID,
                                    cancelled: true
                                )
                                _ = await self.sessionClient.submitAuthChallenge(cancelResp)
                                self.logBuffer.append(L10n.tr("auth.prompt.error.mismatch"))
                                continue
                            }
                            for field in challenge.fields {
                                switch field.role {
                                case .currentPassword: fieldValues[field.name] = currPw
                                case .newPassword: fieldValues[field.name] = newPw
                                case .confirmPassword: fieldValues[field.name] = confPw
                                default: break
                                }
                            }
                            changeTracker.submitted = (profile.id, newPw, reply.savePassword || profile.rememberPasswords)
                        } else if mode == .otp {
                            let otpVal = reply.otp ?? ""
                            for field in challenge.fields where field.role == .otp {
                                fieldValues[field.name] = otpVal
                            }
                        } else {
                            let pwVal = reply.vpnPassword ?? ""
                            for field in challenge.fields {
                                switch field.role {
                                case .username: fieldValues[field.name] = profile.username
                                case .password: fieldValues[field.name] = pwVal
                                default: break
                                }
                            }
                            if reply.savePassword && !pwVal.isEmpty && self.currentAllowSavePassword {
                                self.pendingPasswordToSave = (profile.id, pwVal)
                            }
                        }
                        let challengeResp = AuthFormChallengeResponse(
                            sessionID: sessionID,
                            attemptID: challenge.attemptID,
                            formID: challenge.formID,
                            cancelled: false,
                            fieldValues: fieldValues
                        )
                        _ = await self.sessionClient.submitAuthChallenge(challengeResp)
                    }
                }
            }

            self.stopActiveSigningTask()
            if let prepared = preparedKeychainIdentity, let attemptID = keychainAttemptID {
                let signClient = self.sessionClient
                let expectedURI = prepared.candidate.uri
                let signer = prepared.sign
                self.activeSigningTask = Task { @MainActor [weak self] in
                    while !Task.isCancelled {
                        guard let self, self.activeGeneration == generation else { break }
                        let waitRes = await signClient.awaitKeychainSignRequest(sessionID: sessionID, attemptID: attemptID)
                        guard !Task.isCancelled, self.activeGeneration == generation else { break }
                        switch waitRes {
                        case .success(let maybeReq):
                            guard let req = maybeReq else {
                                if self.activeSessionID == nil { return }
                                continue
                            }
                            guard req.sessionID == sessionID,
                                  req.attemptID == attemptID,
                                  req.certificateURI == expectedURI,
                                  Date() <= req.expiresAt else {
                                let reject = KeychainSignResponse(
                                    sessionID: req.sessionID,
                                    attemptID: req.attemptID,
                                    requestID: req.requestID,
                                    errorCode: .cancelled,
                                    errorMessage: L10n.tr("cert.system.userCancelled")
                                )
                                _ = await signClient.submitKeychainSignResponse(reject)
                                continue
                            }
                            let signResult = await Task.detached(priority: .userInitiated) {
                                signer(req.algorithm, req.inputKind, req.payload)
                            }.value
                            guard !Task.isCancelled, self.activeGeneration == generation else { break }
                            let resp = KeychainSignResponse(
                                sessionID: sessionID,
                                attemptID: attemptID,
                                requestID: req.requestID,
                                signature: signResult.signature,
                                errorCode: signResult.errorCode,
                                errorMessage: signResult.errorMessage
                            )
                            _ = await signClient.submitKeychainSignResponse(resp)
                        case .failure:
                            if self.activeSessionID == nil { return }
                            try? await Task.sleep(nanoseconds: 100_000_000)
                        }
                    }
                }
            }

            let outcome = await self.sessionClient.startSession(request: request, credentials: credentials)
            challengePollTask?.cancel()

            // AUD-02 / NEW-03: Late reply after cancel/supersede — stop late session without touching newer session
            guard self.activeGeneration == generation else {
                switch outcome {
                case .started(let lateSnapshot):
                    let lateID = lateSnapshot.sessionID ?? sessionID
                    let stopRes = await self.sessionClient.stopSession(sessionID: lateID)
                    switch stopRes {
                    case .success:
                        await self.finalizeStoppedSession(sessionID: lateID, generation: generation, allowWhenIdle: true)
                    case .failure(let stopErr):
                        if self.activeSessionID == nil {
                            self.activeSessionID = lateID
                            self.state = .uncertain(
                                sessionID: lateID,
                                reason: "Опоздавший сеанс не удалось остановить: \(stopErr.displayMessage)"
                            )
                            self.logBuffer.append("Не удалось остановить опоздавший сеанс: \(stopErr.displayMessage)")
                        }
                    }
                case .uncertainAfterSend:
                    if self.activeSessionID == nil {
                        let stopRes = await self.sessionClient.stopSession(sessionID: sessionID)
                        switch stopRes {
                        case .success:
                            await self.finalizeStoppedSession(sessionID: sessionID, generation: generation, allowWhenIdle: true)
                        case .failure(let stopErr):
                            self.activeSessionID = sessionID
                            self.state = .uncertain(
                                sessionID: sessionID,
                                reason: "Опоздавший сеанс с неизвестным статусом не остановлен: \(stopErr.displayMessage)"
                            )
                        }
                    }
                case .preSendFailure, .confirmedRejection:
                    break
                }
                return
            }

            switch outcome {
            case .started(let snapshot):
                self.helperCleanupWarning = snapshot.cleanupWarning
                self.appliedPolicy = snapshot.appliedPolicy
                self.lastServerOffer = snapshot.serverOffer
                self.policyStatusText = snapshot.policyStatus
                let verifyResult = await self.verifyOffMainActor(snapshot: snapshot, retryOnInitialConnect: true)
                guard self.activeGeneration == generation else { return }
                let verified: VerifiedTunnelInfo
                switch verifyResult {
                case .success(let info):
                    verified = info
                case .failure(let verifyErr):
                    self.stopActiveSigningTask()
                    let stopRes = await self.sessionClient.stopSession(sessionID: sessionID)
                    guard self.activeGeneration == generation else { return }
                    self.shouldStayConnected = false
                    self.clearSecretsInMemory()
                    let reportedIface = snapshot.interfaceName ?? "none"
                    let reportedIP = snapshot.ipAddress ?? "none"
                    switch stopRes {
                    case .success:
                        await self.finalizeStoppedSession(sessionID: sessionID, generation: generation)
                        guard self.activeGeneration == generation else { return }
                        self.activeSessionID = nil
                        self.appliedPolicy = nil
                        self.lastServerOffer = nil
                        self.policyStatusText = nil
                        self.state = .error(verifyErr)
                        self.logBuffer.append(
                            "\(verifyErr.displayMessage) (iface=\(reportedIface), ip=\(reportedIP))",
                            redacting: secretsToRedact
                        )
                    case .failure(let stopErr):
                        self.activeSessionID = sessionID
                        let reason = "\(verifyErr.displayMessage) (iface=\(reportedIface), ip=\(reportedIP)), \(L10n.tr("error.stopUnsuccessful", stopErr.displayMessage))"
                        self.state = .uncertain(sessionID: sessionID, reason: reason)
                        self.logBuffer.append(reason, redacting: secretsToRedact)
                    }
                    return
                }
                guard self.activeGeneration == generation else { return }

                self.reconnectAttempt = 0
                if snapshot.passwordChangedConfirmed, let changed = changeTracker.submitted {
                    self.pendingPasswordToSave = nil
                    self.activeCredentials = (changed.newPassword, certPassword)
                    self.logBuffer.append(L10n.tr("auth.prompt.log.passwordChanged"))
                    if changed.shouldSave, let saver = self.passwordSaver {
                        if case .failure(let saveErr) = saver(changed.profileID, changed.newPassword) {
                            let warn = L10n.tr("auth.prompt.error.secretSaveFailed", saveErr.displayMessage)
                            self.helperCleanupWarning = self.helperCleanupWarning.map { "\($0) \(warn)" } ?? warn
                            self.logBuffer.append(warn, redacting: secretsToRedact + [changed.newPassword])
                        }
                    }
                } else if let pendingSave = self.pendingPasswordToSave {
                    self.pendingPasswordToSave = nil
                    if let saver = self.passwordSaver {
                        if case .failure(let saveErr) = saver(pendingSave.profileID, pendingSave.password) {
                            let warn = L10n.tr("auth.prompt.error.secretSaveFailed", saveErr.displayMessage)
                            self.helperCleanupWarning = self.helperCleanupWarning.map { "\($0) \(warn)" } ?? warn
                            self.logBuffer.append(warn, redacting: secretsToRedact + [pendingSave.password])
                        }
                    }
                }
                if !self.autoReconnect {
                    self.clearSecretsInMemory()
                }
                let session = VerifiedSession(
                    sessionID: sessionID,
                    profileName: profile.name,
                    interfaceName: verified.interfaceName,
                    ipAddress: verified.ipAddress,
                    ip6Address: verified.ip6Address,
                    routes: verified.routes,
                    excludeRoutes: verified.excludeRoutes,
                    dnsServers: verified.dnsServers,
                    splitDNSDomains: verified.splitDNS,
                    routingMode: snapshot.routingMode,
                    serverAddress: effectiveServer,
                    isBackupServer: usingBackup,
                    connectedAt: self.clock.now()
                )
                self.state = .connected(session)
                let serverTag = usingBackup ? " [\(L10n.tr("log.connect.backup", effectiveServer))]" : ""
                self.logBuffer.append(
                    "Подключено: \(verified.interfaceName) (\(verified.ipAddress))\(serverTag), маршрутов: \(verified.routes.count)",
                    redacting: secretsToRedact
                )

            case .preSendFailure(let err), .confirmedRejection(let err):
                self.stopActiveSigningTask()
                #if os(Windows)
                if case .certificateError = err, params.clientCertificateSource == .systemStoreAuto {
                    self.clearPreferredSystemCertificate(for: profile.id)
                }
                #endif
                if let changed = changeTracker.submitted {
                    if case .success(let statusSnap) = await self.sessionClient.queryStatus(sessionID: sessionID),
                       statusSnap.passwordChangedConfirmed {
                        self.activeCredentials = (changed.newPassword, certPassword)
                        let note = L10n.tr("auth.prompt.log.passwordChangedLaterFailed")
                        self.helperCleanupWarning = note
                        self.logBuffer.append(note)
                        if changed.shouldSave, let saver = self.passwordSaver {
                            if case .failure(let saveErr) = saver(changed.profileID, changed.newPassword) {
                                let warn = L10n.tr("auth.prompt.error.secretSaveFailed", saveErr.displayMessage)
                                self.helperCleanupWarning = "\(note) \(warn)"
                                self.logBuffer.append(warn, redacting: secretsToRedact + [changed.newPassword])
                            }
                        }
                    }
                }
                if !helperSupportsInteractiveAuth,
                   case .authenticationFailed(let rawMsg) = err {
                    let lower = rawMsg.lowercased()
                    if lower.contains("expired") || lower.contains("change password") || lower.contains("истек") {
                        self.logBuffer.append(L10n.tr("auth.prompt.error.helperNoInteractiveAuth"))
                    }
                }
                if case .confirmedRejection = outcome, Self.isAnotherSessionActiveError(err) {
                    self.activeSessionID = nil
                    let recovery = await self.recoverActiveSessionIfNeeded()
                    guard self.activeGeneration == generation else { return }
                    if recovery == .recovered { return }
                }
                self.handleConnectFailure(err, secretsToRedact: secretsToRedact)

            case .uncertainAfterSend(let reason):
                // AUD-02: Retain sessionID, transition to uncertain, immediately query helper status
                self.stopActiveSigningTask()
                self.shouldStayConnected = false
                self.clearSecretsInMemory()
                self.state = .uncertain(sessionID: sessionID, reason: reason)
                self.logBuffer.append("Неопределённый результат XPC: \(reason)", redacting: secretsToRedact)
                await self.checkUncertainSession()
            }
        }
    }

    private static func isAnotherSessionActiveError(_ err: VPNError) -> Bool {
        let msg = err.displayMessage
        return msg.contains("Другая активная VPN-сессия") || msg.contains("Другой управляемый сеанс VPN")
    }

    private func handleConnectFailure(_ err: VPNError, secretsToRedact: [String]) {
        activeSessionID = nil
        logBuffer.append(L10n.tr("error.display", err.displayMessage), redacting: secretsToRedact)

        // Never fail over to Additional server on authentication/OTP failures; prompt interactively when supported.
        let isAuthOrOTP: Bool
        switch err {
        case .authenticationFailed, .otpRequired: isAuthOrOTP = true
        default: isAuthOrOTP = false
        }
        if isAuthOrOTP,
           let prompter = credentialPrompter,
           interactiveAuthPromptCount < maxInteractiveAuthPrompts,
           let profile = activeProfile {
            interactiveAuthPromptCount += 1
            let attempt = interactiveAuthPromptCount
            let generation = activeGeneration
            let usingAdditional = useBackupServerForAttempt
            let effectiveServer = activeServerAddress ?? profile.server
            let retainedVPN = activeCredentials?.vpnPassword ?? ""
            let retainedCert = activeCredentials?.certPassword ?? currentCertPasswordForAttempt
            let isOTP: Bool
            let msg: String
            switch err {
            case .otpRequired(let m):
                isOTP = true
                msg = m.isEmpty ? L10n.tr("auth.prompt.reason.otpRequired") : m
            case .authenticationFailed(let m):
                isOTP = false
                msg = m.isEmpty ? L10n.tr("auth.prompt.reason.invalidPassword", attempt, maxInteractiveAuthPrompts) : m
            default:
                isOTP = false
                msg = err.displayMessage
            }
            let promptReq = CredentialPromptRequest(
                profileID: profile.id,
                profileName: profile.name,
                server: effectiveServer,
                isAdditionalServer: usingAdditional,
                username: profile.username,
                authGroup: profile.authGroup,
                mode: isOTP ? .otp : .password,
                reason: isOTP ? .otpRequired : .invalidPassword,
                message: msg,
                isError: true,
                requiresPassword: !isOTP,
                requiresOTP: isOTP,
                allowSavePassword: !isOTP && currentAllowSavePassword,
                defaultSavePassword: !isOTP && profile.rememberPasswords,
                attemptNumber: attempt,
                maxAttempts: maxInteractiveAuthPrompts
            )
            state = .connecting
            Task { @MainActor [weak self] in
                let response = await prompter(promptReq)
                guard let self, self.activeGeneration == generation else { return }
                guard let response, !response.cancelled else {
                    self.shouldStayConnected = false
                    self.clearSecretsInMemory()
                    self.connectedProfileName = nil
                    self.activeServerAddress = nil
                    self.state = .disconnected
                    self.logBuffer.append(L10n.tr("log.cancelled"))
                    return
                }
                let nextVPN = isOTP ? retainedVPN : (response.vpnPassword ?? "")
                let nextOTP = isOTP ? (response.otp ?? "") : ""
                if !isOTP {
                    self.allowEmptyPasswordForCurrentAttempt = nextVPN.isEmpty
                    if response.savePassword && !nextVPN.isEmpty && promptReq.allowSavePassword {
                        self.pendingPasswordToSave = (profile.id, nextVPN)
                    } else {
                        self.pendingPasswordToSave = nil
                    }
                }
                self.startConnectAttempt(
                    profile: profile,
                    vpnPassword: nextVPN,
                    certPassword: retainedCert,
                    otp: nextOTP,
                    isRetry: false
                )
            }
            return
        }

        let backup = activeProfile?.backupServer.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if err.isRetryable && !useBackupServerForAttempt && !backup.isEmpty {
            primaryFailureCount += 1
            if primaryFailureCount >= primaryFailoverThreshold {
                // AUD2-06 (T32) & AUD3-06 (T44): Require explicit consent bound to the exact full context.
                if let profile = activeProfile, let creds = activeCredentials {
                    let hasSecrets = !creds.vpnPassword.isEmpty || !creds.certPassword.isEmpty
                    let requiresConsent = hasSecrets || profile.clientCertificateSource == .systemStoreAuto
                    if requiresConsent && !profile.isBackupCredentialsConsentValid {
                        shouldStayConnected = false
                        reconnectAttempt = 0
                        primaryFailureCount = 0
                        useBackupServerForAttempt = false
                        isUsingBackupServer = false
                        clearSecretsInMemory()
                        let consentErr = VPNError.authenticationFailed(L10n.tr("error.backupCredentialsNotConfirmed", backup))
                        state = .error(consentErr)
                        logBuffer.append(consentErr.displayMessage)
                        return
                    }
                    useBackupServerForAttempt = true
                    isUsingBackupServer = true
                    reconnectAttempt = 0
                    logBuffer.append(L10n.tr("log.backupFailover", primaryFailureCount, backup))
                    startConnectAttempt(
                        profile: profile,
                        vpnPassword: creds.vpnPassword,
                        certPassword: creds.certPassword,
                        otp: "",
                        isRetry: true
                    )
                    return
                }
            } else {
                scheduleNextRetry(forcePrimaryFailoverRetry: true)
                return
            }
        }

        if err.isRetryable && shouldStayConnected && autoReconnect {
            scheduleNextRetry(forcePrimaryFailoverRetry: false)
        } else {
            let wasUsingAdditional = useBackupServerForAttempt
            shouldStayConnected = false
            reconnectAttempt = 0
            primaryFailureCount = 0
            useBackupServerForAttempt = false
            clearSecretsInMemory()
            if wasUsingAdditional && err.isRetryable {
                let bothErr = VPNError.networkError(L10n.tr("error.bothServersUnavailable", err.displayMessage))
                state = .error(bothErr)
                logBuffer.append(bothErr.displayMessage, redacting: secretsToRedact)
            } else {
                state = .error(err)
            }
        }
    }

    private func scheduleNextRetry(forcePrimaryFailoverRetry: Bool = false) {
        guard (shouldStayConnected && autoReconnect) || forcePrimaryFailoverRetry else {
            shouldStayConnected = false
            reconnectAttempt = 0
            clearSecretsInMemory()
            state = .disconnected
            return
        }

        guard let delay = retryPolicy.nextDelay(forAttempt: reconnectAttempt) else {
            let wasUsingAdditional = useBackupServerForAttempt
            shouldStayConnected = false
            useBackupServerForAttempt = false
            clearSecretsInMemory()
            let err: VPNError
            if wasUsingAdditional {
                err = .networkError(L10n.tr("error.bothServersUnavailable", "max retries (\(retryPolicy.maxAttempts))"))
            } else {
                err = .networkError("Превышено число попыток переподключения (\(retryPolicy.maxAttempts))")
            }
            state = .error(err)
            logBuffer.append(err.displayMessage)
            return
        }

        if !isNetworkAvailable {
            state = .waitingForNetwork(attempt: reconnectAttempt)
            logBuffer.append("Ожидание восстановления сети...")
            return
        }

        let attemptNumber = reconnectAttempt + 1
        reconnectAttempt = attemptNumber
        let retryDate = clock.now().addingTimeInterval(TimeInterval(delay))
        state = .waitingForRetry(attempt: attemptNumber, nextRetryAt: retryDate)
        logBuffer.append("Повторная попытка \(attemptNumber)/\(retryPolicy.maxAttempts) через \(delay) сек...")

        let generation = activeGeneration
        retryTask?.cancel()
        retryTask = Task { [weak self] in
            guard let self else { return }
            do {
                try await self.clock.sleep(seconds: delay)
            } catch {
                return
            }
            guard !Task.isCancelled else { return }
            await MainActor.run {
                guard self.activeGeneration == generation,
                      (self.shouldStayConnected && self.autoReconnect) || forcePrimaryFailoverRetry,
                      !self.state.isConnected,
                      self.activeSessionID == nil else { return }

                guard self.isNetworkAvailable else {
                    self.state = .waitingForNetwork(attempt: self.reconnectAttempt)
                    return
                }
                guard let profile = self.activeProfile,
                      let creds = self.activeCredentials else {
                    self.shouldStayConnected = false
                    self.state = .disconnected
                    return
                }
                self.startConnectAttempt(
                    profile: profile,
                    vpnPassword: creds.vpnPassword,
                    certPassword: creds.certPassword,
                    otp: "",
                    isRetry: true
                )
            }
        }
    }

    public func cancel() {
        let oldSessionID = activeSessionID
        let generation = UUID()
        activeGeneration = generation
        shouldStayConnected = false
        cancelPendingRetry()
        stopActiveSigningTask()
        reconnectAttempt = 0
        primaryFailureCount = 0
        useBackupServerForAttempt = false
        isUsingBackupServer = false
        activeServerAddress = nil
        onCancelActivePrompt?()
        clearSecretsInMemory()

        if let oldSessionID {
            state = .disconnecting
            Task { [weak self] in
                guard let self else { return }
                let res = await self.sessionClient.stopSession(sessionID: oldSessionID)
                guard self.activeGeneration == generation else { return }
                switch res {
                case .success:
                    await self.refreshCleanupWarningAfterStop(sessionID: oldSessionID, generation: generation)
                    guard self.activeGeneration == generation else { return }
                    self.activeSessionID = nil
                    self.connectedProfileName = nil
                    self.state = .disconnected
                    self.logBuffer.append(L10n.tr("log.cancelled"))
                case .failure(let err):
                    self.activeSessionID = oldSessionID
                    self.state = .uncertain(
                        sessionID: oldSessionID,
                        reason: "Не удалось подтвердить остановку отменённого сеанса: \(err.displayMessage)"
                    )
                    self.logBuffer.append("Не удалось остановить отменённый сеанс: \(err.displayMessage)")
                }
            }
        } else {
            connectedProfileName = nil
            state = .disconnected
            logBuffer.append("Подключение отменено")
        }
    }

    public func disconnect() {
        shouldStayConnected = false
        cancelPendingRetry()
        stopActiveSigningTask()
        reconnectAttempt = 0
        primaryFailureCount = 0
        useBackupServerForAttempt = false
        isUsingBackupServer = false
        activeServerAddress = nil
        onCancelActivePrompt?()
        clearSecretsInMemory()

        guard let sessionID = activeSessionID else {
            activeGeneration = UUID()
            connectedProfileName = nil
            state = .disconnected
            return
        }

        let generation = UUID()
        activeGeneration = generation
        state = .disconnecting

        Task { [weak self] in
            guard let self else { return }
            let result = await self.sessionClient.stopSession(sessionID: sessionID)
            guard self.activeGeneration == generation else { return }

            switch result {
            case .success:
                await self.refreshCleanupWarningAfterStop(sessionID: sessionID, generation: generation)
                guard self.activeGeneration == generation else { return }
                self.activeSessionID = nil
                self.connectedProfileName = nil
                self.appliedPolicy = nil
                self.lastServerOffer = nil
                self.policyStatusText = nil
                self.state = .disconnected
                if self.helperCleanupWarning != nil {
                    self.logBuffer.append(L10n.tr("status.disconnectedCleanupWarning"))
                } else {
                    self.logBuffer.append(L10n.tr("log.disconnected"))
                }
            case .failure(let err):
                self.activeSessionID = sessionID
                self.state = .uncertain(
                    sessionID: sessionID,
                    reason: "Не удалось отключить VPN: \(err.displayMessage)"
                )
                self.logBuffer.append("Не удалось отключить VPN: \(err.displayMessage)")
            }
        }
    }

    /// NEW-13: Reports the real stop result so AppDelegate never confirms quit on stop failure/timeout.
    public func disconnectForTermination(completion: @escaping @MainActor (Result<Void, VPNError>) -> Void) {
        shouldStayConnected = false
        cancelPendingRetry()
        stopActiveSigningTask()
        reconnectAttempt = 0
        primaryFailureCount = 0
        useBackupServerForAttempt = false
        isUsingBackupServer = false
        activeServerAddress = nil
        onCancelActivePrompt?()
        clearSecretsInMemory()

        guard let sessionID = activeSessionID else {
            completion(.success(()))
            return
        }

        let generation = UUID()
        activeGeneration = generation
        state = .disconnecting

        Task { [weak self] in
            guard let self else {
                await MainActor.run { completion(.failure(.stopFailed("Контроллер сеанса недоступен"))) }
                return
            }
            let result = await self.sessionClient.stopSession(sessionID: sessionID)
            switch result {
            case .success:
                await self.refreshCleanupWarningAfterStop(sessionID: sessionID, generation: generation)
                self.activeSessionID = nil
                self.connectedProfileName = nil
                self.state = .disconnected
                completion(.success(()))
            case .failure(let err):
                let stopErr = VPNError.stopFailed(err.displayMessage)
                self.activeSessionID = sessionID
                self.state = .uncertain(
                    sessionID: sessionID,
                    reason: "Не удалось завершить VPN при выходе: \(err.displayMessage)"
                )
                self.logBuffer.append("Ошибка остановки при выходе: \(err.displayMessage)")
                completion(.failure(stopErr))
            }
        }
    }

    public func reconnect(
        profile: VPNProfile,
        vpnPassword: String,
        certPassword: String,
        otp: String
    ) {
        cancelPendingRetry()
        stopActiveSigningTask()
        reconnectAttempt = 0

        guard let sessionID = activeSessionID else {
            connect(profile: profile, vpnPassword: vpnPassword, certPassword: certPassword, otp: otp)
            return
        }

        let generation = UUID()
        activeGeneration = generation
        state = .disconnecting

        Task { [weak self] in
            guard let self else { return }
            let result = await self.sessionClient.stopSession(sessionID: sessionID)
            guard self.activeGeneration == generation else { return }

            switch result {
            case .success:
                self.activeSessionID = nil
                self.startConnectAttempt(
                    profile: profile,
                    vpnPassword: vpnPassword,
                    certPassword: certPassword,
                    otp: otp,
                    isRetry: false
                )
            case .failure(let err):
                self.activeSessionID = sessionID
                self.state = .uncertain(
                    sessionID: sessionID,
                    reason: "Не удалось завершить текущий сеанс: \(err.displayMessage)"
                )
                self.logBuffer.append("Не удалось завершить текущий сеанс: \(err.displayMessage)")
            }
        }
    }

    /// AUD-LNX-07: Re-verifies the ACTIVE session's applied policy and generation on network/route/rule/sleep events.
    /// Never checks the UI draft profile. Stops only the owned session on confirmed policy violation without retry loops.
    public func reverifyActiveSessionOnEnvironmentChange() async {
        guard activeSessionID != nil else { return }
        switch state {
        case .connected, .uncertain:
            break
        default:
            return
        }
        await pollActiveSessionOnce()
    }

    /// AUD-01 / AUD-06 / REV-LNX-11: Non-overlapping poll respecting unified HelperSessionPhase
    /// and coalescing concurrent events into at most one follow-up poll for the same active generation.
    public func pollActiveSessionOnce() async {
        guard let initialSessionID = activeSessionID else { return }
        switch state {
        case .connected, .uncertain:
            break
        default:
            return
        }
        let initialGeneration = activeGeneration
        if isPollingInFlight {
            pendingPollGeneration = initialGeneration
            return
        }

        isPollingInFlight = true
        defer {
            isPollingInFlight = false
        }

        var currentSessionID = initialSessionID
        var currentGeneration = initialGeneration
        while true {
            await executeSinglePollCycle(sessionID: currentSessionID, generation: currentGeneration)
            guard let pendingGen = pendingPollGeneration else {
                break
            }
            if pendingGen == currentGeneration {
                pendingPollGeneration = nil
                guard activeGeneration == currentGeneration,
                      let nextSID = activeSessionID else {
                    break
                }
                switch state {
                case .connected, .uncertain:
                    currentSessionID = nextSID
                default:
                    return
                }
            } else if pendingGen == activeGeneration {
                // AUD4-LNX-08: Poll A finished, session B already replaced it and queued a poll.
                // Hand off strictly once to B without wiping B's request or overlapping.
                pendingPollGeneration = nil
                guard let nextSID = activeSessionID else {
                    break
                }
                switch state {
                case .connected, .uncertain:
                    currentGeneration = pendingGen
                    currentSessionID = nextSID
                default:
                    return
                }
            } else {
                // Pending generation is stale (already stopped/replaced).
                pendingPollGeneration = nil
                break
            }
        }
    }

    private func executeSinglePollCycle(sessionID: UUID, generation: UUID) async {
        let result = await sessionClient.queryStatus(sessionID: sessionID)
        guard activeGeneration == generation else { return }

        switch result {
        case .success(let snapshot):
            helperCleanupWarning = snapshot.cleanupWarning
            appliedPolicy = snapshot.appliedPolicy
            lastServerOffer = snapshot.serverOffer
            policyStatusText = snapshot.policyStatus
            switch snapshot.phase {
            case .starting, .authenticating, .stopping:
                // AUD-01: Helper is still active; preserve activeSessionID and stay uncertain
                if !state.isUncertain {
                    state = .uncertain(
                        sessionID: sessionID,
                        reason: "Операция выполняется в сервисе (\(snapshot.phase.rawValue))"
                    )
                }
                return

            case .connected:
                let classified = await verifyClassifiedOffMainActor(snapshot: snapshot)
                guard activeGeneration == generation else { return }
                switch classified {
                case .verified(let verified):
                    if case .connected(let current) = state {
                        if current.interfaceName != verified.interfaceName
                            || current.ipAddress != verified.ipAddress
                            || current.routes != verified.routes
                            || current.excludeRoutes != verified.excludeRoutes
                            || current.dnsServers != verified.dnsServers
                            || current.splitDNSDomains != verified.splitDNS {
                            state = .connected(VerifiedSession(
                                sessionID: current.sessionID,
                                profileName: current.profileName,
                                interfaceName: verified.interfaceName,
                                ipAddress: verified.ipAddress,
                                ip6Address: verified.ip6Address,
                                routes: verified.routes,
                                excludeRoutes: verified.excludeRoutes,
                                dnsServers: verified.dnsServers,
                                splitDNSDomains: verified.splitDNS,
                                routingMode: snapshot.routingMode,
                                serverAddress: current.serverAddress,
                                isBackupServer: current.isBackupServer,
                                connectedAt: current.connectedAt
                            ))
                        }
                    } else {
                        state = .connected(VerifiedSession(
                            sessionID: sessionID,
                            profileName: connectedProfileName ?? activeProfile?.name ?? "VPN",
                            interfaceName: verified.interfaceName,
                            ipAddress: verified.ipAddress,
                            ip6Address: verified.ip6Address,
                            routes: verified.routes,
                            excludeRoutes: verified.excludeRoutes,
                            dnsServers: verified.dnsServers,
                            splitDNSDomains: verified.splitDNS,
                            routingMode: snapshot.routingMode,
                            connectedAt: clock.now()
                        ))
                    }
                    return

                case .incompleteDiagnostics(let reason):
                    // SEC-07: Incomplete diagnostics -> uncertain, keep sessionID for next poll retry.
                    if !state.isUncertain {
                        state = .uncertain(
                            sessionID: sessionID,
                            reason: L10n.tr("log.incompleteDiagnostics", reason)
                        )
                        logBuffer.append(L10n.tr("log.incompleteDiagnostics", reason))
                    }
                    return

                case .policyViolation(let violationErr):
                    // SEC-07: Confirmed violation of mandatory route/DNS/default policy -> stop own session,
                    // never enter an automatic reconnect loop while conflict persists.
                    shouldStayConnected = false
                    clearSecretsInMemory()
                    logBuffer.append(L10n.tr("log.policyViolationStopping", violationErr.displayMessage))
                    let stopRes = await sessionClient.stopSession(sessionID: sessionID)
                    guard activeGeneration == generation else { return }
                    switch stopRes {
                    case .success:
                        await refreshCleanupWarningAfterStop(sessionID: sessionID, generation: generation)
                        guard activeGeneration == generation else { return }
                        activeSessionID = nil
                        appliedPolicy = nil
                        lastServerOffer = nil
                        policyStatusText = nil
                        state = .error(violationErr)
                    case .failure(let stopErr):
                        activeSessionID = sessionID
                        state = .uncertain(
                            sessionID: sessionID,
                            reason: "\(violationErr.displayMessage); \(stopErr.displayMessage)"
                        )
                    }
                    return
                }

            case .stopped, .failed:
                self.stopActiveSigningTask()
                activeSessionID = nil
                appliedPolicy = nil
                lastServerOffer = nil
                policyStatusText = nil
                if snapshot.phase == .stopped && !shouldStayConnected {
                    connectedProfileName = nil
                    clearSecretsInMemory()
                    state = .disconnected
                    logBuffer.append(L10n.tr(helperCleanupWarning == nil ? "log.disconnected" : "status.disconnectedCleanupWarning"))
                    return
                }
                let err = snapshot.mappedError() ?? .networkError("Туннель был прерван")
                logBuffer.append("Соединение потеряно: \(err.displayMessage)")
                if shouldStayConnected && autoReconnect && err.isRetryable {
                    scheduleNextRetry()
                } else {
                    shouldStayConnected = false
                    clearSecretsInMemory()
                    state = .error(err)
                }
            }

        case .failure(let err):
            if !state.isUncertain {
                state = .uncertain(
                    sessionID: sessionID,
                    reason: "Потеряна связь с сервисом XPC: \(err.displayMessage)"
                )
                logBuffer.append("Потеряна связь с сервисом VPN: \(err.displayMessage)")
            }
        }
    }

    public func handleNetworkStatusChanged(_ available: Bool) {
        let wasAvailable = isNetworkAvailable
        isNetworkAvailable = available

        if !available {
            if case .waitingForRetry = state {
                cancelPendingRetry()
                state = .waitingForNetwork(attempt: reconnectAttempt)
                logBuffer.append("Сеть потеряна — ожидание восстановления...")
            }
            return
        }

        if available && !wasAvailable {
            guard shouldStayConnected && autoReconnect, activeSessionID == nil else { return }
            switch state {
            case .waitingForNetwork, .waitingForRetry:
                cancelPendingRetry()
                guard let profile = activeProfile,
                      let creds = activeCredentials else {
                    state = .disconnected
                    return
                }
                logBuffer.append("Сеть восстановлена — переподключение...")
                startConnectAttempt(
                    profile: profile,
                    vpnPassword: creds.vpnPassword,
                    certPassword: creds.certPassword,
                    otp: "",
                    isRetry: true
                )
            default:
                break
            }
        }
    }

    /// AUD2-09 (T29) & AUD3-09 (T46–T47): Unified finalization after confirmed transport stop.
    /// Never assumes clean cleanup when status XPC fails, returns a foreign sessionID, or reports active phase.
    private func finalizeStoppedSession(sessionID: UUID, generation: UUID, allowWhenIdle: Bool = false) async {
        let finalStatus = await sessionClient.queryStatus(sessionID: sessionID)
        if allowWhenIdle {
            guard activeSessionID == nil else { return }
        } else {
            guard activeGeneration == generation else { return }
        }
        switch finalStatus {
        case .success(let snap):
            guard snap.sessionID == sessionID else {
                let msg = L10n.tr("status.cleanupUnconfirmedDetail", "несовпадающий идентификатор сеанса в ответе XPC")
                cleanupStatus = .unconfirmed(msg)
                helperCleanupWarning = msg
                logBuffer.append(msg)
                return
            }
            if snap.phase.isActive {
                let msg = L10n.tr("status.cleanupUnconfirmedDetail", "сеанс всё ещё отмечен активным (\(snap.phase.rawValue))")
                cleanupStatus = .unconfirmed(msg)
                helperCleanupWarning = msg
                logBuffer.append(msg)
                return
            }
            if let warning = snap.cleanupWarning, !warning.isEmpty {
                cleanupStatus = .warning(warning)
                helperCleanupWarning = warning
                logBuffer.append(warning)
            } else {
                cleanupStatus = .clean
                helperCleanupWarning = nil
            }
        case .failure(let err):
            let msg = L10n.tr("status.cleanupUnconfirmedDetail", err.displayMessage)
            cleanupStatus = .unconfirmed(msg)
            helperCleanupWarning = msg
            logBuffer.append(msg)
        }
    }

    private func refreshCleanupWarningAfterStop(sessionID: UUID, generation: UUID) async {
        await finalizeStoppedSession(sessionID: sessionID, generation: generation)
    }

    private func cancelPendingRetry() {
        retryTask?.cancel()
        retryTask = nil
    }

    private func stopActiveSigningTask() {
        activeSigningTask?.cancel()
        activeSigningTask = nil
    }

    private func startNetworkMonitoring() {
        networkMonitor.start { [weak self] available in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.handleNetworkStatusChanged(available)
                #if os(Windows)
                if self.appliedPolicy?.routingMode == .serverRoutesOnly {
                    await self.pollActiveSessionOnce()
                }
                #endif
            }
        }
    }

    private func startStatusPolling() {
        monitorTimer = Timer.scheduledTimer(withTimeInterval: pollIntervalSeconds, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.pollActiveSessionOnce()
            }
        }
    }
}
