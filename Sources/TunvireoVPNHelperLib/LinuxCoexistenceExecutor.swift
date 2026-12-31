import Foundation
import TunvireoVPNCore

/// AUD4-LNX-04: Pre-mutation baseline snapshot of systemd-resolved state for an interface.
public struct LinuxDNSBaselineSnapshot: Codable, Equatable, Sendable {
    public let wasAbsent: Bool
    public let dnsServers: [String]
    public let routeOnlyDomains: [String]
    public let searchDomains: [String]
    public let defaultRoute: Bool?
    public let interfaceIndex: Int?

    public init(
        wasAbsent: Bool,
        dnsServers: [String],
        routeOnlyDomains: [String],
        searchDomains: [String],
        defaultRoute: Bool?,
        interfaceIndex: Int?
    ) {
        self.wasAbsent = wasAbsent
        self.dnsServers = dnsServers
        self.routeOnlyDomains = routeOnlyDomains
        self.searchDomains = searchDomains
        self.defaultRoute = defaultRoute
        self.interfaceIndex = interfaceIndex
    }
}

public enum LinuxDNSRestoreConfirmation: Equatable, Sendable {
    case confirmedAbsent
    case confirmedRestored
    case mismatch(String)
    case unknown(String)
}

// MARK: - Live Linux Coexistence Executor (iproute2 + systemd-resolved)

/// Step 6 / LNX-06 / LNX-07 / LNX-09:
/// Ubuntu/Linux executor implementing `CoexistenceSystemExecutor` without shell strings,
/// without touching `/etc/resolv.conf`, and without disabling NetworkManager.
/// Reuses the shared read-only parsers and policy-routing inspector from `TunvireoVPNCore`.
public final class LinuxCoexistenceSystemExecutor: CoexistenceSystemExecutor, @unchecked Sendable {
    private let commandRunner: LinuxCommandExecuting
    private let ipExecutable: String
    private let resolvectlExecutable: String
    public let hostIdentityProvider: LinuxHostIdentityProviding
    private let routeInspector: LinuxRouteTableInspector
    private let dnsInspector: LinuxDNSConfigInspector
    private let policyInspector: LinuxPolicyRoutingInspector
    private let lock = NSLock()
    private var serviceKeyToInterface: [String: String] = [:]

    public init(
        commandRunner: LinuxCommandExecuting = LiveLinuxCommandRunner(),
        ipExecutable: String? = nil,
        resolvectlExecutable: String? = nil,
        hostIdentityProvider: LinuxHostIdentityProviding = LiveLinuxHostIdentityProvider()
    ) {
        let resolvedIP = ipExecutable ?? LinuxExecutableLocator.resolveIPExecutable()
        let resolvedResolvectl = resolvectlExecutable ?? LinuxExecutableLocator.resolveResolvectlExecutable()
        self.commandRunner = commandRunner
        self.ipExecutable = resolvedIP
        self.resolvectlExecutable = resolvedResolvectl
        self.hostIdentityProvider = hostIdentityProvider
        self.routeInspector = LinuxRouteTableInspector(commandRunner: commandRunner, ipExecutable: resolvedIP)
        self.dnsInspector = LinuxDNSConfigInspector(commandRunner: commandRunner, resolvectlExecutable: resolvedResolvectl)
        self.policyInspector = LinuxPolicyRoutingInspector(commandRunner: commandRunner, ipExecutable: resolvedIP)
    }

    public func registerInterface(_ interfaceName: String, forServiceKey serviceKey: String) {
        guard Self.isSafeLinuxTunName(interfaceName) else { return }
        lock.lock()
        serviceKeyToInterface[serviceKey] = interfaceName
        lock.unlock()
    }

    /// Rehydrates a persisted `serviceKey -> interfaceName` mapping during recovery (`LNX-09`).
    public func restoreInterfaceMappingIfAbsent(_ interfaceName: String, forServiceKey serviceKey: String) {
        guard Self.isSafeLinuxTunName(interfaceName) else { return }
        lock.lock()
        if serviceKeyToInterface[serviceKey] == nil {
            serviceKeyToInterface[serviceKey] = interfaceName
        }
        lock.unlock()
    }

    public func interfaceForServiceKey(_ serviceKey: String) -> String? {
        lock.lock()
        defer { lock.unlock() }
        return serviceKeyToInterface[serviceKey]
    }

    public func currentHostIdentity() -> LinuxHostIdentity {
        hostIdentityProvider.currentIdentity()
    }

    public func interfaceIndex(for interfaceName: String) -> Int? {
        if let direct = hostIdentityProvider.interfaceIndex(for: interfaceName) {
            return direct
        }
        let res = commandRunner.run(executable: resolvectlExecutable, arguments: ["status", interfaceName], timeoutSeconds: 2.0)
        if res.exitCode == 0, !res.timedOut, !res.stdoutTruncated, !res.hasReadError, res.launchError == nil {
            return LinuxResolvedParser.parseResolvectlLinks(res.stdout)
                .first(where: { $0.interfaceName == interfaceName })?.interfaceIndex
        }
        return nil
    }

    public func routeTableSnapshot() -> RouteTableSnapshot? {
        routeInspector.snapshot()
    }

    public func dnsResolvers() -> [DNSResolverEntry]? {
        try? readDNSResolvers().get()
    }

    public func readDNSResolvers() -> Result<[DNSResolverEntry], VPNError> {
        dnsInspector.readResolvers(allowDirectResolvConf: false)
    }

    public func interfaceAddresses(for interfaceName: String) -> (ipv4: [String], ipv6: [String]) {
        guard Self.isSafeLinuxTunName(interfaceName) else { return ([], []) }
        let res = commandRunner.run(executable: ipExecutable, arguments: ["-o", "addr", "show", "dev", interfaceName], timeoutSeconds: 3.0)
        guard res.exitCode == 0, !res.timedOut, !res.stdoutTruncated, !res.hasReadError, res.launchError == nil else {
            return ([], [])
        }
        return LinuxRouteTableParser.parseIPAddresses(res.stdout)
    }

    /// Detects conflicting second-VPN policy routing, prohibiting/Kill Switch routes, ECMP multipath,
    /// and kernel `ip route get` mismatches without attempting to bypass them (`LNX-07`, `LNX-08`, `AUD-LNX-06`, `AUD4-LNX-07`).
    public func checkPolicyRoutingCompatibility(
        ownInterface: String,
        peerAddress: String? = nil,
        controlDestinations: [String] = [],
        userUID: UInt32? = nil,
        includeProbeDestinations: [String] = [],
        excludeProbeDestinations: [String] = [],
        dnsServers: [String] = [],
        sourceIPv4: String? = nil,
        sourceIPv6: String? = nil,
        fwmark: UInt32? = nil,
        totalBudgetSeconds: TimeInterval = 2.0,
        maxProbes: Int = 32,
        isCancelled: (@Sendable () -> Bool)? = nil
    ) -> [NetworkConflictItem] {
        policyInspector.checkCompatibility(
            ownInterface: ownInterface,
            peerAddress: peerAddress,
            controlDestinations: controlDestinations,
            userUID: userUID,
            includeProbeDestinations: includeProbeDestinations,
            excludeProbeDestinations: excludeProbeDestinations,
            dnsServers: dnsServers,
            sourceIPv4: sourceIPv4,
            sourceIPv6: sourceIPv6,
            fwmark: fwmark,
            totalBudgetSeconds: totalBudgetSeconds,
            maxProbes: maxProbes,
            isCancelled: isCancelled
        )
    }

    public func configureInterface(name: String, ipv4: String?, ipv6: String?, peerAddress: String?, mtu: Int?) -> Result<Void, VPNError> {
        guard Self.isSafeLinuxTunName(name) else {
            return .failure(.validationFailed("Недопустимое имя интерфейса туннеля Linux: \(name)"))
        }
        var linkArgs = ["link", "set", "dev", name, "up"]
        if let mtu, (576...9000).contains(mtu) {
            linkArgs.append(contentsOf: ["mtu", String(mtu)])
        }
        if let err = runChecked(ipExecutable, linkArgs, context: "Не удалось поднять интерфейс \(name)") {
            return .failure(err)
        }
        if let ipv4, !ipv4.isEmpty {
            let cleanV4 = ipv4.split(separator: "/").first.map(String.init) ?? ipv4
            guard IPPrefixMatcher.parseIPv4CIDRStrict(cleanV4) != nil else {
                return .failure(.validationFailed("Некорректный IPv4-адрес интерфейса: \(ipv4)"))
            }
            if let err = runChecked(ipExecutable, ["-4", "addr", "replace", "\(cleanV4)/32", "dev", name], context: "Не удалось назначить IPv4 на \(name)") {
                return .failure(err)
            }
        }
        if let ipv6, !ipv6.isEmpty {
            let cleanV6 = ipv6.split(separator: "/").first.map(String.init) ?? ipv6
            guard IPPrefixMatcher.parseIPv6Prefix(cleanV6) != nil else {
                return .failure(.validationFailed("Некорректный IPv6-адрес интерфейса: \(ipv6)"))
            }
            if let err = runChecked(ipExecutable, ["-6", "addr", "replace", "\(cleanV6)/128", "dev", name], context: "Не удалось назначить IPv6 на \(name)") {
                return .failure(err)
            }
        }
        return .success(())
    }

    public func addRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError> {
        guard Self.isSafeLinuxTunName(interfaceName),
              SessionPolicyCalculator.normalizeCIDR(cidr)?.family == family else {
            return .failure(.validationFailed("Недопустимые параметры маршрута Linux: \(cidr)"))
        }
        let flag = (family == .ipv6) ? "-6" : "-4"
        if let err = runChecked(ipExecutable, [flag, "route", "add", cidr, "dev", interfaceName], context: "Не удалось добавить маршрут \(cidr)") {
            return .failure(err)
        }
        return .success(())
    }

    public func deleteRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError> {
        guard Self.isSafeLinuxTunName(interfaceName),
              SessionPolicyCalculator.normalizeCIDR(cidr)?.family == family else {
            return .failure(.validationFailed("Недопустимые параметры удаления маршрута Linux: \(cidr)"))
        }
        let flag = (family == .ipv6) ? "-6" : "-4"
        if let err = runChecked(ipExecutable, [flag, "route", "del", cidr, "dev", interfaceName], context: "Не удалось удалить маршрут \(cidr)") {
            return .failure(err)
        }
        return .success(())
    }

    /// LNX-06 / REV-LNX-03 / REV-LNX-04: Configures per-link `systemd-resolved` Split DNS in safe order:
    ///   1. Read initial link state (refuse if unknown, defaultRoute unknown, or pre-existing DNS present).
    ///   2. Set `default-route <ifname> no` FIRST so corporate DNS can never momentarily become global.
    ///   3. Set `domain <ifname> ~<domains...>`.
    ///   4. Set `dns <ifname> <servers...>`.
    ///   5. Re-read actual state (`servers`, `routeOnlyDomains`, `searchDomains`, `defaultRoute == false`).
    /// On any step failure or mismatch, delegates to unified `safeRevertIfOwned` verifying the exact
    /// step state before executing `resolvectl revert`.
    public func setSplitDNS(serviceKey: String, servers: [String], matchDomains: [String]) -> Result<Void, VPNError> {
        guard let ifname = interfaceForServiceKey(serviceKey), Self.isSafeLinuxTunName(ifname) else {
            return .failure(.validationFailed("Не зарегистрирован интерфейс туннеля для Split DNS: \(serviceKey)"))
        }
        guard !servers.isEmpty, !matchDomains.isEmpty else {
            return .failure(.validationFailed("Пустой список DNS-серверов или доменов для systemd-resolved"))
        }
        var routeOnlyArgs: [String] = []
        var normalizedDomains: [String] = []
        for rawDomain in matchDomains {
            guard let norm = SessionPolicyCalculator.normalizeDNSDomain(rawDomain), norm != "." else {
                return .failure(.validationFailed("Недопустимый DNS-домен: \(rawDomain)"))
            }
            normalizedDomains.append(norm)
            routeOnlyArgs.append("~\(norm)")
        }

        // Step 0: Require proven, clean initial state BEFORE any mutation (REV-LNX-03 / REV-LNX-04 / AUD4-LNX-04).
        let initialBaseline: LinuxDNSBaselineSnapshot
        switch captureDNSBaseline(ifname: ifname) {
        case .success(let snap):
            initialBaseline = snap
        case .failure(let err):
            return .failure(err)
        }
        let initialDefaultRoute = initialBaseline.wasAbsent ? nil : initialBaseline.defaultRoute
        let expectedSearchDomains = initialBaseline.searchDomains

        func failWithSafeRevert(
            context: String,
            originalError: VPNError,
            expectedServers: [String],
            expectedDomains: [String],
            expectedDefaultRoute: Bool?
        ) -> Result<Void, VPNError> {
            switch safeRevertIfOwned(
                ifname: ifname,
                expectedServers: expectedServers,
                expectedRouteDomains: expectedDomains,
                expectedSearchDomains: expectedSearchDomains,
                expectedDefaultRoute: expectedDefaultRoute,
                initialBaseline: initialBaseline
            ) {
            case .success:
                return .failure(.unknown("\(context): \(originalError.displayMessage). Изменения на \(ifname) безопасно откатены."))
            case .failure(let revErr):
                return .failure(.unknown("\(context): \(originalError.displayMessage). \(revErr.displayMessage)"))
            }
        }

        // Step 1: default-route no FIRST (never expose corporate DNS globally even briefly!)
        if let err = runChecked(resolvectlExecutable, ["default-route", ifname, "no"], context: "Не удалось отключить default-route DNS на \(ifname)") {
            // Re-read inside safeRevertIfOwned against initial state (never blindly revert foreign modifications).
            return failWithSafeRevert(
                context: "Сбой шага 1 (default-route no)",
                originalError: err,
                expectedServers: [],
                expectedDomains: [],
                expectedDefaultRoute: initialDefaultRoute
            )
        }
        switch readResolvedLinkStateEx(ifname: ifname) {
        case .present(let s1) where s1.defaultRoute == false && s1.dnsServers.isEmpty && s1.routeOnlyDomains.isEmpty && s1.searchDomains == expectedSearchDomains:
            break
        case .present(let s1):
            let detail = (s1.defaultRoute == true) ? "default-route остался включённым" : "состояние ссылки изменилось или не подтверждено"
            return failWithSafeRevert(
                context: "Проверка шага 1 (default-route no)",
                originalError: .unknown(detail),
                expectedServers: [],
                expectedDomains: [],
                expectedDefaultRoute: false
            )
        case .confirmedAbsent:
            return .failure(.unknown("Проверка шага 1 (default-route no): интерфейс \(ifname) отсутствует в systemd-resolved"))
        case .unknown(let reason):
            return failWithSafeRevert(
                context: "Проверка шага 1 (default-route no)",
                originalError: .unknown(reason),
                expectedServers: [],
                expectedDomains: [],
                expectedDefaultRoute: false
            )
        }

        // Step 2: route-only domains (~domain)
        if let err = runChecked(resolvectlExecutable, ["domain", ifname] + routeOnlyArgs, context: "Не удалось настроить Split DNS домены на \(ifname)") {
            return failWithSafeRevert(
                context: "Сбой шага 2 (domain)",
                originalError: err,
                expectedServers: [],
                expectedDomains: [],
                expectedDefaultRoute: false
            )
        }
        switch readResolvedLinkStateEx(ifname: ifname) {
        case .present(let s2) where s2.defaultRoute == false && s2.dnsServers.isEmpty && Set(s2.routeOnlyDomains) == Set(normalizedDomains) && s2.searchDomains == expectedSearchDomains:
            break
        case .present:
            return failWithSafeRevert(
                context: "Проверка шага 2 (domain)",
                originalError: .unknown("фактические домены на \(ifname) не совпали с ожидаемыми"),
                expectedServers: [],
                expectedDomains: normalizedDomains,
                expectedDefaultRoute: false
            )
        case .confirmedAbsent:
            return .failure(.unknown("Проверка шага 2 (domain): интерфейс \(ifname) отсутствует в systemd-resolved"))
        case .unknown(let reason):
            return failWithSafeRevert(
                context: "Проверка шага 2 (domain)",
                originalError: .unknown(reason),
                expectedServers: [],
                expectedDomains: normalizedDomains,
                expectedDefaultRoute: false
            )
        }

        // Step 3: DNS servers
        if let err = runChecked(resolvectlExecutable, ["dns", ifname] + servers, context: "Не удалось настроить DNS на \(ifname)") {
            return failWithSafeRevert(
                context: "Сбой шага 3 (dns)",
                originalError: err,
                expectedServers: [],
                expectedDomains: normalizedDomains,
                expectedDefaultRoute: false
            )
        }

        // Final verification of servers, route-only domains, searchDomains, and defaultRoute == false (REV-LNX-03..05)
        switch readResolvedLinkStateEx(ifname: ifname) {
        case .present(let finalState):
            guard finalState.defaultRoute == false,
                  finalState.dnsServers == servers,
                  finalState.routeOnlyDomains == normalizedDomains,
                  finalState.searchDomains == expectedSearchDomains else {
                return failWithSafeRevert(
                    context: "Финальная проверка Split DNS",
                    originalError: .unknown("фактическое состояние systemd-resolved на \(ifname) не совпадает с ожидаемым"),
                    expectedServers: servers,
                    expectedDomains: normalizedDomains,
                    expectedDefaultRoute: false
                )
            }
            return .success(())
        case .confirmedAbsent:
            return .failure(.unknown("Финальная проверка Split DNS: интерфейс \(ifname) отсутствует в systemd-resolved"))
        case .unknown(let reason):
            return .failure(.unknown("Финальная проверка Split DNS: \(reason)"))
        }
    }

    /// AUD4-LNX-04: Captures clean baseline DNS state before any mutation.
    public func captureDNSBaseline(serviceKey: String) -> Result<LinuxDNSBaselineSnapshot, VPNError> {
        guard let ifname = interfaceForServiceKey(serviceKey), Self.isSafeLinuxTunName(ifname) else {
            return .failure(.validationFailed("Не зарегистрирован интерфейс туннеля для снимка DNS: \(serviceKey)"))
        }
        return captureDNSBaseline(ifname: ifname)
    }

    public func captureDNSBaseline(ifname: String) -> Result<LinuxDNSBaselineSnapshot, VPNError> {
        switch readResolvedLinkStateEx(ifname: ifname) {
        case .present(let state):
            if state.defaultRoute == nil {
                return .failure(.unknown("Исходное состояние Default Route на \(ifname) не распознано; настройка Split DNS отменена."))
            }
            if !state.dnsServers.isEmpty || !state.routeOnlyDomains.isEmpty || !state.searchDomains.isEmpty || state.defaultRoute == true {
                return .failure(.unknown("На интерфейсе \(ifname) уже присутствуют настройки DNS; перезапись отменена."))
            }
            return .success(LinuxDNSBaselineSnapshot(
                wasAbsent: false,
                dnsServers: state.dnsServers,
                routeOnlyDomains: state.routeOnlyDomains,
                searchDomains: state.searchDomains,
                defaultRoute: state.defaultRoute,
                interfaceIndex: state.interfaceIndex
            ))
        case .confirmedAbsent:
            return .success(LinuxDNSBaselineSnapshot(
                wasAbsent: true,
                dnsServers: [],
                routeOnlyDomains: [],
                searchDomains: [],
                defaultRoute: nil,
                interfaceIndex: interfaceIndex(for: ifname)
            ))
        case .unknown(let reason):
            return .failure(.unknown("Не удалось подтвердить исходное состояние systemd-resolved для \(ifname): \(reason)"))
        }
    }

    /// AUD4-LNX-04: Unified confirmation comparing post-revert DNS & DefaultRoute strictly against baseline.
    public func confirmDNSRestored(ifname: String, baseline: LinuxDNSBaselineSnapshot?) -> LinuxDNSRestoreConfirmation {
        switch readResolvedLinkStateEx(ifname: ifname) {
        case .confirmedAbsent:
            return .confirmedAbsent
        case .unknown(let reason):
            return .unknown("Не удалось подтвердить результат отката DNS на \(ifname): \(reason)")
        case .present(let after):
            guard let afterDR = after.defaultRoute else {
                return .unknown("Состояние Default Route на \(ifname) неизвестно после отката.")
            }
            guard let baseline else {
                return .unknown("Исходное состояние DNS для \(ifname) не сохранено; полное восстановление не подтверждено.")
            }
            guard let bIdx = baseline.interfaceIndex, let aIdx = after.interfaceIndex else {
                return .unknown("Индекс интерфейса после отката не подтверждён.")
            }
            if bIdx != aIdx {
                return .mismatch("Индекс интерфейса \(ifname) изменился (\(bIdx) -> \(aIdx)).")
            }
            if baseline.wasAbsent {
                return .mismatch("Интерфейс \(ifname) изначально отсутствовал в systemd-resolved, но сохраняет состояние DNS.")
            }
            if after.dnsServers == baseline.dnsServers
                && Set(after.routeOnlyDomains) == Set(baseline.routeOnlyDomains)
                && after.searchDomains == baseline.searchDomains
                && afterDR == baseline.defaultRoute {
                return .confirmedRestored
            }
            return .mismatch("Состояние DNS/DefaultRoute на \(ifname) после отката не совпадает с исходным.")
        }
    }

    /// REV-LNX-03 / AUD4-LNX-04: Unified ownership-verified revert used by both emergency step rollback
    /// and planned teardown. Never calls `resolvectl revert` if current state is unknown or contains
    /// any foreign property change, and confirms full restoration against `initialBaseline`.
    public func safeRevertIfOwned(
        ifname: String,
        expectedServers: [String],
        expectedRouteDomains: [String],
        expectedSearchDomains: [String],
        expectedDefaultRoute: Bool?,
        initialBaseline: LinuxDNSBaselineSnapshot? = nil
    ) -> Result<Void, VPNError> {
        switch readResolvedLinkStateEx(ifname: ifname) {
        case .confirmedAbsent:
            return .success(())
        case .unknown(let reason):
            return .failure(.unknown("Не удалось проверить принадлежность DNS на \(ifname) перед откатом: \(reason). Автоматический revert пропущен."))
        case .present(let current):
            guard let expectedIndex = initialBaseline?.interfaceIndex, current.interfaceIndex == expectedIndex else {
                return .failure(.unknown("Принадлежность интерфейса перед откатом DNS не подтверждена."))
            }
            guard current.defaultRoute == expectedDefaultRoute,
                  current.dnsServers == expectedServers,
                  Set(current.routeOnlyDomains) == Set(expectedRouteDomains),
                  current.searchDomains == expectedSearchDomains else {
                return .failure(.unknown("На интерфейсе \(ifname) обнаружены посторонние изменения DNS (серверы/домены/search/defaultRoute); полный revert пропущен."))
            }
        }
        guard let expectedIndex = initialBaseline?.interfaceIndex, interfaceIndex(for: ifname) == expectedIndex else {
            return .failure(.unknown("Индекс интерфейса изменился перед откатом DNS."))
        }
        if let revErr = runChecked(resolvectlExecutable, ["revert", String(expectedIndex)], context: "Не удалось откатить systemd-resolved на \(ifname)") {
            return .failure(revErr)
        }
        switch confirmDNSRestored(ifname: ifname, baseline: initialBaseline) {
        case .confirmedAbsent, .confirmedRestored:
            return .success(())
        case .mismatch(let msg), .unknown(let msg):
            return .failure(.unknown(msg))
        }
    }

    /// REV-LNX-04: Tri-state link DNS reader distinguishing present, confirmedAbsent, and unknown.
    public func readResolvedLinkStateEx(serviceKey: String) -> LinuxResolvedLinkReadResult {
        guard let ifname = interfaceForServiceKey(serviceKey), Self.isSafeLinuxTunName(ifname) else {
            return .unknown("Неизвестная привязка интерфейса для Split DNS (\(serviceKey)); отсутствие настроек не подтверждено.")
        }
        return readResolvedLinkStateEx(ifname: ifname)
    }

    /// AUD-LNX-05 / REV-LNX-04: Preserved convenience wrapper returning `Result<LinuxResolvedLinkState?, VPNError>`.
    public func readResolvedLinkState(serviceKey: String) -> Result<LinuxResolvedLinkState?, VPNError> {
        switch readResolvedLinkStateEx(serviceKey: serviceKey) {
        case .present(let state): return .success(state)
        case .confirmedAbsent: return .success(nil)
        case .unknown(let reason): return .failure(.unknown(reason))
        }
    }

    public func readSplitDNS(serviceKey: String) -> Result<(servers: [String], matchDomains: [String])?, VPNError> {
        switch readResolvedLinkStateEx(serviceKey: serviceKey) {
        case .unknown(let reason):
            return .failure(.unknown(reason))
        case .confirmedAbsent:
            return .success(nil)
        case .present(let link):
            if link.defaultRoute == nil {
                return .failure(.unknown("Состояние Default Route в systemd-resolved для \(link.interfaceName) не распознано; изоляция DNS не подтверждена."))
            }
            if link.dnsServers.isEmpty && link.routeOnlyDomains.isEmpty && link.searchDomains.isEmpty {
                return .success(nil)
            }
            return .success((servers: link.dnsServers, matchDomains: link.routeOnlyDomains))
        }
    }

    private func readResolvedLinkStateEx(ifname: String) -> LinuxResolvedLinkReadResult {
        let res = commandRunner.run(executable: resolvectlExecutable, arguments: ["status", ifname], timeoutSeconds: 3.0)
        if let err = res.launchError {
            return .unknown(err)
        }
        if res.timedOut {
            return .unknown("Тайм-аут чтения systemd-resolved для \(ifname)")
        }
        if res.stdoutTruncated {
            return .unknown("Вывод systemd-resolved для \(ifname) усечён по лимиту")
        }
        if res.hasReadError {
            return .unknown("Ошибка чтения потока вывода systemd-resolved для \(ifname)")
        }
        if res.exitCode != 0 {
            if res.stderr.contains("No such device") || res.stderr.contains("Unknown link") {
                return .confirmedAbsent
            }
            return .unknown("Ошибка чтения systemd-resolved для \(ifname) (код \(res.exitCode ?? -1))")
        }
        // REV-LNX-04: Exit 0 with empty/unrecognized/wrong-Link output is UNKNOWN, NEVER confirmedAbsent!
        let trimmed = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .unknown("Пустой ответ systemd-resolved для \(ifname)")
        }
        let links = LinuxResolvedParser.parseResolvectlLinks(res.stdout)
        guard let matched = links.first(where: { $0.interfaceName == ifname }) else {
            return .unknown("Ответ systemd-resolved не содержит ожидаемый интерфейс \(ifname)")
        }
        return .present(matched)
    }

    public func removeSplitDNS(serviceKey: String) -> Result<Void, VPNError> {
        guard let ifname = interfaceForServiceKey(serviceKey), Self.isSafeLinuxTunName(ifname) else {
            return .failure(.unknown("Неизвестная привязка интерфейса для удаления Split DNS (\(serviceKey))"))
        }
        // Re-verify before revert that no foreign search domains or default-route != false were introduced.
        switch readResolvedLinkStateEx(ifname: ifname) {
        case .unknown(let reason):
            return .failure(.unknown("Не удалось проверить принадлежность DNS на \(ifname) перед откатом: \(reason)"))
        case .confirmedAbsent:
            return .success(())
        case .present(let current):
            return safeRevertIfOwned(
                ifname: ifname,
                expectedServers: current.dnsServers,
                expectedRouteDomains: current.routeOnlyDomains,
                expectedSearchDomains: [],
                expectedDefaultRoute: false
            )
        }
    }

    private func runChecked(_ executable: String, _ args: [String], context: String) -> VPNError? {
        let res = commandRunner.run(executable: executable, arguments: args, timeoutSeconds: 5.0)
        if let launchErr = res.launchError {
            return .unknown("\(context): \(launchErr)")
        }
        if res.timedOut {
            return .networkError("\(context): тайм-аут команды")
        }
        if res.hasReadError {
            let errDetail = [res.stdoutReadError, res.stderrReadError].compactMap { $0 }.joined(separator: "; ")
            return .unknown("\(context): ошибка чтения вывода команды (\(errDetail)); исход операции не подтверждён")
        }
        if res.stdoutTruncated || res.stderrTruncated {
            return .unknown("\(context): вывод команды усечён по лимиту; исход операции не подтверждён")
        }
        guard res.exitCode == 0 else {
            let detail = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            return .unknown(detail.isEmpty ? "\(context) (код \(res.exitCode ?? -1))" : "\(context): \(detail)")
        }
        return nil
    }

    public static func isSafeLinuxTunName(_ name: String) -> Bool {
        guard !name.isEmpty, name.count <= 15 else { return false }
        for prefix in ["ocvpn", "utun", "tun"] {
            if name.hasPrefix(prefix) {
                let suffix = name.dropFirst(prefix.count)
                return !suffix.isEmpty && suffix.unicodeScalars.allSatisfy { $0.value >= 0x30 && $0.value <= 0x39 }
            }
        }
        return false
    }
}
