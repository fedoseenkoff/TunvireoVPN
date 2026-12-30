import Foundation
import OpenConnectCore
import OpenConnectHelperLib
import OpenConnectWindowsPlatform
import OpenConnectWindowsHelperLib
import CWindowsPlatform
import COpenConnect

// MARK: - Live Windows libopenconnect session backend

final class WindowsCoexistenceSystemExecutor: CoexistenceSystemExecutor, @unchecked Sendable {
    var supportsServerRoutePriority: Bool { true }
    private let ipHelper = LiveWindowsIPHelperOperations()
    private let nrpt = WindowsNRPTManager()
    private let routeInspector = WindowsRouteInspector()
    private let dnsInspector = WindowsDNSInspector()
    private let journal: WindowsNetworkJournalStore?
    private let ownerSIDProvider: @Sendable (UUID) -> String?
    private let lock = NSLock()
    private var appliedNRPTRules: [String: [WindowsNRPTRuleRecord]] = [:]
    private var activeGuards: [UUID: oc_win_route_guard_handle] = [:]
    private var pendingGuards: [UUID: oc_win_route_guard_handle] = [:]
    private struct DNSSuffixSettings {
        let domain: String
        let searchList: String

        func matches(_ other: DNSSuffixSettings) -> Bool {
            let separators = CharacterSet(charactersIn: ",; ").union(.whitespacesAndNewlines)
            func domains(_ value: String) -> [String] {
                value.components(separatedBy: separators).filter { !$0.isEmpty }.map { $0.lowercased() }
            }
            return domain.caseInsensitiveCompare(other.domain) == .orderedSame
                && domains(searchList) == domains(other.searchList)
        }
    }
    private struct DNSSuffixChange {
        let journalEntryID: UUID?
        let adapterGUID: String
        let previous: DNSSuffixSettings
        let applied: DNSSuffixSettings
    }
    private var dnsSuffixChanges: [UUID: DNSSuffixChange] = [:]

    init(
        journal: WindowsNetworkJournalStore? = nil,
        ownerSIDProvider: @escaping @Sendable (UUID) -> String? = { _ in nil }
    ) {
        self.journal = journal
        self.ownerSIDProvider = ownerSIDProvider
    }

    func routeTableSnapshot() -> RouteTableSnapshot? {
        routeInspector.snapshot()
    }

    func dnsResolvers() -> [DNSResolverEntry]? {
        dnsInspector.resolvers()
    }

    func interfaceAddresses(for interfaceName: String) -> (ipv4: [String], ipv6: [String]) {
        guard let adapter = findAdapter(interfaceName) else { return ([], []) }
        return (adapter.ipv4, adapter.ipv6)
    }

    func configureInterface(name: String, ipv4: String?, ipv6: String?, peerAddress: String?, mtu: Int?) -> Result<Void, VPNError> {
        _ = peerAddress
        guard let adapter = findAdapter(name) else {
            return .failure(.networkError("Wintun adapter not found: \(name)"))
        }
        if let ipv4, !ipv4.isEmpty, !adapter.ipv4.contains(ipv4) {
            let rc = oc_win_net_add_address(adapter.luid, ipv4, 32)
            if rc != OC_WIN_OK {
                return .failure(.networkError("Failed to add IPv4 address \(ipv4) on \(adapter.guid) (rc=\(rc))"))
            }
        }
        if let ipv6, !ipv6.isEmpty {
            let cleanV6 = ipv6.split(separator: "/").first.map(String.init) ?? ipv6
            if !adapter.ipv6.contains(cleanV6) {
                let rc = oc_win_net_add_address(adapter.luid, cleanV6, 128)
                if rc != OC_WIN_OK {
                    return .failure(.networkError("Failed to add IPv6 address \(cleanV6) on \(adapter.guid) (rc=\(rc))"))
                }
            }
        }
        if let mtu, (576...9000).contains(mtu) {
            let rc4 = oc_win_net_set_mtu(adapter.luid, 4 /* AF_INET */, UInt32(mtu))
            if rc4 != OC_WIN_OK {
                return .failure(.networkError("Failed to set IPv4 MTU \(mtu) on \(adapter.guid) (rc=\(rc4))"))
            }
            if let ipv6, !ipv6.isEmpty {
                let rc6 = oc_win_net_set_mtu(adapter.luid, 6 /* AF_INET6 */, UInt32(mtu))
                if rc6 != OC_WIN_OK {
                    return .failure(.networkError("Failed to set IPv6 MTU \(mtu) on \(adapter.guid) (rc=\(rc6))"))
                }
            }
        }
        return .success(())
    }

    func addRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError> {
        addRoute(cidr: cidr, interfaceName: interfaceName, metric: 5)
    }

    func addPreferredServerRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError> {
        guard let adapter = findAdapter(interfaceName) else {
            return .failure(.networkError("Wintun adapter not found: \(interfaceName)"))
        }
        let rc = oc_win_net_set_route_priority(adapter.luid, family == .ipv6 ? 6 : 4)
        guard rc == OC_WIN_OK else {
            return .failure(.networkError("Не удалось назначить приоритет адаптера Tunvireo VPN (rc=\(rc))"))
        }
        return addRoute(cidr: cidr, interfaceName: interfaceName, metric: 0)
    }

    func verifyServerRoute(destination: String, interfaceName: String) -> Result<Void, VPNError> {
        guard let adapter = findAdapter(interfaceName),
              let best = ipHelper.bestRoute(destinationIP: destination), best.luid == adapter.luid else {
            return .failure(.networkError("Windows не подтвердила маршрут Tunvireo VPN для \(destination)."))
        }
        return .success(())
    }

    func stageServerRouteProtection(sessionID: UUID, routes: [String], interfaceName: String) -> Result<Void, VPNError> {
        guard let adapter = findAdapter(interfaceName) else {
            return .failure(.networkError("Wintun adapter not found: \(interfaceName)"))
        }
        var handle: oc_win_route_guard_handle?
        let rc = oc_win_route_guard_open(adapter.luid, routes.joined(separator: ","), &handle)
        guard rc == OC_WIN_OK, let handle else {
            return .failure(.networkError("Не удалось установить защиту серверных маршрутов WFP (rc=\(rc))."))
        }
        lock.lock()
        let previous = pendingGuards.updateValue(handle, forKey: sessionID)
        lock.unlock()
        if let previous { oc_win_route_guard_close(previous) }
        return .success(())
    }

    func finishServerRouteProtection(sessionID: UUID, commit: Bool) {
        lock.lock()
        let pending = pendingGuards.removeValue(forKey: sessionID)
        let obsolete: oc_win_route_guard_handle?
        if commit, let pending {
            obsolete = activeGuards.updateValue(pending, forKey: sessionID)
        } else {
            obsolete = pending
        }
        lock.unlock()
        if let obsolete { oc_win_route_guard_close(obsolete) }
    }

    func releaseServerRouteProtection(sessionID: UUID) {
        lock.lock()
        let active = activeGuards.removeValue(forKey: sessionID)
        let pending = pendingGuards.removeValue(forKey: sessionID)
        lock.unlock()
        if let active { oc_win_route_guard_close(active) }
        if let pending { oc_win_route_guard_close(pending) }
    }

    private func readDNSSuffix(guid: String) -> DNSSuffixSettings? {
        var suffix: UnsafeMutablePointer<CChar>?
        var search: UnsafeMutablePointer<CChar>?
        guard oc_win_net_get_interface_dns_suffix(guid, &suffix, &search) == OC_WIN_OK,
              let suffix, let search else { return nil }
        defer { oc_win_free(suffix); oc_win_free(search) }
        return DNSSuffixSettings(domain: String(cString: suffix), searchList: String(cString: search))
    }

    func applyServerDNSSuffix(sessionID: UUID, interfaceName: String, suffix: String?, domains: [String]) -> Result<Void, VPNError> {
        guard !domains.isEmpty else { return restoreServerDNSSuffix(sessionID: sessionID) }
        let authorized = domains.compactMap { SessionPolicyCalculator.normalizeDNSDomain($0) }
        guard authorized.count == domains.count, let adapter = findAdapter(interfaceName) else {
            return .failure(.validationFailed("Некорректный DNS-суффикс или интерфейс OpenConnect."))
        }
        let primary = suffix.flatMap { SessionPolicyCalculator.normalizeDNSDomain($0) } ?? authorized[0]
        guard authorized.contains(primary) else {
            return .failure(.validationFailed("Основной DNS-суффикс не входит в разрешённые зоны OpenConnect."))
        }
        var searchList = authorized
        if !primary.isEmpty {
            searchList.removeAll { $0 == primary }
            searchList.insert(primary, at: 0)
        }
        let desired = DNSSuffixSettings(domain: primary, searchList: searchList.joined(separator: ","))
        lock.lock()
        let existing = dnsSuffixChanges[sessionID]
        lock.unlock()
        if let existing, existing.adapterGUID.caseInsensitiveCompare(adapter.guid) != .orderedSame {
            if case .failure(let error) = restoreServerDNSSuffix(sessionID: sessionID) {
                return .failure(error)
            }
        }
        lock.lock()
        defer { lock.unlock() }
        guard let current = readDNSSuffix(guid: adapter.guid) else {
            return .failure(.networkError("Не удалось прочитать DNS-суффикс адаптера Tunvireo VPN."))
        }
        let previous = dnsSuffixChanges[sessionID]?.previous ?? current
        if current.matches(desired) { return .success(()) }
        var journalEntryID: UUID? = dnsSuffixChanges[sessionID]?.journalEntryID
        if let journal {
            let entry = WindowsNetworkJournalEntry(
                id: journalEntryID ?? UUID(),
                sessionID: sessionID,
                ownerSID: ownerSIDProvider(sessionID) ?? "",
                adapterGUID: adapter.guid,
                adapterLUID: adapter.luid,
                kind: .dnsSuffix,
                target: adapter.guid,
                previousValues: [previous.domain, previous.searchList],
                appliedValues: [desired.domain, desired.searchList]
            )
            let jRes: Result<Void, VPNError>
            if let existingID = journalEntryID {
                jRes = journal.replaceEntry(id: existingID, with: entry)
            } else {
                jRes = journal.recordIntent(entry)
            }
            if case .failure(let jerr) = jRes {
                return .failure(jerr)
            }
            journalEntryID = entry.id
        }
        let rc = oc_win_net_set_interface_dns_suffix(adapter.guid, desired.domain, desired.searchList)
        guard rc == OC_WIN_OK else {
            return .failure(.networkError("Не удалось установить DNS-суффикс OpenConnect (rc=\(rc))."))
        }
        if let journal, let journalEntryID {
            if case .failure(let merr) = journal.markVerified(id: journalEntryID) {
                return .failure(merr)
            }
        }
        dnsSuffixChanges[sessionID] = DNSSuffixChange(journalEntryID: journalEntryID, adapterGUID: adapter.guid, previous: previous, applied: desired)
        guard let actual = readDNSSuffix(guid: adapter.guid),
              actual.matches(desired) else {
            return .failure(.networkError("Windows не подтвердила DNS-суффикс OpenConnect."))
        }
        return .success(())
    }

    func restoreServerDNSSuffix(sessionID: UUID) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        guard let change = dnsSuffixChanges[sessionID] else { return .success(()) }
        guard let adapters = ipHelper.listAdapters() else {
            return .failure(.networkError("Не удалось проверить адаптер при восстановлении DNS-суффикса."))
        }
        guard adapters.contains(where: { $0.guid.caseInsensitiveCompare(change.adapterGUID) == .orderedSame }) else {
            if let journal, let id = change.journalEntryID {
                if case .failure(let rerr) = journal.removeEntry(id: id) {
                    return .failure(rerr)
                }
            }
            dnsSuffixChanges.removeValue(forKey: sessionID)
            return .success(())
        }
        guard let current = readDNSSuffix(guid: change.adapterGUID) else {
            return .failure(.networkError("Не удалось прочитать DNS-суффикс при отключении."))
        }
        if current.matches(change.applied),
           oc_win_net_set_interface_dns_suffix(change.adapterGUID, change.previous.domain, change.previous.searchList) != OC_WIN_OK {
            return .failure(.networkError("Не удалось восстановить DNS-суффикс адаптера Tunvireo VPN."))
        }
        if let journal, let id = change.journalEntryID {
            if case .failure(let rerr) = journal.removeEntry(id: id) {
                return .failure(rerr)
            }
        }
        dnsSuffixChanges.removeValue(forKey: sessionID)
        return .success(())
    }

    private func addRoute(cidr: String, interfaceName: String, metric: UInt32) -> Result<Void, VPNError> {
        guard let adapter = findAdapter(interfaceName) else {
            return .failure(.networkError("Wintun adapter not found: \(interfaceName)"))
        }
        let parts = cidr.split(separator: "/", maxSplits: 1)
        guard parts.count == 2, let plen = Int(parts[1]) else {
            return .failure(.validationFailed("Invalid route CIDR: \(cidr)"))
        }
        return ipHelper.addRoute(luid: adapter.luid, prefix: String(parts[0]), prefixLength: plen, nextHop: "", metric: metric)
    }

    func deleteRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError> {
        guard let adapter = findAdapter(interfaceName) else {
            return .failure(.networkError("Wintun adapter not found: \(interfaceName)"))
        }
        let parts = cidr.split(separator: "/", maxSplits: 1)
        guard parts.count == 2, let plen = Int(parts[1]) else {
            return .failure(.validationFailed("Invalid route CIDR: \(cidr)"))
        }
        _ = family
        return ipHelper.deleteRoute(luid: adapter.luid, prefix: String(parts[0]), prefixLength: plen, nextHop: "")
    }

    func setSplitDNS(serviceKey: String, servers: [String], matchDomains: [String]) -> Result<Void, VPNError> {
        guard !servers.isEmpty, !matchDomains.isEmpty else { return .success(()) }
        guard let tagUUID = dnsSessionID(serviceKey) else {
            return .failure(.validationFailed("Некорректный идентификатор правил DNS."))
        }
        var created: [WindowsNRPTRuleRecord] = []
        for domain in matchDomains {
            let rule = WindowsNRPTRuleRecord(sessionID: tagUUID, namespace: domain, nameServers: servers)
            if case .failure(let err) = nrpt.addRule(rule) {
                for r in created.reversed() { _ = nrpt.removeRule(r) }
                return .failure(err)
            }
            created.append(rule)
        }
        lock.lock()
        appliedNRPTRules[serviceKey] = created
        lock.unlock()
        return .success(())
    }

    func removeSplitDNS(serviceKey: String) -> Result<Void, VPNError> {
        lock.lock()
        let cached = appliedNRPTRules[serviceKey] ?? []
        lock.unlock()
        guard let sessionID = cached.first?.sessionID ?? dnsSessionID(serviceKey) else {
            return .failure(.validationFailed("Некорректный идентификатор правил DNS."))
        }
        let result = nrpt.removeRules(sessionID: sessionID)
        if case .success = result {
            lock.lock()
            appliedNRPTRules.removeValue(forKey: serviceKey)
            lock.unlock()
        }
        return result
    }

    func readSplitDNS(serviceKey: String) -> Result<(servers: [String], matchDomains: [String])?, VPNError> {
        lock.lock()
        let expected = appliedNRPTRules[serviceKey]
        lock.unlock()
        guard let sessionID = expected?.first?.sessionID ?? dnsSessionID(serviceKey) else {
            return .failure(.validationFailed("Некорректный идентификатор правил DNS."))
        }
        let rules: [WindowsNRPTRuleRecord]
        switch nrpt.readRules(sessionID: sessionID) {
        case .success(let actual): rules = actual
        case .failure(let error): return .failure(error)
        }
        guard let first = rules.first else { return .success(nil) }
        guard rules.allSatisfy({ Set($0.nameServers) == Set(first.nameServers) }) else {
            return .failure(.networkError("Правила NRPT сессии содержат разные DNS-серверы."))
        }
        let domains = rules.map { rule in
            rule.namespace.hasPrefix(".") ? String(rule.namespace.dropFirst()) : rule.namespace
        }
        if let expected, let expectedFirst = expected.first,
           Set(expectedFirst.nameServers) == Set(first.nameServers),
           Set(expected.map(\.namespace)) == Set(rules.map(\.namespace)),
           expected.count == rules.count {
            return .success((servers: expectedFirst.nameServers, matchDomains: expected.map {
                $0.namespace.hasPrefix(".") ? String($0.namespace.dropFirst()) : $0.namespace
            }))
        }
        return .success((servers: first.nameServers, matchDomains: domains))
    }

    private func dnsSessionID(_ serviceKey: String) -> UUID? {
        guard let component = serviceKey.split(separator: "/").dropLast().last,
              let suffix = component.split(separator: ".").last,
              let sessionID = UUID(uuidString: String(suffix)),
              CoexistenceNetworkApplier.dnsServiceKey(for: sessionID) == serviceKey else { return nil }
        return sessionID
    }

    private func findAdapter(_ name: String) -> WindowsAdapterInfo? {
        ipHelper.listAdapters()?.first(where: {
            $0.guid.caseInsensitiveCompare(name) == .orderedSame || $0.friendlyName == name
        })
    }
}

private func makeWindowsCoexistenceJournalStore(path: String?) -> HelperNetworkJournalStore {
    guard let path else { return HelperNetworkJournalStore(filePath: nil, expectedOwnerUID: nil) }
    return HelperNetworkJournalStore(
        filePath: path,
        expectedOwnerUID: nil,
        loadOverride: {
            var ptr: UnsafeMutablePointer<UInt8>?
            var len: Int = 0
            let rc = oc_win_read_file_bounded(path, 4 * 1024 * 1024, &ptr, &len)
            if rc == OC_WIN_ERR_NOT_FOUND { return .success([]) }
            guard rc == OC_WIN_OK, let ptr else {
                return .failure(.unknown("Не удалось прочитать журнал совместного режима (код \(rc))"))
            }
            defer { oc_win_free(ptr) }
            do {
                return .success(try JSONDecoder().decode([HelperNetworkJournalEntry].self, from: Data(bytes: ptr, count: len)))
            } catch {
                return .failure(.unknown("Журнал совместного режима повреждён и не будет перезаписан: \(error.localizedDescription)"))
            }
        },
        persistOverride: { data in
            guard let data else {
                if FileManager.default.fileExists(atPath: path) {
                    do { try FileManager.default.removeItem(atPath: path) }
                    catch { return .failure(.unknown("Не удалось удалить пустой журнал совместного режима: \(error.localizedDescription)")) }
                }
                return .success(())
            }
            let dir = (path as NSString).deletingLastPathComponent
            guard oc_win_ensure_restricted_dir(dir, 1) == OC_WIN_OK else {
                return .failure(.unknown("Не удалось подготовить каталог журнала совместного режима"))
            }
            var detail = oc_win_io_error_detail()
            let rc = data.withUnsafeBytes { raw -> Int32 in
                oc_win_write_file_atomic_ex(path, raw.baseAddress?.assumingMemoryBound(to: UInt8.self), raw.count, 1, &detail)
            }
            return rc == OC_WIN_OK ? .success(()) : .failure(.unknown(WindowsPlatformPaths.formatAtomicWriteError("журнала совместного режима", rc: rc, detail: detail)))
        }
    )
}

final class LiveWindowsSessionBackend: WindowsSessionBackendProtocol, @unchecked Sendable {
    private let runner: LibOpenConnectRunner

    var onSessionTerminated: (@Sendable (UUID) -> Void)? {
        didSet {
            let cb = onSessionTerminated
            runner.onSessionTerminated = { sid, _ in
                cb?(sid)
            }
        }
    }

    init(
        windowsJournal: WindowsNetworkJournalStore,
        coexistenceJournalPath: String?,
        ownerSIDProvider: @escaping @Sendable (UUID) -> String?,
        onServerDefaultReconnect: @escaping @Sendable (UUID, ComputedSessionPolicy?, ComputedSessionPolicy) -> Result<Void, VPNError>
    ) {
        let executor = WindowsCoexistenceSystemExecutor(journal: windowsJournal, ownerSIDProvider: ownerSIDProvider)
        let coexistenceJournal = makeWindowsCoexistenceJournalStore(path: coexistenceJournalPath)
        let applier = CoexistenceNetworkApplier(executor: executor, journal: coexistenceJournal)
        // Split transport stop (25s) and network/DNS cleanup (35s) within the 90s IPC window.
        // Note: WFP route guard filters use FWPM_SESSION_FLAG_DYNAMIC and are released by Windows if this service crashes.
        self.runner = LibOpenConnectRunner(
            coexistenceApplier: applier,
            stopTimeoutSeconds: 60,
            transportStopTimeoutSeconds: 25,
            cleanupTimeoutSeconds: 35,
            onServerDefaultReconnect: onServerDefaultReconnect
        )
    }

    func recoverAbandonedCoexistenceJournal() -> [String] {
        runner.recoverAbandonedNetworkJournal()
    }

    func start(
        request: TypedConnectRequest,
        credentials: TypedCredentials,
        owner: SessionOwnerIdentity
    ) -> Result<SessionStatusSnapshot, VPNError> {
        startWithToken(request: request, credentials: credentials, owner: owner, impersonationToken: nil)
    }

    func startWithToken(
        request: TypedConnectRequest,
        credentials: TypedCredentials,
        owner: SessionOwnerIdentity,
        impersonationToken: UInt?
    ) -> Result<SessionStatusSnapshot, VPNError> {
        let detailed = startDetailedWithToken(
            request: request,
            credentials: credentials,
            owner: owner,
            impersonationToken: impersonationToken
        )
        if detailed.ok, let snap = detailed.snapshot {
            return .success(snap)
        }
        return .failure(detailed.error ?? .networkError("Failed to start OpenConnect session"))
    }

    func startDetailedWithToken(
        request: TypedConnectRequest,
        credentials: TypedCredentials,
        owner: SessionOwnerIdentity,
        impersonationToken: UInt?
    ) -> WindowsStartOutcome {
        _ = owner
        let serverURL = request.port.map { "https://\(request.server):\($0)" } ?? "https://\(request.server)"
        guard !serverURL.isEmpty else {
            return WindowsStartOutcome(ok: false, snapshot: nil, error: .validationFailed("Empty server URL"))
        }
        // Check stale temp certs from previous crashes before launching.
        _ = oc_shim_cleanup_stale_certs()

        let tokenPtr = impersonationToken.flatMap { UnsafeMutableRawPointer(bitPattern: $0) }
        let res = runner.startSession(request: request, credentials: credentials, ownerUID: 0, impersonationToken: tokenPtr)
        if res.ok {
            return WindowsStartOutcome(ok: true, snapshot: res.snapshot, error: nil)
        }
        let mapped = res.snapshot.mappedError() ?? .networkError(res.errorMessage ?? "Failed to start OpenConnect session")
        return WindowsStartOutcome(ok: false, snapshot: res.snapshot, error: mapped)
    }

    func stop(sessionID: UUID) -> Result<Void, VPNError> {
        let res = runner.stopSession(sessionID: sessionID, callerUID: 0)
        return res.ok ? .success(()) : .failure(.stopFailed(res.errorMessage ?? "Failed to stop session"))
    }

    func status(sessionID: UUID) -> SessionStatusSnapshot? {
        runner.queryStatus(sessionID: sessionID, callerUID: 0).snapshot
    }

    func activeSnapshot() -> SessionStatusSnapshot? {
        runner.queryActiveSession(callerUID: 0).snapshot
    }

    func submitAuthChallenge(_ response: AuthFormChallengeResponse) -> Result<Void, VPNError> {
        let res = runner.submitAuthChallenge(response: response, callerUID: 0)
        return res.ok ? .success(()) : .failure(.validationFailed(res.errorMessage ?? "Ответ формы аутентификации отклонён"))
    }
}

// MARK: - Named Pipe Accept Loop

final class WindowsPipeServerHost: @unchecked Sendable {
    private let coordinator: WindowsHelperSessionCoordinator
    private let lock = NSLock()
    private let stopCompletion = DispatchGroup()
    private var stopping = false

    init(coordinator: WindowsHelperSessionCoordinator) {
        self.coordinator = coordinator
    }

    func stop() {
        lock.lock()
        guard !stopping else {
            lock.unlock()
            return
        }
        stopCompletion.enter()
        stopping = true
        lock.unlock()
        DispatchQueue.global(qos: .utility).async { [self] in
            defer { stopCompletion.leave() }
            coordinator.stopActiveForShutdown()
        }
    }

    private func isStopping() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopping
    }

    func runLoop() -> Int32 {
        var firstInstance: Int32 = 1
        var pendingPipe: oc_win_pipe_handle?
        defer {
            if let p = pendingPipe {
                oc_win_pipe_close(p)
                pendingPipe = nil
            }
        }

        while !isStopping() {
            let h: oc_win_pipe_handle
            if let existing = pendingPipe {
                h = existing
            } else {
                var pipe: oc_win_pipe_handle?
                let crc = oc_win_pipe_server_create(WindowsIPCConstants.pipeName, firstInstance, &pipe)
                if crc != OC_WIN_OK || pipe == nil {
                    if firstInstance == 1 {
                        // Fail fast if another process already owns the pipe name.
                        return 2
                    }
                    Thread.sleep(forTimeInterval: 0.25)
                    continue
                }
                firstInstance = 0
                h = pipe!
                pendingPipe = h
            }

            var cinfo = oc_win_pipe_client_info()
            let arc = oc_win_pipe_server_accept(h, &cinfo)
            if arc == OC_WIN_ERR_TIMEOUT {
                // Periodically re-check isStopping() so SCM stop returns promptly.
                continue
            }
            // Ownership of h moves to either close or worker thread below.
            pendingPipe = nil
            if arc != OC_WIN_OK {
                oc_win_pipe_close(h)
                continue
            }

            let sid = withUnsafeBytes(of: &cinfo.sid) { raw -> String in
                guard let base = raw.baseAddress?.assumingMemoryBound(to: CChar.self) else { return "" }
                return String(cString: base)
            }
            let impTokenAddr = cinfo.impersonation_token.map { UInt(bitPattern: $0) }
            let client = WindowsClientIdentity(pid: cinfo.pid, sid: sid, logonLUID: cinfo.logon_luid, impersonationToken: impTokenAddr)
            let coord = self.coordinator
            let rawPipeAddr = UInt(bitPattern: h)

            DispatchQueue.global(qos: .userInitiated).async {
                defer {
                    if let tok = impTokenAddr.flatMap({ UnsafeMutableRawPointer(bitPattern: $0) }) {
                        oc_win_pipe_close_token(tok)
                    }
                }
                guard let clientPipe = oc_win_pipe_handle(bitPattern: rawPipeAddr) else { return }
                defer {
                    oc_win_pipe_server_disconnect(clientPipe)
                    oc_win_pipe_close(clientPipe)
                }
                Self.handleClient(pipe: clientPipe, client: client, coordinator: coord)
            }
        }
        // The SCM callback returns immediately; the service stays alive through cleanup.
        stopCompletion.wait()
        return 0
    }

    private static func handleClient(
        pipe: oc_win_pipe_handle,
        client: WindowsClientIdentity,
        coordinator: WindowsHelperSessionCoordinator
    ) {
        var header = [UInt8](repeating: 0, count: 4)
        guard oc_win_pipe_read_exact(pipe, &header, 4, WindowsIPCConstants.defaultTimeoutMs) == OC_WIN_OK else {
            return
        }
        guard case .success(let payloadLen) = WindowsIPCFrameCodec.decodeLengthHeader(Data(header)) else {
            return
        }
        var payload = [UInt8](repeating: 0, count: payloadLen)
        guard oc_win_pipe_read_exact(pipe, &payload, payloadLen, WindowsIPCConstants.defaultTimeoutMs) == OC_WIN_OK else {
            return
        }

        let response: WindowsIPCResponse
        switch WindowsIPCFrameCodec.decodeRequest(from: Data(payload)) {
        case .success(let req):
            response = coordinator.handle(request: req, client: client)
        case .failure(let err):
            response = WindowsIPCResponse(
                requestID: UUID(),
                ok: false,
                errorCategory: "validationFailed",
                errorMessage: "Invalid IPC request: \(err)"
            )
        }

        guard case .success(let frame) = WindowsIPCFrameCodec.encode(response) else { return }
        _ = frame.withUnsafeBytes { raw in
            oc_win_pipe_write_exact(pipe, raw.baseAddress?.assumingMemoryBound(to: UInt8.self), raw.count, WindowsIPCConstants.defaultTimeoutMs)
        }
    }
}

// MARK: - Service Entry Point (SCM or --console)

private final class ServiceBox: @unchecked Sendable {
    let host: WindowsPipeServerHost
    let coordinator: WindowsHelperSessionCoordinator
    init(host: WindowsPipeServerHost, coordinator: WindowsHelperSessionCoordinator) {
        self.host = host
        self.coordinator = coordinator
    }
}

_ = WindowsPlatformPaths.hardenDLLSearchPath()
let journalApplier = WindowsCoexistenceExecutor()
let coexistenceJournalPath: String? = ((WindowsPlatformPaths.defaultNetworkJournalPath() as NSString).deletingLastPathComponent as NSString).appendingPathComponent("coexistence-journal.json")
private final class CoordinatorRef: @unchecked Sendable { var value: WindowsHelperSessionCoordinator? }
private let coordinatorRef = CoordinatorRef()
let backend = LiveWindowsSessionBackend(
    windowsJournal: journalApplier.journal,
    coexistenceJournalPath: coexistenceJournalPath,
    ownerSIDProvider: { sid in coordinatorRef.value?.activeOwnerSID(for: sid) },
    onServerDefaultReconnect: { sid, oldPolicy, newPolicy in
        guard let coord = coordinatorRef.value else {
            return .failure(.networkError("Координатор службы недоступен при reconnect"))
        }
        return coord.handleServerDefaultReconnect(sessionID: sid, oldPolicy: oldPolicy, newPolicy: newPolicy)
    }
)
let coordinator = WindowsHelperSessionCoordinator(backend: backend, networkApplier: journalApplier)
coordinatorRef.value = coordinator
backend.onSessionTerminated = { [coordinator] sid in
    coordinator.handleBackendSessionTerminated(sessionID: sid)
}
let serverHost = WindowsPipeServerHost(coordinator: coordinator)

private func reportStartupWarnings(_ warnings: [String]) {
    for w in warnings {
        let line = "[startup-recovery] \(w)\n"
        fputs(line, stderr)
    }
}

if CommandLine.arguments.contains("--console") {
    let coexWarnings = backend.recoverAbandonedCoexistenceJournal()
    let allWarnings = coordinator.recoverOnStartup(additionalWarnings: coexWarnings)
    reportStartupWarnings(allWarnings)
    exit(serverHost.runLoop())
} else {
    let box = ServiceBox(host: serverHost, coordinator: coordinator)
    let rawBox = Unmanaged.passRetained(box).toOpaque()
    let rc = oc_win_service_run(
        WindowsIPCConstants.serviceName,
        { ctx in
            guard let ctx else { return OC_WIN_ERR_INVALID }
            let b = Unmanaged<ServiceBox>.fromOpaque(ctx).takeUnretainedValue()
            // Always recover both coexistence & serverDefault abandoned journals before accepting clients.
            let coexWarnings = backend.recoverAbandonedCoexistenceJournal()
            let allWarnings = b.coordinator.recoverOnStartup(additionalWarnings: coexWarnings)
            reportStartupWarnings(allWarnings)
            oc_win_service_signal_running()
            return b.host.runLoop() == 0 ? OC_WIN_OK : OC_WIN_ERR_OS
        },
        { ctx in
            guard let ctx else { return }
            let b = Unmanaged<ServiceBox>.fromOpaque(ctx).takeUnretainedValue()
            b.host.stop()
        },
        rawBox
    )
    Unmanaged<ServiceBox>.fromOpaque(rawBox).release()
    exit(rc == OC_WIN_OK ? 0 : 1)
}
