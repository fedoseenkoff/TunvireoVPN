import Foundation
import OpenConnectCore
import CWindowsPlatform

// MARK: - Windows Tunnel Verifier (W08)

public final class WindowsTunnelVerifier: TunnelVerifierProtocol, Sendable {
    private let routeInspector: RouteTableInspecting
    private let dnsInspector: DNSConfigInspecting
    private let adapterProvider: @Sendable () -> [WindowsAdapterInfo]?

    public init(
        routeInspector: RouteTableInspecting = WindowsRouteInspector(),
        dnsInspector: DNSConfigInspecting = WindowsDNSInspector(),
        adapterProvider: @escaping @Sendable () -> [WindowsAdapterInfo]? = {
            LiveWindowsIPHelperOperations().listAdapters()
        }
    ) {
        self.routeInspector = routeInspector
        self.dnsInspector = dnsInspector
        self.adapterProvider = adapterProvider
    }

    public func verifyTunnel(policy: TunnelPolicyExpectation) -> VerifiedTunnelInfo? {
        if case .verified(let info) = verifyTunnelClassified(policy: policy) {
            return info
        }
        return nil
    }

    public func verifyTunnelClassified(policy: TunnelPolicyExpectation) -> TunnelVerificationOutcome {
        guard let adapters = adapterProvider() else {
            return .incompleteDiagnostics("Не удалось получить список адаптеров Windows")
        }
        guard let routeTable = routeInspector.snapshot() else {
            return .incompleteDiagnostics("Не удалось прочитать таблицу маршрутов Windows")
        }
        guard let resolvers = dnsInspector.resolvers() else {
            return .incompleteDiagnostics("Не удалось прочитать конфигурацию DNS Windows")
        }

        let targetAdapter: WindowsAdapterInfo?
        if let wantName = policy.interfaceName {
            targetAdapter = adapters.first {
                $0.guid.caseInsensitiveCompare(wantName) == .orderedSame || $0.friendlyName == wantName
            }
        } else if let wantIPv4 = policy.ipv4 {
            targetAdapter = adapters.first { $0.ipv4.contains(wantIPv4) }
        } else {
            targetAdapter = nil
        }

        guard let adapter = targetAdapter, adapter.up else {
            return .policyViolation(.networkError("Адаптер Wintun отсутствует или отключён"))
        }
        if let wantIPv4 = policy.ipv4, !wantIPv4.isEmpty, !adapter.ipv4.contains(wantIPv4) {
            return .policyViolation(.networkError("Ожидаемый адрес IPv4 \(wantIPv4) не назначен на адаптер \(adapter.guid)"))
        }

        if policy.preservePrimaryDefaultRoute {
            if routeTable.hasDefaultRoute(forInterface: adapter.guid, ipv6: false) {
                return .policyViolation(.networkError("Адаптер \(adapter.guid) перехватил основной маршрут IPv4"))
            }
            if routeTable.hasDefaultRoute(forInterface: adapter.guid, ipv6: true) {
                return .policyViolation(.networkError("Адаптер \(adapter.guid) перехватил основной маршрут IPv6"))
            }
        }

        var serverDefaultExcludes: [String] = []
        if !policy.preservePrimaryDefaultRoute,
           let rawPeer = policy.peerAddress?.trimmingCharacters(in: .whitespacesAndNewlines),
           !rawPeer.isEmpty,
           let normPeer = SessionPolicyCalculator.normalizeIPAddress(rawPeer) {
            serverDefaultExcludes.append("\(normPeer.canonical)/\(normPeer.family == .ipv6 ? 128 : 32)")
        }

        for inc in policy.includeRoutes + policy.dnsServerRoutes {
            let isV6 = inc.contains(":")
            let excludes = (policy.excludeRoutes + serverDefaultExcludes).filter { $0.contains(":") == isV6 }
            if case .failure(let err) = routeTable.verifyIncludeNetwork(inc, expectedInterface: adapter.guid, excluding: excludes) {
                return .policyViolation(Self.enrichRouteError(err, cidr: inc, routingMode: policy.routingMode, adapters: adapters))
            }
        }

        let resolvedDNS = resolvers.first(where: { $0.interfaceName?.caseInsensitiveCompare(adapter.guid) == .orderedSame })?.nameservers ?? policy.dnsServers
        return .verified(VerifiedTunnelInfo(
            interfaceName: adapter.guid,
            ipAddress: adapter.ipv4.first ?? (policy.ipv4 ?? ""),
            ip6Address: adapter.ipv6.first ?? policy.ipv6,
            routes: policy.includeRoutes,
            excludeRoutes: policy.excludeRoutes,
            dnsServers: resolvedDNS,
            splitDNS: policy.splitDNSDomains
        ))
    }

    private static func enrichRouteError(_ err: VPNError, cidr: String, routingMode: RoutingMode, adapters: [WindowsAdapterInfo]) -> VPNError {
        var msg = err.displayMessage
        for adapter in adapters where !adapter.guid.isEmpty && !adapter.friendlyName.isEmpty {
            if msg.contains(adapter.guid) {
                msg = msg.replacingOccurrences(of: adapter.guid, with: "\(adapter.friendlyName) (\(adapter.guid))")
            }
        }
        let lower = msg.lowercased()
        if lower.contains("неоднозначный маршрут") || lower.contains("направлена в") {
            if routingMode == .serverRoutesOnly {
                msg += " " + L10n.tr("win.routing.priorityConflict", cidr)
            } else {
                msg += " Если запущен второй VPN, используйте режим «Пользовательские маршруты» и добавьте \(cidr) в «Дополнительные исключения (CIDR)»."
            }
        }
        return .networkError(msg)
    }
}

// MARK: - Windows Network Monitor (W08)

public final class WindowsNetworkMonitor: NetworkMonitorProtocol, @unchecked Sendable {
    private let lock = NSLock()
    private var handle: oc_win_monitor_handle?
    private var callbackBox: CallbackBox?
    private var currentAvailable = true
    private var lastEventAt = Date.distantPast
    private let debounceInterval: TimeInterval

    private final class CallbackBox: @unchecked Sendable {
        let onEvent: @Sendable () -> Void
        init(onEvent: @escaping @Sendable () -> Void) {
            self.onEvent = onEvent
        }
    }

    public init(debounceInterval: TimeInterval = 0.25) {
        self.debounceInterval = debounceInterval
    }

    public var isAvailable: Bool {
        lock.lock()
        defer { lock.unlock() }
        return currentAvailable
    }

    public func start(handler: @escaping @Sendable (Bool) -> Void) {
        cancel()
        let box = CallbackBox { [weak self] in
            guard let self else { return }
            self.lock.lock()
            let now = Date()
            if now.timeIntervalSince(self.lastEventAt) < self.debounceInterval {
                self.lock.unlock()
                return
            }
            self.lastEventAt = now
            let avail = self.currentAvailable
            self.lock.unlock()
            handler(avail)
        }
        let raw = Unmanaged.passUnretained(box).toOpaque()
        var outHandle: oc_win_monitor_handle?
        let rc = oc_win_monitor_start({ ctx, _ in
            guard let ctx else { return }
            let b = Unmanaged<CallbackBox>.fromOpaque(ctx).takeUnretainedValue()
            b.onEvent()
        }, raw, &outHandle)
        if rc == OC_WIN_OK {
            lock.lock()
            self.callbackBox = box
            self.handle = outHandle
            lock.unlock()
        }
    }

    public func cancel() {
        lock.lock()
        let h = handle
        handle = nil
        callbackBox = nil
        lock.unlock()
        if let h {
            oc_win_monitor_stop(h)
        }
    }

    deinit {
        cancel()
    }
}
