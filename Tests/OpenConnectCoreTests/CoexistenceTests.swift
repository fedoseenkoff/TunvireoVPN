import XCTest
import COpenConnect
import OpenConnectHelperLib
@testable import OpenConnectCore

private final class FakeCoexistenceExecutor: CoexistenceSystemExecutor, @unchecked Sendable {
    private let lock = NSLock()
    var operations: [String] = []
    var routes: [RouteEntry] = []
    var resolvers: [DNSResolverEntry] = []
    var ifaceAddrs: [String: (ipv4: [String], ipv6: [String])] = [:]
    var dynamicStoreDNS: [String: (servers: [String], matchDomains: [String])] = [:]
    var failAddRouteOnCIDR: String?
    var failSetSplitDNS = false

    func routeTableSnapshot() -> RouteTableSnapshot? {
        lock.lock()
        defer { lock.unlock() }
        operations.append("snapshot.routes")
        return RouteTableSnapshot(entries: routes)
    }

    func dnsResolvers() -> [DNSResolverEntry]? {
        lock.lock()
        defer { lock.unlock() }
        operations.append("snapshot.dns")
        return resolvers
    }

    func interfaceAddresses(for interfaceName: String) -> (ipv4: [String], ipv6: [String]) {
        lock.lock()
        defer { lock.unlock() }
        return ifaceAddrs[interfaceName] ?? ([], [])
    }

    func configureInterface(name: String, ipv4: String?, ipv6: String?, peerAddress: String?, mtu: Int?) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        operations.append("ifconfig:\(name)")
        ifaceAddrs[name] = (ipv4.map { [$0] } ?? [], ipv6.map { [$0] } ?? [])
        return .success(())
    }

    func addRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        operations.append("route.add:\(cidr)->\(interfaceName)")
        if failAddRouteOnCIDR == cidr {
            return .failure(.unknown("synthetic route add failure"))
        }
        routes.append(RouteEntry(destination: cidr, gateway: interfaceName, flags: "UGSc", interfaceName: interfaceName, addressFamily: family))
        return .success(())
    }

    func deleteRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        operations.append("route.del:\(cidr)->\(interfaceName)")
        routes.removeAll { $0.addressFamily == family && $0.destination == cidr && $0.interfaceName == interfaceName }
        return .success(())
    }

    func setSplitDNS(serviceKey: String, servers: [String], matchDomains: [String]) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        operations.append("dns.set:\(serviceKey)")
        if failSetSplitDNS {
            return .failure(.unknown("synthetic dns write failure"))
        }
        dynamicStoreDNS[serviceKey] = (servers, matchDomains)
        return .success(())
    }

    func removeSplitDNS(serviceKey: String) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        operations.append("dns.del:\(serviceKey)")
        dynamicStoreDNS.removeValue(forKey: serviceKey)
        return .success(())
    }

    func readSplitDNS(serviceKey: String) -> Result<(servers: [String], matchDomains: [String])?, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        return .success(dynamicStoreDNS[serviceKey])
    }
}

private final class CapabilityFakeClient: VPNSessionClient, @unchecked Sendable {
    var healthResponse: Result<String, VPNError>
    var startCallCount = 0

    init(healthResponse: Result<String, VPNError>) {
        self.healthResponse = healthResponse
    }

    func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
        startCallCount += 1
        return .started(SessionStatusSnapshot(
            sessionID: request.sessionID,
            phase: .connected,
            isRunning: true,
            interfaceName: "utun4",
            ipAddress: "198.18.0.2",
            routes: ["10.200.0.0/16"],
            routingMode: request.routingMode
        ))
    }

    func stopSession(sessionID: UUID) async -> Result<Void, VPNError> { .success(()) }
    func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
        .success(SessionStatusSnapshot(sessionID: sessionID, phase: .stopped, isRunning: false))
    }
    func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> { .success(nil) }
    func healthCheck() async -> Result<String, VPNError> { healthResponse }
}

final class CoexistenceTests: XCTestCase {
    /// VPN-01: Legacy profile JSON decodes as `.serverDefault`; `.serverRoutesOnly` round-trips cleanly.
    func testVpn01ProfileBackwardCompatAndNoServerRoutePersistence() throws {
        let legacyJSON = """
        {
          "id": "\(UUID().uuidString)",
          "name": "Legacy",
          "server": "vpn.example.test",
          "protocolName": "anyconnect",
          "username": "alice"
        }
        """.data(using: .utf8)!
        let decodedLegacy = try JSONDecoder().decode(VPNProfile.self, from: legacyJSON)
        XCTAssertEqual(decodedLegacy.routingMode, .serverDefault)

        var coexistence = decodedLegacy
        coexistence.routingMode = .serverRoutesOnly
        let encoded = try JSONEncoder().encode(coexistence)
        let roundTripped = try JSONDecoder().decode(VPNProfile.self, from: encoded)
        XCTAssertEqual(roundTripped.routingMode, .serverRoutesOnly)
    }

    /// VPN-02: Pure calculator rejects full-tunnel equivalents, truncated offers, malformed CIDRs, and empty includes.
    func testVpn02PolicyCalculatorRejectsFullTunnelEquivalentsTruncatedAndEmpty() {
        let badOffers: [ServerNetworkOffer] = [
            ServerNetworkOffer(interfaceName: "utun4", ipv4Address: "10.0.0.2", includeRoutes: ["0.0.0.0/0"]),
            ServerNetworkOffer(interfaceName: "utun4", ipv4Address: "10.0.0.2", includeRoutes: ["default"]),
            ServerNetworkOffer(interfaceName: "utun4", ipv4Address: "10.0.0.2", includeRoutes: ["0.0.0.0/1", "128.0.0.0/1"]),
            ServerNetworkOffer(interfaceName: "utun4", ipv4Address: "10.0.0.2", includeRoutes: ["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2"]),
            ServerNetworkOffer(interfaceName: "utun4", ipv6Address: "fd00::2", includeRoutes: ["::/0"]),
            ServerNetworkOffer(interfaceName: "utun4", ipv6Address: "fd00::2", includeRoutes: ["::/1", "8000::/1"]),
            ServerNetworkOffer(interfaceName: "utun4", ipv4Address: "10.0.0.2", includeRoutes: []),
            ServerNetworkOffer(interfaceName: "utun4", ipv4Address: "10.0.0.2", includeRoutes: ["10.200.0.0/16"], isTruncated: true),
            ServerNetworkOffer(interfaceName: "utun4", ipv4Address: "10.0.0.2", includeRoutes: ["not-a-cidr"])
        ]
        for offer in badOffers {
            let res = SessionPolicyCalculator.compute(mode: .serverRoutesOnly, offer: offer)
            if case .success = res {
                XCTFail("Expected coexistence offer to be rejected: \(offer)")
            }
        }

        // Valid corporate offer deduplicates, normalizes, and derives host route for external DNS server
        let validOffer = ServerNetworkOffer(
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            includeRoutes: ["10.200.0.5/16", "10.200.0.0/16"],
            excludeRoutes: ["10.200.9.0/24"],
            dnsServers: ["198.18.53.10"],
            splitDNSDomains: ["CORP.EXAMPLE."]
        )
        guard case .success(let policy) = SessionPolicyCalculator.compute(mode: .serverRoutesOnly, offer: validOffer) else {
            return XCTFail("Expected valid coexistence offer to succeed")
        }
        XCTAssertTrue(policy.preservePrimaryDefaultRoute)
        XCTAssertEqual(policy.ipv4Excludes, ["10.200.9.0/24"])
        XCTAssertEqual(policy.splitDNSDomains, ["corp.example"])
        XCTAssertEqual(policy.dnsServerRoutes, ["198.18.53.10/32"])
        let rt = RouteTableSnapshot(entries:
            [RouteEntry(destination: "default", gateway: "198.18.99.1", flags: "UGScg", interfaceName: "utun2", addressFamily: .ipv4)]
            + policy.ipv4Includes.map { RouteEntry(destination: $0, gateway: "utun4", flags: "UGSc", interfaceName: "utun4", addressFamily: .ipv4) }
        )
        XCTAssertEqual(rt.effectiveInterface(forDestination: "10.200.8.1"), "utun4")
        XCTAssertEqual(rt.effectiveInterface(forDestination: "10.200.9.1"), "utun2")
        XCTAssertEqual(rt.effectiveInterface(forDestination: "10.200.10.1"), "utun4")
    }

    /// VPN-08: Split DNS rejects empty domain when DNS servers are pushed, allows no DNS servers, validates labels.
    func testVpn08SplitDNSValidationAndEmptyDomainRejection() {
        let missingDomain = ServerNetworkOffer(
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            includeRoutes: ["10.200.0.0/16"],
            dnsServers: ["198.18.53.10"],
            splitDNSDomains: ["  "]
        )
        if case .success = SessionPolicyCalculator.compute(mode: .serverRoutesOnly, offer: missingDomain) {
            XCTFail("Expected DNS without match domain to fail in coexistence mode")
        }

        let noDNS = ServerNetworkOffer(
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            includeRoutes: ["10.200.0.0/16"]
        )
        guard case .success(let okNoDNS) = SessionPolicyCalculator.compute(mode: .serverRoutesOnly, offer: noDNS) else {
            return XCTFail("Expected offer without DNS servers to pass")
        }
        XCTAssertTrue(okNoDNS.dnsServers.isEmpty)
        XCTAssertTrue(okNoDNS.splitDNSDomains.isEmpty)

        XCTAssertEqual(SessionPolicyCalculator.normalizeDNSDomain(".Corp.Example."), "corp.example")
        XCTAssertNil(SessionPolicyCalculator.normalizeDNSDomain(""))
        XCTAssertNil(SessionPolicyCalculator.normalizeDNSDomain("-bad.example"))
        XCTAssertNil(SessionPolicyCalculator.normalizeDNSDomain("bad..example"))
    }

    /// VPN-03: Old helper blocks coexistence mode BEFORE calling startSession; v3 helper allows it.
    @MainActor
    func testVpn03HelperCapabilityCheckBlocksOldHelperInCoexistenceMode() async {
        let suite = "com.fedoseenkoff.OpenConnectVPN.vpn03.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }

        let oldClient = CapabilityFakeClient(healthResponse: .success("TunvireoVPNHelper OK (libopenconnect 9.12)"))
        let ctrlOld = VPNController(
            sessionClient: oldClient,
            tunnelVerifier: FakeTunnelVerifier(),
            networkMonitor: FakeNetworkMonitor(),
            loginItemService: FakeLoginItemService(),
            defaults: defaults,
            pollIntervalSeconds: 0,
            certificateLoader: { _ in .success(Data([1])) }
        )
        let profile = VPNProfile(name: "Coex", server: "vpn.example.test", username: "alice", routingMode: .serverRoutesOnly)
        ctrlOld.connect(profile: profile, vpnPassword: "pw", certPassword: "", otp: "")
        try? await Task.sleep(nanoseconds: 80_000_000)
        XCTAssertEqual(oldClient.startCallCount, 0)
        guard case .error(.helperUnavailable) = ctrlOld.state else {
            return XCTFail("Expected helperUnavailable for old helper in coexistence mode, got \(ctrlOld.state)")
        }

        // Legacy serverDefault still works against old helper
        var legacyProfile = profile
        legacyProfile.routingMode = .serverDefault
        ctrlOld.connect(profile: legacyProfile, vpnPassword: "pw", certPassword: "", otp: "")
        try? await Task.sleep(nanoseconds: 80_000_000)
        XCTAssertEqual(oldClient.startCallCount, 1)

        // v3 helper allows coexistence mode
        let v3Client = CapabilityFakeClient(healthResponse: .success("TunvireoVPNHelper OK (\(VPNHelperConstants.helperCapabilitiesToken))"))
        let ctrlV3 = VPNController(
            sessionClient: v3Client,
            tunnelVerifier: FakeTunnelVerifier(),
            networkMonitor: FakeNetworkMonitor(),
            loginItemService: FakeLoginItemService(),
            defaults: defaults,
            pollIntervalSeconds: 0,
            certificateLoader: { _ in .success(Data([1])) }
        )
        ctrlV3.connect(profile: profile, vpnPassword: "pw", certPassword: "", otp: "")
        try? await Task.sleep(nanoseconds: 80_000_000)
        XCTAssertEqual(v3Client.startCallCount, 1)
    }

    /// VPN-04..VPN-14: Full applier sequence, conflict blocking, pre-existing ownership, rollback,
    /// utun reuse guard, second-VPN mutation survival, and crash recovery.
    func testVpn04To14CoexistenceApplierConflictJournalAndSafeRollback() {
        let sid = UUID()
        let exec = FakeCoexistenceExecutor()
        exec.routes = [
            RouteEntry(destination: "default", gateway: "198.18.99.1", flags: "UGScg", interfaceName: "utun2", addressFamily: .ipv4),
            RouteEntry(destination: "10.200.0.0/16", gateway: "utun4", flags: "UGSc", interfaceName: "utun4", addressFamily: .ipv4) // pre-existing!
        ]
        exec.resolvers = [
            DNSResolverEntry(nameservers: ["198.18.99.53"]),
            DNSResolverEntry(nameservers: [], matchDomain: "local", isMDNS: true)
        ]

        let journal = HelperNetworkJournalStore(filePath: nil)
        let applier = CoexistenceNetworkApplier(executor: exec, journal: journal)

        let policy = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true,
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            peerAddress: "198.51.100.1",
            ipv4Includes: ["10.200.0.0/16", "10.201.0.0/16"],
            dnsServers: ["198.18.53.10"],
            splitDNSDomains: ["corp.example.test"],
            dnsServerRoutes: ["198.18.53.10/32"]
        )

        // 1. Apply succeeds without touching default route or global DNS
        guard case .success = applier.apply(sessionID: sid, ownerUID: 501, policy: policy) else {
            return XCTFail("Expected coexistence apply to succeed")
        }
        XCTAssertTrue(exec.operations.contains("ifconfig:utun4"))
        XCTAssertTrue(exec.operations.contains("route.add:10.201.0.0/16->utun4"))
        XCTAssertTrue(exec.operations.contains("route.add:198.18.53.10/32->utun4"))
        XCTAssertFalse(exec.operations.contains("route.add:10.200.0.0/16->utun4"), "Pre-existing route must not be re-added")

        // Second VPN changes default gateway during active session
        exec.routes.removeAll { $0.destination == "default" }
        exec.routes.append(RouteEntry(destination: "default", gateway: "198.18.88.1", flags: "UGScg", interfaceName: "utun7", addressFamily: .ipv4))

        // Rollback removes ONLY our owned routes & DNS key; preserves pre-existing & second VPN default
        let warnings = applier.rollback(sessionID: sid, ownerUID: 501)
        XCTAssertTrue(warnings.isEmpty)
        XCTAssertTrue(exec.routes.contains { $0.destination == "default" && $0.interfaceName == "utun7" })
        XCTAssertTrue(exec.routes.contains { $0.destination == "10.200.0.0/16" && $0.interfaceName == "utun4" })
        XCTAssertFalse(exec.routes.contains { $0.destination == "10.201.0.0/16" })
        XCTAssertTrue(exec.dynamicStoreDNS.isEmpty)

        // Repeated rollback is idempotent
        XCTAssertTrue(applier.rollback(sessionID: sid, ownerUID: 501).isEmpty)

        // 2. Conflict blocking: overlapping CIDR, gateway loop, DNS zone conflict
        let conflictExec = FakeCoexistenceExecutor()
        conflictExec.routes = [
            RouteEntry(destination: "10.201.5.0/24", gateway: "198.18.99.1", flags: "UGSc", interfaceName: "utun2", addressFamily: .ipv4)
        ]
        conflictExec.resolvers = [
            DNSResolverEntry(nameservers: ["8.8.8.8"], matchDomain: "corp.example.test", interfaceName: "utun2")
        ]
        let conflictApplier = CoexistenceNetworkApplier(executor: conflictExec, journal: HelperNetworkJournalStore(filePath: nil))
        let loopPolicy = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true,
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            peerAddress: "10.201.9.1",
            ipv4Includes: ["10.201.0.0/16"],
            dnsServers: ["198.18.53.10"],
            splitDNSDomains: ["corp.example.test"]
        )
        let conflicts = conflictApplier.precheckConflicts(policy: loopPolicy, routeTable: RouteTableSnapshot(entries: conflictExec.routes), resolvers: conflictExec.resolvers)
        XCTAssertTrue(conflicts.contains { $0.kind == "gateway" })
        XCTAssertTrue(conflicts.contains { $0.kind == "route" })
        XCTAssertTrue(conflicts.contains { $0.kind == "dns" })

        // 3. Mid-apply failure rolls back already-added route cleanly
        let failExec = FakeCoexistenceExecutor()
        failExec.routes = [RouteEntry(destination: "default", gateway: "198.18.99.1", flags: "UGScg", interfaceName: "utun2", addressFamily: .ipv4)]
        let failApplier = CoexistenceNetworkApplier(executor: failExec, journal: HelperNetworkJournalStore(filePath: nil))
        failExec.failAddRouteOnCIDR = "198.18.53.10/32"
        if case .success = failApplier.apply(sessionID: UUID(), ownerUID: 501, policy: policy) {
            XCTFail("Expected mid-apply failure")
        }
        XCTAssertFalse(failExec.routes.contains { $0.destination == "10.201.0.0/16" })
        XCTAssertTrue(failExec.routes.contains { $0.destination == "default" && $0.interfaceName == "utun2" })

        // 4. utun reuse guard stops deletion when IP changed
        let reuseID = UUID()
        let reuseExec = FakeCoexistenceExecutor()
        reuseExec.routes = [RouteEntry(destination: "default", gateway: "198.18.99.1", flags: "UGScg", interfaceName: "utun2", addressFamily: .ipv4)]
        let reuseJournal = HelperNetworkJournalStore(filePath: nil)
        let reuseApplier = CoexistenceNetworkApplier(executor: reuseExec, journal: reuseJournal)
        guard case .success = reuseApplier.apply(sessionID: reuseID, ownerUID: 501, policy: ComputedSessionPolicy(
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true,
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            peerAddress: "198.51.100.1",
            ipv4Includes: ["10.202.0.0/16"]
        )) else {
            return XCTFail("Expected apply to succeed")
        }
        reuseExec.ifaceAddrs["utun4"] = (ipv4: ["192.0.2.99"], ipv6: [])
        let reuseWarnings = reuseApplier.rollback(sessionID: reuseID, ownerUID: 501)
        XCTAssertFalse(reuseWarnings.isEmpty)
        XCTAssertTrue(reuseExec.routes.contains { $0.destination == "10.202.0.0/16" })
    }

    /// VPN-15: Verifier accepts foreign default route in coexistence mode and rejects self default hijack.
    func testVpn15VerifierCoexistenceAllowsForeignDefaultAndBlocksSelfDefaultHijack() {
        let iface: SystemTunnelVerifier.InterfaceIPProvider = { _ in
            [(name: "utun4", ipv4: ["198.18.0.2"], ipv6: [])]
        }
        let goodRoutes = RouteTableSnapshot(entries: [
            RouteEntry(destination: "default", gateway: "198.18.99.1", flags: "UGScg", interfaceName: "utun2", addressFamily: .ipv4),
            RouteEntry(destination: "10.200.0.0/16", gateway: "utun4", flags: "UGSc", interfaceName: "utun4", addressFamily: .ipv4)
        ])
        let okVerifier = SystemTunnelVerifier(
            routeInspector: FakeCoexRouteInspector(snap: goodRoutes),
            dnsInspector: FakeCoexDNSInspector(entries: []),
            interfaceIPProvider: iface
        )
        let coexPolicy = TunnelPolicyExpectation(
            interfaceName: "utun4",
            ipv4: "198.18.0.2",
            includeRoutes: ["10.200.0.0/16"],
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true
        )
        XCTAssertNotNil(okVerifier.verifyTunnel(policy: coexPolicy))

        // Hijacked default on utun4 MUST fail coexistence verification
        let badRoutes = RouteTableSnapshot(entries: [
            RouteEntry(destination: "default", gateway: "198.18.0.1", flags: "UGScg", interfaceName: "utun4", addressFamily: .ipv4),
            RouteEntry(destination: "10.200.0.0/16", gateway: "utun4", flags: "UGSc", interfaceName: "utun4", addressFamily: .ipv4)
        ])
        let badVerifier = SystemTunnelVerifier(
            routeInspector: FakeCoexRouteInspector(snap: badRoutes),
            dnsInspector: FakeCoexDNSInspector(entries: []),
            interfaceIPProvider: iface
        )
        XCTAssertNil(badVerifier.verifyTunnel(policy: coexPolicy))
    }

    /// VPN-05 / VPN-13: LibOpenConnectRunner passes skipVpncScript=true in coexistence mode and rolls back on stop.
    func testVpn16And18RunnerSkipsVpncScriptAndRollsBackOnStop() {
        let fakeBackend = FakeShimBackend()
        fakeBackend.blockMainloop = true
        fakeBackend.connectOutcome = ShimConnectOutcome(
            status: OC_SHIM_STATUS_OK,
            interfaceName: "utun4",
            ipAddress: "198.18.0.2",
            peerAddress: "198.51.100.1",
            routes: ["10.200.0.0/16"],
            dnsServers: ["198.18.53.10"],
            splitDNS: ["corp.example.test"]
        )
        let exec = FakeCoexistenceExecutor()
        exec.routes = [RouteEntry(destination: "default", gateway: "198.18.99.1", flags: "UGScg", interfaceName: "utun2", addressFamily: .ipv4)]
        let applier = CoexistenceNetworkApplier(executor: exec, journal: HelperNetworkJournalStore(filePath: nil))
        let runner = LibOpenConnectRunner(backend: fakeBackend, coexistenceApplier: applier)

        let sid = UUID()
        let req = TypedConnectRequest(
            sessionID: sid,
            server: "vpn.example.test",
            port: 443,
            protocolName: "anyconnect",
            username: "alice",
            authGroup: "",
            certificatePath: "",
            mtu: nil,
            routingMode: .serverRoutesOnly
        )
        let creds = TypedCredentials(vpnPassword: "pw", certPassword: "", otp: "")
        let start = runner.startSession(request: req, credentials: creds, ownerUID: 501)
        XCTAssertTrue(start.ok, "Expected coexistence startSession to succeed, got \(start.errorMessage ?? "nil")")
        XCTAssertEqual(fakeBackend.lastSkipVpncScript, true)
        XCTAssertNotNil(start.snapshot.appliedPolicy)
        XCTAssertTrue(exec.routes.contains { $0.destination == "10.200.0.0/16" })

        let stop = runner.stopSession(sessionID: sid, callerUID: 501)
        XCTAssertTrue(stop.ok)
        XCTAssertFalse(exec.routes.contains { $0.destination == "10.200.0.0/16" })
        XCTAssertTrue(exec.routes.contains { $0.destination == "default" && $0.interfaceName == "utun2" })
        XCTAssertTrue(exec.dynamicStoreDNS.isEmpty)
    }

    /// Regression test: serverDefault sessions also populate appliedPolicy, and connected conflict check is non-preliminary.
    @MainActor
    func testServerDefaultPopulatesAppliedPolicyAndPrecheckIsNotPreliminaryWhenConnected() async {
        let fakeBackend = FakeShimBackend()
        fakeBackend.blockMainloop = true
        fakeBackend.connectOutcome = ShimConnectOutcome(
            status: OC_SHIM_STATUS_OK,
            interfaceName: "utun4",
            ipAddress: "198.18.0.2",
            routes: ["10.200.0.0/16"],
            dnsServers: ["198.18.53.10"],
            splitDNS: ["corp.example.test"]
        )
        let runner = LibOpenConnectRunner(
            backend: fakeBackend,
            coexistenceApplier: CoexistenceNetworkApplier(executor: FakeCoexistenceExecutor(), journal: HelperNetworkJournalStore(filePath: nil)),
            vpncScriptResolver: { .success("/Library/TunvireoVPN/bin/vpnc-script") }
        )

        let sid = UUID()
        let req = TypedConnectRequest(
            sessionID: sid,
            server: "vpn.example.test",
            port: 443,
            protocolName: "anyconnect",
            username: "alice",
            authGroup: "",
            certificatePath: "",
            mtu: nil,
            routingMode: .serverDefault
        )
        let creds = TypedCredentials(vpnPassword: "pw", certPassword: "", otp: "")
        let start = runner.startSession(request: req, credentials: creds, ownerUID: 501)
        XCTAssertTrue(start.ok, "Expected serverDefault startSession to succeed, got \(start.errorMessage ?? "nil")")
        #if os(Windows)
        XCTAssertEqual(fakeBackend.lastSkipVpncScript, true)
        #else
        XCTAssertEqual(fakeBackend.lastSkipVpncScript, false)
        #endif
        XCTAssertNotNil(start.snapshot.appliedPolicy)
        XCTAssertEqual(start.snapshot.appliedPolicy?.routingMode, .serverDefault)
        XCTAssertEqual(start.snapshot.appliedPolicy?.ipv4Includes, ["10.200.0.0/16"])
        _ = runner.stopSession(sessionID: sid, callerUID: 501)

        // Controller fallback: connected session with nil appliedPolicy still produces a non-preliminary report
        let suite = "com.fedoseenkoff.OpenConnectVPN.precheck.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let client = CapabilityFakeClient(healthResponse: .success("TunvireoVPNHelper OK (\(VPNHelperConstants.helperCapabilitiesToken))"))
        let ctrl = VPNController(
            sessionClient: client,
            tunnelVerifier: FakeTunnelVerifier(),
            networkMonitor: FakeNetworkMonitor(),
            loginItemService: FakeLoginItemService(),
            defaults: defaults,
            pollIntervalSeconds: 0,
            certificateLoader: { _ in .success(Data([1])) }
        )
        let profile = VPNProfile(name: "Test", server: "vpn.example.test", username: "alice", routingMode: .serverDefault)
        ctrl.connect(profile: profile, vpnPassword: "pw", certPassword: "", otp: "")
        try? await Task.sleep(nanoseconds: 80_000_000)
        XCTAssertTrue(ctrl.state.isConnected)
        XCTAssertNil(ctrl.appliedPolicy)
        let report = await ctrl.runConflictPrecheck(for: profile)
        XCTAssertFalse(report.isPreliminary, "Connected session must not report preliminary conflict precheck")
    }

    /// VPN-19: Custom routes editor model, subset validation, profile persistence, and runner lifecycle.
    func testVpn19CustomRoutesSubsetValidationAndPolicyCalculation() throws {
        // Legacy profile without custom fields decodes with empty arrays
        let legacyJSON = """
        {
          "id": "\(UUID().uuidString)",
          "name": "Legacy",
          "server": "vpn.example.test",
          "protocolName": "anyconnect",
          "username": "alice"
        }
        """.data(using: .utf8)!
        let decodedLegacy = try JSONDecoder().decode(VPNProfile.self, from: legacyJSON)
        XCTAssertTrue(decodedLegacy.customIncludeRoutes.isEmpty)
        XCTAssertTrue(decodedLegacy.customExcludeRoutes.isEmpty)
        XCTAssertTrue(decodedLegacy.customDNSDomains.isEmpty)

        // Custom profile round-trips cleanly
        var customProfile = decodedLegacy
        customProfile.routingMode = .customRoutes
        customProfile.customIncludeRoutes = ["10.200.3.0/24"]
        customProfile.customExcludeRoutes = ["10.200.3.128/25"]
        customProfile.customDNSDomains = ["dept.example"]
        let encoded = try JSONEncoder().encode(customProfile)
        let roundTripped = try JSONDecoder().decode(VPNProfile.self, from: encoded)
        XCTAssertEqual(roundTripped.routingMode, .customRoutes)
        XCTAssertEqual(roundTripped.customIncludeRoutes, ["10.200.3.0/24"])
        XCTAssertEqual(roundTripped.customExcludeRoutes, ["10.200.3.128/25"])
        XCTAssertEqual(roundTripped.customDNSDomains, ["dept.example"])

        // Validation rejects malformed CIDR, full-tunnel equivalent, and invalid domain
        let badConfigs: [CustomRoutingConfig] = [
            CustomRoutingConfig(includeRoutes: ["not-a-cidr"]),
            CustomRoutingConfig(includeRoutes: ["default"]),
            CustomRoutingConfig(includeRoutes: ["0.0.0.0/0"]),
            CustomRoutingConfig(includeRoutes: ["0.0.0.0/1", "128.0.0.0/1"]),
            CustomRoutingConfig(excludeRoutes: ["999.0.0.0/8"]),
            CustomRoutingConfig(dnsDomains: ["-bad.example"])
        ]
        for cfg in badConfigs {
            if case .success = SessionPolicyCalculator.validateCustomConfig(cfg) {
                XCTFail("Expected invalid custom config to fail: \(cfg)")
            }
        }

        // Calculator accepts valid subset inside server offer and rejects subnet outside server offer
        let serverOffer = ServerNetworkOffer(
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            includeRoutes: ["10.200.0.0/16"],
            excludeRoutes: ["10.200.9.0/24"],
            dnsServers: ["198.18.53.10"],
            splitDNSDomains: ["corp.example.test"]
        )
        let outside = CustomRoutingConfig(includeRoutes: ["10.250.0.0/16"])
        if case .success = SessionPolicyCalculator.compute(mode: .customRoutes, offer: serverOffer, customConfig: outside) {
            XCTFail("Expected subnet outside server offer to be rejected")
        }

        let validSubset = CustomRoutingConfig(
            includeRoutes: ["10.200.3.0/24"],
            excludeRoutes: ["10.200.3.128/25"],
            dnsDomains: ["dept.corp.example.test"]
        )
        guard case .success(let computed) = SessionPolicyCalculator.compute(mode: .customRoutes, offer: serverOffer, customConfig: validSubset) else {
            return XCTFail("Expected valid subset custom policy to succeed")
        }
        XCTAssertEqual(computed.routingMode, .customRoutes)
        XCTAssertTrue(computed.preservePrimaryDefaultRoute)
        XCTAssertEqual(computed.ipv4Includes, ["10.200.3.0/25"])
        XCTAssertEqual(computed.ipv4Excludes, ["10.200.9.0/24", "10.200.3.128/25"])
        XCTAssertEqual(computed.splitDNSDomains, ["dept.corp.example.test"])

        // Runner applies custom subset, exposes serverOffer vs appliedPolicy, and rolls back cleanly
        let fakeBackend = FakeShimBackend()
        fakeBackend.blockMainloop = true
        fakeBackend.connectOutcome = ShimConnectOutcome(
            status: OC_SHIM_STATUS_OK,
            interfaceName: "utun4",
            ipAddress: "198.18.0.2",
            peerAddress: "198.51.100.1",
            routes: ["10.200.0.0/16"],
            dnsServers: ["198.18.53.10"],
            splitDNS: ["corp.example.test"]
        )
        let exec = FakeCoexistenceExecutor()
        exec.routes = [RouteEntry(destination: "default", gateway: "198.18.99.1", flags: "UGScg", interfaceName: "utun2", addressFamily: .ipv4)]
        let runner = LibOpenConnectRunner(
            backend: fakeBackend,
            coexistenceApplier: CoexistenceNetworkApplier(executor: exec, journal: HelperNetworkJournalStore(filePath: nil))
        )
        let sid = UUID()
        let strictReq = TypedConnectRequest(
            sessionID: sid,
            server: "vpn.example.test",
            port: 443,
            protocolName: "anyconnect",
            username: "alice",
            authGroup: "",
            certificatePath: "",
            mtu: nil,
            routingMode: .customRoutes,
            customIncludeRoutes: ["10.200.3.0/24"],
            customExcludeRoutes: ["10.200.3.128/25"],
            customDNSDomains: ["dept.corp.example.test"]
        )
        XCTAssertFalse(strictReq.allowExtraDNSServerRoutes, "Strict customRoutes must default allowExtraDNSServerRoutes to false")
        let strictStart = runner.startSession(request: strictReq, credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: ""), ownerUID: 501)
        XCTAssertFalse(strictStart.ok, "Strict customRoutes must reject external DNS 198.18.53.10 without opt-in")
        XCTAssertFalse(exec.routes.contains { $0.interfaceName == "utun4" })

        let optInBackend = FakeShimBackend()
        optInBackend.blockMainloop = true
        optInBackend.connectOutcome = fakeBackend.connectOutcome
        let optInRunner = LibOpenConnectRunner(
            backend: optInBackend,
            coexistenceApplier: CoexistenceNetworkApplier(executor: exec, journal: HelperNetworkJournalStore(filePath: nil))
        )
        let req = TypedConnectRequest(
            sessionID: UUID(),
            server: "vpn.example.test",
            port: 443,
            protocolName: "anyconnect",
            username: "alice",
            authGroup: "",
            certificatePath: "",
            mtu: nil,
            routingMode: .customRoutes,
            customIncludeRoutes: ["10.200.3.0/24"],
            customExcludeRoutes: ["10.200.3.128/25"],
            customDNSDomains: ["dept.corp.example.test"],
            allowExtraDNSServerRoutes: true
        )
        let start = optInRunner.startSession(request: req, credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: ""), ownerUID: 501)
        XCTAssertTrue(start.ok, "Expected customRoutes startSession to succeed, got \(start.errorMessage ?? "nil")")
        XCTAssertEqual(start.snapshot.serverOffer?.includeRoutes, ["10.200.0.0/16"])
        XCTAssertEqual(start.snapshot.appliedPolicy?.ipv4Includes, ["10.200.3.0/25"])
        XCTAssertEqual(optInBackend.lastSkipVpncScript, true)
        XCTAssertTrue(exec.routes.contains { $0.destination == "10.200.3.0/25" })
        XCTAssertFalse(exec.routes.contains { $0.destination == "10.200.0.0/16" })
        XCTAssertTrue(optInRunner.stopSession(sessionID: req.sessionID, callerUID: 501).ok)
        XCTAssertFalse(exec.routes.contains { $0.interfaceName == "utun4" })
        XCTAssertTrue(exec.routes.contains { $0.destination == "default" && $0.interfaceName == "utun2" })
    }

    /// Localization: Switching between Russian and English updates UI/core strings with complete key parity.
    func testLocalizationRussianAndEnglishSwitching() {
        let prev = L10n.overrideLanguage
        defer { L10n.overrideLanguage = prev }

        let ruTable = L10n.table(for: "ru")
        let enTable = L10n.table(for: "en")
        XCTAssertGreaterThanOrEqual(ruTable.count, 139, "Expected RU Localizable.strings to load from resources")
        XCTAssertEqual(Set(ruTable.keys), Set(enTable.keys), "RU and EN localization tables must have identical keys")

        L10n.overrideLanguage = .russian
        XCTAssertEqual(L10n.activeLanguageCode, "ru")
        XCTAssertEqual(L10n.tr("btn.connect"), "Подключиться")
        XCTAssertEqual(RoutingMode.customRoutes.displayName, "Пользовательские маршруты")
        XCTAssertEqual(ServiceRegistrationStatus.enabled.displayText, "Активен")

        L10n.overrideLanguage = .english
        XCTAssertEqual(L10n.activeLanguageCode, "en")
        XCTAssertEqual(L10n.tr("btn.connect"), "Connect")
        XCTAssertEqual(RoutingMode.customRoutes.displayName, "Custom routes")
        XCTAssertEqual(ServiceRegistrationStatus.enabled.displayText, "Enabled")
    }
}

private struct FakeCoexRouteInspector: RouteTableInspecting {
    let snap: RouteTableSnapshot?
    func snapshot() -> RouteTableSnapshot? { snap }
}

private struct FakeCoexDNSInspector: DNSConfigInspecting {
    let entries: [DNSResolverEntry]?
    func resolvers() -> [DNSResolverEntry]? { entries }
}
