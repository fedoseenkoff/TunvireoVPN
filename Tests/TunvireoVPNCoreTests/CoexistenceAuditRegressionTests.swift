import XCTest
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import COpenConnect
import TunvireoVPNHelperLib
@testable import TunvireoVPNCore

private final class AuditFakeExecutor: CoexistenceSystemExecutor, @unchecked Sendable {
    var supportsServerRoutePriority = false
    var failRouteProtection = false
    private let lock = NSLock()
    var operations: [String] = []
    var routes: [RouteEntry] = []
    var resolvers: [DNSResolverEntry] = []
    var ifaceAddrs: [String: (ipv4: [String], ipv6: [String])] = [:]
    var dynamicStoreDNS: [String: (servers: [String], matchDomains: [String])] = [:]
    var returnNilRouteSnapshotAfterCall: Int?
    var returnNilRouteSnapshot = false
    var hijackDefaultAfterIfconfig = false
    var injectGatewayLoopAfterIfconfig = false
    var failAddRouteOnCIDR: String?
    var failDeleteRoute = false
    var failReadSplitDNS = false
    var failRemoveSplitDNS = false
    var keepSplitDNSAfterRemove = false
    var onAddRoute: ((String) -> Void)?
    private var routeSnapshotCalls = 0
    var lastIfconfigPeerArg: String?

    func stageServerRouteProtection(sessionID: UUID, routes: [String], interfaceName: String) -> Result<Void, VPNError> {
        operations.append("guard.stage")
        return failRouteProtection ? .failure(.networkError("synthetic guard failure")) : .success(())
    }

    func finishServerRouteProtection(sessionID: UUID, commit: Bool) {
        operations.append(commit ? "guard.commit" : "guard.abort")
    }

    func releaseServerRouteProtection(sessionID: UUID) {
        if supportsServerRoutePriority { operations.append("guard.release") }
    }

    func routeTableSnapshot() -> RouteTableSnapshot? {
        lock.lock()
        defer { lock.unlock() }
        routeSnapshotCalls += 1
        operations.append("snapshot.routes")
        if returnNilRouteSnapshot { return nil }
        if let n = returnNilRouteSnapshotAfterCall, routeSnapshotCalls >= n { return nil }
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
        lastIfconfigPeerArg = peerAddress
        operations.append("ifconfig:\(name)")
        ifaceAddrs[name] = (ipv4.map { [$0] } ?? [], ipv6.map { [$0] } ?? [])
        if hijackDefaultAfterIfconfig {
            routes.append(RouteEntry(destination: "default", gateway: ipv4 ?? "198.18.0.1", flags: "UGScg", interfaceName: name, addressFamily: .ipv4))
        }
        if injectGatewayLoopAfterIfconfig, let peer = peerAddress {
            routes.append(RouteEntry(destination: "\(peer)/32", gateway: name, flags: "UGHS", interfaceName: name, addressFamily: .ipv4))
        }
        return .success(())
    }

    func addRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError> {
        let callback: ((String) -> Void)?
        lock.lock()
        operations.append("route.add:\(cidr)->\(interfaceName)")
        if failAddRouteOnCIDR == cidr {
            lock.unlock()
            return .failure(.unknown("synthetic add failure"))
        }
        routes.append(RouteEntry(destination: cidr, gateway: interfaceName, flags: "UGSc", interfaceName: interfaceName, addressFamily: family))
        callback = onAddRoute
        lock.unlock()
        callback?(cidr)
        return .success(())
    }

    func deleteRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        operations.append("route.del:\(cidr)->\(interfaceName)")
        if failDeleteRoute {
            return .failure(.unknown("synthetic delete failure"))
        }
        routes.removeAll { $0.addressFamily == family && $0.destination == cidr && $0.interfaceName == interfaceName }
        return .success(())
    }

    func setSplitDNS(serviceKey: String, servers: [String], matchDomains: [String]) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        operations.append("dns.set:\(serviceKey)")
        dynamicStoreDNS[serviceKey] = (servers, matchDomains)
        return .success(())
    }

    func removeSplitDNS(serviceKey: String) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        operations.append("dns.del:\(serviceKey)")
        if failRemoveSplitDNS {
            return .failure(.unknown("synthetic dns remove failure"))
        }
        if !keepSplitDNSAfterRemove {
            dynamicStoreDNS.removeValue(forKey: serviceKey)
        }
        return .success(())
    }

    func readSplitDNS(serviceKey: String) -> Result<(servers: [String], matchDomains: [String])?, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        if failReadSplitDNS {
            return .failure(.unknown("synthetic dns read failure"))
        }
        return .success(dynamicStoreDNS[serviceKey])
    }
}

private final class AuditMockSessionClient: VPNSessionClient, @unchecked Sendable {
    var healthResponse: Result<String, VPNError> = .success("TunvireoVPNHelper OK (\(VPNHelperConstants.helperCapabilitiesToken))")
    var stopCount = 0
    var statusSnapshot: SessionStatusSnapshot?

    func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
        let snap = SessionStatusSnapshot(
            sessionID: request.sessionID,
            phase: .connected,
            isRunning: true,
            interfaceName: "utun4",
            ipAddress: "198.18.0.2",
            routes: ["10.200.0.0/16"],
            dnsServers: ["198.18.53.10"],
            splitDNS: ["corp.example.test"],
            routingMode: request.routingMode,
            appliedPolicy: ComputedSessionPolicy(
                routingMode: request.routingMode,
                preservePrimaryDefaultRoute: request.routingMode.isCoexistence,
                interfaceName: "utun4",
                ipv4Address: "198.18.0.2",
                ipv4Includes: ["10.200.0.0/16"],
                dnsServers: ["198.18.53.10"],
                splitDNSDomains: ["corp.example.test"],
                dnsServerRoutes: ["198.18.53.10/32"]
            )
        )
        statusSnapshot = snap
        return .started(snap)
    }

    func stopSession(sessionID: UUID) async -> Result<Void, VPNError> {
        stopCount += 1
        return .success(())
    }

    func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
        if let snap = statusSnapshot { return .success(snap) }
        return .success(SessionStatusSnapshot(sessionID: sessionID, phase: .stopped, isRunning: false))
    }

    func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> {
        .success(nil)
    }

    func healthCheck() async -> Result<String, VPNError> {
        healthResponse
    }
}

private final class SwitchableVerifier: TunnelVerifierProtocol, @unchecked Sendable {
    var nextOutcome: TunnelVerificationOutcome = .verified(VerifiedTunnelInfo(
        interfaceName: "utun4",
        ipAddress: "198.18.0.2",
        routes: ["10.200.0.0/16"],
        dnsServers: ["198.18.53.10"],
        splitDNS: ["corp.example.test"]
    ))

    func verifyTunnel(policy: TunnelPolicyExpectation) -> VerifiedTunnelInfo? {
        if case .verified(let info) = nextOutcome { return info }
        return nil
    }

    func verifyTunnelClassified(policy: TunnelPolicyExpectation) -> TunnelVerificationOutcome {
        nextOutcome
    }
}

final class CoexistenceAuditRegressionTests: XCTestCase {
    /// T01 (SEC-01): IPv4 /8 include minus /16 exclude decomposes into exact CIDRs; excluded IP stays off utun4.
    func testT01IPv4IncludeMinusExcludeCIDRDifference() {
        let offer = ServerNetworkOffer(
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            includeRoutes: ["10.0.0.0/8"],
            excludeRoutes: ["10.42.0.0/16"]
        )
        guard case .success(let policy) = SessionPolicyCalculator.compute(mode: .serverRoutesOnly, offer: offer) else {
            return XCTFail("Expected compute to succeed")
        }
        let table = RouteTableSnapshot(entries:
            [RouteEntry(destination: "default", gateway: "198.18.99.1", flags: "UGScg", interfaceName: "utun2", addressFamily: .ipv4)]
            + policy.ipv4Includes.map { RouteEntry(destination: $0, gateway: "utun4", flags: "UGSc", interfaceName: "utun4", addressFamily: .ipv4) }
        )
        XCTAssertEqual(table.effectiveInterface(forDestination: "10.42.1.1"), "utun2", "Excluded address must NOT go into utun4")
        XCTAssertEqual(table.effectiveInterface(forDestination: "10.43.1.1"), "utun4", "Adjacent allowed address must go into utun4")
        XCTAssertEqual(table.effectiveInterface(forDestination: "10.41.255.254"), "utun4")
    }

    /// T02 (SEC-01): IPv6 multiple nested excludes produce exact difference and enforce split limit.
    func testT02IPv6CIDRDifferenceAndSplitLimit() {
        let res = SessionPolicyCalculator.subtractCIDRs(
            includes: ["fd00::/48"],
            excludes: ["fd00:0:0:1::/64", "fd00:0:0:3::/64"],
            family: .ipv6
        )
        guard case .success(let cidrs) = res else {
            return XCTFail("Expected IPv6 subtraction to succeed, got \(res)")
        }
        let table = RouteTableSnapshot(entries:
            [RouteEntry(destination: "default", gateway: "fe80::1", flags: "UGScg", interfaceName: "en0", addressFamily: .ipv6)]
            + cidrs.map { RouteEntry(destination: $0, gateway: "utun4", flags: "UGSc", interfaceName: "utun4", addressFamily: .ipv6) }
        )
        XCTAssertEqual(table.effectiveInterface(forDestination: "fd00:0:0:0::1"), "utun4")
        XCTAssertEqual(table.effectiveInterface(forDestination: "fd00:0:0:1::1"), "en0")
        XCTAssertEqual(table.effectiveInterface(forDestination: "fd00:0:0:2::1"), "utun4")
        XCTAssertEqual(table.effectiveInterface(forDestination: "fd00:0:0:3::1"), "en0")

        // Limit enforcement
        let limited = SessionPolicyCalculator.subtractCIDRs(
            includes: ["fd00::/48"],
            excludes: ["fd00:0:0:1::/64", "fd00:0:0:3::/64"],
            family: .ipv6,
            maxResultPrefixes: 2
        )
        if case .success = limited {
            XCTFail("Expected split limit error")
        }
    }

    /// T03 (SEC-01): User custom include attempting to re-add a server-excluded network is rejected.
    func testT03CustomIncludeCannotReAddExcludedNetwork() {
        let offer = ServerNetworkOffer(
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            includeRoutes: ["10.0.0.0/8"],
            excludeRoutes: ["10.42.0.0/16"]
        )
        let custom = CustomRoutingConfig(includeRoutes: ["10.42.1.0/24"])
        if case .success = SessionPolicyCalculator.compute(mode: .customRoutes, offer: offer, customConfig: custom) {
            XCTFail("Expected re-inclusion of server-excluded subnet to fail")
        }
    }

    /// T04 (SEC-01): Exclusions swallowing all includes fail cleanly without producing empty policy.
    func testT04AllIncludesExcludedFails() {
        let offer = ServerNetworkOffer(
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            includeRoutes: ["10.42.0.0/16"],
            excludeRoutes: ["10.42.0.0/16"]
        )
        if case .success = SessionPolicyCalculator.compute(mode: .serverRoutesOnly, offer: offer) {
            XCTFail("Expected empty effective include set to be rejected")
        }
    }

    /// T05 & T06 (SEC-03): Verifier catches DNS server route loss even when resolver exists;
    /// DNS in excluded network or disallowed extra /32 is rejected by policy calculator.
    func testT05AndT06DNSServerRouteChecksAndExclusionPrecedence() {
        // T06a: DNS inside excluded network -> rejected
        let excludedDNSOffer = ServerNetworkOffer(
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            includeRoutes: ["10.0.0.0/8"],
            excludeRoutes: ["10.5.0.0/16"],
            dnsServers: ["10.5.0.53"],
            splitDNSDomains: ["corp.example.test"]
        )
        if case .success = SessionPolicyCalculator.compute(mode: .serverRoutesOnly, offer: excludedDNSOffer) {
            XCTFail("Expected DNS inside excluded range to be rejected")
        }

        // T06b: DNS outside includes when extra /32 routes forbidden -> rejected
        let outsideDNSOffer = ServerNetworkOffer(
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            includeRoutes: ["10.5.0.0/16"],
            dnsServers: ["192.0.2.53"],
            splitDNSDomains: ["corp.example.test"]
        )
        if case .success = SessionPolicyCalculator.compute(mode: .serverRoutesOnly, offer: outsideDNSOffer, allowExtraDNSServerRoutes: false) {
            XCTFail("Expected disallowed extra DNS host route to be rejected")
        }

        // T05: Resolver exists, but DNS server route 192.0.2.53 went to utun2 -> policyViolation!
        let verifier = SystemTunnelVerifier(
            routeInspector: AuditStaticRouteInspector(snap: RouteTableSnapshot(entries: [
                RouteEntry(destination: "default", gateway: "198.18.99.1", flags: "UGScg", interfaceName: "utun2", addressFamily: .ipv4),
                RouteEntry(destination: "10.5.0.0/16", gateway: "utun4", flags: "UGSc", interfaceName: "utun4", addressFamily: .ipv4),
                RouteEntry(destination: "192.0.2.53/32", gateway: "utun2", flags: "UGHS", interfaceName: "utun2", addressFamily: .ipv4)
            ])),
            dnsInspector: AuditStaticDNSInspector(entries: [
                DNSResolverEntry(nameservers: ["192.0.2.53"], matchDomain: "corp.example.test")
            ]),
            interfaceIPProvider: { _ in [(name: "utun4", ipv4: ["198.18.0.2"], ipv6: [])] }
        )
        let outcome = verifier.verifyTunnelClassified(policy: TunnelPolicyExpectation(
            interfaceName: "utun4",
            ipv4: "198.18.0.2",
            includeRoutes: ["10.5.0.0/16"],
            dnsServers: ["192.0.2.53"],
            splitDNSDomains: ["corp.example.test"],
            dnsServerRoutes: ["192.0.2.53/32"],
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true
        ))
        guard case .policyViolation = outcome else {
            return XCTFail("Expected policyViolation when DNS route points to utun2, got \(outcome)")
        }

        // Unrelated custom DNS domain rejected by default (DNS scope check)
        let domainOffer = ServerNetworkOffer(
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            includeRoutes: ["10.5.0.0/16"],
            dnsServers: ["10.5.0.53"],
            splitDNSDomains: ["corp.example.test"]
        )
        if case .success = SessionPolicyCalculator.compute(
            mode: .customRoutes,
            offer: domainOffer,
            customConfig: CustomRoutingConfig(dnsDomains: ["external.test"])
        ) {
            XCTFail("Expected unrelated custom DNS domain to be rejected by default")
        }
        guard case .success = SessionPolicyCalculator.compute(
            mode: .customRoutes,
            offer: domainOffer,
            customConfig: CustomRoutingConfig(dnsDomains: ["sub.corp.example.test"])
        ) else {
            return XCTFail("Expected subdomain of server domain to be allowed")
        }
    }

    /// T07 (SEC-04): Post-ifconfig default route hijack stops apply immediately.
    func testT07PostIfconfigDefaultHijackAbortsApply() {
        let exec = AuditFakeExecutor()
        exec.hijackDefaultAfterIfconfig = true
        let applier = CoexistenceNetworkApplier(executor: exec, journal: HelperNetworkJournalStore(filePath: nil))
        let policy = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true,
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            ipv4Includes: ["10.200.0.0/16"]
        )
        if case .success = applier.apply(sessionID: UUID(), ownerUID: 501, policy: policy) {
            XCTFail("Expected default route hijack after ifconfig to fail")
        }
        XCTAssertFalse(exec.operations.contains { $0.hasPrefix("route.add:") })
    }

    func testServerRouteProtectionPrecedesRoutesAndCleansUp() throws {
        let exec = AuditFakeExecutor()
        exec.supportsServerRoutePriority = true
        exec.routes = [
            RouteEntry(destination: "0.0.0.0/0", gateway: "192.0.2.1", flags: "", interfaceName: "SecondVPN"),
            RouteEntry(destination: "10.200.7.0/24", gateway: "192.0.2.1", flags: "", interfaceName: "SecondVPN")
        ]
        let policy = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly, preservePrimaryDefaultRoute: true,
            interfaceName: "utun4", ipv4Address: "198.18.0.2", peerAddress: "192.0.2.10",
            ipv4Includes: ["10.200.0.0/16"]
        )
        let applier = CoexistenceNetworkApplier(executor: exec, journal: HelperNetworkJournalStore(filePath: nil))
        let session = UUID()
        exec.failRouteProtection = true
        if case .success = applier.apply(sessionID: session, ownerUID: 501, policy: policy) {
            XCTFail("Expected protection failure to stop apply")
        }
        XCTAssertFalse(exec.operations.contains { $0.hasPrefix("route.add:") })
        exec.failRouteProtection = false
        exec.operations.removeAll()
        guard case .success = applier.apply(sessionID: session, ownerUID: 501, policy: policy) else {
            return XCTFail("Expected safe route application")
        }
        let stage = try XCTUnwrap(exec.operations.firstIndex(of: "guard.stage"))
        let add = try XCTUnwrap(exec.operations.firstIndex { $0.hasPrefix("route.add:") })
        let commit = try XCTUnwrap(exec.operations.firstIndex(of: "guard.commit"))
        XCTAssertLessThan(stage, add)
        XCTAssertLessThan(add, commit)
        XCTAssertEqual(exec.routeTableSnapshot()?.effectiveInterface(forDestination: "10.200.7.10"), "utun4")
        XCTAssertTrue(applier.rollback(sessionID: session, ownerUID: 501).isEmpty)
        XCTAssertEqual(exec.operations.last, "guard.release")
        XCTAssertEqual(exec.routeTableSnapshot()?.effectiveInterface(forDestination: "10.200.7.10"), "SecondVPN")
    }

    /// T08 & T09 (SEC-05): Journal persistence failure stops mutations; corrupted or wrong-perms journal fails closed.
    func testT08AndT09JournalPersistenceFailureAndCorruption() throws {
        // T08a: Pre-op journal write failure -> zero route additions
        var persistCalls = 0
        let failFirstJournal = HelperNetworkJournalStore(filePath: nil, persistOverride: { _ in
            persistCalls += 1
            return .failure(.unknown("disk full"))
        })
        let exec1 = AuditFakeExecutor()
        let applier1 = CoexistenceNetworkApplier(executor: exec1, journal: failFirstJournal)
        let policy = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true,
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            ipv4Includes: ["10.200.0.0/16", "10.201.0.0/16"]
        )
        if case .success = applier1.apply(sessionID: UUID(), ownerUID: 501, policy: policy) {
            XCTFail("Expected failure when pending journal cannot be written")
        }
        XCTAssertFalse(exec1.operations.contains { $0.hasPrefix("route.add:") })

        // T08b: Fail on 2nd persist (updating `applied`) -> rolls back 1st route & stops 2nd route
        var callCount = 0
        let failSecondJournal = HelperNetworkJournalStore(filePath: nil, persistOverride: { _ in
            callCount += 1
            if callCount == 2 { return .failure(.unknown("fsync failed")) }
            return .success(())
        })
        let exec2 = AuditFakeExecutor()
        let applier2 = CoexistenceNetworkApplier(executor: exec2, journal: failSecondJournal)
        if case .success = applier2.apply(sessionID: UUID(), ownerUID: 501, policy: policy) {
            XCTFail("Expected failure when applied phase cannot be persisted")
        }
        XCTAssertFalse(exec2.operations.contains("route.add:10.201.0.0/16->utun4"))

        // T09: Corrupted journal & world-readable permissions detected without wiping file
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("oc-jtest-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        #if canImport(Darwin) || canImport(Glibc)
        let badFile = tmpDir.appendingPathComponent("net-journal.json").path
        try "not-valid-json".write(toFile: badFile, atomically: true, encoding: .utf8)
        chmod(badFile, 0o600)
        let badJournal = HelperNetworkJournalStore(filePath: badFile, expectedOwnerUID: getuid())
        XCTAssertNotNil(badJournal.loadError)
        XCTAssertEqual(try String(contentsOfFile: badFile, encoding: .utf8), "not-valid-json", "Corrupted journal must not be wiped")

        chmod(badFile, 0o644)
        let permsJournal = HelperNetworkJournalStore(filePath: badFile, expectedOwnerUID: getuid())
        XCTAssertNotNil(permsJournal.loadError)
        #endif
    }

    /// T10, T11, T12 (SEC-02): Pending entry ambiguity, utun reuse / missing IP / changed gateway, and missing route snapshot.
    func testT10T11T12SafeRollbackOwnershipGuards() {
        let sid = UUID()
        let exec = AuditFakeExecutor()
        let journal = HelperNetworkJournalStore(filePath: nil)
        let applier = CoexistenceNetworkApplier(executor: exec, journal: journal)

        // T10: Confirmed add failure removes pending intent without calling deleteRoute
        exec.failAddRouteOnCIDR = "10.200.0.0/16"
        _ = applier.apply(sessionID: sid, ownerUID: 501, policy: ComputedSessionPolicy(
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true,
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            ipv4Includes: ["10.200.0.0/16"]
        ))
        XCTAssertFalse(exec.operations.contains { $0.hasPrefix("route.del:") })
        XCTAssertTrue(journal.entries(for: sid).isEmpty)

        // T10b: Leftover ambiguous pending entry with existing route is NOT deleted
        let ambigID = UUID()
        exec.routes = [RouteEntry(destination: "10.250.0.0/16", gateway: "utun4", flags: "UGSc", interfaceName: "utun4", addressFamily: .ipv4)]
        exec.ifaceAddrs["utun4"] = (ipv4: ["198.18.0.2"], ipv6: [])
        _ = journal.append(HelperNetworkJournalEntry(
            sessionID: ambigID, ownerUID: 501, interfaceName: "utun4",
            interfaceIPv4: "198.18.0.2", interfaceIPv6: nil, gateway: nil,
            family: "ipv4", kind: .route, target: "10.250.0.0/16",
            expectedState: "utun4", existedBefore: false, phase: HelperJournalPhase.pending.rawValue
        ))
        let ambigWarnings = applier.rollback(sessionID: ambigID, ownerUID: 501)
        XCTAssertFalse(ambigWarnings.isEmpty)
        XCTAssertTrue(exec.routes.contains { $0.destination == "10.250.0.0/16" })

        // T11: Empty recorded interface IP prevents deletion
        let emptyIPID = UUID()
        _ = journal.append(HelperNetworkJournalEntry(
            sessionID: emptyIPID, ownerUID: 501, interfaceName: "utun4",
            interfaceIPv4: nil, interfaceIPv6: nil, gateway: "utun4",
            family: "ipv4", kind: .route, target: "10.250.0.0/16",
            expectedState: "utun4", existedBefore: false, phase: HelperJournalPhase.applied.rawValue
        ))
        XCTAssertFalse(applier.rollback(sessionID: emptyIPID, ownerUID: 501).isEmpty)
        XCTAssertTrue(exec.routes.contains { $0.destination == "10.250.0.0/16" })

        // T12: Unavailable route table snapshot skips deletion & preserves journal entry
        let noSnapID = UUID()
        _ = journal.append(HelperNetworkJournalEntry(
            sessionID: noSnapID, ownerUID: 501, interfaceName: "utun4",
            interfaceIPv4: "198.18.0.2", interfaceIPv6: nil, gateway: "utun4",
            family: "ipv4", kind: .route, target: "10.250.0.0/16",
            expectedState: "utun4", existedBefore: false, phase: HelperJournalPhase.applied.rawValue
        ))
        exec.returnNilRouteSnapshot = true
        let noSnapWarnings = applier.rollback(sessionID: noSnapID, ownerUID: 501)
        XCTAssertFalse(noSnapWarnings.isEmpty)
        XCTAssertEqual(journal.entries(for: noSnapID).count, 1)
    }

    /// T13 (SEC-09): Split DNS read error or lingering key keeps journal entry intact.
    func testT13SplitDNSRollbackConfirmsAbsence() {
        let sid = UUID()
        let exec = AuditFakeExecutor()
        let journal = HelperNetworkJournalStore(filePath: nil)
        let applier = CoexistenceNetworkApplier(executor: exec, journal: journal)
        let key = CoexistenceNetworkApplier.dnsServiceKey(for: sid)

        exec.dynamicStoreDNS[key] = (["198.18.53.10"], ["corp.example.test"])
        _ = journal.append(HelperNetworkJournalEntry(
            sessionID: sid, ownerUID: 501, interfaceName: "utun4",
            interfaceIPv4: "198.18.0.2", interfaceIPv6: nil,
            family: "dns", kind: .splitDNS, target: key,
            expectedState: "servers=198.18.53.10;domains=corp.example.test", existedBefore: false, phase: HelperJournalPhase.applied.rawValue
        ))

        exec.failReadSplitDNS = true
        XCTAssertFalse(applier.rollback(sessionID: sid, ownerUID: 501).isEmpty)
        XCTAssertEqual(journal.entries(for: sid).count, 1)

        exec.failReadSplitDNS = false
        exec.keepSplitDNSAfterRemove = true
        XCTAssertFalse(applier.rollback(sessionID: sid, ownerUID: 501).isEmpty)
        XCTAssertEqual(journal.entries(for: sid).count, 1)

        exec.keepSplitDNSAfterRemove = false
        XCTAssertTrue(applier.rollback(sessionID: sid, ownerUID: 501).isEmpty)
        XCTAssertTrue(journal.entries(for: sid).isEmpty)
    }

    /// T14 (SEC-08): Cancellation mid-apply stops adding routes and rolls back cleanly.
    func testT14MidApplyCancellationRollsBack() {
        let sid = UUID()
        let exec = AuditFakeExecutor()
        let journal = HelperNetworkJournalStore(filePath: nil)
        let applier = CoexistenceNetworkApplier(executor: exec, journal: journal)
        final class CancelFlag: @unchecked Sendable {
            private let lock = NSLock()
            private var value = false
            func set() { lock.lock(); value = true; lock.unlock() }
            func get() -> Bool { lock.lock(); defer { lock.unlock() }; return value }
        }
        let flag = CancelFlag()
        exec.onAddRoute = { cidr in
            if cidr == "10.200.0.0/16" { flag.set() }
        }
        exec.routes = [RouteEntry(destination: "default", gateway: "198.18.99.1", flags: "UGScg", interfaceName: "utun2", addressFamily: .ipv4)]
        let policy = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true,
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            peerAddress: "198.51.100.1",
            ipv4Includes: ["10.200.0.0/16", "10.201.0.0/16", "10.202.0.0/16"]
        )
        let res = applier.apply(sessionID: sid, ownerUID: 501, policy: policy, isCancelled: { flag.get() })
        guard case .failure(let failure) = res else {
            return XCTFail("Expected cancellation failure")
        }
        XCTAssertEqual(failure.error, .userCancelled)
        XCTAssertFalse(exec.operations.contains("route.add:10.201.0.0/16->utun4"))
        XCTAssertFalse(exec.routes.contains { $0.interfaceName == "utun4" })
    }

    /// T15 (SEC-07): Poll distinguishes incompleteDiagnostics (-> uncertain) vs policyViolation (-> stopSession, no retry).
    @MainActor
    func testT15PollStopsSessionOnPolicyViolationWithoutRetry() async {
        let suite = "com.fedoseenkoff.TunvireoVPN.t15.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }

        let client = AuditMockSessionClient()
        let verifier = SwitchableVerifier()
        let ctrl = VPNController(
            sessionClient: client,
            tunnelVerifier: verifier,
            networkMonitor: FakeNetworkMonitor(),
            loginItemService: FakeLoginItemService(),
            defaults: defaults,
            pollIntervalSeconds: 0,
            certificateLoader: { _ in .success(Data([1])) }
        )
        let profile = VPNProfile(name: "Coex", server: "vpn.example.test", username: "alice", routingMode: .serverRoutesOnly)
        ctrl.connect(profile: profile, vpnPassword: "pw", certPassword: "", otp: "")
        try? await Task.sleep(nanoseconds: 80_000_000)
        XCTAssertTrue(ctrl.state.isConnected)

        // Incomplete diagnostics -> uncertain, NO stop
        verifier.nextOutcome = .incompleteDiagnostics("netstat failed")
        await ctrl.pollActiveSessionOnce()
        XCTAssertTrue(ctrl.state.isUncertain)
        XCTAssertEqual(client.stopCount, 0)

        // Confirmed policy violation -> stopSession called, transitions to .error
        verifier.nextOutcome = .policyViolation(.unknown("route hijacked"))
        await ctrl.pollActiveSessionOnce()
        XCTAssertEqual(client.stopCount, 1)
        guard case .error = ctrl.state else {
            return XCTFail("Expected .error after policy violation stop, got \(ctrl.state)")
        }
    }

    /// T16 (SEC-06): Changing backupServer changes credentialContextKey.
    func testT16BackupServerChangesCredentialContextKey() {
        let p1 = VPNProfile(server: "vpn.example.test", backupServer: "", port: 443, username: "alice")
        let p2 = VPNProfile(server: "vpn.example.test", backupServer: "backup1.example.test", port: 443, username: "alice")
        let p3 = VPNProfile(server: "vpn.example.test", backupServer: "backup2.example.test", port: 443, username: "alice")
        XCTAssertNotEqual(p1.credentialContextKey, p2.credentialContextKey)
        XCTAssertNotEqual(p2.credentialContextKey, p3.credentialContextKey)
    }

    /// T17 (SEC-10): Strict structured capability parsing rejects `proto=30`, missing modes, and malformed text.
    func testT17StructuredHelperCapabilityParsing() {
        XCTAssertFalse(VPNHelperConstants.supportsCoexistence(healthMessage: "OK (proto=30;modes=serverRoutesOnly)"))
        XCTAssertFalse(VPNHelperConstants.supportsCoexistence(healthMessage: "OK (proto=3;modes=serverDefault)"))
        XCTAssertFalse(VPNHelperConstants.supportsCoexistence(healthMessage: "OK (proto=abc;modes=serverRoutesOnly)"))
        XCTAssertFalse(VPNHelperConstants.supportsCoexistence(healthMessage: "OK (proto=3)"))
        XCTAssertFalse(VPNHelperConstants.supportsCoexistence(healthMessage: "OK (proto=3;modes=serverRoutesOnly;proto=3)"))
        XCTAssertTrue(VPNHelperConstants.supportsCoexistence(healthMessage: "TunvireoVPNHelper OK (libopenconnect 9.12; proto=3;modes=serverDefault,serverRoutesOnly,customRoutes)"))
        XCTAssertTrue(VPNHelperConstants.supportsCustomRoutes(healthMessage: "TunvireoVPNHelper OK (proto=3;modes=serverDefault,serverRoutesOnly,customRoutes)"))
        XCTAssertFalse(VPNHelperConstants.supportsCustomRoutes(healthMessage: "TunvireoVPNHelper OK (proto=3;modes=serverDefault,serverRoutesOnly)"))
    }

    /// T18 (REV-01): Upgrade migrates non-secret metadata once, resets secretVersion, warns if old helper active.
    func testT18InstallationUpgradeIdempotentAndWarnsOnActivePreviousHelper() throws {
        let oldSuite = "com.fedoseenkoff.test.old.\(UUID().uuidString)"
        let newSuite = "com.fedoseenkoff.test.new.\(UUID().uuidString)"
        let oldDefaults = UserDefaults(suiteName: oldSuite)!
        let newDefaults = UserDefaults(suiteName: newSuite)!
        defer {
            oldDefaults.removePersistentDomain(forName: oldSuite)
            newDefaults.removePersistentDomain(forName: newSuite)
        }

        // Fresh install
        XCTAssertEqual(InstallationUpgradeManager.runUpgradeIfNeeded(previousDefaults: oldDefaults, currentDefaults: newDefaults), .freshInstall)

        // Populate previous profiles with a secretVersion
        let oldProfile = VPNProfile(name: "Corp", server: "vpn.example.test", username: "alice", secretVersion: UUID())
        oldDefaults.set(try JSONEncoder().encode([oldProfile]), forKey: "vpn.profiles.v1")

        let first = InstallationUpgradeManager.runUpgradeIfNeeded(
            previousDefaults: oldDefaults,
            currentDefaults: newDefaults,
            previousHelperActiveCheck: { true }
        )
        guard case .migratedProfiles(let count, let helperActive, let warnings) = first else {
            return XCTFail("Expected migratedProfiles, got \(first)")
        }
        XCTAssertEqual(count, 1)
        XCTAssertTrue(helperActive)
        XCTAssertFalse(warnings.isEmpty)

        // Verify secretVersion was cleared in migrated metadata while source remains intact
        let migrated = try JSONDecoder().decode([VPNProfile].self, from: newDefaults.data(forKey: "vpn.profiles.v1")!)
        XCTAssertNil(migrated[0].secretVersion)
        XCTAssertNotNil(oldDefaults.data(forKey: "vpn.profiles.v1"))

        // Second run is idempotent (still warns if old helper remains active)
        let second = InstallationUpgradeManager.runUpgradeIfNeeded(
            previousDefaults: oldDefaults,
            currentDefaults: newDefaults,
            previousHelperActiveCheck: { false }
        )
        XCTAssertEqual(second, .alreadyUpgraded)
    }

    /// Extra (VPN-11): Foreign full-space `/1` pair is treated as foreign default route (not a conflict for narrower routes).
    func testForeignHalfSpacePairAllowedInPrecheck() {
        let exec = AuditFakeExecutor()
        let applier = CoexistenceNetworkApplier(executor: exec, journal: HelperNetworkJournalStore(filePath: nil))
        let routes = RouteTableSnapshot(entries: [
            RouteEntry(destination: "0.0.0.0/1", gateway: "198.18.99.1", flags: "UGSc", interfaceName: "utun2", addressFamily: .ipv4),
            RouteEntry(destination: "128.0.0.0/1", gateway: "198.18.99.1", flags: "UGSc", interfaceName: "utun2", addressFamily: .ipv4)
        ])
        let policy = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true,
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            ipv4Includes: ["10.200.0.0/16"]
        )
        XCTAssertTrue(applier.precheckConflicts(policy: policy, routeTable: routes, resolvers: []).isEmpty)
    }

    /// Regression: After helper restart/crash where macOS already tore down utun4 and removed its routes,
    /// recoverAbandonedJournalEntries closes stale journal entries with 0 warnings and 0 deleteRoute calls.
    func testRecoverAbandonedJournalClearsStaleEntriesWhenUtunAndRoutesAlreadyGone() {
        let sid = UUID()
        let exec = AuditFakeExecutor()
        exec.ifaceAddrs = [:] // utun4 gone
        exec.routes = []      // routes already removed by kernel
        let journal = HelperNetworkJournalStore(filePath: nil)
        _ = journal.append(HelperNetworkJournalEntry(
            sessionID: sid,
            ownerUID: 501,
            interfaceName: "utun4",
            interfaceIPv4: "198.18.0.2",
            interfaceIPv6: nil,
            gateway: "utun4",
            family: "ipv4",
            kind: .route,
            target: "10.200.0.0/16",
            expectedState: "utun4",
            existedBefore: false,
            phase: HelperJournalPhase.applied.rawValue
        ))
        let applier = CoexistenceNetworkApplier(executor: exec, journal: journal)
        let warnings = applier.recoverAbandonedJournalEntries()
        XCTAssertTrue(warnings.isEmpty, "Expected no warnings when route and utun are already gone, got \(warnings)")
        XCTAssertTrue(journal.allEntries().isEmpty)
        XCTAssertFalse(exec.operations.contains { $0.hasPrefix("route.del:") })
    }

    // MARK: - AUD2 Regression Tests (T19–T34)

    /// T19 (AUD2-01): IPv4 assigned, mandatory IPv6 route requested without IPv6 address -> calculator rejects & verifier fails.
    func testT19MandatoryIPv6WithoutIPv6AddressRejectedByCalculatorAndVerifier() {
        let offer = ServerNetworkOffer(
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            ipv6Address: nil,
            includeRoutes: ["10.200.0.0/16", "2001:db8::/32"]
        )
        if case .success = SessionPolicyCalculator.compute(mode: .serverRoutesOnly, offer: offer) {
            XCTFail("Expected coexistence policy with IPv6 route and no IPv6 address to fail")
        }

        let verifier = SystemTunnelVerifier(
            routeInspector: AuditStaticRouteInspector(snap: RouteTableSnapshot(entries: [
                RouteEntry(destination: "10.200.0.0/16", gateway: "utun4", flags: "UGSc", interfaceName: "utun4", addressFamily: .ipv4),
                RouteEntry(destination: "default", gateway: "fe80::1", flags: "UGScg", interfaceName: "utun2", addressFamily: .ipv6)
            ])),
            dnsInspector: AuditStaticDNSInspector(entries: []),
            interfaceIPProvider: { _ in [(name: "utun4", ipv4: ["198.18.0.2"], ipv6: [])] }
        )
        let outcome = verifier.verifyTunnelClassified(policy: TunnelPolicyExpectation(
            interfaceName: "utun4",
            ipv4: "198.18.0.2",
            ipv6: nil,
            includeRoutes: ["10.200.0.0/16", "2001:db8::/32"],
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true
        ))
        guard case .policyViolation = outcome else {
            return XCTFail("Expected policyViolation for missing IPv6 route/address, got \(outcome)")
        }
    }

    /// T20 (AUD2-01): Mirror IPv4-missing check + single-family IPv6-only coexistence succeeds cleanly.
    func testT20MirrorIPv4MissingAndSingleFamilyCoexistence() {
        let badV4 = ServerNetworkOffer(
            interfaceName: "utun4",
            ipv4Address: nil,
            ipv6Address: "fd00::2",
            includeRoutes: ["10.200.0.0/16", "fd00:1::/48"]
        )
        if case .success = SessionPolicyCalculator.compute(mode: .serverRoutesOnly, offer: badV4) {
            XCTFail("Expected missing IPv4 address for IPv4 route to fail")
        }

        let okV6Only = ServerNetworkOffer(
            interfaceName: "utun4",
            ipv4Address: nil,
            ipv6Address: "fd00::2",
            includeRoutes: ["fd00:1::/48"]
        )
        guard case .success = SessionPolicyCalculator.compute(mode: .serverRoutesOnly, offer: okV6Only) else {
            return XCTFail("Expected single-family IPv6 coexistence offer to succeed")
        }

        let verifier = SystemTunnelVerifier(
            routeInspector: AuditStaticRouteInspector(snap: RouteTableSnapshot(entries: [
                RouteEntry(destination: "fd00:1::/48", gateway: "utun4", flags: "UGSc", interfaceName: "utun4", addressFamily: .ipv6),
                RouteEntry(destination: "default", gateway: "192.168.1.1", flags: "UGScg", interfaceName: "en0", addressFamily: .ipv4)
            ])),
            dnsInspector: AuditStaticDNSInspector(entries: []),
            interfaceIPProvider: { _ in [(name: "utun4", ipv4: [], ipv6: ["fd00::2"])] }
        )
        let outcome = verifier.verifyTunnelClassified(policy: TunnelPolicyExpectation(
            interfaceName: "utun4",
            ipv4: nil,
            ipv6: "fd00::2",
            includeRoutes: ["fd00:1::/48"],
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true
        ))
        guard case .verified = outcome else {
            return XCTFail("Expected single-family IPv6 tunnel to verify, got \(outcome)")
        }
    }

    /// T21 (AUD2-03): Disappearing path to external VPN server during apply aborts and rolls back own routes.
    func testT21DisappearingServerPathAbortsAndRollsBack() {
        let exec = AuditFakeExecutor()
        exec.routes = [RouteEntry(destination: "default", gateway: "198.18.99.1", flags: "UGScg", interfaceName: "utun2", addressFamily: .ipv4)]
        exec.onAddRoute = { cidr in
            if cidr == "10.200.0.0/16" {
                exec.routes.removeAll { $0.destination == "default" }
            }
        }
        let applier = CoexistenceNetworkApplier(executor: exec, journal: HelperNetworkJournalStore(filePath: nil))
        let policy = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true,
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            peerAddress: "198.51.100.1",
            ipv4Includes: ["10.200.0.0/16", "10.201.0.0/16"]
        )
        guard case .failure = applier.apply(sessionID: UUID(), ownerUID: 501, policy: policy) else {
            return XCTFail("Expected failure when path to server disappears mid-apply")
        }
        XCTAssertFalse(exec.routes.contains { $0.interfaceName == "utun4" })
    }

    /// T22 (AUD2-03): Server path switching from utun2 to en0 mid-apply fails closed and rolls back only own routes.
    func testT22ServerPathSwitchUtun2ToEn0FailsClosed() {
        let exec = AuditFakeExecutor()
        exec.routes = [RouteEntry(destination: "default", gateway: "198.18.99.1", flags: "UGScg", interfaceName: "utun2", addressFamily: .ipv4)]
        exec.onAddRoute = { cidr in
            if cidr == "10.200.0.0/16" {
                exec.routes.removeAll { $0.destination == "default" }
                exec.routes.append(RouteEntry(destination: "default", gateway: "192.168.1.1", flags: "UGScg", interfaceName: "en0", addressFamily: .ipv4))
            }
        }
        let applier = CoexistenceNetworkApplier(executor: exec, journal: HelperNetworkJournalStore(filePath: nil))
        let policy = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true,
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            peerAddress: "198.51.100.1",
            ipv4Includes: ["10.200.0.0/16", "10.201.0.0/16"]
        )
        guard case .failure = applier.apply(sessionID: UUID(), ownerUID: 501, policy: policy) else {
            return XCTFail("Expected failure when server path switches from utun2 to en0")
        }
        XCTAssertFalse(exec.routes.contains { $0.interfaceName == "utun4" })
        // Foreign en0 default route must NOT be overwritten
        XCTAssertTrue(exec.routes.contains { $0.destination == "default" && $0.interfaceName == "en0" })
    }

    /// T23 (AUD2-02): Gateway change of second route AFTER deleting first route prevents deleting second route.
    func testT23RollbackUsesFreshSnapshotPerEntryAndSkipsChangedSecondRoute() {
        final class MutatingRollbackExecutor: CoexistenceSystemExecutor, @unchecked Sendable {
            let lock = NSLock()
            var routes: [RouteEntry] = [
                RouteEntry(destination: "10.200.0.0/16", gateway: "utun4", flags: "UGSc", interfaceName: "utun4", addressFamily: .ipv4),
                RouteEntry(destination: "10.201.0.0/16", gateway: "utun4", flags: "UGSc", interfaceName: "utun4", addressFamily: .ipv4)
            ]
            var deleted: [String] = []
            func routeTableSnapshot() -> RouteTableSnapshot? {
                lock.lock(); defer { lock.unlock() }
                return RouteTableSnapshot(entries: routes)
            }
            func dnsResolvers() -> [DNSResolverEntry]? { [] }
            func interfaceAddresses(for interfaceName: String) -> (ipv4: [String], ipv6: [String]) {
                (["198.18.0.2"], [])
            }
            func configureInterface(name: String, ipv4: String?, ipv6: String?, peerAddress: String?, mtu: Int?) -> Result<Void, VPNError> { .success(()) }
            func addRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError> { .success(()) }
            func deleteRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError> {
                lock.lock(); defer { lock.unlock() }
                deleted.append(cidr)
                routes.removeAll { $0.destination == cidr }
                // Simulate external client changing gateway of 10.200.0.0/16 right after 10.201.0.0/16 is deleted!
                if cidr == "10.201.0.0/16" {
                    routes.removeAll { $0.destination == "10.200.0.0/16" }
                    routes.append(RouteEntry(destination: "10.200.0.0/16", gateway: "198.18.99.99", flags: "UGSc", interfaceName: "utun4", addressFamily: .ipv4))
                }
                return .success(())
            }
            func setSplitDNS(serviceKey: String, servers: [String], matchDomains: [String]) -> Result<Void, VPNError> { .success(()) }
            func removeSplitDNS(serviceKey: String) -> Result<Void, VPNError> { .success(()) }
            func readSplitDNS(serviceKey: String) -> Result<(servers: [String], matchDomains: [String])?, VPNError> { .success(nil) }
        }

        let sid = UUID()
        let exec = MutatingRollbackExecutor()
        let journal = HelperNetworkJournalStore(filePath: nil)
        for cidr in ["10.200.0.0/16", "10.201.0.0/16"] {
            _ = journal.append(HelperNetworkJournalEntry(
                sessionID: sid, ownerUID: 501, interfaceName: "utun4",
                interfaceIPv4: "198.18.0.2", interfaceIPv6: nil, gateway: "utun4",
                family: "ipv4", kind: .route, target: cidr,
                expectedState: "utun4", existedBefore: false, phase: HelperJournalPhase.applied.rawValue
            ))
        }
        let warnings = CoexistenceNetworkApplier(executor: exec, journal: journal).rollback(sessionID: sid, ownerUID: 501)
        XCTAssertEqual(exec.deleted, ["10.201.0.0/16"], "Second route with changed gateway must NOT be deleted")
        XCTAssertFalse(warnings.isEmpty)
        XCTAssertEqual(journal.entries(for: sid).map(\.target), ["10.200.0.0/16"])
    }

    /// T24 (AUD2-08): Unavailable snapshot after addRoute stops applying and does NOT mark `applied`.
    func testT24UnconfirmedPostAddSnapshotKeepsPendingAndStops() {
        let exec = AuditFakeExecutor()
        exec.routes = [RouteEntry(destination: "default", gateway: "198.18.99.1", flags: "UGScg", interfaceName: "utun2", addressFamily: .ipv4)]
        exec.returnNilRouteSnapshotAfterCall = 3 // 1: precheck, 2: post-ifconfig, 3: post-add -> nil
        let journal = HelperNetworkJournalStore(filePath: nil)
        let sid = UUID()
        let policy = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true,
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            peerAddress: "198.51.100.1",
            ipv4Includes: ["10.200.0.0/16", "10.201.0.0/16"]
        )
        guard case .failure = CoexistenceNetworkApplier(executor: exec, journal: journal).apply(sessionID: sid, ownerUID: 501, policy: policy) else {
            return XCTFail("Expected failure when post-add snapshot is unavailable")
        }
        XCTAssertFalse(exec.operations.contains("route.add:10.201.0.0/16->utun4"))
        XCTAssertEqual(journal.entries(for: sid).first?.phase, HelperJournalPhase.pending.rawValue)
    }

    /// T25 (AUD2-08): Failing to persist `removing` skips deletion and preserves journal entry.
    func testT25RemovingPhasePersistFailureSkipsDeletion() {
        final class FailRemovingFlag: @unchecked Sendable {
            var shouldFail = false
        }
        let flag = FailRemovingFlag()
        let journal = HelperNetworkJournalStore(filePath: nil, persistOverride: { _ in
            flag.shouldFail ? .failure(.unknown("disk read-only")) : .success(())
        })
        let sid = UUID()
        let exec = AuditFakeExecutor()
        exec.ifaceAddrs["utun4"] = (["198.18.0.2"], [])
        exec.routes = [RouteEntry(destination: "10.200.0.0/16", gateway: "utun4", flags: "UGSc", interfaceName: "utun4", addressFamily: .ipv4)]
        _ = journal.append(HelperNetworkJournalEntry(
            sessionID: sid, ownerUID: 501, interfaceName: "utun4",
            interfaceIPv4: "198.18.0.2", interfaceIPv6: nil, gateway: "utun4",
            family: "ipv4", kind: .route, target: "10.200.0.0/16",
            expectedState: "utun4", existedBefore: false, phase: HelperJournalPhase.applied.rawValue
        ))
        flag.shouldFail = true
        let warnings = CoexistenceNetworkApplier(executor: exec, journal: journal).rollback(sessionID: sid, ownerUID: 501)
        XCTAssertFalse(warnings.isEmpty)
        XCTAssertFalse(exec.operations.contains { $0.hasPrefix("route.del:") })
        XCTAssertEqual(journal.entries(for: sid).count, 1)
    }

    /// T26 (AUD2-08): Successful deleteRoute command while route lingers in table keeps journal entry.
    func testT26LingeringRouteAfterDeleteKeepsJournalEntry() {
        final class LingeringDeleteExecutor: CoexistenceSystemExecutor, @unchecked Sendable {
            let routes = [RouteEntry(destination: "10.200.0.0/16", gateway: "utun4", flags: "UGSc", interfaceName: "utun4", addressFamily: .ipv4)]
            func routeTableSnapshot() -> RouteTableSnapshot? { RouteTableSnapshot(entries: routes) }
            func dnsResolvers() -> [DNSResolverEntry]? { [] }
            func interfaceAddresses(for interfaceName: String) -> (ipv4: [String], ipv6: [String]) { (["198.18.0.2"], []) }
            func configureInterface(name: String, ipv4: String?, ipv6: String?, peerAddress: String?, mtu: Int?) -> Result<Void, VPNError> { .success(()) }
            func addRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError> { .success(()) }
            func deleteRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError> { .success(()) }
            func setSplitDNS(serviceKey: String, servers: [String], matchDomains: [String]) -> Result<Void, VPNError> { .success(()) }
            func removeSplitDNS(serviceKey: String) -> Result<Void, VPNError> { .success(()) }
            func readSplitDNS(serviceKey: String) -> Result<(servers: [String], matchDomains: [String])?, VPNError> { .success(nil) }
        }
        let sid = UUID()
        let journal = HelperNetworkJournalStore(filePath: nil)
        _ = journal.append(HelperNetworkJournalEntry(
            sessionID: sid, ownerUID: 501, interfaceName: "utun4",
            interfaceIPv4: "198.18.0.2", interfaceIPv6: nil, gateway: "utun4",
            family: "ipv4", kind: .route, target: "10.200.0.0/16",
            expectedState: "utun4", existedBefore: false, phase: HelperJournalPhase.applied.rawValue
        ))
        let warnings = CoexistenceNetworkApplier(executor: LingeringDeleteExecutor(), journal: journal).rollback(sessionID: sid, ownerUID: 501)
        XCTAssertFalse(warnings.isEmpty)
        XCTAssertEqual(journal.entries(for: sid).count, 1)
    }

    /// T27 (AUD2-07): Foreign `/1` pair allows narrower routes, blocks matching `/1` half (IPv4 & IPv6).
    func testT27ForeignHalfSpacePairAllowsNarrowBlocksMatchingHalf() {
        let applier = CoexistenceNetworkApplier(executor: AuditFakeExecutor(), journal: HelperNetworkJournalStore(filePath: nil))
        let v4Table = RouteTableSnapshot(entries: [
            RouteEntry(destination: "0.0.0.0/1", gateway: "198.18.99.1", flags: "UGSc", interfaceName: "utun2", addressFamily: .ipv4),
            RouteEntry(destination: "128.0.0.0/1", gateway: "198.18.99.1", flags: "UGSc", interfaceName: "utun2", addressFamily: .ipv4)
        ])
        let narrowV4 = ComputedSessionPolicy(routingMode: .serverRoutesOnly, preservePrimaryDefaultRoute: true, interfaceName: "utun4", ipv4Address: "198.18.0.2", ipv4Includes: ["10.200.0.0/16"])
        let matchingHalfV4 = ComputedSessionPolicy(routingMode: .serverRoutesOnly, preservePrimaryDefaultRoute: true, interfaceName: "utun4", ipv4Address: "198.18.0.2", ipv4Includes: ["0.0.0.0/1"])
        XCTAssertTrue(applier.precheckConflicts(policy: narrowV4, routeTable: v4Table, resolvers: []).isEmpty)
        XCTAssertFalse(applier.precheckConflicts(policy: matchingHalfV4, routeTable: v4Table, resolvers: []).isEmpty)

        let v6Table = RouteTableSnapshot(entries: [
            RouteEntry(destination: "::/1", gateway: "fe80::1", flags: "UGSc", interfaceName: "utun2", addressFamily: .ipv6),
            RouteEntry(destination: "8000::/1", gateway: "fe80::1", flags: "UGSc", interfaceName: "utun2", addressFamily: .ipv6)
        ])
        let narrowV6 = ComputedSessionPolicy(routingMode: .serverRoutesOnly, preservePrimaryDefaultRoute: true, interfaceName: "utun4", ipv6Address: "fd00::2", ipv6Includes: ["fd00:1::/48"])
        let matchingHalfV6 = ComputedSessionPolicy(routingMode: .serverRoutesOnly, preservePrimaryDefaultRoute: true, interfaceName: "utun4", ipv6Address: "fd00::2", ipv6Includes: ["::/1"])
        XCTAssertTrue(applier.precheckConflicts(policy: narrowV6, routeTable: v6Table, resolvers: []).isEmpty)
        XCTAssertFalse(applier.precheckConflicts(policy: matchingHalfV6, routeTable: v6Table, resolvers: []).isEmpty)
    }

    /// T28 (AUD2-04): Malformed CIDR strings never crash and are cleanly rejected.
    func testT28MalformedCIDRInputsNeverCrashAndAreRejected() {
        let badInputs = ["", " ", "/", "//", "///", "10.0.0.0/", "/24", "10.0.0.0/24/8", "10..0.1/24", "10.200/16", "999.0.0.1/24", "10.0.0.1/33", "::/", "::/129", "fd00::/abc", "%en0/64"] // hygiene:allow-invalid
        for bad in badInputs {
            XCTAssertNil(SessionPolicyCalculator.normalizeCIDR(bad), "Expected strict CIDR rejection for '\(bad)'")
            _ = IPPrefixMatcher.parseIPv4Prefix(bad)
            _ = IPPrefixMatcher.parseIPv6Prefix(bad)
        }
        // netstat classful shorthand still works in parseIPv4Prefix while rejected by strict normalizeCIDR
        XCTAssertEqual(IPPrefixMatcher.parseIPv4Prefix("10.200")?.prefixLen, 16)
        XCTAssertNil(SessionPolicyCalculator.normalizeCIDR("10.200"))
        XCTAssertEqual(SessionPolicyCalculator.normalizeCIDR("10.200.0.0/16")?.canonical, "10.200.0.0/16")
    }

    /// T29 (AUD2-09): Final cleanup warning from stop is fetched via queryStatus before clearing sessionID.
    @MainActor
    func testT29StopSurfacesCleanupWarningFromHelper() async {
        final class CleanupWarningClient: VPNSessionClient, @unchecked Sendable {
            var warningAfterStop = "Осталась спорная запись маршрута 10.200.0.0/16"
            var stopped = false
            func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
                .started(SessionStatusSnapshot(sessionID: request.sessionID, phase: .connected, isRunning: true, interfaceName: "utun4", ipAddress: "198.18.0.2", routes: ["10.200.0.0/16"]))
            }
            func stopSession(sessionID: UUID) async -> Result<Void, VPNError> {
                stopped = true
                return .success(())
            }
            func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
                .success(SessionStatusSnapshot(sessionID: sessionID, phase: stopped ? .stopped : .connected, isRunning: !stopped, cleanupWarning: stopped ? warningAfterStop : nil))
            }
            func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> { .success(nil) }
            func healthCheck() async -> Result<String, VPNError> { .success("TunvireoVPNHelper OK (\(VPNHelperConstants.helperCapabilitiesToken))") }
        }
        let suite = "com.fedoseenkoff.t29.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let ctrl = VPNController(
            sessionClient: CleanupWarningClient(),
            tunnelVerifier: SwitchableVerifier(),
            networkMonitor: FakeNetworkMonitor(),
            loginItemService: FakeLoginItemService(),
            defaults: defaults,
            pollIntervalSeconds: 0,
            certificateLoader: { _ in .success(Data([1])) },
            previousHelperActiveProvider: { false }
        )
        ctrl.connect(profile: VPNProfile(name: "Corp", server: "vpn.example.test", username: "alice"), vpnPassword: "pw", certPassword: "", otp: "")
        try? await Task.sleep(nanoseconds: 80_000_000)
        ctrl.disconnect()
        try? await Task.sleep(nanoseconds: 80_000_000)
        XCTAssertEqual(ctrl.state, .disconnected)
        XCTAssertEqual(ctrl.helperCleanupWarning, "Осталась спорная запись маршрута 10.200.0.0/16")
    }

    /// T30 & T31 (AUD2-05): Upgrade warning surfaced even on empty source, and conflicting helper registration blocked.
    @MainActor
    func testT30AndT31ActivePreviousHelperWarnsAndBlocksNewRegistration() async {
        let oldSuite = "com.fedoseenkoff.t31.old.\(UUID().uuidString)"
        let newSuite = "com.fedoseenkoff.t31.new.\(UUID().uuidString)"
        let oldDefaults = UserDefaults(suiteName: oldSuite)!
        let newDefaults = UserDefaults(suiteName: newSuite)!
        defer {
            oldDefaults.removePersistentDomain(forName: oldSuite)
            newDefaults.removePersistentDomain(forName: newSuite)
        }
        let outcome = InstallationUpgradeManager.runUpgradeIfNeeded(
            previousDefaults: oldDefaults,
            currentDefaults: newDefaults,
            previousHelperActiveCheck: { true }
        )
        guard case .migratedProfiles(let count, let active, let warnings) = outcome else {
            return XCTFail("Expected migratedProfiles warning when previous helper is active even on empty source, got \(outcome)")
        }
        XCTAssertEqual(count, 0)
        XCTAssertTrue(active)
        XCTAssertFalse(warnings.isEmpty)

        let login = FakeLoginItemService()
        login.daemonStatus = .notRegistered
        let ctrl = VPNController(
            sessionClient: AuditMockSessionClient(),
            tunnelVerifier: SwitchableVerifier(),
            networkMonitor: FakeNetworkMonitor(),
            loginItemService: login,
            defaults: newDefaults,
            pollIntervalSeconds: 0,
            certificateLoader: { _ in .success(Data([1])) },
            previousHelperActiveProvider: { true }
        )
        ctrl.setHelperDaemonEnabled(true)
        XCTAssertEqual(login.daemonStatus, .notRegistered, "Must NOT register new helper while previous helper is active")
        XCTAssertFalse(ctrl.upgradeWarnings.isEmpty)
    }

    /// T32 (AUD2-06): ProfileStore refuses loading secrets across changed backupServer; failover requires consent.
    @MainActor
    func testT32BackupServerContextBindingAndFailoverConsent() async {
        let suite = "com.fedoseenkoff.t32.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = ProfileStore(defaults: defaults, secretStore: InMemorySecretStore())
        var p = store.selectedProfile!
        p.server = "primary.example.test"
        p.backupServer = ""
        p.username = "alice"
        p.rememberPasswords = true
        XCTAssertNoThrow(try store.save(profile: p, vpnPassword: "secret", certPassword: "").get())

        // Simulate changing backupServer in metadata without re-saving password -> loadPasswords fails closed
        var changed = store.selectedProfile!
        changed.backupServer = "backup.example.test"
        let encoded = try! JSONEncoder().encode([changed])
        XCTAssertNoThrow(try UserDefaultsProfilePersistence(defaults: defaults).saveProfilesData(encoded).get())
        let reloaded = ProfileStore(defaults: defaults, secretStore: InMemorySecretStore())
        guard case .failure(.contextMismatch) = reloaded.loadPasswords(for: changed.id) else {
            return XCTFail("Expected contextMismatch after backupServer change")
        }

        // Failover without backupCredentialsConfirmed must stop and never send secrets to backup server
        final class AlwaysNetworkFailClient: VPNSessionClient, @unchecked Sendable {
            var servers: [String] = []
            func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
                servers.append(request.server)
                return .confirmedRejection(.networkError("down"))
            }
            func stopSession(sessionID: UUID) async -> Result<Void, VPNError> { .success(()) }
            func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> { .success(SessionStatusSnapshot(sessionID: sessionID, phase: .stopped, isRunning: false)) }
            func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> { .success(nil) }
            func healthCheck() async -> Result<String, VPNError> { .success("OK") }
        }
        let client = AlwaysNetworkFailClient()
        let ctrl = VPNController(
            sessionClient: client,
            tunnelVerifier: SwitchableVerifier(),
            networkMonitor: FakeNetworkMonitor(),
            loginItemService: FakeLoginItemService(),
            retryPolicy: RetryPolicy(maxAttempts: 5, delaysSeconds: [1, 1, 1, 1, 1]),
            clock: InstantClock(),
            defaults: defaults,
            pollIntervalSeconds: 0,
            certificateLoader: { _ in .success(Data([1])) },
            previousHelperActiveProvider: { false }
        )
        var unconfirmed = p
        unconfirmed.backupServer = "backup.example.test"
        unconfirmed.backupCredentialsConfirmed = false
        ctrl.connect(profile: unconfirmed, vpnPassword: "secret", certPassword: "", otp: "123456")
        guard await waitForTestCondition({
            if case .error = ctrl.state { return true }
            return false
        }) else {
            return XCTFail("Expected terminal failover decision, got \(ctrl.state)")
        }
        XCTAssertEqual(client.servers, Array(repeating: "primary.example.test", count: 3),
                       "Must stop after three primary failures without sending secrets to the backup server")
        guard case .error(.authenticationFailed) = ctrl.state else {
            return XCTFail("Expected authenticationFailed requiring backup consent, got \(ctrl.state)")
        }
    }

    /// T33 (AUD2-10): Strict customRoutes blocks external DNS /32 unless allowExtraDNSServerRoutes == true; exclusions always win.
    @MainActor
    func testT33CustomModeExtraDNSRouteFlagPropagatesAndRespectsExclusions() async {
        var profile = VPNProfile(
            server: "vpn.example.test",
            routingMode: .customRoutes,
            customIncludeRoutes: ["10.5.0.0/16"],
            allowExtraDNSServerRoutes: false
        )
        guard case .success(let strictParams) = ConnectionValidator.validate(profile, requireCertificateExistence: false) else {
            return XCTFail("Expected validation success")
        }
        XCTAssertFalse(strictParams.allowExtraDNSServerRoutes)
        XCTAssertFalse(strictParams.toRequest(sessionID: UUID()).allowExtraDNSServerRoutes)

        let offer = ServerNetworkOffer(
            interfaceName: "utun4",
            ipv4Address: "198.18.0.2",
            includeRoutes: ["10.5.0.0/16"],
            dnsServers: ["192.0.2.53"],
            splitDNSDomains: ["corp.example.test"]
        )
        if case .success = SessionPolicyCalculator.compute(
            mode: .customRoutes,
            offer: offer,
            customConfig: CustomRoutingConfig(includeRoutes: ["10.5.0.0/16"]),
            allowExtraDNSServerRoutes: false
        ) {
            XCTFail("Expected strict custom mode without allowExtraDNSServerRoutes to reject 192.0.2.53")
        }

        profile.allowExtraDNSServerRoutes = true
        guard case .success(let permissiveParams) = ConnectionValidator.validate(profile, requireCertificateExistence: false) else {
            return XCTFail("Expected validation success")
        }
        XCTAssertTrue(permissiveParams.allowExtraDNSServerRoutes)
        guard case .success(let okPolicy) = SessionPolicyCalculator.compute(
            mode: .customRoutes,
            offer: offer,
            customConfig: CustomRoutingConfig(includeRoutes: ["10.5.0.0/16"]),
            allowExtraDNSServerRoutes: true
        ) else {
            return XCTFail("Expected DNS host route allowed when flag is true")
        }
        XCTAssertEqual(okPolicy.dnsServerRoutes, ["192.0.2.53/32"])

        // End-to-end check through VPNController.connect -> TypedConnectRequest
        final class CapturingSessionClient: VPNSessionClient, @unchecked Sendable {
            var capturedAllowExtraDNS: [Bool] = []
            func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
                capturedAllowExtraDNS.append(request.allowExtraDNSServerRoutes)
                return .confirmedRejection(.validationFailed("stop"))
            }
            func stopSession(sessionID: UUID) async -> Result<Void, VPNError> { .success(()) }
            func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
                .success(SessionStatusSnapshot(sessionID: sessionID, phase: .stopped, isRunning: false))
            }
            func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> { .success(nil) }
            func healthCheck() async -> Result<String, VPNError> {
                .success("OK (\(VPNHelperConstants.helperCapabilitiesToken))")
            }
        }
        let suite = "com.fedoseenkoff.t33.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let client = CapturingSessionClient()
        let ctrl = VPNController(
            sessionClient: client,
            tunnelVerifier: SwitchableVerifier(),
            networkMonitor: FakeNetworkMonitor(),
            loginItemService: FakeLoginItemService(),
            clock: InstantClock(),
            defaults: defaults,
            pollIntervalSeconds: 0,
            certificateLoader: { _ in .success(Data([1])) },
            previousHelperActiveProvider: { false }
        )
        ctrl.autoReconnect = false

        var strictProfile = profile
        strictProfile.allowExtraDNSServerRoutes = false
        ctrl.connect(profile: strictProfile, vpnPassword: "secret", certPassword: "", otp: "")
        try? await Task.sleep(nanoseconds: 100_000_000)

        var optInProfile = profile
        optInProfile.allowExtraDNSServerRoutes = true
        ctrl.connect(profile: optInProfile, vpnPassword: "secret", certPassword: "", otp: "")
        try? await Task.sleep(nanoseconds: 100_000_000)

        XCTAssertEqual(client.capturedAllowExtraDNS, [false, true], "VPNController must propagate allowExtraDNSServerRoutes into XPC request")
    }

    /// T34 (AUD2-03): Internal libopenconnect reconnect recomputes policy, replaces routes cleanly, and cancels on conflict.
    func testT34InternalReconnectRecomputesPolicyAndCancelsOnConflict() {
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
        let exec = AuditFakeExecutor()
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
        let start = runner.startSession(request: req, credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: ""), ownerUID: 501)
        XCTAssertTrue(start.ok)

        // Internal reconnect updates routes from 10.200.0.0/16 -> 10.202.0.0/16
        runner.handleInternalReconnect(
            sessionID: sid,
            ownerUID: 501,
            routingMode: .serverRoutesOnly,
            customConfig: nil,
            allowExtraDNSServerRoutes: true,
            updatedOutcome: ShimConnectOutcome(
                status: OC_SHIM_STATUS_OK,
                interfaceName: "utun4",
                ipAddress: "198.18.0.2",
                peerAddress: "198.51.100.1",
                routes: ["10.202.0.0/16"],
                dnsServers: ["198.18.53.10"],
                splitDNS: ["corp.example.test"]
            )
        )
        XCTAssertFalse(exec.routes.contains { $0.destination == "10.200.0.0/16" })
        XCTAssertTrue(exec.routes.contains { $0.destination == "10.202.0.0/16" })

        // Reconnect pushing full-tunnel default MUST fail, cancel mainloop, preserve cause, and roll back
        runner.handleInternalReconnect(
            sessionID: sid,
            ownerUID: 501,
            routingMode: .serverRoutesOnly,
            customConfig: nil,
            allowExtraDNSServerRoutes: true,
            updatedOutcome: ShimConnectOutcome(
                status: OC_SHIM_STATUS_OK,
                interfaceName: "utun4",
                ipAddress: "198.18.0.2",
                peerAddress: "198.51.100.1",
                routes: ["0.0.0.0/0"]
            )
        )
        // Wait for async mainloop rollback triggered by targetHandle?.cancel() via thread-safe queryStatus
        for _ in 0..<80 {
            let q = runner.queryStatus(sessionID: sid, callerUID: 501)
            if let snap = q.snapshot, !snap.phase.isActive { break }
            Thread.sleep(forTimeInterval: 0.01)
        }
        XCTAssertFalse(exec.routes.contains { $0.interfaceName == "utun4" })
        _ = runner.stopSession(sessionID: sid, callerUID: 501)
    }

    // MARK: - AUD3 & PRIV Regression Tests (T35–T50)

    /// T35 (AUD3-01): Added /16 route returned by macOS netstat as two-octet shorthand is verified and marked `applied`.
    func testT35SystemShorthandSlash16ConfirmsAppliedRoute() {
        final class ShorthandExecutor: CoexistenceSystemExecutor, @unchecked Sendable {
            var routes: [RouteEntry] = [
                RouteEntry(destination: "default", gateway: TestNetworkFixtures.secondVPNGatewayIPv4, flags: "UGScg", interfaceName: "utun2", addressFamily: .ipv4)
            ]
            var deleted: [String] = []
            func routeTableSnapshot() -> RouteTableSnapshot? { RouteTableSnapshot(entries: routes) }
            func dnsResolvers() -> [DNSResolverEntry]? { [] }
            func interfaceAddresses(for interfaceName: String) -> (ipv4: [String], ipv6: [String]) {
                interfaceName == "utun4" ? ([TestNetworkFixtures.tunnelIPv4], []) : ([], [])
            }
            func configureInterface(name: String, ipv4: String?, ipv6: String?, peerAddress: String?, mtu: Int?) -> Result<Void, VPNError> { .success(()) }
            func addRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError> {
                // Simulate macOS netstat returning "10.200" instead of "10.200.0.0/16"
                let short = cidr == TestNetworkFixtures.corpNetA ? TestNetworkFixtures.corpNetAShorthand : cidr
                routes.append(RouteEntry(destination: short, gateway: TestNetworkFixtures.tunnelIPv4, flags: "UGSc", interfaceName: interfaceName, addressFamily: family))
                return .success(())
            }
            func deleteRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError> {
                deleted.append(cidr)
                let short = cidr == TestNetworkFixtures.corpNetA ? TestNetworkFixtures.corpNetAShorthand : cidr
                routes.removeAll { $0.destination == short && $0.interfaceName == interfaceName }
                return .success(())
            }
            func setSplitDNS(serviceKey: String, servers: [String], matchDomains: [String]) -> Result<Void, VPNError> { .success(()) }
            func readSplitDNS(serviceKey: String) -> Result<(servers: [String], matchDomains: [String])?, VPNError> { .success(nil) }
            func removeSplitDNS(serviceKey: String) -> Result<Void, VPNError> { .success(()) }
        }
        let exec = ShorthandExecutor()
        let journal = HelperNetworkJournalStore(filePath: nil)
        let applier = CoexistenceNetworkApplier(executor: exec, journal: journal)
        let sid = UUID()
        let policy = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true,
            interfaceName: "utun4",
            ipv4Address: TestNetworkFixtures.tunnelIPv4,
            peerAddress: TestNetworkFixtures.externalPeerIPv4,
            ipv4Includes: [TestNetworkFixtures.corpNetA]
        )
        guard case .success = applier.apply(sessionID: sid, ownerUID: 501, policy: policy) else {
            return XCTFail("Expected shorthand /16 route returned by netstat to be confirmed as applied")
        }
        let entries = journal.entries(for: sid)
        XCTAssertEqual(entries.count, 1)
        XCTAssertEqual(entries[0].phase, HelperJournalPhase.applied.rawValue)
        XCTAssertEqual(entries[0].gateway, TestNetworkFixtures.tunnelIPv4)
        let warnings = applier.rollback(sessionID: sid, ownerUID: 501)
        XCTAssertTrue(warnings.isEmpty)
        XCTAssertEqual(exec.deleted, [TestNetworkFixtures.corpNetA])
        XCTAssertTrue(journal.entries(for: sid).isEmpty)
    }

    /// T36 (AUD3-01): System shorthand /8, /24, and bare /32 match cleanly; strict input rejects shorthand.
    func testT36SystemShorthand8And24And32AndStrictRejection() {
        let snap = RouteTableSnapshot(entries: [
            RouteEntry(destination: "10", gateway: TestNetworkFixtures.tunnelIPv4, flags: "UGSc", interfaceName: "utun4", addressFamily: .ipv4),
            RouteEntry(destination: TestNetworkFixtures.corpNet24Shorthand, gateway: TestNetworkFixtures.tunnelIPv4, flags: "UGSc", interfaceName: "utun4", addressFamily: .ipv4),
            RouteEntry(destination: TestNetworkFixtures.corpHost32Bare, gateway: TestNetworkFixtures.tunnelIPv4, flags: "UGHS", interfaceName: "utun4", addressFamily: .ipv4)
        ])
        XCTAssertEqual(snap.matchSystemRoutes(forCanonicalCIDR: "10.0.0.0/8", family: .ipv4).matches.count, 1)
        XCTAssertEqual(snap.matchSystemRoutes(forCanonicalCIDR: TestNetworkFixtures.corpNet24, family: .ipv4).matches.count, 1)
        XCTAssertEqual(snap.matchSystemRoutes(forCanonicalCIDR: TestNetworkFixtures.corpHost32, family: .ipv4).matches.count, 1)
        XCTAssertNil(SessionPolicyCalculator.normalizeCIDR("10"))
        XCTAssertNil(SessionPolicyCalculator.normalizeCIDR(TestNetworkFixtures.corpNet24Shorthand))
        XCTAssertNil(IPPrefixMatcher.parseIPv4CIDRStrict(TestNetworkFixtures.corpNetAShorthand))
    }

    /// T37 (AUD3-01): Unparseable route entries are NEVER treated as proof of absence during rollback.
    func testT37UnparseableRouteEntryKeepsJournalEntryAndWarns() {
        let exec = AuditFakeExecutor()
        exec.ifaceAddrs["utun4"] = (ipv4: [TestNetworkFixtures.tunnelIPv4], ipv6: [])
        exec.routes = [
            RouteEntry(destination: "corrupt-dest///", gateway: TestNetworkFixtures.tunnelIPv4, flags: "UGSc", interfaceName: "utun4", addressFamily: .ipv4)
        ]
        let journal = HelperNetworkJournalStore(filePath: nil)
        let sid = UUID()
        _ = journal.append(HelperNetworkJournalEntry(
            sessionID: sid, ownerUID: 501, interfaceName: "utun4",
            interfaceIPv4: TestNetworkFixtures.tunnelIPv4, interfaceIPv6: nil,
            gateway: TestNetworkFixtures.tunnelIPv4, family: "ipv4", kind: .route,
            target: TestNetworkFixtures.corpNetA, expectedState: "utun4",
            existedBefore: false, phase: HelperJournalPhase.applied.rawValue
        ))
        let warnings = CoexistenceNetworkApplier(executor: exec, journal: journal).rollback(sessionID: sid, ownerUID: 501)
        XCTAssertFalse(warnings.isEmpty, "Unparseable entries must prevent claiming route absence")
        XCTAssertEqual(journal.entries(for: sid).count, 1)
        XCTAssertFalse(exec.operations.contains { $0.hasPrefix("route.del:") })
    }

    /// T38 (AUD3-02): Gateway change on the SAME interface (`utun2` gw A -> `utun2` gw B) aborts and rolls back.
    func testT38SameInterfaceGatewayChangeDetectedAndAborts() {
        let exec = AuditFakeExecutor()
        exec.routes = [RouteEntry(destination: "default", gateway: TestNetworkFixtures.secondVPNGatewayIPv4, flags: "UGScg", interfaceName: "utun2", addressFamily: .ipv4)]
        exec.onAddRoute = { cidr in
            if cidr == TestNetworkFixtures.corpNetA {
                exec.routes.removeAll { $0.destination == "default" }
                exec.routes.append(RouteEntry(destination: "default", gateway: TestNetworkFixtures.secondVPNGatewayIPv4Alt, flags: "UGScg", interfaceName: "utun2", addressFamily: .ipv4))
            }
        }
        let policy = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true,
            interfaceName: "utun4",
            ipv4Address: TestNetworkFixtures.tunnelIPv4,
            peerAddress: TestNetworkFixtures.externalPeerIPv4,
            ipv4Includes: [TestNetworkFixtures.corpNetA, TestNetworkFixtures.corpNetB]
        )
        guard case .failure = CoexistenceNetworkApplier(executor: exec, journal: HelperNetworkJournalStore(filePath: nil)).apply(sessionID: UUID(), ownerUID: 501, policy: policy) else {
            return XCTFail("Expected same-interface gateway change to fail closed")
        }
        XCTAssertFalse(exec.routes.contains { $0.interfaceName == "utun4" })
    }

    /// T39 (AUD3-02): Equal-prefix ambiguity is order-independent; missing peerAddress fails closed.
    func testT39AmbiguousRoutesAndMissingPeerAddressFailClosed() {
        let rA = RouteEntry(destination: "default", gateway: TestNetworkFixtures.secondVPNGatewayIPv4, flags: "UGScg", interfaceName: "utun2", addressFamily: .ipv4)
        let rB = RouteEntry(destination: "default", gateway: TestNetworkFixtures.lanGatewayIPv4, flags: "UGScg", interfaceName: "en0", addressFamily: .ipv4)
        let res1 = RouteTableSnapshot(entries: [rA, rB]).resolveEffectiveRoute(forDestination: TestNetworkFixtures.externalPeerIPv4)
        let res2 = RouteTableSnapshot(entries: [rB, rA]).resolveEffectiveRoute(forDestination: TestNetworkFixtures.externalPeerIPv4)
        XCTAssertEqual(res1, res2, "Ambiguity resolution must not depend on row order")
        guard case .ambiguous = res1 else {
            return XCTFail("Expected ambiguous resolution for equal-prefix routes, got \(res1)")
        }

        let exec = AuditFakeExecutor()
        exec.routes = [rA, rB]
        let applier = CoexistenceNetworkApplier(executor: exec, journal: HelperNetworkJournalStore(filePath: nil))
        let withPeer = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly, preservePrimaryDefaultRoute: true,
            interfaceName: "utun4", ipv4Address: TestNetworkFixtures.tunnelIPv4,
            peerAddress: TestNetworkFixtures.externalPeerIPv4, ipv4Includes: [TestNetworkFixtures.corpNetA]
        )
        if case .success = applier.apply(sessionID: UUID(), ownerUID: 501, policy: withPeer) {
            XCTFail("Expected ambiguous baseline route to fail")
        }

        exec.routes = [rA]
        let missingPeer = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly, preservePrimaryDefaultRoute: true,
            interfaceName: "utun4", ipv4Address: TestNetworkFixtures.tunnelIPv4,
            peerAddress: nil, ipv4Includes: [TestNetworkFixtures.corpNetA]
        )
        if case .success = applier.apply(sessionID: UUID(), ownerUID: 501, policy: missingPeer) {
            XCTFail("Expected missing peerAddress to fail closed")
        }
    }

    /// T40 (AUD3-03): Diff-based reconnect keeps shared routes & DNS continuously without deleting/re-adding them.
    func testT40DiffReconnectKeepsSharedRoutesAndDNSContinuous() {
        let exec = AuditFakeExecutor()
        exec.routes = [RouteEntry(destination: "default", gateway: TestNetworkFixtures.secondVPNGatewayIPv4, flags: "UGScg", interfaceName: "utun2", addressFamily: .ipv4)]
        let journal = HelperNetworkJournalStore(filePath: nil)
        let applier = CoexistenceNetworkApplier(executor: exec, journal: journal)
        let sid = UUID()

        let initial = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly, preservePrimaryDefaultRoute: true,
            interfaceName: "utun4", ipv4Address: TestNetworkFixtures.tunnelIPv4,
            peerAddress: TestNetworkFixtures.externalPeerIPv4,
            ipv4Includes: [TestNetworkFixtures.corpNetA, TestNetworkFixtures.corpNetB],
            dnsServers: [TestNetworkFixtures.corpDNSIPv4],
            splitDNSDomains: [TestNetworkFixtures.corpDomain],
            dnsServerRoutes: [TestNetworkFixtures.corpDNSRoute]
        )
        guard case .success = applier.apply(sessionID: sid, ownerUID: 501, policy: initial) else {
            return XCTFail("Expected initial apply to succeed")
        }
        exec.operations.removeAll()

        let updated = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly, preservePrimaryDefaultRoute: true,
            interfaceName: "utun4", ipv4Address: TestNetworkFixtures.tunnelIPv4,
            peerAddress: TestNetworkFixtures.externalPeerIPv4,
            ipv4Includes: [TestNetworkFixtures.corpNetA, TestNetworkFixtures.corpNetC],
            dnsServers: [TestNetworkFixtures.corpDNSIPv4],
            splitDNSDomains: [TestNetworkFixtures.corpDomain],
            dnsServerRoutes: [TestNetworkFixtures.corpDNSRoute]
        )
        guard case .success = applier.reconcileReconnect(sessionID: sid, ownerUID: 501, previousPolicy: initial, newPolicy: updated) else {
            return XCTFail("Expected diff reconnect to succeed")
        }
        XCTAssertFalse(exec.operations.contains("route.del:\(TestNetworkFixtures.corpNetA)->utun4"), "Shared route must NOT be deleted")
        XCTAssertFalse(exec.operations.contains("route.add:\(TestNetworkFixtures.corpNetA)->utun4"), "Shared route must NOT be re-added")
        XCTAssertFalse(exec.operations.contains("dns.del:\(CoexistenceNetworkApplier.dnsServiceKey(for: sid))"), "Unchanged Split DNS must NOT be removed")
        let addIdx = exec.operations.firstIndex(of: "route.add:\(TestNetworkFixtures.corpNetC)->utun4")
        let delIdx = exec.operations.firstIndex(of: "route.del:\(TestNetworkFixtures.corpNetB)->utun4")
        XCTAssertNotNil(addIdx)
        XCTAssertNotNil(delIdx)
        XCTAssertLessThan(addIdx!, delIdx!, "New route must be added & verified BEFORE obsolete route is deleted")
    }

    /// T41 (AUD3-07): Incompatible reconnect preserves exact conflict cause after mainloop exits (no manual-stop overwrite).
    func testT41IncompatibleReconnectPreservesCauseAfterMainloopExit() {
        let fakeBackend = FakeShimBackend()
        fakeBackend.blockMainloop = true
        fakeBackend.connectOutcome = ShimConnectOutcome(
            status: OC_SHIM_STATUS_OK, interfaceName: "utun4",
            ipAddress: TestNetworkFixtures.tunnelIPv4, peerAddress: TestNetworkFixtures.externalPeerIPv4,
            routes: [TestNetworkFixtures.corpNetA]
        )
        let exec = AuditFakeExecutor()
        exec.routes = [RouteEntry(destination: "default", gateway: TestNetworkFixtures.secondVPNGatewayIPv4, flags: "UGScg", interfaceName: "utun2", addressFamily: .ipv4)]
        let runner = LibOpenConnectRunner(backend: fakeBackend, coexistenceApplier: CoexistenceNetworkApplier(executor: exec, journal: HelperNetworkJournalStore(filePath: nil)))
        let sid = UUID()
        let req = TypedConnectRequest(
            sessionID: sid, server: TestNetworkFixtures.primaryServer, port: 443,
            protocolName: "anyconnect", username: TestNetworkFixtures.username,
            authGroup: "", certificatePath: "", mtu: nil, routingMode: .serverRoutesOnly
        )
        XCTAssertTrue(runner.startSession(request: req, credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: ""), ownerUID: 501).ok)

        runner.handleInternalReconnect(
            sessionID: sid, ownerUID: 501, routingMode: .serverRoutesOnly,
            customConfig: nil, allowExtraDNSServerRoutes: true,
            updatedOutcome: ShimConnectOutcome(
                status: OC_SHIM_STATUS_OK, interfaceName: "utun4",
                ipAddress: TestNetworkFixtures.tunnelIPv4, peerAddress: TestNetworkFixtures.externalPeerIPv4,
                routes: ["0.0.0.0/0"]
            )
        )
        var finalSnap: SessionStatusSnapshot?
        for _ in 0..<40 {
            let q = runner.queryStatus(sessionID: sid, callerUID: 501)
            if let snap = q.snapshot, !snap.phase.isActive {
                finalSnap = snap
                break
            }
            Thread.sleep(forTimeInterval: 0.01)
        }
        XCTAssertEqual(finalSnap?.phase, .failed)
        XCTAssertFalse(finalSnap?.conflictDetails.isEmpty ?? true)
        XCTAssertEqual(finalSnap?.mappedError()?.isRetryable, false, "Conflict termination MUST NOT be retryable")
    }

    /// T42 (AUD3-04): Older v3 helper without `caps=strictDNSRoutes` is rejected BEFORE sending secrets.
    @MainActor
    func testT42StrictDNSRoutesCapabilityNegotiationBlocksOldV3Helper() async {
        final class CapMockClient: VPNSessionClient, @unchecked Sendable {
            var health = "TunvireoVPNHelper OK (proto=3;modes=serverDefault,serverRoutesOnly,customRoutes)"
            var startCalls = 0
            func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
                startCalls += 1
                return .confirmedRejection(.validationFailed("stop"))
            }
            func stopSession(sessionID: UUID) async -> Result<Void, VPNError> { .success(()) }
            func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
                .success(SessionStatusSnapshot(sessionID: sessionID, phase: .stopped, isRunning: false))
            }
            func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> { .success(nil) }
            func healthCheck() async -> Result<String, VPNError> { .success(health) }
        }
        let suite = "com.fedoseenkoff.t42.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let client = CapMockClient()
        let ctrl = VPNController(
            sessionClient: client, tunnelVerifier: SwitchableVerifier(),
            networkMonitor: FakeNetworkMonitor(), loginItemService: FakeLoginItemService(),
            defaults: defaults, pollIntervalSeconds: 0,
            certificateLoader: { _ in .success(Data([1])) },
            previousHelperProbeProvider: { .confirmedAbsent }
        )
        ctrl.autoReconnect = false
        let profile = VPNProfile(
            server: TestNetworkFixtures.primaryServer,
            routingMode: .customRoutes,
            customIncludeRoutes: [TestNetworkFixtures.corpNetA],
            allowExtraDNSServerRoutes: false
        )
        ctrl.connect(profile: profile, vpnPassword: "secret", certPassword: "", otp: "")
        try? await Task.sleep(nanoseconds: 80_000_000)
        XCTAssertEqual(client.startCalls, 0, "Must NOT send secrets to v3 helper lacking strictDNSRoutes cap")
        guard case .error(.helperUnavailable) = ctrl.state else {
            return XCTFail("Expected helperUnavailable for missing strictDNSRoutes cap, got \(ctrl.state)")
        }

        client.health = "TunvireoVPNHelper OK (\(VPNHelperConstants.helperCapabilitiesToken))"
        ctrl.connect(profile: profile, vpnPassword: "secret", certPassword: "", otp: "")
        try? await Task.sleep(nanoseconds: 80_000_000)
        XCTAssertEqual(client.startCalls, 1)
    }

    /// T43 (AUD3-05): Legacy versioned secret with `savedCredentialContext == nil` is rejected by loadPasswords AND keepExisting save.
    @MainActor
    func testT43UnboundLegacySecretRejectedOnLoadAndKeepExisting() async {
        let suite = "com.fedoseenkoff.t43.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let secrets = InMemorySecretStore()
        let ver = UUID()
        let legacyProfile = VPNProfile(
            name: "Legacy", server: TestNetworkFixtures.primaryServer,
            username: TestNetworkFixtures.username, rememberPasswords: true,
            savedCredentialContext: nil, secretVersion: ver
        )
        try! secrets.save(secret: "legacy-pw", account: KeychainAccounts.vpnPasswordKey(profileId: legacyProfile.id, version: ver))
        defaults.set(try! JSONEncoder().encode([legacyProfile]), forKey: "vpn.profiles.v1")

        let store = ProfileStore(defaults: defaults, secretStore: secrets)
        guard case .failure(.contextMismatch) = store.loadPasswords(for: legacyProfile.id) else {
            return XCTFail("Expected contextMismatch for unbound legacy versioned secret")
        }
        guard case .failure(.secretStore(.contextMismatch)) = store.save(
            profile: legacyProfile, vpnPasswordUpdate: .keepExisting, certPasswordUpdate: .keepExisting
        ) else {
            return XCTFail("Expected keepExisting save to refuse unbound legacy secret")
        }
        // Original secret must remain intact
        XCTAssertEqual(try? secrets.load(account: KeychainAccounts.vpnPasswordKey(profileId: legacyProfile.id, version: ver)), "legacy-pw")

        // Re-entering VPN password explicitly while keeping empty cert password succeeds and binds context
        guard case .success = store.save(
            profile: legacyProfile, vpnPasswordUpdate: .replace("new-pw"), certPasswordUpdate: .keepExisting
        ) else {
            return XCTFail("Expected explicit VPN password re-entry with empty cert password to succeed")
        }
        XCTAssertEqual(store.selectedProfile?.savedCredentialContext, legacyProfile.credentialContextKey)
        guard case .success(let pair) = store.loadPasswords(for: legacyProfile.id) else {
            return XCTFail("Expected loadPasswords to succeed once context is bound")
        }
        XCTAssertEqual(pair.vpn, "new-pw")
        XCTAssertEqual(pair.cert, "")
    }

    /// T44 (AUD3-06): Backup consent invalidates when primary server, backup server, port, OR username changes.
    func testT44BackupConsentBoundToFullNormalizedContext() {
        var p = VPNProfile(server: TestNetworkFixtures.primaryServer, backupServer: TestNetworkFixtures.backupServer, port: 443, username: TestNetworkFixtures.username)
        p.confirmBackupCredentialsForCurrentContext()
        XCTAssertTrue(p.isBackupCredentialsConsentValid)

        var changedPrimary = p; changedPrimary.server = "other.example.test"
        XCTAssertFalse(changedPrimary.isBackupCredentialsConsentValid)
        var changedBackup = p; changedBackup.backupServer = TestNetworkFixtures.backupServerAlt
        XCTAssertFalse(changedBackup.isBackupCredentialsConsentValid)
        var changedPort = p; changedPort.port = 8443
        XCTAssertFalse(changedPort.isBackupCredentialsConsentValid)
        var changedUser = p; changedUser.username = "bob"
        XCTAssertFalse(changedUser.isBackupCredentialsConsentValid)
    }

    /// T45 (AUD3-08): Changing ONLY `allowExtraDNSServerRoutes` prevents precheck from reusing active session policy.
    @MainActor
    func testT45PrecheckDetectsAllowExtraDNSFlagDifferenceInDraft() async {
        let suite = "com.fedoseenkoff.t45.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let ctrl = VPNController(
            sessionClient: AuditMockSessionClient(), tunnelVerifier: SwitchableVerifier(),
            networkMonitor: FakeNetworkMonitor(), loginItemService: FakeLoginItemService(),
            defaults: defaults, pollIntervalSeconds: 0,
            certificateLoader: { _ in .success(Data([1])) },
            previousHelperProbeProvider: { .confirmedAbsent }
        )
        var active = VPNProfile(name: "Custom", server: TestNetworkFixtures.primaryServer, username: TestNetworkFixtures.username, routingMode: .customRoutes, customIncludeRoutes: [TestNetworkFixtures.corpNetA], allowExtraDNSServerRoutes: false)
        ctrl.connect(profile: active, vpnPassword: "pw", certPassword: "", otp: "")
        try? await Task.sleep(nanoseconds: 80_000_000)

        active.allowExtraDNSServerRoutes = true
        let report = await ctrl.runConflictPrecheck(for: active)
        XCTAssertTrue(report.isPreliminary, "Changing allowExtraDNSServerRoutes in draft must yield preliminary report")
    }

    /// T46 & T47 (AUD3-09): Failed stop status XPC or mismatched sessionID marks cleanup unconfirmed without overwriting root error.
    @MainActor
    func testT46AndT47UnconfirmedCleanupOnQueryFailureOrForeignSessionID() async {
        final class StopQueryClient: VPNSessionClient, @unchecked Sendable {
            var failQuery = false
            var foreignID = false
            var activeID: UUID?
            func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
                activeID = request.sessionID
                return .started(SessionStatusSnapshot(
                    sessionID: request.sessionID, phase: .connected, isRunning: true,
                    interfaceName: "utun4", ipAddress: TestNetworkFixtures.tunnelIPv4,
                    routes: [TestNetworkFixtures.corpNetA], routingMode: .serverRoutesOnly
                ))
            }
            func stopSession(sessionID: UUID) async -> Result<Void, VPNError> { .success(()) }
            func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
                if failQuery { return .failure(.helperUnavailable("down")) }
                let id = foreignID ? UUID() : sessionID
                return .success(SessionStatusSnapshot(sessionID: id, phase: .stopped, isRunning: false))
            }
            func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> { .success(nil) }
            func healthCheck() async -> Result<String, VPNError> {
                .success("OK (\(VPNHelperConstants.helperCapabilitiesToken))")
            }
        }
        let suite = "com.fedoseenkoff.t46.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let client = StopQueryClient()
        let verifier = SwitchableVerifier()
        verifier.nextOutcome = .policyViolation(.validationFailed("verify failed"))
        let ctrl = VPNController(
            sessionClient: client, tunnelVerifier: verifier,
            networkMonitor: FakeNetworkMonitor(), loginItemService: FakeLoginItemService(),
            defaults: defaults, pollIntervalSeconds: 0,
            certificateLoader: { _ in .success(Data([1])) },
            previousHelperProbeProvider: { .confirmedAbsent }
        )
        ctrl.autoReconnect = false
        client.failQuery = true
        ctrl.connect(profile: VPNProfile(server: TestNetworkFixtures.primaryServer, routingMode: .serverRoutesOnly), vpnPassword: "pw", certPassword: "", otp: "")
        for _ in 0..<80 {
            if case .error = ctrl.state { break }
            try? await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertTrue(ctrl.cleanupStatus.isUnconfirmed)
        XCTAssertEqual(ctrl.state, .error(.validationFailed("verify failed")))

        // T47: Foreign sessionID in final status response also marks cleanup unconfirmed
        client.failQuery = false
        client.foreignID = true
        verifier.nextOutcome = .verified(VerifiedTunnelInfo(interfaceName: "utun4", ipAddress: TestNetworkFixtures.tunnelIPv4, routes: [TestNetworkFixtures.corpNetA]))
        ctrl.connect(profile: VPNProfile(server: TestNetworkFixtures.primaryServer, routingMode: .serverRoutesOnly), vpnPassword: "pw", certPassword: "", otp: "")
        for _ in 0..<80 {
            if ctrl.state.isConnected { break }
            try? await Task.sleep(nanoseconds: 25_000_000)
        }
        ctrl.disconnect()
        for _ in 0..<40 {
            if ctrl.state == .disconnected { break }
            try? await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertTrue(ctrl.cleanupStatus.isUnconfirmed)
    }

    /// T48 (AUD3-10): Tri-state launchctl probe blocks registration on active, timeout, permission denied, or launch error.
    @MainActor
    func testT48TriStatePreviousHelperProbeBlocksUnknownAndActive() async {
        let timeoutStatus = InstallationUpgradeManager.probePreviousHelperStatus { _ in
            BoundedProcessResult(exitCode: nil, stdout: "", stderr: "", timedOut: true, launchError: nil)
        }
        let launchErrStatus = InstallationUpgradeManager.probePreviousHelperStatus { _ in
            BoundedProcessResult(exitCode: nil, stdout: "", stderr: "", timedOut: false, launchError: "exec failed")
        }
        let permStatus = InstallationUpgradeManager.probePreviousHelperStatus { _ in
            BoundedProcessResult(exitCode: 1, stdout: "", stderr: "Permission denied", timedOut: false, launchError: nil)
        }
        let activeStatus = InstallationUpgradeManager.probePreviousHelperStatus { _ in
            BoundedProcessResult(exitCode: 0, stdout: "system/old", stderr: "", timedOut: false, launchError: nil)
        }
        let absentStatus = InstallationUpgradeManager.probePreviousHelperStatus { _ in
            BoundedProcessResult(exitCode: 113, stdout: "", stderr: "Could not find service", timedOut: false, launchError: nil)
        }
        XCTAssertFalse(timeoutStatus.allowsNewRegistration)
        XCTAssertFalse(launchErrStatus.allowsNewRegistration)
        XCTAssertFalse(permStatus.allowsNewRegistration)
        XCTAssertFalse(activeStatus.allowsNewRegistration)
        XCTAssertTrue(absentStatus.allowsNewRegistration)

        let suite = "com.fedoseenkoff.t48.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let loginSvc = FakeLoginItemService()
        loginSvc.daemonStatus = .notRegistered
        let ctrl = VPNController(
            sessionClient: AuditMockSessionClient(), tunnelVerifier: SwitchableVerifier(),
            networkMonitor: FakeNetworkMonitor(), loginItemService: loginSvc,
            defaults: defaults, pollIntervalSeconds: 0,
            previousHelperProbeProvider: { .unknown("timeout") }
        )
        ctrl.setHelperDaemonEnabled(true)
        XCTAssertEqual(loginSvc.daemonStatus, .notRegistered, "Unknown probe status must block registration")
    }

    /// T49 (PRIV-01..03): Allowlist hygiene scanner catches synthetic violations without echoing values.
    func testT49HygieneScannerCatchesViolationsWithoutEchoingLiterals() {
        let badIP1 = ["192", "168", "77", "88"].joined(separator: ".")
        let badIP2 = ["172", "25", "12", "34"].joined(separator: ".")
        let badShort = ["10", "99"].joined(separator: ".")
        let badHost = ["internal-corp", "ru"].joined(separator: ".")
        let badFn = "func " + "testSomething" + "Dept" + "99() {}"
        let syntheticBad = """
        // comment with \(badIP1)
        let ip = "\(badIP2)"
        let short = "\(badShort)"
        let host = "\(badHost)"
        \(badFn)
        """
        let findings = TestHygieneScanner.scan(text: syntheticBad, filePath: "synthetic.swift")
        let categories = Set(findings.map(\.category))
        XCTAssertTrue(categories.contains("unlisted_ipv4"))
        XCTAssertTrue(categories.contains("unlisted_ipv4_shorthand"))
        XCTAssertTrue(categories.contains("unlisted_domain"))
        XCTAssertTrue(categories.contains("non_synthetic_identifier"))

        let clean = """
        let ip = "\(TestNetworkFixtures.tunnelIPv4)"
        let net = "\(TestNetworkFixtures.corpNetA)"
        let host = "\(TestNetworkFixtures.corpDomain)"
        """
        XCTAssertTrue(TestHygieneScanner.scan(text: clean, filePath: "clean.swift").isEmpty)
    }

    /// T50 (PRIV / AUD3-01..02): End-to-end synthetic `netstat -rn` and `scutil --dns` through live parsers & applier.
    func testT50SyntheticNetstatAndScutilEndToEnd() {
        let netstatText = """
        Routing tables

        Internet:
        Destination        Gateway            Flags               Netif Expire
        default            \(TestNetworkFixtures.secondVPNGatewayIPv4)       UGScg               utun2
        0.0.0.0/1          \(TestNetworkFixtures.secondVPNGatewayIPv4)       UGSc                utun2
        128.0.0.0/1        \(TestNetworkFixtures.secondVPNGatewayIPv4)       UGSc                utun2
        \(TestNetworkFixtures.corpNetAShorthand)  \(TestNetworkFixtures.tunnelIPv4)       UGSc                utun4

        Internet6:
        Destination        Gateway            Flags               Netif Expire
        default            \(TestNetworkFixtures.secondVPNGatewayIPv6)       UGScg               utun2
        """
        let scutilText = """
        resolver #1
          search domain[0] : \(TestNetworkFixtures.corpDomain)
          nameserver[0] : \(TestNetworkFixtures.corpDNSIPv4)
          if_index : 20 (utun4)
        resolver #2
          domain   : local
          options  : mdns
          order    : 300000
        """
        let routes = SystemRouteTableInspector.parseNetstatOutput(netstatText)
        let resolvers = SystemDNSConfigInspector.parseScutilOutput(scutilText)
        XCTAssertTrue(routes.hasExplicitHalfSpacePair(forInterface: "utun2", ipv6: false))
        XCTAssertEqual(routes.matchSystemRoutes(forCanonicalCIDR: TestNetworkFixtures.corpNetA, family: .ipv4).matches.count, 1)
        XCTAssertTrue(resolvers.contains { $0.matchDomain == "local" && $0.isMDNS })
        let verifier = SystemTunnelVerifier(
            routeInspector: AuditStaticRouteInspector(snap: routes),
            dnsInspector: AuditStaticDNSInspector(entries: resolvers),
            interfaceIPProvider: { _ in [(name: "utun4", ipv4: [TestNetworkFixtures.tunnelIPv4], ipv6: [])] }
        )
        let outcome = verifier.verifyTunnelClassified(policy: TunnelPolicyExpectation(
            interfaceName: "utun4",
            ipv4: TestNetworkFixtures.tunnelIPv4,
            includeRoutes: [TestNetworkFixtures.corpNetA],
            dnsServers: [TestNetworkFixtures.corpDNSIPv4],
            splitDNSDomains: [TestNetworkFixtures.corpDomain],
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true
        ))
        guard case .policyViolation = outcome else {
            // corpDNSIPv4 is outside corpNetA so without dnsServerRoute/route to corpDNSIPv4, verifier catches it!
            return XCTFail("Expected missing route to DNS server outside corpNetA to trigger policyViolation, got \(outcome)")
        }
    }
}

private struct AuditStaticRouteInspector: RouteTableInspecting {
    let snap: RouteTableSnapshot?
    func snapshot() -> RouteTableSnapshot? { snap }
}

private struct AuditStaticDNSInspector: DNSConfigInspecting {
    let entries: [DNSResolverEntry]?
    func resolvers() -> [DNSResolverEntry]? { entries }
}
