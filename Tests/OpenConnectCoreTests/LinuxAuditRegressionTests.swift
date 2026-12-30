#if !os(Windows)
import XCTest
#if os(macOS)
import Darwin
#endif
import OpenConnectHelperLib
@testable import OpenConnectCore

final class LinuxAuditRegressionTests: XCTestCase {
    // MARK: - Helpers

    private final class FaultingPersistence: ProfilePersistenceBackend, @unchecked Sendable {
        let backing: ProfilePersistenceBackend
        var failSaveTransactionWith: VPNError?
        var failSaveJournalWith: VPNError?
        var failSaveTransactionCall: Int?
        private var saveTxCount = 0

        init(backing: ProfilePersistenceBackend) {
            self.backing = backing
        }

        func loadAll() -> ProfilePersistenceLoadResult { backing.loadAll() }
        func loadProfilesData() -> Data? { backing.loadProfilesData() }
        func loadSelectedProfileID() -> String? { backing.loadSelectedProfileID() }
        func loadJournalData() -> Data? { backing.loadJournalData() }
        func saveCorruptedBackup(_ data: Data) -> Result<Void, VPNError> { backing.saveCorruptedBackup(data) }

        func saveTransaction(
            profilesData: Data?,
            selectedProfileID: String?,
            journalData: Data?,
            updateProfiles: Bool,
            updateSelectedID: Bool,
            updateJournal: Bool
        ) -> Result<Void, VPNError> {
            saveTxCount += 1
            if let call = failSaveTransactionCall, call == saveTxCount {
                return .failure(failSaveTransactionWith ?? .unknown("Injected saveTransaction error"))
            }
            if failSaveTransactionCall == nil, let err = failSaveTransactionWith {
                return .failure(err)
            }
            return backing.saveTransaction(
                profilesData: profilesData,
                selectedProfileID: selectedProfileID,
                journalData: journalData,
                updateProfiles: updateProfiles,
                updateSelectedID: updateSelectedID,
                updateJournal: updateJournal
            )
        }

        func saveProfilesData(_ data: Data) -> Result<Void, VPNError> {
            saveTransaction(profilesData: data, selectedProfileID: nil, journalData: nil, updateProfiles: true, updateSelectedID: false, updateJournal: false)
        }

        func saveSelectedProfileID(_ id: String?) -> Result<Void, VPNError> {
            saveTransaction(profilesData: nil, selectedProfileID: id, journalData: nil, updateProfiles: false, updateSelectedID: true, updateJournal: false)
        }

        func saveJournalData(_ data: Data?) -> Result<Void, VPNError> {
            if let err = failSaveJournalWith {
                return .failure(err)
            }
            return backing.saveJournalData(data)
        }
    }

    private struct FakeHostID: LinuxHostIdentityProviding {
        let bootID: String?
        let netns: String?
        let ifindices: [String: Int]
        func currentIdentity() -> LinuxHostIdentity {
            LinuxHostIdentity(bootID: bootID, networkNamespaceID: netns)
        }
        func interfaceIndex(for interfaceName: String) -> Int? {
            ifindices[interfaceName]
        }
    }

    private final class MutableHostID: LinuxHostIdentityProviding, @unchecked Sendable {
        let lock = NSLock()
        var bootID: String? = "boot-aaa"
        var netns: String? = "net:[4026531992]"
        var ifindices: [String: Int] = ["ocvpn0": 7]
        func currentIdentity() -> LinuxHostIdentity {
            lock.lock(); defer { lock.unlock() }
            return LinuxHostIdentity(bootID: bootID, networkNamespaceID: netns)
        }
        func interfaceIndex(for interfaceName: String) -> Int? {
            lock.lock(); defer { lock.unlock() }
            return ifindices[interfaceName]
        }
    }

    private final class ScriptedLinuxRunner: LinuxCommandExecuting, @unchecked Sendable {
        let lock = NSLock()
        var routes4: [String] = ["default via \(TestNetworkFixtures.secondVPNGatewayIPv4) dev tun0"]
        var routes6: [String] = []
        var rules4: String = "0:\tfrom all lookup local\n32766:\tfrom all lookup main"
        var rules6: String = "0:\tfrom all lookup local\n32766:\tfrom all lookup main"
        var extraTables4: [String: String] = [:]
        var extraTables6: [String: String] = [:]
        var routeGetHandler: ((String) -> BoundedProcessResult)?
        var failResolvectlCommand: String?
        var failResolvectlStatusAfterWrite = false
        var dnsWriteOccurred = false
        var failResolvectlInitialStatus = false
        var corruptFinalDNS = false
        var dnsState: [String: (servers: [String], domains: [String], searchDomains: [String], defaultRoute: Bool?)] = [:]
        var calls: [[String]] = []

        func run(executable: String, arguments: [String], timeoutSeconds: TimeInterval) -> BoundedProcessResult {
            lock.lock()
            defer { lock.unlock() }
            calls.append([executable] + arguments)

            if executable.hasSuffix("/ip") {
                if arguments == ["-4", "rule", "show"] {
                    return ok(rules4)
                }
                if arguments == ["-6", "rule", "show"] {
                    return ok(rules6)
                }
                if arguments.count == 5 && arguments[0] == "-4" && arguments[1] == "route" && arguments[2] == "show" && arguments[3] == "table" {
                    let t = arguments[4]
                    return ok(t == "main" ? routes4.joined(separator: "\n") : (extraTables4[t] ?? ""))
                }
                if arguments.count == 5 && arguments[0] == "-6" && arguments[1] == "route" && arguments[2] == "show" && arguments[3] == "table" {
                    let t = arguments[4]
                    return ok(t == "main" ? routes6.joined(separator: "\n") : (extraTables6[t] ?? ""))
                }
                if arguments.count >= 4 && arguments[1] == "route" && arguments[2] == "get" {
                    let dest = arguments[3]
                    if let h = routeGetHandler { return h(arguments.joined(separator: " ")) }
                    let snap = RouteTableSnapshot(entries: LinuxRouteTableParser.parseIPRoutes(routes4.joined(separator: "\n"), family: .ipv4))
                    let iface = snap.effectiveInterface(forDestination: dest) ?? "tun0"
                    let gw = (iface == "tun0") ? "via \(TestNetworkFixtures.secondVPNGatewayIPv4) " : ""
                    return ok("\(dest) \(gw)dev \(iface) table main src \(TestNetworkFixtures.tunnelIPv4)")
                }
                if arguments.starts(with: ["-o", "addr", "show", "dev"]) {
                    return ok("7: ocvpn0 inet \(TestNetworkFixtures.tunnelIPv4)/32 scope global ocvpn0")
                }
                if arguments.starts(with: ["-4", "route", "add"]) {
                    routes4.append("\(arguments[3]) dev \(arguments[5])")
                    return ok("")
                }
                if arguments.starts(with: ["-4", "route", "del"]) {
                    routes4.removeAll { $0.hasPrefix("\(arguments[3]) ") }
                    return ok("")
                }
                return ok("")
            }

            if executable.hasSuffix("/resolvectl") {
                let cmd = arguments.first ?? ""
                if cmd == "status" && arguments.count == 1 {
                    var lines: [String] = ["Global"]
                    for (iface, st) in dnsState {
                        lines.append("Link 7 (\(iface))")
                        if let dr = st.defaultRoute {
                            lines.append("Default Route: \(dr ? "yes" : "no")")
                        }
                        if !st.servers.isEmpty { lines.append("DNS Servers: \(st.servers.joined(separator: " "))") }
                        let domTokens = st.domains.map { "~\($0)" } + st.searchDomains
                        if !domTokens.isEmpty { lines.append("DNS Domain: \(domTokens.joined(separator: " "))") }
                    }
                    return ok(lines.joined(separator: "\n"))
                }
                if cmd == "status" && arguments.count == 2 {
                    let dev = arguments[1]
                    if failResolvectlInitialStatus && dnsState[dev] == nil {
                        return BoundedProcessResult(exitCode: 1, stdout: "", stderr: "Failed to query link", timedOut: false, launchError: nil)
                    }
                    if failResolvectlStatusAfterWrite && dnsWriteOccurred {
                        return BoundedProcessResult(exitCode: 1, stdout: "", stderr: "Read failed after write", timedOut: false, launchError: nil)
                    }
                    guard let st = dnsState[dev] else {
                        return ok("Link 7 (\(dev))\nDefault Route: no")
                    }
                    let servers = corruptFinalDNS && !st.servers.isEmpty ? [TestNetworkFixtures.rogueDNSIPv4] : st.servers
                    var lines = ["Link 7 (\(dev))"]
                    if let dr = st.defaultRoute {
                        lines.append("Default Route: \(dr ? "yes" : "no")")
                    }
                    if !servers.isEmpty { lines.append("DNS Servers: \(servers.joined(separator: " "))") }
                    let domTokens = st.domains.map { "~\($0)" } + st.searchDomains
                    if !domTokens.isEmpty { lines.append("DNS Domain: \(domTokens.joined(separator: " "))") }
                    return ok(lines.joined(separator: "\n"))
                }
                if cmd == failResolvectlCommand {
                    return BoundedProcessResult(exitCode: 1, stdout: "", stderr: "injected \(cmd) failure", timedOut: false, launchError: nil)
                }
                if cmd == "default-route" {
                    let dev = arguments[1]
                    var cur = dnsState[dev] ?? ([], [], [], false)
                    cur.defaultRoute = (arguments[2] == "yes")
                    dnsState[dev] = cur
                    return ok("")
                }
                if cmd == "domain" {
                    let dev = arguments[1]
                    var cur = dnsState[dev] ?? ([], [], [], false)
                    cur.domains = arguments.dropFirst(2).filter { $0.hasPrefix("~") }.map { String($0.dropFirst()) }
                    cur.searchDomains = arguments.dropFirst(2).filter { !$0.hasPrefix("~") }
                    dnsState[dev] = cur
                    return ok("")
                }
                if cmd == "dns" {
                    let dev = arguments[1]
                    var cur = dnsState[dev] ?? ([], [], [], false)
                    cur.servers = Array(arguments.dropFirst(2))
                    dnsState[dev] = cur
                    dnsWriteOccurred = true
                    return ok("")
                }
                if cmd == "revert" {
                    dnsState.removeValue(forKey: arguments[1] == "7" ? "ocvpn0" : arguments[1])
                    return ok("")
                }
            }
            return BoundedProcessResult(exitCode: 1, stdout: "", stderr: "unexpected", timedOut: false, launchError: nil)
        }

        private func ok(_ out: String) -> BoundedProcessResult {
            BoundedProcessResult(exitCode: 0, stdout: out, stderr: "", timedOut: false, launchError: nil)
        }
    }

    func testLinuxSearchDomainsAndRootRouteParticipateInDNSSelection() {
        let runner = ScriptedLinuxRunner()
        runner.routes4 = ["default dev ocvpn0"]
        let dnsInspector = LinuxDNSConfigInspector(commandRunner: runner)
        let verifier = SystemTunnelVerifier(routeInspector: LinuxRouteTableInspector(commandRunner: runner),
            dnsInspector: dnsInspector, interfaceIPProvider: { _ in
                [(name: "ocvpn0", ipv4: [TestNetworkFixtures.tunnelIPv4], ipv6: [])]
            })
        let policy = TunnelPolicyExpectation(interfaceName: "ocvpn0", ipv4: TestNetworkFixtures.tunnelIPv4,
            dnsServers: [TestNetworkFixtures.corpDNSIPv4], splitDNSDomains: ["vpn.example.test"],
            routingMode: .serverDefault, preservePrimaryDefaultRoute: false)
        runner.dnsState["ocvpn0"] = ([TestNetworkFixtures.corpDNSIPv4], [], ["vpn.example.test"], false)
        runner.dnsState["eth0"] = ([TestNetworkFixtures.rogueDNSIPv4], [], [], true)
        guard case .verified = verifier.verifyTunnelClassified(policy: policy) else {
            return XCTFail("An ordinary search domain must route DNS to the VPN link")
        }
        runner.dnsState["eth0"] = ([TestNetworkFixtures.rogueDNSIPv4], [], ["vpn.example.test"], true)
        guard case .policyViolation = verifier.verifyTunnelClassified(policy: policy) else {
            return XCTFail("A foreign link with the same search domain must fail closed")
        }
        runner.dnsState["eth0"] = ([TestNetworkFixtures.rogueDNSIPv4], [], [], true)
        runner.dnsState["ocvpn0"] = ([TestNetworkFixtures.corpDNSIPv4], ["."], [], false)
        guard case .verified = verifier.verifyTunnelClassified(policy: policy) else {
            return XCTFail("Root routing domain must win over the ordinary default resolver")
        }
        runner.dnsState["eth0"] = ([TestNetworkFixtures.rogueDNSIPv4], [], ["vpn.example.test"], true)
        guard case .policyViolation = verifier.verifyTunnelClassified(policy: policy) else {
            return XCTFail("Foreign more-specific route must override the root and fail verification")
        }
        runner.routes4 = ["default dev tun0", TestNetworkFixtures.corpDNSRoute + " dev ocvpn0"]
        let splitPolicy = TunnelPolicyExpectation(interfaceName: "ocvpn0", ipv4: TestNetworkFixtures.tunnelIPv4,
            dnsServers: [TestNetworkFixtures.corpDNSIPv4], splitDNSDomains: ["vpn.example.test"],
            routingMode: .serverRoutesOnly, preservePrimaryDefaultRoute: true)
        guard case .policyViolation = verifier.verifyTunnelClassified(policy: splitPolicy) else {
            return XCTFail("Root routing domain is forbidden for the VPN link in coexistence mode")
        }
    }

    func testLinuxResolverPreflightDistinguishesInactiveServiceAndForeignFile() throws {
        struct Inactive: LinuxCommandExecuting {
            func run(executable: String, arguments: [String], timeoutSeconds: TimeInterval) -> BoundedProcessResult {
                BoundedProcessResult(exitCode: 1, stdout: "", stderr: "Unit dbus-org.freedesktop.resolve1.service not found.", timedOut: false, launchError: nil)
            }
        }
        let inactive = LinuxDNSConfigInspector(commandRunner: Inactive())
        XCTAssertThrowsError(try inactive.validateSystemResolverReady(resolverPath: "/etc/resolv.conf").get())
        let active = ScriptedLinuxRunner()
        let inspector = LinuxDNSConfigInspector(commandRunner: active)
        XCTAssertThrowsError(try inspector.validateSystemResolverReady(resolverPath: "/etc/resolv.conf").get())
        XCTAssertNoThrow(try inspector.validateSystemResolverReady(resolverPath: "/run/systemd/resolve/stub-resolv.conf").get())
    }

    func testLinuxDotLocalRequiresExplicitRoutingDomain() {
        let runner = ScriptedLinuxRunner()
        runner.routes4 = ["default dev ocvpn0"]
        let verifier = SystemTunnelVerifier(routeInspector: LinuxRouteTableInspector(commandRunner: runner),
            dnsInspector: LinuxDNSConfigInspector(commandRunner: runner),
            interfaceIPProvider: { _ in [(name: "ocvpn0", ipv4: [TestNetworkFixtures.tunnelIPv4], ipv6: [])] })
        let policy = TunnelPolicyExpectation(interfaceName: "ocvpn0", ipv4: TestNetworkFixtures.tunnelIPv4,
            dnsServers: [TestNetworkFixtures.corpDNSIPv4], splitDNSDomains: ["intranet.local"],
            routingMode: .serverDefault, preservePrimaryDefaultRoute: false)
        runner.dnsState["ocvpn0"] = ([TestNetworkFixtures.corpDNSIPv4], ["."], [], true)
        guard case .policyViolation = verifier.verifyTunnelClassified(policy: policy) else {
            return XCTFail("A root DNS route does not establish explicit .local routing")
        }
        runner.dnsState["ocvpn0"] = ([TestNetworkFixtures.corpDNSIPv4], [], ["intranet.local"], false)
        guard case .verified = verifier.verifyTunnelClassified(policy: policy) else {
            return XCTFail("Explicit .local search domain must be accepted")
        }
    }

    func testLinuxDNSStatusFallbackPreservesLinkIdentityAndGlobalDNS() throws {
        struct PropertyRunner: LinuxCommandExecuting {
            var omitDomainLink = false
            func run(executable: String, arguments: [String], timeoutSeconds: TimeInterval) -> BoundedProcessResult {
                let output: String
                switch arguments.first {
                case "dns": output = "Global: 192.0.2.53\nLink 7 (ocvpn0): 198.51.100.53"
                case "domain": output = omitDomainLink ? "Global:" : "Global:\nLink 7 (ocvpn0): ~vpn.example.test"
                case "default-route": output = "Link 7 (ocvpn0): no"
                default: return BoundedProcessResult(exitCode: 1, stdout: "", stderr: "Failed to read status", timedOut: false, launchError: nil)
                }
                return BoundedProcessResult(exitCode: 0, stdout: output, stderr: "", timedOut: false, launchError: nil)
            }
        }
        let entries = try LinuxDNSConfigInspector(commandRunner: PropertyRunner()).readResolvers(allowDirectResolvConf: false).get()
        XCTAssertTrue(entries.contains { $0.interfaceName == nil && $0.nameservers == ["192.0.2.53"] })
        XCTAssertTrue(entries.contains { $0.interfaceIndex == 7 && $0.interfaceName == "ocvpn0" && $0.matchDomain == "vpn.example.test" && $0.linuxDefaultRoute == false })
        XCTAssertNil(LinuxDNSConfigInspector(commandRunner: PropertyRunner(omitDomainLink: true)).resolvers())
    }

    func testLinuxDirectResolverFallbackOnlyForFullModeWithAbsentService() throws {
        struct FailedRunner: LinuxCommandExecuting {
            let error: String
            func run(executable: String, arguments: [String], timeoutSeconds: TimeInterval) -> BoundedProcessResult {
                BoundedProcessResult(exitCode: 1, stdout: "", stderr: error, timedOut: false, launchError: nil)
            }
        }
        let unavailable = FailedRunner(error: "Unit dbus-org.freedesktop.resolve1.service not found.")
        let direct = LinuxDNSConfigInspector(commandRunner: unavailable, directResolverReader: { "nameserver 192.0.2.53" })
        XCTAssertNil(direct.resolvers())
        XCTAssertEqual(try direct.readResolvers(allowDirectResolvConf: true).get().first?.nameservers, ["192.0.2.53"])
        let denied = LinuxDNSConfigInspector(commandRunner: FailedRunner(error: "Permission denied"), directResolverReader: { "nameserver 192.0.2.53" })
        XCTAssertThrowsError(try denied.readResolvers(allowDirectResolvConf: true).get())
        let stub = LinuxDNSConfigInspector(commandRunner: unavailable, directResolverReader: { "nameserver 127.0.0.53" })
        XCTAssertThrowsError(try stub.readResolvers(allowDirectResolvConf: true).get())
        struct InactiveRunner: LinuxCommandExecuting {
            var statusError = "Launch helper exited with unknown return code 1"
            func run(executable: String, arguments: [String], timeoutSeconds: TimeInterval) -> BoundedProcessResult {
                if arguments.first == "is-active" {
                    return BoundedProcessResult(exitCode: 3, stdout: "inactive", stderr: "", timedOut: false, launchError: nil)
                }
                return BoundedProcessResult(exitCode: 1, stdout: "", stderr: statusError, timedOut: false, launchError: nil)
            }
        }
        let inactive = LinuxDNSConfigInspector(commandRunner: InactiveRunner(), directResolverReader: { "nameserver 192.0.2.53" })
        XCTAssertEqual(try inactive.readResolvers(allowDirectResolvConf: true).get().first?.nameservers, ["192.0.2.53"])
        XCTAssertNil(inactive.resolvers())
        let permissionFailure = LinuxDNSConfigInspector(commandRunner: InactiveRunner(statusError: "Permission denied"),
            directResolverReader: { "nameserver 192.0.2.53" })
        XCTAssertThrowsError(try permissionFailure.readResolvers(allowDirectResolvConf: true).get())

        // A server-default policy may advertise search domains. A direct VPN DNS
        // server covers them all when its effective route is the tunnel.
        let routeRunner = ScriptedLinuxRunner()
        routeRunner.routes4 = ["default dev ocvpn0"]
        let verifier = SystemTunnelVerifier(
            routeInspector: LinuxRouteTableInspector(commandRunner: routeRunner),
            dnsInspector: inactive,
            interfaceIPProvider: { _ in [(name: "ocvpn0", ipv4: [TestNetworkFixtures.tunnelIPv4], ipv6: [])] }
        )
        let policy = TunnelPolicyExpectation(interfaceName: "ocvpn0", ipv4: TestNetworkFixtures.tunnelIPv4,
            dnsServers: ["192.0.2.53"], splitDNSDomains: ["vpn.example.test"], routingMode: .serverDefault,
            preservePrimaryDefaultRoute: false)
        guard case .verified = verifier.verifyTunnelClassified(policy: policy) else {
            return XCTFail("Direct resolver with a server-default search domain must verify")
        }
        routeRunner.routes4.append("192.0.2.53/32 dev tun0")
        guard case .policyViolation = verifier.verifyTunnelClassified(policy: policy) else {
            return XCTFail("Direct resolver routed outside the tunnel must fail closed")
        }

    }

    func testDNSAndCertificateErrorsUseSelectedLanguage() {
        let previous = L10n.overrideLanguage
        defer { L10n.overrideLanguage = previous }
        L10n.overrideLanguage = .english
        XCTAssertEqual(L10n.tr("dns.read.failed"), "Could not read the system DNS configuration")
        XCTAssertTrue(VPNError.certificateError("Не удалось загрузить PKCS#12 в GnuTLS: synthetic").displayMessage.hasPrefix("Could not load PKCS#12"))
        L10n.overrideLanguage = .russian
        XCTAssertTrue(VPNError.certificateError("Could not load PKCS#12 in GnuTLS: synthetic").displayMessage.hasPrefix("Не удалось загрузить PKCS#12"))
    }

    // MARK: - T60 (LNX-01): Real Linux Route & DNS Inspectors

    func testT60LinuxInspectorsDistinguishValidPolicyViolationAndReadError() {
        let runner = ScriptedLinuxRunner()
        runner.routes4 = [
            "default via \(TestNetworkFixtures.secondVPNGatewayIPv4) dev tun0",
            "\(TestNetworkFixtures.corpNetA) dev ocvpn0",
            "\(TestNetworkFixtures.corpDNSRoute) dev ocvpn0"
        ]
        runner.dnsState["ocvpn0"] = ([TestNetworkFixtures.corpDNSIPv4], [TestNetworkFixtures.corpDomain], [], false)

        let routeInspector = LinuxRouteTableInspector(commandRunner: runner, ipExecutable: "/sbin/ip")
        let dnsInspector = LinuxDNSConfigInspector(commandRunner: runner, resolvectlExecutable: "/usr/bin/resolvectl")

        guard let snap = routeInspector.snapshot() else {
            return XCTFail("Expected valid Linux route snapshot")
        }
        XCTAssertTrue(snap.matchSystemRoutes(forCanonicalCIDR: TestNetworkFixtures.corpNetA, family: .ipv4).matches.contains { $0.interfaceName == "ocvpn0" })
        guard let dns = dnsInspector.resolvers() else {
            return XCTFail("Expected valid Linux DNS resolvers")
        }
        XCTAssertTrue(dns.contains { $0.matchDomain == TestNetworkFixtures.corpDomain && $0.interfaceName == "ocvpn0" })

        // Verify SystemTunnelVerifier with real Linux inspectors: valid -> verified, missing route -> violation, read error -> incompleteDiagnostics
        let verifier = SystemTunnelVerifier(
            routeInspector: routeInspector,
            dnsInspector: dnsInspector,
            interfaceIPProvider: { _ in [(name: "ocvpn0", ipv4: [TestNetworkFixtures.tunnelIPv4], ipv6: [])] }
        )
        let expectPolicy = TunnelPolicyExpectation(
            interfaceName: "ocvpn0",
            ipv4: TestNetworkFixtures.tunnelIPv4,
            includeRoutes: [TestNetworkFixtures.corpNetA],
            dnsServers: [TestNetworkFixtures.corpDNSIPv4],
            splitDNSDomains: [TestNetworkFixtures.corpDomain],
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true
        )
        guard case .verified = verifier.verifyTunnelClassified(policy: expectPolicy) else {
            return XCTFail("Expected SystemTunnelVerifier with Linux inspectors to verify valid session")
        }
        runner.routes4 = ["default via \(TestNetworkFixtures.secondVPNGatewayIPv4) dev tun0"]
        guard case .policyViolation = verifier.verifyTunnelClassified(policy: expectPolicy) else {
            return XCTFail("Expected policyViolation when required route is lost")
        }

        // Read error must return nil / incompleteDiagnostics (distinguished from policy violation)
        struct ErrorRunner: LinuxCommandExecuting {
            func run(executable: String, arguments: [String], timeoutSeconds: TimeInterval) -> BoundedProcessResult {
                BoundedProcessResult(exitCode: 1, stdout: "", stderr: "permission denied", timedOut: false, launchError: nil)
            }
        }
        let errRoute = LinuxRouteTableInspector(commandRunner: ErrorRunner(), ipExecutable: "/sbin/ip")
        let errDNS = LinuxDNSConfigInspector(commandRunner: ErrorRunner(), resolvectlExecutable: "/usr/bin/resolvectl")
        XCTAssertNil(errRoute.snapshot())
        XCTAssertNil(errDNS.resolvers())
        let errVerifier = SystemTunnelVerifier(
            routeInspector: errRoute,
            dnsInspector: errDNS,
            interfaceIPProvider: { _ in [(name: "ocvpn0", ipv4: [TestNetworkFixtures.tunnelIPv4], ipv6: [])] }
        )
        guard case .incompleteDiagnostics = errVerifier.verifyTunnelClassified(policy: expectPolicy) else {
            return XCTFail("Expected incompleteDiagnostics when Linux inspector read fails")
        }
    }

    // MARK: - T63 & T64 (LNX-03): Transactional ProfileStore on both UserDefaults & XDG

    @MainActor
    func testT63PersistenceFailureNeverOverwritesProfileOrDeletesOldSecrets() async throws {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("ocvpn-t63-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let suite = "com.fedoseenkoff.OpenConnectVPN.t63.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }

        let backends: [ProfilePersistenceBackend] = [
            UserDefaultsProfilePersistence(defaults: defaults),
            XDGFileProfilePersistence(directoryURL: tmpDir)
        ]

        for backend in backends {
            let fault = FaultingPersistence(backing: backend)
            let secrets = InMemorySecretStore()
            let store = ProfileStore(persistence: fault, secretStore: secrets)
            var p = store.selectedProfile!
            p.server = TestNetworkFixtures.primaryServer
            p.rememberPasswords = true
            XCTAssertNoThrow(try store.save(profile: p, vpnPassword: "old-v", certPassword: "old-c").get())
            let oldVer = store.selectedProfile!.secretVersion!

            // 1. Metadata save fails after new secret prepared -> old profile & secrets preserved!
            fault.failSaveTransactionWith = .unknown("disk full")
            var mod = store.selectedProfile!
            mod.server = TestNetworkFixtures.backupServer
            guard case .failure(.persistenceFailed) = store.save(profile: mod, vpnPassword: "new-v", certPassword: "new-c") else {
                return XCTFail("Expected persistenceFailed on metadata write error")
            }
            XCTAssertEqual(store.selectedProfile?.server, TestNetworkFixtures.primaryServer)
            XCTAssertEqual(store.selectedProfile?.secretVersion, oldVer)
            let loaded1 = try store.loadPasswords(for: p.id).get()
            XCTAssertEqual(loaded1.vpn, "old-v")
            XCTAssertEqual(loaded1.cert, "old-c")

            // 2. Disable storage fails to persist -> old profile & secrets preserved!
            var disable = store.selectedProfile!
            disable.rememberPasswords = false
            guard case .failure(.persistenceFailed) = store.save(profile: disable, vpnPasswordUpdate: .clear, certPasswordUpdate: .clear) else {
                return XCTFail("Expected persistenceFailed when disabling storage")
            }
            XCTAssertTrue(store.selectedProfile?.rememberPasswords == true)
            XCTAssertEqual(try store.loadPasswords(for: p.id).get().vpn, "old-v")

            // 3. Delete profile fails to persist -> profile & secrets preserved!
            guard case .failure(.persistenceFailed) = store.deleteSelectedProfile() else {
                return XCTFail("Expected persistenceFailed when deleting profile")
            }
            XCTAssertEqual(store.profiles.count, 1)
            XCTAssertEqual(try store.loadPasswords(for: p.id).get().vpn, "old-v")

            // Clear fault and verify reloaded state matches committed state
            fault.failSaveTransactionWith = nil
            let reloaded = ProfileStore(persistence: backend, secretStore: secrets)
            XCTAssertEqual(reloaded.selectedProfile?.server, TestNetworkFixtures.primaryServer)
            XCTAssertEqual(try reloaded.loadPasswords(for: p.id).get().vpn, "old-v")
        }
    }

    @MainActor
    func testT64JournalFailureBlocksSecretWritesBeforeMutation() async throws {
        let suite = "com.fedoseenkoff.OpenConnectVPN.t64.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }

        let fault = FaultingPersistence(backing: UserDefaultsProfilePersistence(defaults: defaults))
        let secrets = InMemorySecretStore()
        let store = ProfileStore(persistence: fault, secretStore: secrets)
        var p = store.selectedProfile!
        p.server = TestNetworkFixtures.primaryServer
        p.rememberPasswords = true

        fault.failSaveJournalWith = .unknown("journal io error")
        guard case .failure(.persistenceFailed) = store.save(profile: p, vpnPassword: "secret", certPassword: "") else {
            return XCTFail("Expected persistenceFailed when journal write fails")
        }
        XCTAssertTrue(secrets.storage.isEmpty, "Secrets must NOT be written if pre-save journal fails")
        XCTAssertEqual(store.selectedProfile?.server, "")
    }

    // MARK: - T69 & T70 (LNX-06): Multi-step DNS ordering, partial rollback & pending preservation

    func testT69AndT70SafeDNSOrderRollbackAndPendingPreservation() {
        // 1. Verify safe order: default-route no BEFORE domain and BEFORE dns!
        let rOK = ScriptedLinuxRunner()
        let execOK = LinuxCoexistenceSystemExecutor(commandRunner: rOK, ipExecutable: "/sbin/ip", resolvectlExecutable: "/usr/bin/resolvectl")
        execOK.registerInterface("ocvpn0", forServiceKey: "svc-ok")
        XCTAssertNoThrow(try execOK.setSplitDNS(serviceKey: "svc-ok", servers: [TestNetworkFixtures.corpDNSIPv4], matchDomains: [TestNetworkFixtures.corpDomain]).get())
        let dnsCmds = rOK.calls.filter { $0.first?.hasSuffix("/resolvectl") == true }.map { $0[1] }
        let drIdx = dnsCmds.firstIndex(of: "default-route")!
        let domIdx = dnsCmds.firstIndex(of: "domain")!
        let srvIdx = dnsCmds.firstIndex(of: "dns")!
        XCTAssertLessThan(drIdx, domIdx, "default-route no MUST run before domain")
        XCTAssertLessThan(domIdx, srvIdx, "domain ~... MUST run before dns servers")

        // 2. T69: Failure at step 2 (domain) reverts partial change and fails cleanly
        let rStep2 = ScriptedLinuxRunner()
        rStep2.failResolvectlCommand = "domain"
        let execStep2 = LinuxCoexistenceSystemExecutor(commandRunner: rStep2, ipExecutable: "/sbin/ip", resolvectlExecutable: "/usr/bin/resolvectl")
        execStep2.registerInterface("ocvpn0", forServiceKey: "svc-2")
        if case .success = execStep2.setSplitDNS(serviceKey: "svc-2", servers: [TestNetworkFixtures.corpDNSIPv4], matchDomains: [TestNetworkFixtures.corpDomain]) {
            XCTFail("Expected step 2 domain failure")
        }
        XCTAssertNil(rStep2.dnsState["ocvpn0"], "Failed step 2 must revert link cleanly")

        // 3. T70: Failure at step 3 (dns) and post-write read failure preserve warning & never claim applied
        let rStep3 = ScriptedLinuxRunner()
        rStep3.failResolvectlCommand = "dns"
        let execStep3 = LinuxCoexistenceSystemExecutor(commandRunner: rStep3, ipExecutable: "/sbin/ip", resolvectlExecutable: "/usr/bin/resolvectl")
        let journal = HelperNetworkJournalStore(filePath: nil)
        let applier = CoexistenceNetworkApplier(executor: execStep3, journal: journal)
        let policy = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true,
            interfaceName: "ocvpn0",
            ipv4Address: TestNetworkFixtures.tunnelIPv4,
            peerAddress: TestNetworkFixtures.externalPeerIPv4,
            ipv4Includes: [TestNetworkFixtures.corpNetA],
            dnsServers: [TestNetworkFixtures.corpDNSIPv4],
            splitDNSDomains: [TestNetworkFixtures.corpDomain],
            dnsServerRoutes: [TestNetworkFixtures.corpDNSRoute]
        )
        if case .success = applier.apply(sessionID: UUID(), ownerUID: 1000, policy: policy) {
            XCTFail("Expected DNS step 3 failure to abort apply")
        }
        XCTAssertNil(rStep3.dnsState["ocvpn0"])

        // 4. T70b: Post-write DNS read failure keeps pending entry in journal
        let rReadFail = ScriptedLinuxRunner()
        rReadFail.failResolvectlStatusAfterWrite = true
        let execReadFail = LinuxCoexistenceSystemExecutor(commandRunner: rReadFail, ipExecutable: "/sbin/ip", resolvectlExecutable: "/usr/bin/resolvectl")
        let journal2 = HelperNetworkJournalStore(filePath: nil)
        let applier2 = CoexistenceNetworkApplier(executor: execReadFail, journal: journal2)
        let sid2 = UUID()
        guard case .failure(let fail) = applier2.apply(sessionID: sid2, ownerUID: 1000, policy: policy) else {
            return XCTFail("Expected failure when post-write DNS read fails")
        }
        XCTAssertFalse(fail.warnings.isEmpty)
        XCTAssertTrue(journal2.entries(for: sid2).contains { $0.kind == .splitDNS })
    }

    // MARK: - T71 & T72 (LNX-07, LNX-08): Reconnect policy routing check, special routes, multipath

    func testT71ReconnectRevalidatesPolicyRoutingAndStopsOnNewRule() {
        let runner = ScriptedLinuxRunner()
        let exec = LinuxCoexistenceSystemExecutor(commandRunner: runner, ipExecutable: "/sbin/ip", resolvectlExecutable: "/usr/bin/resolvectl")
        let applier = CoexistenceNetworkApplier(executor: exec, journal: HelperNetworkJournalStore(filePath: nil))
        let sid = UUID()
        let policy = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true,
            interfaceName: "ocvpn0",
            ipv4Address: TestNetworkFixtures.tunnelIPv4,
            peerAddress: TestNetworkFixtures.externalPeerIPv4,
            ipv4Includes: [TestNetworkFixtures.corpNetA],
            dnsServers: [TestNetworkFixtures.corpDNSIPv4],
            splitDNSDomains: [TestNetworkFixtures.corpDomain],
            dnsServerRoutes: [TestNetworkFixtures.corpDNSRoute]
        )
        guard case .success = applier.apply(sessionID: sid, ownerUID: 1000, policy: policy) else {
            return XCTFail("Expected initial apply success")
        }

        // Inject conflicting policy routing rule AFTER start, then reconcileReconnect
        runner.rules4 = "0:\tfrom all lookup local\n5210:\tfrom all fwmark 0xca6c lookup 51820\n32766:\tfrom all lookup main"
        guard case .failure = applier.reconcileReconnect(sessionID: sid, ownerUID: 1000, previousPolicy: policy, newPolicy: policy) else {
            return XCTFail("Expected reconcileReconnect to reject newly added policy routing rule")
        }
    }

    func testT72SpecialRoutesMultipathAndRouteGetInspection() {
        let parsed = LinuxRouteTableParser.parseIPRoutesWithSpecials("""
        default proto static
            nexthop via \(TestNetworkFixtures.lanGatewayIPv4) dev eth0 weight 1
            nexthop via \(TestNetworkFixtures.secondVPNGatewayIPv4) dev tun0 weight 1
        prohibit \(TestNetworkFixtures.corpNetB) metric 10
        unreachable default
        """, family: .ipv4, table: "main")
        XCTAssertTrue(parsed.hasMultipath)
        XCTAssertEqual(parsed.specialRoutes.count, 2)
        XCTAssertEqual(parsed.specialRoutes[0].kind, "prohibit")
        XCTAssertEqual(parsed.specialRoutes[1].kind, "unreachable")

        let rules = LinuxRouteTableParser.parseIPRules("""
        0:      from all lookup local
        5200:   from all uidrange 1000-1000 lookup 51820
        5210:   not from all fwmark 0x1 suppress_prefixlength 0 lookup 51820
        """, family: .ipv4)
        XCTAssertEqual(rules[1].uidRange, "1000-1000")
        XCTAssertTrue(rules[1].isCustomPolicyRule)
        XCTAssertTrue(rules[2].isInverted)
        XCTAssertEqual(rules[2].suppressPrefixLength, 0)

        let runner = ScriptedLinuxRunner()
        runner.routeGetHandler = { dest in
            BoundedProcessResult(exitCode: 0, stdout: "prohibit \(dest)", stderr: "", timedOut: false, launchError: nil)
        }
        let inspector = LinuxPolicyRoutingInspector(commandRunner: runner, ipExecutable: "/sbin/ip")
        let conflicts = inspector.checkCompatibility(ownInterface: "ocvpn0", peerAddress: TestNetworkFixtures.externalPeerIPv4)
        XCTAssertTrue(conflicts.contains { $0.kind == "killswitch" })
    }

    // MARK: - T73 (LNX-09): Durable journal boot_id / netns / ifindex reuse & unmapped DNS guard

    func testT73RebootOrIfindexReuseSkipsCleanupAndUnmappedDNSIsNotAbsent() {
        let runner = ScriptedLinuxRunner()
        let hostID = MutableHostID()
        let exec = LinuxCoexistenceSystemExecutor(
            commandRunner: runner,
            ipExecutable: "/sbin/ip",
            resolvectlExecutable: "/usr/bin/resolvectl",
            hostIdentityProvider: hostID
        )
        // Unknown serviceKey MUST fail, never report confirmed absence!
        guard case .failure = exec.readSplitDNS(serviceKey: "unknown-key") else {
            return XCTFail("Unmapped serviceKey must NOT return .success(nil)")
        }

        let journal = HelperNetworkJournalStore(filePath: nil)
        let applier = CoexistenceNetworkApplier(executor: exec, journal: journal)
        let sid = UUID()
        let policy = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true,
            interfaceName: "ocvpn0",
            ipv4Address: TestNetworkFixtures.tunnelIPv4,
            peerAddress: TestNetworkFixtures.externalPeerIPv4,
            ipv4Includes: [TestNetworkFixtures.corpNetA],
            dnsServers: [TestNetworkFixtures.corpDNSIPv4],
            splitDNSDomains: [TestNetworkFixtures.corpDomain],
            dnsServerRoutes: [TestNetworkFixtures.corpDNSRoute]
        )
        guard case .success = applier.apply(sessionID: sid, ownerUID: 1000, policy: policy) else {
            return XCTFail("Expected apply success")
        }

        // Simulate OS reboot -> boot_id changes -> destructive rollback MUST be skipped!
        hostID.bootID = "boot-bbb"
        let rebootWarnings = applier.rollback(sessionID: sid, ownerUID: 1000)
        XCTAssertFalse(rebootWarnings.isEmpty)
        XCTAssertNotNil(runner.dnsState["ocvpn0"], "Second VPN / post-reboot DNS must NOT be reverted")
        XCTAssertFalse(journal.entries(for: sid).isEmpty)

        // Restore boot_id, simulate ifindex reuse -> cleanup MUST be skipped!
        hostID.bootID = "boot-aaa"
        hostID.ifindices["ocvpn0"] = 99
        let ifindexWarnings = applier.rollback(sessionID: sid, ownerUID: 1000)
        XCTAssertFalse(ifindexWarnings.isEmpty)
        XCTAssertNotNil(runner.dnsState["ocvpn0"], "Reused ifindex DNS must NOT be reverted")
    }

    // MARK: - T74 (LNX-10): Coalesced LinuxNetworkMonitor

    func testT74LinuxNetworkMonitorCoalescesEventsAndDistinguishesAvailability() {
        let exp = expectation(description: "coalesced events processed")
        final class ResultBox: @unchecked Sendable {
            private let lock = NSLock()
            private var _avail: [Bool] = []
            private var _events: [LinuxNetworkMonitor.EnvironmentEvent] = []
            var availUpdates: [Bool] { lock.lock(); defer { lock.unlock() }; return _avail }
            var envEvents: [LinuxNetworkMonitor.EnvironmentEvent] { lock.lock(); defer { lock.unlock() }; return _events }
            func recordAvail(_ v: Bool) { lock.lock(); _avail.append(v); lock.unlock() }
            func recordEvent(_ e: LinuxNetworkMonitor.EnvironmentEvent) -> Int {
                lock.lock(); defer { lock.unlock() }
                _events.append(e)
                return _events.count
            }
        }
        let box = ResultBox()
        let monitor = LinuxNetworkMonitor(
            initialAvailability: true,
            debounceInterval: 0.05,
            onStatusChange: { avail in box.recordAvail(avail) },
            onEnvironmentChange: { event in
                if box.recordEvent(event) >= 2 { exp.fulfill() }
            }
        )
        monitor.start { _ in }
        monitor.handleAvailabilityUpdate(false)
        monitor.handleEnvironmentEvent(.resumedFromSleep)
        monitor.handleEnvironmentEvent(.resolvedRestarted)
        monitor.handleEnvironmentEvent(.interfaceOrRuleChanged)
        wait(for: [exp], timeout: 2.0)
        XCTAssertFalse(monitor.isAvailable)
        XCTAssertEqual(box.availUpdates, [false])
        XCTAssertLessThanOrEqual(box.envEvents.count, 3)
        monitor.cancel()
    }

    // MARK: - T76 (LNX-12): vpnc-script validation refuses untrusted script

    func testT76BinaryTrustRejectsUntrustedVpncScript() throws {
        let tmpFile = FileManager.default.temporaryDirectory.appendingPathComponent("ocvpn-t76-\(UUID().uuidString)")
        try Data("#!/bin/sh\nexit 0\n".utf8).write(to: tmpFile)
        try FileManager.default.setAttributes([.posixPermissions: 0o777], ofItemAtPath: tmpFile.path)
        defer { try? FileManager.default.removeItem(at: tmpFile) }

        if case .success = BinaryTrustVerifier.verifyTrustedRootExecutable(at: tmpFile.path) {
            XCTFail("World-writable vpnc-script must be rejected")
        }
    }

    // MARK: - T79 (LNX-15): XDGFileProfilePersistence faults, schema version, multi-process flock

    func testT79XDGStorageFaultsSchemaAndConcurrency() throws {
        final class FaultingOps: XDGFileOperations, @unchecked Sendable {
            let base = POSIXXDGFileOperations()
            var failLock: Int32 = 0
            var failSyncFile: Int32 = 0
            var failSyncDir: Int32 = 0
            var failRename: Int32 = 0
            func acquireLock(lockFd: Int32, exclusive: Bool) -> Int32 {
                failLock != 0 ? failLock : base.acquireLock(lockFd: lockFd, exclusive: exclusive)
            }
            func writeAll(fd: Int32, data: Data) -> Int32 { base.writeAll(fd: fd, data: data) }
            func syncFile(fd: Int32) -> Int32 { failSyncFile != 0 ? failSyncFile : base.syncFile(fd: fd) }
            func syncDirectory(path: String) -> Int32 { failSyncDir != 0 ? failSyncDir : base.syncDirectory(path: path) }
            func atomicRename(from: String, to: String) -> Int32 { failRename != 0 ? failRename : base.atomicRename(from: from, to: to) }
        }

        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("ocvpn-t79-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let ops = FaultingOps()
        let xdg = XDGFileProfilePersistence(directoryURL: tmpDir, fileOps: ops)

        ops.failLock = EAGAIN
        if case .success = xdg.saveProfilesData(Data("[]".utf8)) { XCTFail("Expected flock failure") }
        ops.failLock = 0

        ops.failSyncFile = EIO
        if case .success = xdg.saveProfilesData(Data("[]".utf8)) { XCTFail("Expected fsync(file) failure") }
        ops.failSyncFile = 0

        ops.failRename = EXDEV
        if case .success = xdg.saveProfilesData(Data("[]".utf8)) { XCTFail("Expected rename failure") }
        ops.failRename = 0

        ops.failSyncDir = EIO
        if case .success = xdg.saveProfilesData(Data("[]".utf8)) { XCTFail("Expected fsync(dir) failure") }
        ops.failSyncDir = 0

        // Unsupported schema version MUST NOT be overwritten
        let futureSchema = Data("{\"schemaVersion\":99,\"profilesDataBase64\":null}".utf8)
        try futureSchema.write(to: xdg.fileURL)
        guard case .unsupportedSchema(99, _) = xdg.loadAll() else {
            return XCTFail("Expected .unsupportedSchema(99)")
        }
        if case .success = xdg.saveSelectedProfileID("abc") {
            XCTFail("Must refuse overwriting unsupported schema file")
        }
        XCTAssertEqual(try Data(contentsOf: xdg.fileURL), futureSchema)
    }

    // MARK: - T80 (LNX-18): ProfilePortability rejects corrupted & unknown schema, ProfileStore imports safely

    @MainActor
    func testT80PortabilityRejectsBrokenOrUnknownSchemaAndImportsWithNewUUID() async {
        if case .success = ProfilePortability.importProfiles(from: Data("{broken".utf8)) {
            XCTFail("Corrupted JSON import must fail")
        }
        let future = Data("{\"schemaVersion\":42,\"exportedAtISO8601\":\"2026-01-01T00:00:00Z\",\"profiles\":[]}".utf8)
        if case .success = ProfilePortability.importProfiles(from: future) {
            XCTFail("Unknown schema version import must fail")
        }

        let suite = "com.fedoseenkoff.OpenConnectVPN.t80.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = ProfileStore(defaults: defaults, secretStore: InMemorySecretStore())
        let original = VPNProfile(
            name: "Shared",
            server: TestNetworkFixtures.primaryServer,
            username: TestNetworkFixtures.username,
            certificatePath: "/secret/local/path.p12",
            routingMode: .serverRoutesOnly,
            savedCredentialContext: "old-ctx",
            backupCredentialsConfirmed: true,
            backupConsentContext: "old-ctx",
            secretVersion: UUID()
        )
        guard case .success(let exported) = ProfilePortability.exportProfiles([original]),
              case .success(let imported) = ProfilePortability.importProfiles(from: exported.data),
              case .success(let added) = store.importProfiles(imported.importedProfiles) else {
            return XCTFail("Expected export/import/store cycle to succeed")
        }
        XCTAssertEqual(added.count, 1)
        XCTAssertNotEqual(added[0].id, original.id)
        XCTAssertEqual(added[0].certificatePath, "")
        XCTAssertNil(added[0].secretVersion)
        XCTAssertNil(added[0].savedCredentialContext)
        XCTAssertFalse(added[0].backupCredentialsConfirmed)
    }

    // MARK: - T82 (AUD-LNX-03): Post-rename fsync(dir) uncertainty preserves both old & new secret keys

    @MainActor
    func testT82PostRenameFsyncFailurePreservesOldAndNewSecretsAndReloads() async throws {
        final class PostRenameFailOps: XDGFileOperations, @unchecked Sendable {
            let base = POSIXXDGFileOperations()
            private let lock = NSLock()
            private var failRemaining = 0
            private var syncDirCalls = 0
            var failOnNextSyncDirCall: Int? = nil
            func armFailAfterCalls(_ skip: Int) {
                lock.lock()
                syncDirCalls = 0
                failOnNextSyncDirCall = skip + 1
                failRemaining = 1
                lock.unlock()
            }
            func acquireLock(lockFd: Int32, exclusive: Bool) -> Int32 { base.acquireLock(lockFd: lockFd, exclusive: exclusive) }
            func writeAll(fd: Int32, data: Data) -> Int32 { base.writeAll(fd: fd, data: data) }
            func syncFile(fd: Int32) -> Int32 { base.syncFile(fd: fd) }
            func syncDirectory(path: String) -> Int32 {
                lock.lock()
                defer { lock.unlock() }
                syncDirCalls += 1
                if let target = failOnNextSyncDirCall, syncDirCalls == target, failRemaining > 0 {
                    failRemaining -= 1
                    return EIO
                }
                return base.syncDirectory(path: path)
            }
            func atomicRename(from: String, to: String) -> Int32 { base.atomicRename(from: from, to: to) }
        }

        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("ocvpn-t82-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let ops = PostRenameFailOps()
        let xdg = XDGFileProfilePersistence(directoryURL: tmpDir, fileOps: ops)
        let secrets = InMemorySecretStore()
        let store = ProfileStore(persistence: xdg, secretStore: secrets)

        var profile = store.selectedProfile!
        profile.server = TestNetworkFixtures.primaryServer
        profile.username = TestNetworkFixtures.username
        profile.rememberPasswords = true
        guard case .success = store.save(profile: profile, vpnPassword: "old-secret-value", certPassword: "") else {
            return XCTFail("Initial save should succeed")
        }
        let oldVersion = store.selectedProfile!.secretVersion!
        let oldKey = KeychainAccounts.vpnPasswordKey(profileId: profile.id, version: oldVersion)
        XCTAssertEqual(try? secrets.load(account: oldKey), "old-secret-value")

        // 1. Save with new secret: let Step 1 (journal lease) sync succeed, fail fsync(dir) on Step 3 (metadata commit AFTER rename!)
        ops.armFailAfterCalls(1)
        let saveRes = store.save(profile: store.selectedProfile!, vpnPassword: "new-secret-value", certPassword: "")
        if case .success = saveRes {
            XCTFail("Expected .failure when fsync(dir) fails after rename")
        }
        XCTAssertNotNil(store.recoveryError, "recoveryError must surface uncertain post-rename commit")
        // Rename DID succeed, so reloaded profile now points to the new version, AND old secret must NOT have been deleted!
        let reloadedVersion = store.selectedProfile!.secretVersion!
        let newKey = KeychainAccounts.vpnPasswordKey(profileId: profile.id, version: reloadedVersion)
        XCTAssertNotEqual(reloadedVersion, oldVersion)
        XCTAssertEqual(try? secrets.load(account: oldKey), "old-secret-value", "Old secret MUST be preserved on uncertain post-rename")
        XCTAssertEqual(try? secrets.load(account: newKey), "new-secret-value", "New secret MUST be preserved on uncertain post-rename")

        // 2. Disabling rememberPasswords under post-rename fsync(dir) failure must NOT delete secrets
        ops.armFailAfterCalls(0)
        var disableProfile = store.selectedProfile!
        disableProfile.rememberPasswords = false
        if case .success = store.save(profile: disableProfile, vpnPasswordUpdate: .clear, certPasswordUpdate: .clear) {
            XCTFail("Expected .failure on uncertain disable-passwords")
        }
        XCTAssertEqual(try? secrets.load(account: newKey), "new-secret-value", "Secrets must NOT be deleted when disable is uncertain")

        // 3. Delete under post-rename fsync(dir) failure must NOT delete secrets
        ops.armFailAfterCalls(0)
        if case .success = store.deleteSelectedProfile() {
            XCTFail("Expected .failure on uncertain delete")
        }
        XCTAssertEqual(try? secrets.load(account: newKey), "new-secret-value", "Secrets must NOT be deleted when delete is uncertain")
    }

    // MARK: - T83 (AUD-LNX-09): Optimistic revision conflict prevents overwriting concurrent profile updates

    @MainActor
    func testT83ConcurrentStaleProfileStoreGetsRevisionConflictWithoutOverwrite() async throws {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("ocvpn-t83-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let secrets = InMemorySecretStore()
        let xdgA = XDGFileProfilePersistence(directoryURL: tmpDir)
        let xdgB = XDGFileProfilePersistence(directoryURL: tmpDir)
        let storeA = ProfileStore(persistence: xdgA, secretStore: secrets)
        let storeB = ProfileStore(persistence: xdgB, secretStore: secrets)

        // Store A saves first -> bumps revision
        var profA = storeA.selectedProfile!
        profA.name = "UpdatedByA"
        profA.server = TestNetworkFixtures.primaryServer
        profA.rememberPasswords = false
        guard case .success = storeA.save(profile: profA, vpnPasswordUpdate: .clear, certPasswordUpdate: .clear) else {
            return XCTFail("Store A save should succeed")
        }

        // Store B still holds stale revision -> save MUST fail with revision conflict and reload A's change
        var profB = storeB.selectedProfile!
        profB.name = "StaleWriteByB"
        profB.server = TestNetworkFixtures.backupServer
        profB.rememberPasswords = true
        if case .success = storeB.save(profile: profB, vpnPassword: "stale-pw", certPassword: "") {
            XCTFail("Stale Store B must not silently overwrite Store A")
        }
        XCTAssertEqual(storeB.selectedProfile?.name, "UpdatedByA", "Store B must reload authoritative profile from A")
        XCTAssertEqual(storeB.selectedProfile?.server, TestNetworkFixtures.primaryServer)
    }

    // MARK: - T84 (AUD-LNX-09 / REV-LNX-07): Live PID lease is NEVER deleted solely due to wall-clock age

    @MainActor
    func testT84RecoverPendingOperationsRespectsLivePIDLeaseAndCleansStaleLease() async throws {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("ocvpn-t84-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let xdg = XDGFileProfilePersistence(directoryURL: tmpDir)
        let secrets = InMemorySecretStore()

        let liveKey = "vpn.pass.live-lease-test"
        let deadKey = "vpn.pass.dead-lease-test"
        let oldLiveKey = "vpn.pass.old-live-lease-test"
        let reusedPIDKey = "vpn.pass.reused-pid-lease-test"
        try secrets.save(secret: "live-val", account: liveKey)
        try secrets.save(secret: "dead-val", account: deadKey)
        try secrets.save(secret: "old-live-val", account: oldLiveKey)
        try secrets.save(secret: "reused-val", account: reusedPIDKey)

        let now = Date().timeIntervalSince1970
        let currentToken = ProcessInstanceIdentity.processStartToken(forPID: getpid()) ?? "tok"
        let currentBoot = ProcessInstanceIdentity.currentBootID() ?? "boot"
        let journalObj: [String: Any] = [
            "stagedAccountsToDelete": [liveKey, deadKey, oldLiveKey, reusedPIDKey],
            "obsoleteAccountsToDelete": [],
            "activeTransactions": [
                ["transactionID": UUID().uuidString, "ownerPID": Int(getpid()), "startedAtUnix": now, "stagedAccounts": [liveKey], "bootID": currentBoot, "processStartToken": currentToken],
                ["transactionID": UUID().uuidString, "ownerPID": 999999, "startedAtUnix": now, "stagedAccounts": [deadKey], "bootID": currentBoot],
                ["transactionID": UUID().uuidString, "ownerPID": Int(getpid()), "startedAtUnix": now - 3600.0, "stagedAccounts": [oldLiveKey], "bootID": currentBoot, "processStartToken": currentToken],
                ["transactionID": UUID().uuidString, "ownerPID": Int(getpid()), "startedAtUnix": now, "stagedAccounts": [reusedPIDKey], "bootID": currentBoot, "processStartToken": "different-start-token"]
            ]
        ]
        let journalData = try JSONSerialization.data(withJSONObject: journalObj)
        guard case .success = xdg.saveJournalData(journalData) else {
            return XCTFail("Failed to seed journal")
        }

        let store = ProfileStore(persistence: xdg, secretStore: secrets)
        store.recoverPendingOperations()

        XCTAssertEqual(try? secrets.load(account: liveKey), "live-val", "Live transaction lease must NOT be deleted")
        XCTAssertEqual(try? secrets.load(account: oldLiveKey), "old-live-val", "Live transaction >120s MUST NOT be expired by wall-clock age")
        XCTAssertNil(try? secrets.load(account: deadKey), "Dead-PID transaction lease must be cleaned")
        XCTAssertNil(try? secrets.load(account: reusedPIDKey), "PID-reuse mismatched start token lease must be cleaned")
    }

    // MARK: - T86 (AUD-LNX-01): Packaging unit files live in distinct non-colliding subdirs and match

    func testT86PackagingUnitsHaveNoAPFSCollisionAndValidDirectives() throws {
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let legacyPath = repoRoot.appendingPathComponent("Packaging/linux/com.fedoseenkoff.TunvireoVPN.helper.service")
        XCTAssertFalse(FileManager.default.fileExists(atPath: legacyPath.path), "Legacy colliding file must not exist")

        let systemdURL = repoRoot.appendingPathComponent("Packaging/linux/systemd/tunvireo-vpn-helper.service")
        let dbusURL = repoRoot.appendingPathComponent("Packaging/linux/dbus/com.fedoseenkoff.TunvireoVPN.Helper.dbus.service")
        let systemdText = try String(contentsOf: systemdURL, encoding: .utf8)
        let dbusText = try String(contentsOf: dbusURL, encoding: .utf8)

        XCTAssertTrue(systemdText.contains("[Unit]"))
        XCTAssertTrue(systemdText.contains("[Service]"))
        XCTAssertTrue(systemdText.contains("Type=dbus"))
        XCTAssertTrue(systemdText.contains("BusName=com.fedoseenkoff.TunvireoVPN.Helper"))
        XCTAssertTrue(systemdText.contains("StateDirectory=tunvireo-vpn-helper"))
        XCTAssertTrue(systemdText.contains("CAP_NET_ADMIN"))
        XCTAssertTrue(systemdText.contains("DeviceAllow=/dev/net/tun rw"))
        XCTAssertTrue(systemdText.contains("ReadWritePaths=-/run/vpnc"))

        XCTAssertTrue(dbusText.contains("[D-BUS Service]"))
        XCTAssertTrue(dbusText.contains("SystemdService=tunvireo-vpn-helper.service"))
        XCTAssertEqual(LinuxAutostartManager.helperUnitName, "tunvireo-vpn-helper.service")
    }

    // MARK: - T87-T88 (AUD-LNX-04): LinuxResolvedParser handles Protocols +/-DefaultRoute & multi-line lists

    func testT87T88ResolvedParserHandlesProtocolsAndMultilineContinuations() {
        let output = """
        Link 4 (tunA)
            Current Scopes: DNS
                 Protocols: +DefaultRoute -LLMNR -mDNS
        Current DNS Server: \(TestNetworkFixtures.corpDNSIPv4)
               DNS Servers: \(TestNetworkFixtures.corpDNSIPv4)
                            2001:db8::53
                DNS Domain: ~\(TestNetworkFixtures.corpDomain)
                            ~alt.example.test
                            search.example.test
             LLMNR setting: no

        Link 5 (tunB)
                 Protocols: -DefaultRoute -LLMNR
               DNS Servers: \(TestNetworkFixtures.corpDNSIPv4)

        Link 6 (tunConflict)
                 Protocols: +DefaultRoute
             Default Route: no
               DNS Servers: \(TestNetworkFixtures.corpDNSIPv4)

        Link 7 (tunUnknown)
               DNS Servers: \(TestNetworkFixtures.corpDNSIPv4)
        """
        let links = LinuxResolvedParser.parseResolvectlLinks(output)
        XCTAssertEqual(links.count, 4)

        XCTAssertEqual(links[0].interfaceName, "tunA")
        XCTAssertEqual(links[0].defaultRoute, true)
        XCTAssertEqual(links[0].dnsServers, [TestNetworkFixtures.corpDNSIPv4, "2001:db8::53"])
        XCTAssertEqual(links[0].routeOnlyDomains, [TestNetworkFixtures.corpDomain, "alt.example.test"])
        XCTAssertEqual(links[0].searchDomains, ["search.example.test"])

        XCTAssertEqual(links[1].interfaceName, "tunB")
        XCTAssertEqual(links[1].defaultRoute, false)

        XCTAssertEqual(links[2].interfaceName, "tunConflict")
        XCTAssertNil(links[2].defaultRoute, "Conflicting Protocols/+DefaultRoute and Default Route: no must return nil")

        XCTAssertEqual(links[3].interfaceName, "tunUnknown")
        XCTAssertNil(links[3].defaultRoute, "Missing default route flag must return nil, never false")
    }

    // MARK: - T89 (AUD-LNX-05): Foreign searchDomains / unknown defaultRoute block destructive revert

    func testT89RollbackSkipsRevertOnForeignSearchDomainsAndKeepsPendingOnUnknownState() {
        let runner = ScriptedLinuxRunner()
        let hostID = MutableHostID()
        let exec = LinuxCoexistenceSystemExecutor(
            commandRunner: runner,
            ipExecutable: "/sbin/ip",
            resolvectlExecutable: "/usr/bin/resolvectl",
            hostIdentityProvider: hostID
        )
        let journal = HelperNetworkJournalStore(filePath: nil)
        let applier = CoexistenceNetworkApplier(executor: exec, journal: journal)

        let sid = UUID()
        let policy = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true,
            interfaceName: "ocvpn0",
            ipv4Address: TestNetworkFixtures.tunnelIPv4,
            peerAddress: TestNetworkFixtures.externalPeerIPv4,
            ipv4Includes: [TestNetworkFixtures.corpNetA],
            dnsServers: [TestNetworkFixtures.corpDNSIPv4],
            splitDNSDomains: [TestNetworkFixtures.corpDomain],
            dnsServerRoutes: [TestNetworkFixtures.corpDNSRoute]
        )
        guard case .success = applier.apply(sessionID: sid, ownerUID: getuid(), policy: policy) else {
            return XCTFail("Expected apply success")
        }

        // Foreign search domain appears -> rollback MUST skip full revert and retain journal entry
        runner.dnsState["ocvpn0"] = ([TestNetworkFixtures.corpDNSIPv4], [TestNetworkFixtures.corpDomain], ["foreign.example.test"], false)
        let wForeign = applier.rollback(sessionID: sid, ownerUID: getuid())
        XCTAssertFalse(wForeign.isEmpty)
        XCTAssertNotNil(runner.dnsState["ocvpn0"], "Must NOT revert link with foreign searchDomains")
        XCTAssertTrue(journal.entries(for: sid).contains { $0.kind == .splitDNS })

        // Unknown defaultRoute (nil) -> rollback MUST also skip revert
        runner.dnsState["ocvpn0"] = ([TestNetworkFixtures.corpDNSIPv4], [TestNetworkFixtures.corpDomain], [], nil)
        let wUnknown = applier.rollback(sessionID: sid, ownerUID: getuid())
        XCTAssertFalse(wUnknown.isEmpty)
        XCTAssertNotNil(runner.dnsState["ocvpn0"], "Must NOT revert link with unknown defaultRoute")
    }

    // MARK: - T90-T91 (AUD-LNX-06): Kernel route get with user UID catches divergence & leaks

    func testT90T91PolicyInspectorChecksUserUIDRoutesAndVerifierEnforces() {
        let runner = ScriptedLinuxRunner()
        runner.routes4 = [
            "default via \(TestNetworkFixtures.secondVPNGatewayIPv4) dev tun0",
            "\(TestNetworkFixtures.corpNetA) dev ocvpn0",
            "\(TestNetworkFixtures.corpDNSRoute) dev ocvpn0"
        ]
        runner.routeGetHandler = { cmd in
            // Simulate user-UID policy rule diverting corporate include traffic out tun0 instead of ocvpn0!
            if cmd.contains("uid 1000") && cmd.contains("route get") && cmd.contains(TestNetworkFixtures.corpNetA.split(separator: "/").first!) == false {
                return BoundedProcessResult(exitCode: 0, stdout: "10.0.0.1 via \(TestNetworkFixtures.secondVPNGatewayIPv4) dev tun0 table main", stderr: "", timedOut: false, launchError: nil)
            }
            if cmd.contains("uid 1000") && cmd.contains("10.") {
                return BoundedProcessResult(exitCode: 0, stdout: "10.0.0.1 via \(TestNetworkFixtures.secondVPNGatewayIPv4) dev tun0 table main", stderr: "", timedOut: false, launchError: nil)
            }
            return BoundedProcessResult(exitCode: 0, stdout: "\(TestNetworkFixtures.externalPeerIPv4) via \(TestNetworkFixtures.secondVPNGatewayIPv4) dev tun0 table main", stderr: "", timedOut: false, launchError: nil)
        }
        let inspector = LinuxPolicyRoutingInspector(commandRunner: runner, ipExecutable: "/sbin/ip")
        let conflicts = inspector.checkCompatibility(
            ownInterface: "ocvpn0",
            peerAddress: TestNetworkFixtures.externalPeerIPv4,
            userUID: 1000,
            includeProbeDestinations: [TestNetworkFixtures.corpNetA],
            excludeProbeDestinations: [TestNetworkFixtures.externalPeerIPv4],
            dnsServers: [TestNetworkFixtures.corpDNSIPv4]
        )
        XCTAssertTrue(conflicts.contains { $0.target.contains("uid1000") && $0.detail.contains("tun0") }, "Expected user-UID route mismatch conflict")
    }

    // MARK: - T92 (AUD-LNX-07): Async-completion-tracked monitor coalesces bursts without releasing early

    func testT92AsyncEnvironmentHandlerTracksCompletionAndCoalescesBursts() async {
        final class Counter: @unchecked Sendable {
            private let lock = NSLock()
            private var inFlight = 0
            private var maxInFlight = 0
            private var totalCalls = 0
            func begin() {
                lock.lock()
                inFlight += 1
                maxInFlight = max(maxInFlight, inFlight)
                totalCalls += 1
                lock.unlock()
            }
            func end() {
                lock.lock()
                inFlight -= 1
                lock.unlock()
            }
            func snapshot() -> (maxInFlight: Int, totalCalls: Int) {
                lock.lock()
                defer { lock.unlock() }
                return (maxInFlight, totalCalls)
            }
        }
        let c = Counter()
        let monitor = LinuxNetworkMonitor(initialAvailability: true, debounceInterval: 0.02)
        monitor.setAsyncEnvironmentHandler { _ in
            c.begin()
            try? await Task.sleep(nanoseconds: 120_000_000)
            c.end()
        }
        monitor.start { _ in }
        monitor.handleEnvironmentEvent(.networkStateChanged)
        try? await Task.sleep(nanoseconds: 50_000_000) // first async run is now in flight
        monitor.handleEnvironmentEvent(.resumedFromSleep)
        monitor.handleEnvironmentEvent(.resolvedRestarted)
        monitor.handleEnvironmentEvent(.interfaceOrRuleChanged)
        try? await Task.sleep(nanoseconds: 400_000_000)
        monitor.cancel()

        let stats = c.snapshot()
        XCTAssertEqual(stats.maxInFlight, 1, "Async environment handler must never overlap")
        XCTAssertEqual(stats.totalCalls, 2, "Burst of 3 events while in flight must coalesce into exactly 1 follow-up run")
    }

    // MARK: - T95 (AUD-LNX-11): BoundedProcessRunner stress test (zero Signal 4 on Linux amd64)

    func testT95BoundedProcessRunnerStressNoCrashOnTimeoutsAndTruncation() {
        let shellPath = FileManager.default.isExecutableFile(atPath: "/bin/sh") ? "/bin/sh" : "/usr/bin/sh"
        for i in 0..<20 {
            let res = BoundedProcessRunner.runCapturingResult(
                executable: shellPath,
                arguments: ["-c", "dd if=/dev/zero bs=1024 count=64 2>/dev/null | tr '\\0' 'X'"],
                timeoutSeconds: 2.0,
                drainTimeoutSeconds: 0.5,
                maxBytes: 4096
            )
            XCTAssertNil(res.launchError, "iteration \(i)")
            XCTAssertEqual(res.exitCode, 0, "iteration \(i)")
            XCTAssertTrue(res.stdoutTruncated, "iteration \(i)")
            XCTAssertEqual(res.stdout.count, 4096, "iteration \(i)")
        }
        // Timeout stress (process ignores work past timeout)
        for i in 0..<5 {
            let res = BoundedProcessRunner.runCapturingResult(
                executable: shellPath,
                arguments: ["-c", "sleep 5"],
                timeoutSeconds: 0.1,
                drainTimeoutSeconds: 0.1,
                maxBytes: 1024
            )
            XCTAssertTrue(res.timedOut, "timeout iteration \(i)")
        }
    }

    // MARK: - T97 (AUD-LNX-10): UserDefaults v2 atomic envelope & idempotent legacy v1 migration

    func testT97UserDefaultsV2EnvelopeMigratesLegacyIdempotentlyWithoutSecrets() throws {
        let suite = "com.fedoseenkoff.OpenConnectVPN.t97.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }

        // Seed legacy v1 keys
        let profile = VPNProfile(name: "LegacyMac", server: TestNetworkFixtures.primaryServer, rememberPasswords: true)
        let profilesData = try JSONEncoder().encode([profile])
        defaults.set(profilesData, forKey: "vpn.profiles.v1")
        defaults.set(profile.id.uuidString, forKey: "vpn.selectedProfileID.v1")

        let ud = UserDefaultsProfilePersistence(defaults: defaults)
        guard case .loaded(let loadedProfiles, let loadedSelected, _, let initialRev) = ud.loadAll() else {
            return XCTFail("Expected legacy v1 fallback load")
        }
        XCTAssertEqual(loadedProfiles, profilesData)
        XCTAssertEqual(loadedSelected, profile.id.uuidString)
        XCTAssertEqual(initialRev, 0)

        // Commit via v2 envelope -> writes single atomic key and preserves legacy v1 keys
        guard case .committed(let rev1) = ud.commitTransaction(
            profilesData: profilesData,
            selectedProfileID: profile.id.uuidString,
            journalData: nil,
            updateProfiles: true,
            updateSelectedID: true,
            updateJournal: true,
            expectedRevision: 0
        ) else {
            return XCTFail("Expected v2 commit success")
        }
        XCTAssertEqual(rev1, 1)
        XCTAssertNotNil(defaults.data(forKey: "vpn.storeEnvelope.v2"))
        XCTAssertEqual(defaults.data(forKey: "vpn.profiles.v1"), profilesData, "Legacy v1 key must stay intact")

        // Stale revision must return .revisionConflict
        if case .revisionConflict(0, 1) = ud.commitTransaction(
            profilesData: Data("[]".utf8),
            selectedProfileID: nil,
            journalData: nil,
            updateProfiles: true,
            updateSelectedID: false,
            updateJournal: false,
            expectedRevision: 0
        ) {
            // expected
        } else {
            XCTFail("Expected revisionConflict(expected: 0, actual: 1)")
        }

        // Verify envelope JSON contains zero secret values
        let rawEnvelope = try XCTUnwrap(defaults.data(forKey: "vpn.storeEnvelope.v2"))
        let envText = String(data: rawEnvelope, encoding: .utf8) ?? ""
        XCTAssertFalse(envText.contains("vpnPassword"))
    }

    // MARK: - T85 (AUD-LNX-02): Service-exit shutdown stops user-owned session without UID-0 IPC bypass

    func testT85RunnerServiceExitShutdownStopsUserOwnedSessionAndBlocksNewStarts() {
        final class FakeExitBackend: ShimSessionBackend, @unchecked Sendable {
            let sem = DispatchSemaphore(value: 0)
            func libraryVersion() -> String { "9.12-test" }
            func create(logContext: SessionLogContext) -> OpaquePointer? { OpaquePointer(bitPattern: 0x1234) }
            func connect(session: OpaquePointer, serverURL: String, protocolName: String, username: String, vpnPassword: String, authGroup: String, certData: Data?, certPassword: String, otp: String, vpncScript: String, mtu: Int32, skipVpncScript: Bool) -> ShimConnectOutcome {
                ShimConnectOutcome(status: 0, interfaceName: "ocvpn0", ipAddress: TestNetworkFixtures.tunnelIPv4, peerAddress: TestNetworkFixtures.externalPeerIPv4, routes: [TestNetworkFixtures.corpNetA])
            }
            func runMainloop(session: OpaquePointer) -> Int32 {
                _ = sem.wait(timeout: .now() + 5.0)
                return 0
            }
            func cancel(session: OpaquePointer) -> Int32 {
                sem.signal()
                return 0
            }
            func destroy(session: OpaquePointer, logContext: SessionLogContext) {}
        }

        let runner = LibOpenConnectRunner(
            backend: FakeExitBackend(),
            coexistenceApplier: CoexistenceNetworkApplier(
                executor: LinuxCoexistenceSystemExecutor(),
                journal: HelperNetworkJournalStore(filePath: nil)
            ),
            vpncScriptResolver: { .success("/bin/true") }
        )
        let sid = UUID()
        let req = TypedConnectRequest(
            sessionID: sid,
            server: TestNetworkFixtures.primaryServer,
            port: 443,
            protocolName: "anyconnect",
            username: TestNetworkFixtures.username,
            authGroup: "",
            certificatePath: "",
            mtu: nil,
            routingMode: .serverDefault
        )
        let started = runner.startSession(
            request: req,
            credentials: TypedCredentials(vpnPassword: "p", certPassword: "", otp: "", certificateData: nil),
            ownerUID: 1000
        )
        XCTAssertTrue(started.ok)

        // Public IPC query as UID 0 MUST still be rejected for user-owned session (no UID-0 bypass!)
        XCTAssertNotNil(runner.queryActiveSession(callerUID: 0).errorMessage)

        // Internal service-exit shutdown MUST cleanly stop the user-owned session
        let shut = runner.shutdownActiveSessionForServiceExit(timeoutSeconds: 3.0)
        XCTAssertTrue(shut.hadActiveSession)
        XCTAssertTrue(shut.ok)
        XCTAssertEqual(shut.sessionID, sid)

        // New starts after service-exit shutdown MUST be rejected
        let rejected = runner.startSession(
            request: TypedConnectRequest(
                sessionID: UUID(),
                server: TestNetworkFixtures.primaryServer,
                port: 443,
                protocolName: "anyconnect",
                username: TestNetworkFixtures.username,
                authGroup: "",
                certificatePath: "",
                mtu: nil,
                routingMode: .serverDefault
            ),
            credentials: TypedCredentials(vpnPassword: "p", certPassword: "", otp: "", certificateData: nil),
            ownerUID: 1000
        )
        XCTAssertFalse(rejected.ok)
    }

    // MARK: - T100-T102 (REV-LNX-01 / REV-LNX-02): Coordinator early cancel, read-only QueryActive, explicit ClaimActive

    func testT100CancelDuringStartingAndAuthenticatingWorksForOwnerOnly() {
        final class DelayedConnectBackend: ShimSessionBackend, @unchecked Sendable {
            let enteredConnect = DispatchSemaphore(value: 0)
            let allowFinish = DispatchSemaphore(value: 0)
            let cancelledLock = NSLock()
            var cancelled = false
            func libraryVersion() -> String { "9.12-test" }
            func create(logContext: SessionLogContext) -> OpaquePointer? { OpaquePointer(bitPattern: 0x2345) }
            func connect(session: OpaquePointer, serverURL: String, protocolName: String, username: String, vpnPassword: String, authGroup: String, certData: Data?, certPassword: String, otp: String, vpncScript: String, mtu: Int32, skipVpncScript: Bool) -> ShimConnectOutcome {
                enteredConnect.signal()
                _ = allowFinish.wait(timeout: .now() + 3.0)
                return ShimConnectOutcome(status: -1, errorMessage: "cancelled")
            }
            func runMainloop(session: OpaquePointer) -> Int32 { 0 }
            func cancel(session: OpaquePointer) -> Int32 {
                cancelledLock.lock(); cancelled = true; cancelledLock.unlock()
                allowFinish.signal()
                return 0
            }
            func destroy(session: OpaquePointer, logContext: SessionLogContext) {}
        }

        let backend = DelayedConnectBackend()
        let runner = LibOpenConnectRunner(
            backend: backend,
            coexistenceApplier: CoexistenceNetworkApplier(
                executor: LinuxCoexistenceSystemExecutor(),
                journal: HelperNetworkJournalStore(filePath: nil)
            ),
            vpncScriptResolver: { .success("/bin/true") }
        )
        let coord = LinuxHelperSessionCoordinator(runner: runner)
        let sid = UUID()
        let req = TypedConnectRequest(
            sessionID: sid,
            server: TestNetworkFixtures.primaryServer,
            port: 443,
            protocolName: "anyconnect",
            username: TestNetworkFixtures.username,
            authGroup: "",
            certificatePath: "",
            mtu: nil,
            routingMode: .serverDefault
        )
        let startDone = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            _ = coord.handleStart(
                request: req,
                credentials: TypedCredentials(vpnPassword: "p", certPassword: "", otp: "", certificateData: nil),
                callerUID: 1000,
                sender: ":1.10"
            )
            startDone.signal()
        }

        XCTAssertEqual(backend.enteredConnect.wait(timeout: .now() + 2.0), .success)

        // Different sender of same UID MUST be rejected while authenticating
        let wrongStop = coord.handleStop(sessionID: sid, callerUID: 1000, sender: ":1.99")
        XCTAssertFalse(wrongStop.ok)

        // Original sender CAN cancel during authenticating
        let ownerStop = coord.handleStop(sessionID: sid, callerUID: 1000, sender: ":1.10")
        XCTAssertTrue(ownerStop.ok)
        XCTAssertEqual(startDone.wait(timeout: .now() + 2.0), .success)
        XCTAssertNil(coord.currentBinding(), "Binding must be cleared after failed/cancelled start")
    }

    func testT101AndT102QueryActiveIsReadOnlyAndClaimRequiresVanishedOwner() {
        final class HoldingBackend: ShimSessionBackend, @unchecked Sendable {
            let sem = DispatchSemaphore(value: 0)
            func libraryVersion() -> String { "9.12-test" }
            func create(logContext: SessionLogContext) -> OpaquePointer? { OpaquePointer(bitPattern: 0x3456) }
            func connect(session: OpaquePointer, serverURL: String, protocolName: String, username: String, vpnPassword: String, authGroup: String, certData: Data?, certPassword: String, otp: String, vpncScript: String, mtu: Int32, skipVpncScript: Bool) -> ShimConnectOutcome {
                ShimConnectOutcome(status: 0, interfaceName: "ocvpn0", ipAddress: TestNetworkFixtures.tunnelIPv4, peerAddress: TestNetworkFixtures.externalPeerIPv4, routes: [TestNetworkFixtures.corpNetA])
            }
            func runMainloop(session: OpaquePointer) -> Int32 {
                _ = sem.wait(timeout: .now() + 5.0)
                return 0
            }
            func cancel(session: OpaquePointer) -> Int32 { sem.signal(); return 0 }
            func destroy(session: OpaquePointer, logContext: SessionLogContext) {}
        }

        let runner = LibOpenConnectRunner(
            backend: HoldingBackend(),
            coexistenceApplier: CoexistenceNetworkApplier(
                executor: LinuxCoexistenceSystemExecutor(),
                journal: HelperNetworkJournalStore(filePath: nil)
            ),
            vpncScriptResolver: { .success("/bin/true") }
        )
        let coord = LinuxHelperSessionCoordinator(runner: runner)
        let sid = UUID()
        let req = TypedConnectRequest(
            sessionID: sid,
            server: TestNetworkFixtures.primaryServer,
            port: 443,
            protocolName: "anyconnect",
            username: TestNetworkFixtures.username,
            authGroup: "",
            certificatePath: "",
            mtu: nil,
            routingMode: .serverDefault
        )
        XCTAssertTrue(coord.handleStart(request: req, credentials: TypedCredentials(vpnPassword: "p", certPassword: "", otp: "", certificateData: nil), callerUID: 1000, sender: ":1.1").ok)

        // T101: QueryActiveSession by client B (same UID) MUST NOT steal ownership from client A
        let qaB = coord.handleQueryActive(callerUID: 1000, sender: ":1.2")
        XCTAssertEqual(qaB.snapshot?.sessionID, sid)
        XCTAssertEqual(coord.currentBinding()?.sender, ":1.1", "QueryActiveSession must be strictly read-only")
        XCTAssertNotNil(coord.handleQueryStatus(sessionID: sid, callerUID: 1000, sender: ":1.2").errorMessage)
        XCTAssertFalse(coord.handleStop(sessionID: sid, callerUID: 1000, sender: ":1.2").ok)

        // Claim while owner A is still alive MUST be refused
        XCTAssertFalse(coord.handleClaimActive(sessionID: sid, callerUID: 1000, sender: ":1.2").ok)
        // Other UID MUST be refused
        XCTAssertNotNil(coord.handleQueryActive(callerUID: 1001, sender: ":1.3").errorMessage)

        // T102: After A vanishes, B can explicitly ClaimActiveSession and stop cleanly
        coord.handleClientVanished(sender: ":1.1")
        XCTAssertNil(coord.currentBinding()?.sender)
        let claim = coord.handleClaimActive(sessionID: sid, callerUID: 1000, sender: ":1.2")
        XCTAssertTrue(claim.ok)
        XCTAssertEqual(coord.currentBinding()?.sender, ":1.2")
        XCTAssertTrue(coord.handleStop(sessionID: sid, callerUID: 1000, sender: ":1.2").ok)
    }

    // MARK: - T103-T106 (REV-LNX-03..06): Partial DNS revert, tri-state reads, DefaultRoute verifier, fd00::53

    func testT103AndT104UnknownResolvedOutputAndForeignMutationSkipRevert() {
        let runner = ScriptedLinuxRunner()
        let hostID = MutableHostID()
        let exec = LinuxCoexistenceSystemExecutor(
            commandRunner: runner,
            ipExecutable: "/sbin/ip",
            resolvectlExecutable: "/usr/bin/resolvectl",
            hostIdentityProvider: hostID
        )
        exec.registerInterface("ocvpn0", forServiceKey: "svc-t104")

        // T104: Exit 0 with empty or wrong-Link output MUST be .unknown, never .confirmedAbsent
        final class AmbiguousResolvedRunner: LinuxCommandExecuting, @unchecked Sendable {
            let output: String
            init(_ output: String) { self.output = output }
            func run(executable: String, arguments: [String], timeoutSeconds: TimeInterval) -> BoundedProcessResult {
                BoundedProcessResult(exitCode: 0, stdout: output, stderr: "", timedOut: false, launchError: nil)
            }
        }
        let emptyExec = LinuxCoexistenceSystemExecutor(commandRunner: AmbiguousResolvedRunner(""), ipExecutable: "/sbin/ip", resolvectlExecutable: "/usr/bin/resolvectl")
        emptyExec.registerInterface("ocvpn0", forServiceKey: "svc-empty")
        guard case .unknown = emptyExec.readResolvedLinkStateEx(serviceKey: "svc-empty") else {
            return XCTFail("Exit 0 empty resolvectl output must return .unknown")
        }
        let wrongLinkExec = LinuxCoexistenceSystemExecutor(commandRunner: AmbiguousResolvedRunner("Link 3 (eth0)\nDefault Route: no\n"), ipExecutable: "/sbin/ip", resolvectlExecutable: "/usr/bin/resolvectl")
        wrongLinkExec.registerInterface("ocvpn0", forServiceKey: "svc-wrong")
        guard case .unknown = wrongLinkExec.readResolvedLinkStateEx(serviceKey: "svc-wrong") else {
            return XCTFail("Exit 0 output missing expected Link must return .unknown")
        }

        // T103: safeRevertIfOwned refuses revert when foreign search domain or defaultRoute mismatch exists
        runner.dnsState["ocvpn0"] = ([TestNetworkFixtures.corpDNSIPv4], [TestNetworkFixtures.corpDomain], ["foreign.example.test"], false)
        if case .success = exec.safeRevertIfOwned(ifname: "ocvpn0", expectedServers: [TestNetworkFixtures.corpDNSIPv4], expectedRouteDomains: [TestNetworkFixtures.corpDomain], expectedSearchDomains: [], expectedDefaultRoute: false) {
            XCTFail("safeRevertIfOwned must refuse revert when foreign search domain appeared")
        }
        XCTAssertNotNil(runner.dnsState["ocvpn0"])
    }

    func testT105VerifierDistinguishesDefaultRouteTriState() {
        func verify(defaultRouteLine: String) -> TunnelVerificationOutcome {
            let runner = ScriptedLinuxRunner()
            runner.routes4 = [
                "default via \(TestNetworkFixtures.secondVPNGatewayIPv4) dev tun0",
                "\(TestNetworkFixtures.corpNetA) dev ocvpn0",
                "\(TestNetworkFixtures.corpDNSRoute) dev ocvpn0"
            ]
            final class CustomDNSInspector: DNSConfigInspecting {
                let text: String
                init(_ text: String) { self.text = text }
                func resolvers() -> [DNSResolverEntry]? { LinuxResolvedParser.parseResolvectlStatus(text) }
            }
            let text = """
            Link 7 (ocvpn0)
            \(defaultRouteLine)
            DNS Servers: \(TestNetworkFixtures.corpDNSIPv4)
            DNS Domain: ~\(TestNetworkFixtures.corpDomain)
            """
            let verifier = SystemTunnelVerifier(
                routeInspector: LinuxRouteTableInspector(commandRunner: runner, ipExecutable: "/sbin/ip"),
                dnsInspector: CustomDNSInspector(text),
                interfaceIPProvider: { _ in [(name: "ocvpn0", ipv4: [TestNetworkFixtures.tunnelIPv4], ipv6: [])] }
            )
            return verifier.verifyTunnelClassified(policy: TunnelPolicyExpectation(
                interfaceName: "ocvpn0",
                ipv4: TestNetworkFixtures.tunnelIPv4,
                includeRoutes: [TestNetworkFixtures.corpNetA],
                dnsServers: [TestNetworkFixtures.corpDNSIPv4],
                splitDNSDomains: [TestNetworkFixtures.corpDomain],
                dnsServerRoutes: [TestNetworkFixtures.corpDNSRoute],
                routingMode: .serverRoutesOnly,
                preservePrimaryDefaultRoute: true
            ))
        }

        if case .verified = verify(defaultRouteLine: "Protocols: -DefaultRoute") {} else {
            XCTFail("DefaultRoute=false must verify cleanly")
        }
        if case .policyViolation = verify(defaultRouteLine: "Protocols: +DefaultRoute") {} else {
            XCTFail("DefaultRoute=true must be rejected as policyViolation")
        }
        if case .incompleteDiagnostics = verify(defaultRouteLine: "Current Scopes: DNS") {} else {
            XCTFail("Unknown DefaultRoute (nil) must return incompleteDiagnostics")
        }
    }

    func testT106ResolvedParserPreservesIPv6FdabContinuation() {
        let output = """
        Link 8 (ocvpn0)
            Protocols: -DefaultRoute
          DNS Servers: \(TestNetworkFixtures.corpDNSIPv4)
                       fd00::53
                       2001:db8::53
           DNS Domain: ~\(TestNetworkFixtures.corpDomain)
        Link 9 (eth0)
            Protocols: +DefaultRoute
          DNS Servers: 192.0.2.53
        """
        let links = LinuxResolvedParser.parseResolvectlLinks(output)
        XCTAssertEqual(links.count, 2)
        XCTAssertEqual(links[0].dnsServers, [TestNetworkFixtures.corpDNSIPv4, "fd00::53", "2001:db8::53"])
        XCTAssertEqual(links[0].routeOnlyDomains, [TestNetworkFixtures.corpDomain])
        XCTAssertEqual(links[1].interfaceName, "eth0")
        XCTAssertEqual(links[1].dnsServers, ["192.0.2.53"])
    }

    // MARK: - T107-T110 (REV-LNX-07..09): Flock lease, atomic journal merge, corrupted inner JSON, macOS atomic store

    @MainActor
    func testT107AndT108FlockLeaseAndAtomicJournalMergePreserveConcurrentEntries() async throws {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("ocvpn-t108-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let xdgA = XDGFileProfilePersistence(directoryURL: tmpDir)
        let xdgB = XDGFileProfilePersistence(directoryURL: tmpDir)
        let secrets = InMemorySecretStore()

        // T107: Held flock lease protects key even when ownerPID is bogus
        let txID = UUID()
        let lockHandle = try XCTUnwrap(xdgA.acquireTransactionLeaseLock(transactionID: txID))
        defer { lockHandle.release() }
        XCTAssertTrue(xdgB.isTransactionLeaseLockHeld(lockFileName: lockHandle.lockFileName))
        let lockKey = "vpn.pass.locked-key"
        try secrets.save(secret: "keep-locked", account: lockKey)
        let jObj: [String: Any] = [
            "stagedAccountsToDelete": [lockKey],
            "obsoleteAccountsToDelete": [],
            "activeTransactions": [[
                "transactionID": txID.uuidString,
                "ownerPID": 999998,
                "startedAtUnix": 1.0,
                "stagedAccounts": [lockKey],
                "lockFileName": lockHandle.lockFileName
            ]]
        ]
        guard case .success = xdgA.saveJournalData(try JSONSerialization.data(withJSONObject: jObj)) else {
            return XCTFail("seed journal failed")
        }
        let storeRec = ProfileStore(persistence: xdgB, secretStore: secrets)
        storeRec.recoverPendingOperations()
        XCTAssertEqual(try? secrets.load(account: lockKey), "keep-locked", "Held flock lease must prevent recovery deletion")
        lockHandle.release()

        // T108: Atomic commitProfilesAndJournalAtomically merges B's concurrent journal entry without losing it
        let storeA = ProfileStore(persistence: xdgA, secretStore: secrets)
        guard case .success = xdgB.updateJournalAtomic({ _ in
            Data("{\"stagedAccountsToDelete\":[\"concurrent-b-key\"],\"obsoleteAccountsToDelete\":[]}".utf8)
        }) else {
            return XCTFail("B journal update failed")
        }
        let res = xdgA.commitProfilesAndJournalAtomically(
            profilesData: try JSONEncoder().encode(storeA.profiles),
            selectedProfileID: storeA.selectedProfileID?.uuidString,
            updateProfiles: true,
            updateSelectedID: true,
            expectedRevision: nil,
            mutateJournal: { raw in
                var obj = (try? JSONSerialization.jsonObject(with: raw ?? Data("{}".utf8)) as? [String: Any]) ?? [:]
                var obs = (obj["obsoleteAccountsToDelete"] as? [String]) ?? []
                obs.append("a-obsolete-key")
                obj["obsoleteAccountsToDelete"] = obs
                return .success(try? JSONSerialization.data(withJSONObject: obj))
            }
        )
        guard case .committed = res else { return XCTFail("Expected committed") }
        let merged = String(data: xdgB.loadJournalData() ?? Data(), encoding: .utf8) ?? ""
        XCTAssertTrue(merged.contains("concurrent-b-key"), "Concurrent journal entry from B must survive A's commit")
        XCTAssertTrue(merged.contains("a-obsolete-key"))
    }

    @MainActor
    func testT109CorruptedInnerJournalJSONBlocksOverwriteAndSecretDeletion() async throws {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("ocvpn-t109-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let xdg = XDGFileProfilePersistence(directoryURL: tmpDir)
        let secrets = InMemorySecretStore()
        let key = "vpn.pass.protected-t109"
        try secrets.save(secret: "stay-safe", account: key)
        let broken = Data("{not-valid-journal".utf8)
        guard case .success = xdg.saveJournalData(broken) else { return XCTFail("seed broken journal failed") }

        let store = ProfileStore(persistence: xdg, secretStore: secrets)
        XCTAssertNotNil(store.recoveryError, "Corrupted inner journal must set recoveryError")
        XCTAssertEqual(xdg.loadJournalData(), broken, "Corrupted inner journal must NOT be overwritten with empty journal")
        XCTAssertEqual(try? secrets.load(account: key), "stay-safe")

        var p = store.selectedProfile!
        p.rememberPasswords = true
        if case .success = store.save(profile: p, vpnPassword: "pw", certPassword: "") {
            XCTFail("Save must fail cleanly while inner journal JSON is corrupted")
        }
        XCTAssertEqual(xdg.loadJournalData(), broken)
    }

    func testT110AtomicMacPersistenceMigratesLegacyUserDefaultsIdempotently() throws {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("ocvpn-t110-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let suite = "com.fedoseenkoff.t110.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }

        let legacyProfile = VPNProfile(name: "MacLegacy", server: TestNetworkFixtures.primaryServer, rememberPasswords: true)
        let legacyData = try JSONEncoder().encode([legacyProfile])
        defaults.set(legacyData, forKey: "vpn.profiles.v1")
        defaults.set(legacyProfile.id.uuidString, forKey: "vpn.selectedProfileID.v1")

        let macStore = AtomicMacProfilePersistence(directoryURL: tmpDir, legacyDefaults: defaults)
        guard case .loaded(let loaded, let sel, _, _) = macStore.loadAll() else {
            return XCTFail("Expected legacy fallback read")
        }
        XCTAssertEqual(loaded, legacyData)
        XCTAssertEqual(sel, legacyProfile.id.uuidString)

        // Durable commit seeds & writes file while leaving legacy UserDefaults untouched
        var updated = legacyProfile
        updated.name = "MacMigrated"
        let updatedData = try JSONEncoder().encode([updated])
        guard case .committed = macStore.commitTransaction(
            profilesData: updatedData,
            selectedProfileID: updated.id.uuidString,
            journalData: nil,
            updateProfiles: true,
            updateSelectedID: true,
            updateJournal: false,
            expectedRevision: 0
        ) else {
            return XCTFail("Expected atomic commit success")
        }
        XCTAssertEqual(defaults.data(forKey: "vpn.profiles.v1"), legacyData, "Legacy UserDefaults must remain intact")
        guard case .loaded(let reloaded, _, _, _) = macStore.loadAll() else {
            return XCTFail("Expected reload from atomic file")
        }
        XCTAssertEqual(try JSONDecoder().decode([VPNProfile].self, from: try XCTUnwrap(reloaded)).first?.name, "MacMigrated")
    }

    // MARK: - T111-T114 (REV-LNX-10..12): Space-partitioned probing, poll coalescing, POSIX read error, budget

    func testT111AndT114ProbePlanSubtractsExclusionsSplitsSubprefixesAndRespectsBudget() {
        let observed = [
            RouteEntry(destination: "10.200.2.0/24", gateway: TestNetworkFixtures.secondVPNGatewayIPv4, flags: "UG", interfaceName: "tun0", addressFamily: .ipv4)
        ]
        let plan = LinuxPolicyRoutingInspector.deriveProbePlan(
            includes: ["10.200.0.0/16"],
            excludes: ["10.200.0.0/24"],
            observedRoutes: observed,
            maxProbes: 16
        )
        XCTAssertNil(plan.incompleteReason)
        XCTAssertTrue(plan.includeProbes.contains("10.200.2.1"), "Must probe overlapping more-specific sub-prefix")
        XCTAssertFalse(plan.includeProbes.contains("10.200.0.1"), "Include probes must NOT land inside excluded 10.200.0.0/24")
        XCTAssertTrue(plan.excludeProbes.contains("10.200.0.1"))

        // T114: Tight maxProbes marks incomplete coverage
        let limited = LinuxPolicyRoutingInspector.deriveProbePlan(
            includes: ["10.200.0.0/16"],
            excludes: ["10.200.0.0/24", "10.200.5.0/24"],
            observedRoutes: observed,
            maxProbes: 2
        )
        XCTAssertNotNil(limited.incompleteReason)
    }

    @MainActor
    func testT112PollActiveSessionCoalescesEventsAndDropsStaleGeneration() async {
        final class DelayedPollClient: VPNSessionClient, @unchecked Sendable {
            let lock = NSLock()
            var queryCount = 0
            let firstEntered = DispatchSemaphore(value: 0)
            let releaseFirst = DispatchSemaphore(value: 0)
            var activeSID: UUID = UUID()
            private func recordStart(_ sid: UUID) {
                lock.lock(); activeSID = sid; lock.unlock()
            }
            private func nextQueryIndex() -> Int {
                lock.lock(); defer { lock.unlock() }
                queryCount += 1
                return queryCount
            }
            func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
                recordStart(request.sessionID)
                return .started(SessionStatusSnapshot(sessionID: request.sessionID, phase: .connected, isRunning: true, interfaceName: "ocvpn0", ipAddress: TestNetworkFixtures.tunnelIPv4, routes: [TestNetworkFixtures.corpNetA]))
            }
            func stopSession(sessionID: UUID) async -> Result<Void, VPNError> { .success(()) }
            func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
                let idx = nextQueryIndex()
                if idx == 1 {
                    firstEntered.signal()
                    await Task.detached { _ = self.releaseFirst.wait(timeout: .now() + 2.0) }.value
                }
                return .success(SessionStatusSnapshot(sessionID: sessionID, phase: .connected, isRunning: true, interfaceName: "ocvpn0", ipAddress: TestNetworkFixtures.tunnelIPv4, routes: [TestNetworkFixtures.corpNetA]))
            }
            func currentQueryCount() -> Int {
                lock.lock(); defer { lock.unlock() }
                return queryCount
            }
            func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> { .success(nil) }
            func healthCheck() async -> Result<String, VPNError> { .success("OK (\(VPNHelperConstants.helperCapabilitiesToken))") }
        }
        struct OkVerifier: TunnelVerifierProtocol {
            func verifyTunnel(policy: TunnelPolicyExpectation) -> VerifiedTunnelInfo? {
                VerifiedTunnelInfo(interfaceName: "ocvpn0", ipAddress: TestNetworkFixtures.tunnelIPv4, routes: policy.includeRoutes)
            }
        }
        struct OkLogin: LoginItemServiceProtocol {
            func mainAppStatus() -> ServiceRegistrationStatus { .enabled }
            func setMainAppEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> { .success(.enabled) }
            func helperDaemonStatus() -> ServiceRegistrationStatus { .enabled }
            func setHelperDaemonEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> { .success(.enabled) }
        }
        let client = DelayedPollClient()
        let ctrl = VPNController(sessionClient: client, tunnelVerifier: OkVerifier(), loginItemService: OkLogin(), pollIntervalSeconds: 60.0)
        let profile = VPNProfile(name: "P", server: TestNetworkFixtures.primaryServer)
        ctrl.connect(profile: profile, vpnPassword: "pw", certPassword: "", otp: "")
        for _ in 0..<50 {
            if ctrl.state.isConnected { break }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertTrue(ctrl.state.isConnected, "Controller must reach connected state before poll coalescing test")

        let p1 = Task { @MainActor in await ctrl.pollActiveSessionOnce() }
        let entered = await Task.detached { client.firstEntered.wait(timeout: .now() + 2.0) == .success }.value
        XCTAssertTrue(entered)
        // Burst of 3 events while poll 1 is in flight -> MUST coalesce into exactly ONE follow-up poll
        await ctrl.pollActiveSessionOnce()
        await ctrl.pollActiveSessionOnce()
        await ctrl.pollActiveSessionOnce()
        client.releaseFirst.signal()
        await p1.value
        let count = client.currentQueryCount()
        XCTAssertEqual(count, 2, "Burst during active poll must trigger exactly one follow-up check")
    }

    func testT113BoundedProcessRunnerPropagatesDescriptorReadError() {
        let invalid = BoundedProcessRunner.drainDescriptorForTesting(fd: -1, timeoutSeconds: 0.2, maxBytes: 1024)
        XCTAssertNotNil(invalid.readError, "Invalid fd (-1) must report explicit readError")

        // Closed fd must fail with EBADF/POLLNVAL rather than silently returning EOF
        var fds: [Int32] = [0, 0]
        XCTAssertEqual(pipe(&fds), 0)
        close(fds[1])
        close(fds[0])
        let closedRes = BoundedProcessRunner.drainDescriptorForTesting(fd: fds[0], timeoutSeconds: 0.2, maxBytes: 1024)
        XCTAssertNotNil(closedRes.readError, "Closed fd must propagate readError instead of silent EOF")
    }

    // MARK: - T118-T120 (AUD4-LNX-01): AtomicMacProfilePersistence first save through ProfileStore

    @MainActor
    func testT118T119T120FirstSaveAfterV1AndV2MigrationAndConcurrentSecondInstance() async throws {
        // T118: Legacy v1 (revision 0) first save with rememberPasswords through real ProfileStore
        let dir1 = FileManager.default.temporaryDirectory.appendingPathComponent("ocvpn-t118-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir1) }
        let suite1 = "com.fedoseenkoff.t118.\(UUID().uuidString)"
        let defaults1 = UserDefaults(suiteName: suite1)!
        defer { defaults1.removePersistentDomain(forName: suite1) }
        let legacyP1 = VPNProfile(name: "LegacyV1", server: TestNetworkFixtures.primaryServer, rememberPasswords: true)
        let legacyData1 = try JSONEncoder().encode([legacyP1])
        defaults1.set(legacyData1, forKey: "vpn.profiles.v1")
        defaults1.set(legacyP1.id.uuidString, forKey: "vpn.selectedProfileID.v1")

        let secrets1 = InMemorySecretStore()
        let mac1 = AtomicMacProfilePersistence(directoryURL: dir1, legacyDefaults: defaults1)
        let store1 = ProfileStore(persistence: mac1, secretStore: secrets1)
        var edited1 = try XCTUnwrap(store1.selectedProfile)
        edited1.name = "LegacyV1-Saved"
        let save1 = store1.save(profile: edited1, vpnPassword: "pw1", certPassword: "")
        if case .failure(let err) = save1 {
            return XCTFail("T118 first save after v1 migration must succeed without 0->1 conflict: \(err.displayMessage)")
        }
        XCTAssertEqual(defaults1.data(forKey: "vpn.profiles.v1"), legacyData1, "Legacy v1 UserDefaults must stay intact")
        let reloaded1 = ProfileStore(persistence: AtomicMacProfilePersistence(directoryURL: dir1, legacyDefaults: defaults1), secretStore: secrets1)
        XCTAssertEqual(reloaded1.selectedProfile?.name, "LegacyV1-Saved")
        XCTAssertNil(mac1.loadJournalData(), "Journal should be clean after committed save")

        // T119: Legacy v2 envelope (revision 3) first save with rememberPasswords & real conflict detection
        let dir2 = FileManager.default.temporaryDirectory.appendingPathComponent("ocvpn-t119-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir2) }
        let suite2 = "com.fedoseenkoff.t119.\(UUID().uuidString)"
        let defaults2 = UserDefaults(suiteName: suite2)!
        defer { defaults2.removePersistentDomain(forName: suite2) }
        let udBackend = UserDefaultsProfilePersistence(defaults: defaults2)
        let legacyP2 = VPNProfile(name: "LegacyV2", server: TestNetworkFixtures.primaryServer, rememberPasswords: true)
        for idx in 1...3 {
            var p = legacyP2
            p.name = "LegacyV2-r\(idx)"
            guard case .success = udBackend.saveProfilesData(try JSONEncoder().encode([p])) else {
                return XCTFail("seed v2 rev \(idx) failed")
            }
        }
        guard case .loaded(_, _, _, let seededV2Rev) = udBackend.loadAll() else {
            return XCTFail("expected v2 loaded state")
        }
        XCTAssertEqual(seededV2Rev, 3)
        let secrets2 = InMemorySecretStore()
        let mac2A = AtomicMacProfilePersistence(directoryURL: dir2, legacyDefaults: defaults2)
        let mac2B = AtomicMacProfilePersistence(directoryURL: dir2, legacyDefaults: defaults2)
        let store2A = ProfileStore(persistence: mac2A, secretStore: secrets2)
        let store2B = ProfileStore(persistence: mac2B, secretStore: secrets2)
        var editA = try XCTUnwrap(store2A.selectedProfile)
        editA.name = "LegacyV2-SavedA"
        let saveA = store2A.save(profile: editA, vpnPassword: "pwA", certPassword: "")
        if case .failure(let err) = saveA {
            return XCTFail("T119 first save after v2 rev 3 migration must succeed without 3->1 conflict: \(err.displayMessage)")
        }
        // T120: Second instance holding stale rev 3 MUST detect real concurrent conflict instead of silently overwriting A
        var editB = try XCTUnwrap(store2B.selectedProfile)
        editB.name = "LegacyV2-StaleB"
        if case .success = store2B.save(profile: editB, vpnPassword: "pwB", certPassword: "") {
            XCTFail("T120 stale writer must detect real revision conflict after A committed")
        }
        let reloaded2 = ProfileStore(persistence: AtomicMacProfilePersistence(directoryURL: dir2, legacyDefaults: defaults2), secretStore: secrets2)
        XCTAssertEqual(reloaded2.selectedProfile?.name, "LegacyV2-SavedA")
    }

    #if os(macOS)
    private struct CrashAtProfileRename: XDGFileOperations {
        let afterRename: Bool
        let live = POSIXXDGFileOperations()
        func acquireLock(lockFd: Int32, exclusive: Bool) -> Int32 { live.acquireLock(lockFd: lockFd, exclusive: exclusive) }
        func writeAll(fd: Int32, data: Data) -> Int32 { live.writeAll(fd: fd, data: data) }
        func syncFile(fd: Int32) -> Int32 { live.syncFile(fd: fd) }
        func syncDirectory(path: String) -> Int32 { live.syncDirectory(path: path) }
        func atomicRename(from: String, to: String) -> Int32 {
            if !afterRename { Darwin._exit(73) }
            let result = live.atomicRename(from: from, to: to)
            if result == 0 { Darwin._exit(73) }
            return result
        }
    }

    /// The child is an independently launched XCTest process sharing only the temporary profile directory.
    func testT146T148IndependentMacPersistenceProcesses() throws {
        let environment = ProcessInfo.processInfo.environment
        if let root = environment["OCVPN_AUDIT_PROCESS_DIR"], let role = environment["OCVPN_AUDIT_PROCESS_ROLE"] {
            let directory = URL(fileURLWithPath: root, isDirectory: true)
            let suite = "ocvpn.audit." + UUID().uuidString
            let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
            defer { defaults.removePersistentDomain(forName: suite) }
            let seed = try Data(contentsOf: directory.appendingPathComponent("legacy-fixture.json"))
            if environment["OCVPN_AUDIT_LEGACY_VERSION"] == "2" {
                let legacy = UserDefaultsProfilePersistence(defaults: defaults)
                for _ in 0..<3 {
                    guard case .success = legacy.saveProfilesData(seed) else { return XCTFail("Could not seed v2") }
                }
            } else {
                defaults.set(seed, forKey: "vpn.profiles.v1")
            }
            let backend = AtomicMacProfilePersistence(directoryURL: directory, legacyDefaults: defaults)
            guard case .loaded(let original, _, _, let revision) = backend.loadAll() else {
                return XCTFail("Child could not read migrated profile")
            }
            var profiles = try JSONDecoder().decode([VPNProfile].self, from: XCTUnwrap(original))
            profiles[0].name = role
            let data = try JSONEncoder().encode(profiles)
            if role.hasPrefix("crash") {
                let crash = AtomicMacProfilePersistence(directoryURL: directory, legacyDefaults: defaults,
                    fileOps: CrashAtProfileRename(afterRename: role == "crash-after"))
                _ = crash.commitTransaction(profilesData: data, selectedProfileID: nil, journalData: nil,
                    updateProfiles: true, updateSelectedID: false, updateJournal: false, expectedRevision: revision)
                return XCTFail("Expected injected process termination")
            }
            try Data().write(to: directory.appendingPathComponent(role + ".ready"))
            let stop = Date().addingTimeInterval(10)
            while !FileManager.default.fileExists(atPath: directory.appendingPathComponent(role + ".go").path) {
                guard Date() < stop else { return XCTFail("Parent did not release child") }
                Thread.sleep(forTimeInterval: 0.01)
            }
            let result = backend.commitTransaction(profilesData: data, selectedProfileID: nil, journalData: nil,
                updateProfiles: true, updateSelectedID: false, updateJournal: false, expectedRevision: revision)
            if role == "first" {
                XCTAssertEqual(result, .committed(revision: revision + 1))
            } else {
                XCTAssertEqual(result, .revisionConflict(expected: revision, actual: revision + 1))
            }
            return
        }

        for legacyVersion in ["1", "2"] {
            let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ocvpn-process-" + UUID().uuidString, isDirectory: true)
            defer { try? FileManager.default.removeItem(at: dir) }
            let suite = "ocvpn.audit." + UUID().uuidString
            let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
            defer { defaults.removePersistentDomain(forName: suite) }
            let profile = VPNProfile(name: "synthetic", server: TestNetworkFixtures.primaryServer)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
            try JSONEncoder().encode([profile]).write(to: dir.appendingPathComponent("legacy-fixture.json"))
            let backend = AtomicMacProfilePersistence(directoryURL: dir, legacyDefaults: defaults)

            func launch(_ role: String) throws -> Process {
                let process = Process()
                // Launch the XCTest executable directly. The xcrun wrapper strips DYLD
                // environment variables, which prevents sanitizer runtime initialization.
                let locator = Process()
                let output = Pipe()
                locator.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
                locator.arguments = ["--find", "xctest"]
                locator.standardOutput = output
                try locator.run()
                locator.waitUntilExit()
                let executable = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                guard locator.terminationStatus == 0, !executable.isEmpty else {
                    throw NSError(domain: "OpenConnectAudit", code: 1)
                }
                process.executableURL = URL(fileURLWithPath: executable)
                process.arguments = ["-XCTest", "OpenConnectCoreTests.LinuxAuditRegressionTests/testT146T148IndependentMacPersistenceProcesses", Bundle(for: Self.self).bundlePath]
                var env = environment
                let runtimeSymbols = [("__asan_init", "asan"), ("__tsan_init", "tsan")]
                for (symbol, runtime) in runtimeSymbols where dlsym(UnsafeMutableRawPointer(bitPattern: -2), symbol) != nil {
                    let library = Bundle(for: Self.self).bundleURL.appendingPathComponent("Contents/Frameworks/libclang_rt." + runtime + "_osx_dynamic.dylib").path
                    if FileManager.default.fileExists(atPath: library) {
                        env["DYLD_INSERT_LIBRARIES"] = library
                    }
                }
                env["OCVPN_AUDIT_PROCESS_DIR"] = dir.path
                env["OCVPN_AUDIT_PROCESS_ROLE"] = role
                env["OCVPN_AUDIT_LEGACY_VERSION"] = legacyVersion
                process.environment = env
                try process.run()
                return process
            }
            func wait(_ process: Process, expected: Int32) {
                let deadline = Date().addingTimeInterval(15)
                while process.isRunning && Date() < deadline { Thread.sleep(forTimeInterval: 0.02) }
                if process.isRunning { process.terminate(); XCTFail("Child timed out") }
                process.waitUntilExit()
                XCTAssertEqual(process.terminationStatus, expected)
            }
            let first = try launch("first")
            let second = try launch("second")
            defer {
                if first.isRunning { first.terminate() }
                if second.isRunning { second.terminate() }
            }
            let deadline = Date().addingTimeInterval(10)
            while !["first", "second"].allSatisfy({ FileManager.default.fileExists(atPath: dir.appendingPathComponent($0 + ".ready").path) }) {
                guard Date() < deadline else { return XCTFail("Children did not reach revision barrier") }
                Thread.sleep(forTimeInterval: 0.02)
            }
            try Data().write(to: dir.appendingPathComponent("first.go"))
            wait(first, expected: 0)
            try Data().write(to: dir.appendingPathComponent("second.go"))
            wait(second, expected: 0)
            for role in ["crash-before", "crash-after"] {
                let process = try launch(role)
                wait(process, expected: 73)
                for _ in 0..<2 {
                    guard case .loaded(let data, _, _, _) = backend.loadAll() else { return XCTFail("Recovery failed") }
                    let recovered = try JSONDecoder().decode([VPNProfile].self, from: XCTUnwrap(data))
                    XCTAssertEqual(recovered.first?.name, role == "crash-before" ? "first" : role)
                }
            }
        }
    }
    #endif

    // MARK: - T121-T123 (AUD4-LNX-02): Nested exclusions, IPv6 partitioning, seeded interval property test

    func testT121AndT122NestedExclusionsIPv4AndIPv6Partitioning() {
        // T121: Exact AUD4-LNX-02 reproducer: include & observed 192.0.2.0/24 with exclude 192.0.2.0/26
        let observed4 = [
            RouteEntry(destination: "192.0.2.0/24", gateway: TestNetworkFixtures.secondVPNGatewayIPv4, flags: "UG", interfaceName: "ocvpn0", addressFamily: .ipv4)
        ]
        let plan4 = LinuxPolicyRoutingInspector.deriveProbePlan(
            includes: ["192.0.2.0/24"],
            excludes: ["192.0.2.0/26"],
            observedRoutes: observed4,
            maxProbes: 32
        )
        XCTAssertNil(plan4.incompleteReason)
        XCTAssertFalse(plan4.includeProbes.contains("192.0.2.1"), "Excluded 192.0.2.1 must NEVER be an include probe")
        XCTAssertTrue(plan4.excludeProbes.contains("192.0.2.1"), "Exclude 192.0.2.0/26 must be probed separately")
        XCTAssertTrue(plan4.includeProbes.contains("192.0.2.65"), "Must probe 192.0.2.64/26")
        XCTAssertTrue(plan4.includeProbes.contains("192.0.2.129"), "Must probe 192.0.2.128/25")
        XCTAssertTrue(Set(plan4.includeProbes).isDisjoint(with: Set(plan4.excludeProbes)))

        // T122: IPv6 2001:db8::/64 minus 2001:db8::/66 + more-specific /128
        let observed6 = [
            RouteEntry(destination: "2001:db8::/64", gateway: "::", flags: "U", interfaceName: "ocvpn0", addressFamily: .ipv6),
            RouteEntry(destination: "2001:db8::8000:0:0:5/128", gateway: "::", flags: "UH", interfaceName: "tun0", addressFamily: .ipv6)
        ]
        let plan6 = LinuxPolicyRoutingInspector.deriveProbePlan(
            includes: ["2001:db8::/64"],
            excludes: ["2001:db8::/66"],
            observedRoutes: observed6,
            maxProbes: 32
        )
        XCTAssertNil(plan6.incompleteReason)
        XCTAssertFalse(plan6.includeProbes.contains("2001:db8::1"))
        XCTAssertTrue(plan6.excludeProbes.contains("2001:db8::1"))
        XCTAssertTrue(plan6.includeProbes.contains("2001:db8::8000:0:0:5"), "Must probe specific /128 host route inside include")
        XCTAssertTrue(Set(plan6.includeProbes).isDisjoint(with: Set(plan6.excludeProbes)))
    }

    func testT123SeededPropertyTestDisjointAndCompleteProbes() {
        var rng: UInt64 = 0x5EED_2026_A0D4
        func nextRand() -> UInt64 {
            rng = rng &* 6364136223846793005 &+ 1442695040888963407
            return rng
        }
        let incPool = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/25"]
        let excPool = ["192.0.2.0/26", "192.0.2.128/26", "198.51.100.0/24", "203.0.113.0/28"]
        for trial in 0..<25 {
            let includes = incPool.filter { _ in (nextRand() & 1) == 0 }
            let excludes = excPool.filter { _ in (nextRand() & 1) == 0 }
            let obs = (includes + excludes).shuffled().map {
                RouteEntry(destination: $0, gateway: "0.0.0.0", flags: "U", interfaceName: "ocvpn0", addressFamily: .ipv4)
            }
            let plan = LinuxPolicyRoutingInspector.deriveProbePlan(includes: includes, excludes: excludes, observedRoutes: obs, maxProbes: 64)
            let incSet = Set(plan.includeProbes)
            let excSet = Set(plan.excludeProbes)
            XCTAssertTrue(incSet.isDisjoint(with: excSet), "Trial \(trial): include/exclude probes overlapped: \(incSet.intersection(excSet))")
            func ipv4InCIDR(_ ip: String, _ cidr: String) -> Bool {
                guard let a = IPPrefixMatcher.parseIPv4CIDRStrict("\(ip)/32"),
                      let c = IPPrefixMatcher.parseIPv4CIDRStrict(cidr) else { return false }
                let mask: UInt32 = (c.prefixLen == 0) ? 0 : (~UInt32(0) << UInt32(32 - c.prefixLen))
                return (a.address & mask) == (c.address & mask)
            }
            for ip in plan.includeProbes {
                XCTAssertTrue(includes.contains { ipv4InCIDR(ip, $0) }, "Trial \(trial): \(ip) not in includes \(includes)")
                XCTAssertFalse(excludes.contains { ipv4InCIDR(ip, $0) }, "Trial \(trial): \(ip) landed in excludes \(excludes)")
            }
            for ip in plan.excludeProbes {
                XCTAssertTrue(excludes.contains { ipv4InCIDR(ip, $0) }, "Trial \(trial): \(ip) not in excludes \(excludes)")
            }
        }
    }

    // MARK: - T124-T127 (AUD4-LNX-03, AUD4-LNX-04): Journal identity preservation & DNS baseline confirmation

    func testT124T125T126JournalPreservesIdentityAcrossPhasesAndRejectsLegacyMissingIDs() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ocvpn-t124-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let journalPath = dir.appendingPathComponent("net-journal.json").path

        let runner = ScriptedLinuxRunner()
        let hostID = MutableHostID()
        let exec = LinuxCoexistenceSystemExecutor(
            commandRunner: runner,
            ipExecutable: "/sbin/ip",
            resolvectlExecutable: "/usr/bin/resolvectl",
            hostIdentityProvider: hostID
        )
        let journal = HelperNetworkJournalStore(filePath: journalPath, expectedOwnerUID: nil)
        let applier = CoexistenceNetworkApplier(executor: exec, journal: journal)
        let sid = UUID()
        let policy = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true,
            interfaceName: "ocvpn0",
            ipv4Address: TestNetworkFixtures.tunnelIPv4,
            peerAddress: TestNetworkFixtures.externalPeerIPv4,
            ipv4Includes: [TestNetworkFixtures.corpNetA],
            dnsServers: [TestNetworkFixtures.corpDNSIPv4],
            splitDNSDomains: [TestNetworkFixtures.corpDomain],
            dnsServerRoutes: [TestNetworkFixtures.corpDNSRoute]
        )

        if case .failure(let err) = applier.apply(sessionID: sid, ownerUID: 1000, policy: policy) {
            return XCTFail("Apply failed: \(err.error.displayMessage)")
        }

        // T124: Reload journal from disk and confirm ALL identity fields survived pending -> applied!
        let reloaded = HelperNetworkJournalStore(filePath: journalPath, expectedOwnerUID: nil)
        let entries = reloaded.entries(for: sid)
        XCTAssertFalse(entries.isEmpty)
        for entry in entries {
            XCTAssertEqual(entry.bootID, hostID.bootID)
            XCTAssertEqual(entry.networkNamespaceID, hostID.netns)
            XCTAssertEqual(entry.interfaceIndex, hostID.ifindices["ocvpn0"])
            XCTAssertEqual(entry.phase, HelperJournalPhase.applied.rawValue)
            if entry.kind == .route {
                XCTAssertEqual(entry.routeTable, "main")
            }
            if entry.kind == .splitDNS {
                XCTAssertNotNil(entry.initialDNSBaseline)
            }
        }

        // T125: Reconnect adding a new route preserves identity on both existing and new entries
        let policy2 = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true,
            interfaceName: "ocvpn0",
            ipv4Address: TestNetworkFixtures.tunnelIPv4,
            peerAddress: TestNetworkFixtures.externalPeerIPv4,
            ipv4Includes: [TestNetworkFixtures.corpNetA, TestNetworkFixtures.corpNetB],
            dnsServers: [TestNetworkFixtures.corpDNSIPv4],
            splitDNSDomains: [TestNetworkFixtures.corpDomain],
            dnsServerRoutes: [TestNetworkFixtures.corpDNSRoute]
        )
        if case .failure(let err) = applier.reconcileReconnect(sessionID: sid, ownerUID: 1000, previousPolicy: policy, newPolicy: policy2) {
            return XCTFail("Reconnect failed: \(err.error.displayMessage)")
        }
        let afterReconnect = HelperNetworkJournalStore(filePath: journalPath, expectedOwnerUID: nil).entries(for: sid)
        XCTAssertTrue(afterReconnect.contains { $0.target == TestNetworkFixtures.corpNetB && $0.interfaceIndex == hostID.ifindices["ocvpn0"] && $0.routeTable == "main" })

        // T126a: Legacy entry WITHOUT identity fields MUST NOT be deleted
        let legacySID = UUID()
        _ = reloaded.append(HelperNetworkJournalEntry(
            sessionID: legacySID,
            ownerUID: 1000,
            interfaceName: "ocvpn0",
            interfaceIPv4: TestNetworkFixtures.tunnelIPv4,
            interfaceIPv6: nil,
            gateway: nil,
            family: "ipv4",
            kind: .route,
            target: TestNetworkFixtures.corpNetA,
            expectedState: "ocvpn0",
            existedBefore: false,
            phase: HelperJournalPhase.applied.rawValue
        ))
        let legacyWarnings = CoexistenceNetworkApplier(executor: exec, journal: reloaded).rollback(sessionID: legacySID, ownerUID: 1000)
        XCTAssertFalse(legacyWarnings.isEmpty, "Legacy entry missing bootID/netns/ifindex/routeTable must defer deletion")
        XCTAssertFalse(reloaded.entries(for: legacySID).isEmpty)

        // T126b: Reused ifindex prevents cleanup of original session
        hostID.ifindices["ocvpn0"] = 999
        let reusedWarnings = applier.rollback(sessionID: sid, ownerUID: 1000)
        XCTAssertFalse(reusedWarnings.isEmpty)
        XCTAssertFalse(journal.entries(for: sid).isEmpty)

        // Control: restored identity cleans up idempotently
        hostID.ifindices["ocvpn0"] = 7
        let cleanWarnings = applier.rollback(sessionID: sid, ownerUID: 1000)
        XCTAssertTrue(cleanWarnings.isEmpty, "Unexpected warnings: \(cleanWarnings)")
        XCTAssertTrue(journal.entries(for: sid).isEmpty)
    }

    func testT127ConfirmDNSRestoredChecksDefaultRouteAgainstBaseline() {
        let runner = ScriptedLinuxRunner()
        let exec = LinuxCoexistenceSystemExecutor(commandRunner: runner, ipExecutable: "/sbin/ip", resolvectlExecutable: "/usr/bin/resolvectl")
        exec.registerInterface("ocvpn0", forServiceKey: "svc-t127")
        let baselineFalse = LinuxDNSBaselineSnapshot(wasAbsent: false, dnsServers: [], routeOnlyDomains: [], searchDomains: [], defaultRoute: false, interfaceIndex: 7)

        // Empty lists with UNKNOWN DefaultRoute -> .unknown (never .confirmedRestored!)
        runner.dnsState["ocvpn0"] = ([], [], [], nil)
        guard case .unknown = exec.confirmDNSRestored(ifname: "ocvpn0", baseline: baselineFalse) else {
            return XCTFail("Empty lists with nil DefaultRoute must return .unknown")
        }
        // Empty lists with MISMATCHED DefaultRoute (true vs baseline false) -> .mismatch
        runner.dnsState["ocvpn0"] = ([], [], [], true)
        guard case .mismatch = exec.confirmDNSRestored(ifname: "ocvpn0", baseline: baselineFalse) else {
            return XCTFail("Empty lists with DefaultRoute mismatch must return .mismatch")
        }
        // Matching baseline -> .confirmedRestored
        runner.dnsState["ocvpn0"] = ([], [], [], false)
        XCTAssertEqual(exec.confirmDNSRestored(ifname: "ocvpn0", baseline: baselineFalse), .confirmedRestored)
        // Link with empty state and DefaultRoute=no (as reported by resolved for an existing link) -> .confirmedRestored
        runner.dnsState.removeValue(forKey: "ocvpn0")
        XCTAssertEqual(exec.confirmDNSRestored(ifname: "ocvpn0", baseline: baselineFalse), .confirmedRestored)
    }

    // MARK: - T128-T129 (AUD4-LNX-05): Sender probe uncertainty & generation-scoped termination

    func testT128AndT129SenderProbeUncertaintyAndDelayedTerminationPreservesNewGeneration() {
        final class FakeProbeBox: @unchecked Sendable {
            let lock = NSLock()
            var states: [String: LinuxHelperSessionCoordinator.DBusSenderProbeResult] = [:]
            var finalSender: String?
            var remainingProbes = 0
            var finalAction: (() -> Void)?
            func probe(_ s: String, _ uid: uid_t) -> LinuxHelperSessionCoordinator.DBusSenderProbeResult {
                lock.lock()
                let result = states[s] ?? .uncertain
                var action: (() -> Void)?
                if s == finalSender {
                    remainingProbes -= 1
                    if remainingProbes == 0 {
                        action = finalAction
                        finalAction = nil
                    }
                }
                lock.unlock()
                action?()
                return result
            }
            func onFinalProbe(sender: String, action: @escaping () -> Void) {
                lock.lock()
                finalSender = sender
                remainingProbes = 2
                finalAction = action
                lock.unlock()
            }
            func set(_ s: String, _ r: LinuxHelperSessionCoordinator.DBusSenderProbeResult) {
                lock.lock(); states[s] = r; lock.unlock()
            }
        }
        final class HoldingBackend: ShimSessionBackend, @unchecked Sendable {
            let lock = NSLock()
            var sem = DispatchSemaphore(value: 0)
            func libraryVersion() -> String { "9.12-test" }
            func create(logContext: SessionLogContext) -> OpaquePointer? {
                lock.lock(); sem = DispatchSemaphore(value: 0); lock.unlock()
                return OpaquePointer(bitPattern: 0x3457)
            }
            func connect(session: OpaquePointer, serverURL: String, protocolName: String, username: String, vpnPassword: String, authGroup: String, certData: Data?, certPassword: String, otp: String, vpncScript: String, mtu: Int32, skipVpncScript: Bool) -> ShimConnectOutcome {
                ShimConnectOutcome(status: 0, interfaceName: "ocvpn0", ipAddress: TestNetworkFixtures.tunnelIPv4, peerAddress: TestNetworkFixtures.externalPeerIPv4, routes: [TestNetworkFixtures.corpNetA])
            }
            func runMainloop(session: OpaquePointer) -> Int32 {
                lock.lock(); let s = sem; lock.unlock()
                _ = s.wait(timeout: .now() + 5.0)
                return 0
            }
            func cancel(session: OpaquePointer) -> Int32 {
                lock.lock(); let s = sem; lock.unlock()
                s.signal()
                return 0
            }
            func destroy(session: OpaquePointer, logContext: SessionLogContext) {}
        }
        let pb = FakeProbeBox()
        pb.set(":1.10", .alive)
        let backend = HoldingBackend()
        let runner = LibOpenConnectRunner(
            backend: backend,
            coexistenceApplier: CoexistenceNetworkApplier(
                executor: LinuxCoexistenceSystemExecutor(),
                journal: HelperNetworkJournalStore(filePath: nil)
            ),
            vpncScriptResolver: { .success("/bin/true") }
        )
        let coord = LinuxHelperSessionCoordinator(runner: runner, senderOwnershipProbe: { s, u in pb.probe(s, u) })
        let sid = UUID()
        let req = TypedConnectRequest(
            sessionID: sid,
            server: TestNetworkFixtures.primaryServer,
            port: 443,
            protocolName: "anyconnect",
            username: TestNetworkFixtures.username,
            authGroup: "",
            certificatePath: "",
            mtu: nil,
            routingMode: .serverDefault
        )
        let creds = TypedCredentials(vpnPassword: "pw", certPassword: "", otp: "", certificateData: nil)

        // Start session A
        let startA = coord.handleStart(request: req, credentials: creds, callerUID: 1000, sender: ":1.10")
        XCTAssertTrue(startA.ok)
        guard let genA = coord.currentBinding()?.generation else {
            return XCTFail("Expected genA binding")
        }

        // T128: Caller B with `.uncertain` probe result is refused
        pb.set(":1.11", .uncertain)
        XCTAssertFalse(coord.handleClaimActive(sessionID: sid, callerUID: 1000, sender: ":1.11").ok)
        // Caller B alive, but previous owner A is `.uncertain` -> takeover MUST be refused
        pb.set(":1.11", .alive)
        pb.set(":1.10", .uncertain)
        XCTAssertFalse(coord.handleClaimActive(sessionID: sid, callerUID: 1000, sender: ":1.11").ok)
        // Caller A proven `.absent`, B `.alive` -> takeover succeeds
        pb.set(":1.10", .absent)
        XCTAssertTrue(coord.handleClaimActive(sessionID: sid, callerUID: 1000, sender: ":1.11").ok)

        // T129: Stop A, start B with SAME UUID and NEW generation, then deliver stale termination callback for genA
        XCTAssertTrue(coord.handleStop(sessionID: sid, callerUID: 1000, sender: ":1.11").ok)
        pb.set(":1.12", .alive)
        let startB = coord.handleStart(request: req, credentials: creds, callerUID: 1000, sender: ":1.12")
        XCTAssertTrue(startB.ok)
        guard let genB = coord.currentBinding()?.generation else {
            return XCTFail("Expected genB binding")
        }
        XCTAssertNotEqual(genA, genB)
        runner.onSessionTerminated?(sid, genA)
        XCTAssertEqual(coord.currentBinding()?.generation, genB, "Delayed termination of genA must NOT clear genB binding")
        XCTAssertEqual(coord.currentBinding()?.sender, ":1.12")
        // T142: The caller disappears during the final authorization probe.
        pb.set(":1.12", .absent)
        pb.set(":1.13", .alive)
        pb.onFinalProbe(sender: ":1.13") {
            coord.handleClientVanished(sender: ":1.13")
        }
        XCTAssertFalse(coord.handleClaimActive(sessionID: sid, callerUID: 1000, sender: ":1.13").ok)
        XCTAssertEqual(coord.currentBinding()?.generation, genB)

        // T140: Complete the old session after ClaimActive captured its binding.
        pb.set(":1.14", .alive)
        pb.onFinalProbe(sender: ":1.14") {
            XCTAssertTrue(coord.handleStop(sessionID: sid, callerUID: 1000, sender: ":1.12").ok)
        }
        XCTAssertFalse(coord.handleClaimActive(sessionID: sid, callerUID: 1000, sender: ":1.14").ok)
        XCTAssertNil(coord.currentBinding())

        // T141: A new generation with the same ID appears before ClaimActive commits.
        pb.set(":1.15", .alive)
        XCTAssertTrue(coord.handleStart(request: req, credentials: creds, callerUID: 1000, sender: ":1.15").ok)
        pb.set(":1.15", .absent)
        pb.set(":1.16", .alive)
        pb.set(":1.17", .alive)
        pb.onFinalProbe(sender: ":1.16") {
            XCTAssertTrue(coord.handleStop(sessionID: sid, callerUID: 1000, sender: ":1.15").ok)
            XCTAssertTrue(coord.handleStart(request: req, credentials: creds, callerUID: 1000, sender: ":1.17").ok)
        }
        XCTAssertFalse(coord.handleClaimActive(sessionID: sid, callerUID: 1000, sender: ":1.16").ok)
        XCTAssertEqual(coord.currentBinding()?.sender, ":1.17")
        XCTAssertTrue(coord.handleStop(sessionID: sid, callerUID: 1000, sender: ":1.17").ok)
        XCTAssertNil(coord.currentBinding())
    }

    // MARK: - T130-T132 (AUD4-LNX-06..08): Mutating readError, probe budget/context, poll handoff A->B

    func testT130MutatingCommandReadErrorReReadsSnapshotInsteadOfBlindlyRemovingJournal() {
        final class ReadErrorMutatingRunner: LinuxCommandExecuting, @unchecked Sendable {
            let backing = ScriptedLinuxRunner()
            var failRouteAddReadError = true
            var actuallyAddedRoute = true
            func run(executable: String, arguments: [String], timeoutSeconds: TimeInterval) -> BoundedProcessResult {
                if failRouteAddReadError && executable.hasSuffix("/ip") && arguments.contains("route") && arguments.contains("add") {
                    if actuallyAddedRoute {
                        _ = backing.run(executable: executable, arguments: arguments, timeoutSeconds: timeoutSeconds)
                    }
                    return BoundedProcessResult(exitCode: 0, stdout: "", stderr: "", timedOut: false, stdoutReadError: "EIO", launchError: nil)
                }
                return backing.run(executable: executable, arguments: arguments, timeoutSeconds: timeoutSeconds)
            }
        }
        let r = ReadErrorMutatingRunner()
        let hostID = MutableHostID()
        let exec = LinuxCoexistenceSystemExecutor(commandRunner: r, ipExecutable: "/sbin/ip", resolvectlExecutable: "/usr/bin/resolvectl", hostIdentityProvider: hostID)
        let journal = HelperNetworkJournalStore(filePath: nil)
        let applier = CoexistenceNetworkApplier(executor: exec, journal: journal)
        let sid = UUID()
        let policy = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly,
            preservePrimaryDefaultRoute: true,
            interfaceName: "ocvpn0",
            ipv4Address: TestNetworkFixtures.tunnelIPv4,
            peerAddress: TestNetworkFixtures.externalPeerIPv4,
            ipv4Includes: [TestNetworkFixtures.corpNetA]
        )
        let res = applier.apply(sessionID: sid, ownerUID: 1000, policy: policy)
        guard case .failure = res else { return XCTFail("Exit 0 with stdoutReadError must NOT report success") }
        XCTAssertTrue(journal.entries(for: sid).contains { $0.target == TestNetworkFixtures.corpNetA && $0.phase == HelperJournalPhase.pending.rawValue }, "When route actually applied despite EIO, pending entry MUST stay in journal")
    }

    func testT131LargeTableBudgetCancellationAndPacketContext() {
        let manyIncludes = (0..<40).map { "10.200.\($0 * 2).0/24" }
        let plan = LinuxPolicyRoutingInspector.deriveProbePlan(includes: manyIncludes, excludes: [], observedRoutes: [], maxProbes: 32)
        XCTAssertEqual(plan.includeProbes.count, 32)
        XCTAssertNotNil(plan.incompleteReason, "Exceeding 32 probe limit must report incompleteReason")

        let cancelledPlan = LinuxPolicyRoutingInspector.deriveProbePlan(includes: manyIncludes, excludes: [], observedRoutes: [], maxProbes: 32, isCancelled: { true })
        XCTAssertTrue(cancelledPlan.includeProbes.isEmpty)
        XCTAssertNotNil(cancelledPlan.incompleteReason)

        let runner = ScriptedLinuxRunner()
        let inspector = LinuxPolicyRoutingInspector(commandRunner: runner, ipExecutable: "/sbin/ip")
        _ = inspector.checkCompatibility(
            ownInterface: "ocvpn0",
            peerAddress: TestNetworkFixtures.externalPeerIPv4,
            userUID: 1000,
            includeProbeDestinations: [TestNetworkFixtures.corpNetA],
            sourceIPv4: TestNetworkFixtures.tunnelIPv4,
            fwmark: 42
        )
        let userProbeCall = runner.calls.first { $0.contains("get") && $0.contains("uid") && $0.contains("1000") }
        XCTAssertNotNil(userProbeCall)
        XCTAssertTrue(userProbeCall?.contains("from") == true && userProbeCall?.contains("mark") == true, "User probes must pass from/mark/uid context: \(String(describing: userProbeCall))")
    }

    func testT135MixedFamilyProbeIdentity() {
        let inputs = ["192.0.2.1/32", "::c000:201/128"]
        for includes in [inputs, Array(inputs.reversed())] {
            let plan = LinuxPolicyRoutingInspector.deriveProbePlan(includes: includes, excludes: [], observedRoutes: [])
            XCTAssertEqual(Set(plan.includeProbes.compactMap { SessionPolicyCalculator.normalizeIPAddress($0)?.canonical }), Set(["192.0.2.1", "::c000:201"].compactMap { SessionPolicyCalculator.normalizeIPAddress($0)?.canonical }))
            XCTAssertNil(plan.incompleteReason)
        }
        let limited = LinuxPolicyRoutingInspector.deriveProbePlan(includes: inputs, excludes: [], observedRoutes: [], maxProbes: 1)
        XCTAssertNotNil(limited.incompleteReason)
    }

    func testT136MixedFamilyExclusionIdentity() {
        let excludes = ["192.0.2.1/32", "::c000:201/128"]
        let plan = LinuxPolicyRoutingInspector.deriveProbePlan(includes: ["192.0.2.0/24", "::c000:200/120"], excludes: excludes + excludes, observedRoutes: [])
        XCTAssertEqual(Set(plan.excludeProbes.compactMap { SessionPolicyCalculator.normalizeIPAddress($0)?.canonical }), Set(["192.0.2.1", "::c000:201"].compactMap { SessionPolicyCalculator.normalizeIPAddress($0)?.canonical }))
        XCTAssertNil(plan.incompleteReason)
    }

    func testT137SeededMixedFamilySingletons() {
        var seed: UInt64 = 0x135148
        for _ in 0..<32 {
            seed = seed &* 6364136223846793005 &+ 1
            let last = Int((seed >> 32) % 254) + 1
            let v4 = "192.0.2.\(last)"
            let v6 = "::c000:\(String(512 + last, radix: 16))"
            let plan = LinuxPolicyRoutingInspector.deriveProbePlan(
                includes: [v4 + "/32", v6 + "/128"], excludes: [], observedRoutes: []
            )
            let expected = [v4, v6].compactMap { SessionPolicyCalculator.normalizeIPAddress($0)?.canonical }
            XCTAssertEqual(Set(plan.includeProbes.compactMap { SessionPolicyCalculator.normalizeIPAddress($0)?.canonical }), Set(expected))
            XCTAssertNil(plan.incompleteReason)
        }
    }

    func testT147MutatingCommandsRejectAllStreamFaults() {
        final class FaultRunner: LinuxCommandExecuting, @unchecked Sendable {
            let backing = ScriptedLinuxRunner()
            let fault: Int
            init(_ fault: Int) { self.fault = fault }
            func run(executable: String, arguments: [String], timeoutSeconds: TimeInterval) -> BoundedProcessResult {
                let actual = backing.run(executable: executable, arguments: arguments, timeoutSeconds: timeoutSeconds)
                let mutation = arguments.contains("add") || arguments.contains("del") ||
                    arguments.contains("set") || arguments.contains("replace") ||
                    ["default-route", "dns", "domain", "revert"].contains(arguments.first ?? "")
                guard mutation else { return actual }
                return BoundedProcessResult(exitCode: 0, stdout: "", stderr: "", timedOut: false,
                    stdoutTruncated: fault == 0, stderrTruncated: fault == 1,
                    stdoutReadError: fault == 2 ? "EIO" : nil,
                    stderrReadError: fault == 3 ? "EIO" : nil, launchError: nil)
            }
        }
        for fault in 0..<4 {
            let runner = FaultRunner(fault)
            let exec = LinuxCoexistenceSystemExecutor(commandRunner: runner, ipExecutable: "/sbin/ip", resolvectlExecutable: "/usr/bin/resolvectl")
            exec.registerInterface("ocvpn0", forServiceKey: "test-service")
            let results = [
                exec.configureInterface(name: "ocvpn0", ipv4: TestNetworkFixtures.tunnelIPv4, ipv6: nil, peerAddress: nil, mtu: nil),
                exec.addRoute(cidr: TestNetworkFixtures.corpNetA, family: .ipv4, interfaceName: "ocvpn0"),
                exec.deleteRoute(cidr: TestNetworkFixtures.corpNetA, family: .ipv4, interfaceName: "ocvpn0"),
                exec.setSplitDNS(serviceKey: "test-service", servers: [TestNetworkFixtures.corpDNSIPv4], matchDomains: [TestNetworkFixtures.corpDomain])
            ]
            for result in results {
                if case .success = result { XCTFail("Mutation falsely succeeded with stream fault \(fault)") }
            }
        }
    }

    func testT145ExpiredLargeProbePlan() {
        let routes = (0..<3000).map { index in
            RouteEntry(destination: "2001:db8:\(String(index, radix: 16))::/48", gateway: "::", flags: "U", interfaceName: "ocvpn0", addressFamily: .ipv6)
        }
        let plan = LinuxPolicyRoutingInspector.deriveProbePlan(includes: ["2001:db8::/32"], excludes: [], observedRoutes: routes, deadlineUptimeNs: 0)
        XCTAssertNotNil(plan.incompleteReason)
        XCTAssertTrue(plan.includeProbes.isEmpty)
    }

    func testT138TransportAndUserLookupsUseSeparateUIDs() {
        let runner = ScriptedLinuxRunner()
        let inspector = LinuxPolicyRoutingInspector(commandRunner: runner, ipExecutable: "/sbin/ip")
        _ = inspector.checkCompatibility(ownInterface: "ocvpn0", peerAddress: TestNetworkFixtures.externalPeerIPv4,
            userUID: 1000, includeProbeDestinations: [TestNetworkFixtures.corpNetA])
        let peer = runner.calls.first { $0.contains("get") && $0.contains(TestNetworkFixtures.externalPeerIPv4) }
        XCTAssertEqual(peer?.suffix(2), ["uid", "0"])
        XCTAssertTrue(runner.calls.contains { $0.contains("get") && $0.suffix(2) == ["uid", "1000"] })
    }

    func testT139UnconfirmedSourceAndMarkRulesFailClosed() {
        let runner = ScriptedLinuxRunner()
        runner.rules4 += "\n100: from 192.0.2.0/24 lookup main\n101: from all fwmark 0x2 lookup main"
        let inspector = LinuxPolicyRoutingInspector(commandRunner: runner, ipExecutable: "/sbin/ip")
        let conflicts = inspector.checkCompatibility(ownInterface: "ocvpn0", userUID: 1000)
        XCTAssertEqual(conflicts.filter { $0.kind == "incomplete" && $0.target.hasPrefix("context:") }.count, 2)
    }

    func testT143ReusedDNSLinkCannotBeReverted() {
        let runner = ScriptedLinuxRunner()
        runner.dnsState["ocvpn0"] = ([TestNetworkFixtures.corpDNSIPv4], [TestNetworkFixtures.corpDomain], [], false)
        let exec = LinuxCoexistenceSystemExecutor(commandRunner: runner, resolvectlExecutable: "/usr/bin/resolvectl")
        let baseline = LinuxDNSBaselineSnapshot(wasAbsent: false, dnsServers: [], routeOnlyDomains: [], searchDomains: [], defaultRoute: false, interfaceIndex: 8)
        if case .success = exec.safeRevertIfOwned(ifname: "ocvpn0", expectedServers: [TestNetworkFixtures.corpDNSIPv4], expectedRouteDomains: [TestNetworkFixtures.corpDomain], expectedSearchDomains: [], expectedDefaultRoute: false, initialBaseline: baseline) {
            XCTFail("Reused link must not be reverted")
        }
        XCTAssertFalse(runner.calls.contains { $0.contains("revert") })
    }

    func testT144MissingBaselineIndexCannotConfirmRestore() {
        let runner = ScriptedLinuxRunner()
        let exec = LinuxCoexistenceSystemExecutor(commandRunner: runner)
        let baseline = LinuxDNSBaselineSnapshot(wasAbsent: false, dnsServers: [], routeOnlyDomains: [], searchDomains: [], defaultRoute: false, interfaceIndex: nil)
        guard case .unknown = exec.confirmDNSRestored(ifname: "ocvpn0", baseline: baseline) else {
            return XCTFail("Missing index must prevent confirmation")
        }
    }

    @MainActor
    func testT132PollHandoffAcrossSessionChangeAtoB() async {
        final class HandoffClient: VPNSessionClient, @unchecked Sendable {
            let lock = NSLock()
            var counts: [UUID: Int] = [:]
            let firstEntered = DispatchSemaphore(value: 0)
            let releaseFirst = DispatchSemaphore(value: 0)
            func inc(_ sid: UUID) -> Int {
                lock.lock(); defer { lock.unlock() }
                let n = (counts[sid] ?? 0) + 1
                counts[sid] = n
                return n
            }
            func count(for sid: UUID) -> Int {
                lock.lock(); defer { lock.unlock() }
                return counts[sid] ?? 0
            }
            func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
                .started(SessionStatusSnapshot(sessionID: request.sessionID, phase: .connected, isRunning: true, interfaceName: "ocvpn0", ipAddress: TestNetworkFixtures.tunnelIPv4, routes: [TestNetworkFixtures.corpNetA]))
            }
            func stopSession(sessionID: UUID) async -> Result<Void, VPNError> { .success(()) }
            func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
                let n = inc(sessionID)
                if n == 1 && counts.count == 1 {
                    firstEntered.signal()
                    await Task.detached { _ = self.releaseFirst.wait(timeout: .now() + 2.0) }.value
                }
                return .success(SessionStatusSnapshot(sessionID: sessionID, phase: .connected, isRunning: true, interfaceName: "ocvpn0", ipAddress: TestNetworkFixtures.tunnelIPv4, routes: [TestNetworkFixtures.corpNetA]))
            }
            func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> { .success(nil) }
            func healthCheck() async -> Result<String, VPNError> { .success("OK (\(VPNHelperConstants.helperCapabilitiesToken))") }
        }
        struct OkVerifier: TunnelVerifierProtocol {
            func verifyTunnel(policy: TunnelPolicyExpectation) -> VerifiedTunnelInfo? {
                VerifiedTunnelInfo(interfaceName: "ocvpn0", ipAddress: TestNetworkFixtures.tunnelIPv4, routes: policy.includeRoutes)
            }
        }
        struct OkLogin: LoginItemServiceProtocol {
            func mainAppStatus() -> ServiceRegistrationStatus { .enabled }
            func setMainAppEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> { .success(.enabled) }
            func helperDaemonStatus() -> ServiceRegistrationStatus { .enabled }
            func setHelperDaemonEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> { .success(.enabled) }
        }
        let client = HandoffClient()
        let ctrl = VPNController(sessionClient: client, tunnelVerifier: OkVerifier(), loginItemService: OkLogin(), pollIntervalSeconds: 60.0)
        let profile = VPNProfile(name: "P", server: TestNetworkFixtures.primaryServer)
        ctrl.connect(profile: profile, vpnPassword: "pw", certPassword: "", otp: "")
        for _ in 0..<50 { if ctrl.state.isConnected { break }; try? await Task.sleep(nanoseconds: 20_000_000) }
        let sidA = try! XCTUnwrap(ctrl.currentSessionID)

        let pA = Task { @MainActor in await ctrl.pollActiveSessionOnce() }
        let entered = await Task.detached { client.firstEntered.wait(timeout: .now() + 2.0) == .success }.value
        XCTAssertTrue(entered)

        // Disconnect A & start B while poll A is still suspended
        ctrl.disconnect()
        for _ in 0..<50 { if ctrl.currentSessionID == nil { break }; try? await Task.sleep(nanoseconds: 20_000_000) }
        ctrl.connect(profile: profile, vpnPassword: "pw", certPassword: "", otp: "")
        for _ in 0..<50 { if ctrl.state.isConnected { break }; try? await Task.sleep(nanoseconds: 20_000_000) }
        let sidB = try! XCTUnwrap(ctrl.currentSessionID)
        XCTAssertNotEqual(sidA, sidB)

        // Queue burst of events for B while A is still completing -> B MUST get exactly ONE follow-up poll
        await ctrl.pollActiveSessionOnce()
        await ctrl.pollActiveSessionOnce()
        client.releaseFirst.signal()
        await pA.value
        XCTAssertGreaterThanOrEqual(client.count(for: sidA), 1)
        XCTAssertEqual(client.count(for: sidB), 1, "B must receive exactly one coalesced poll after A finishes")
    }
}

#endif
