#if !os(Windows)
import XCTest
import OpenConnectHelperLib
@testable import OpenConnectCore

final class LinuxPlatformTests: XCTestCase {
    /// T51: Pure-Swift `.strings` parser matches macOS NSDictionary loader with full RU/EN parity.
    func testT51PureSwiftStringsParserParity() {
        let sample = """
        /* Block comment */
        // Line comment
        "a.key" = "Hello \\"world\\"\\nLine 2";
        "b.key" = "Value with %@ and %d";
        """
        let parsed = L10n.parseStringsFile(sample)
        XCTAssertEqual(parsed["a.key"], "Hello \"world\"\nLine 2")
        XCTAssertEqual(parsed["b.key"], "Value with %@ and %d")

        let en = L10n.table(for: "en")
        let ru = L10n.table(for: "ru")
        XCTAssertGreaterThanOrEqual(en.count, 160)
        XCTAssertEqual(Set(en.keys), Set(ru.keys))
        XCTAssertNotNil(en["portability.exportWarning"])
        XCTAssertNotNil(ru["portability.importWarning"])
    }

    /// T52: XDG atomic profile storage writes 0700 dir / 0600 file, preserves corrupted backup, and round-trips journal.
    @MainActor
    func testT52XDGFileProfilePersistencePermissionsAndBackup() async throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ocvpn-xdg-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let persistence = XDGFileProfilePersistence(directoryURL: tmpDir)
        let secrets = InMemorySecretStore()
        let store = ProfileStore(persistence: persistence, secretStore: secrets)
        var profile = store.selectedProfile!
        profile.name = "Ubuntu Corp"
        profile.server = TestNetworkFixtures.primaryServer
        profile.username = TestNetworkFixtures.username
        profile.routingMode = .serverRoutesOnly
        XCTAssertNoThrow(try store.save(profile: profile, vpnPassword: "pw", certPassword: "").get())

        // Verify directory 0700 and file 0600 permissions
        let dirAttrs = try FileManager.default.attributesOfItem(atPath: tmpDir.path)
        let fileAttrs = try FileManager.default.attributesOfItem(atPath: persistence.fileURL.path)
        XCTAssertEqual((dirAttrs[.posixPermissions] as? NSNumber)?.intValue, 0o700)
        XCTAssertEqual((fileAttrs[.posixPermissions] as? NSNumber)?.intValue, 0o600)

        // Ensure plaintext password is never written to profiles.json
        let rawText = try String(contentsOf: persistence.fileURL, encoding: .utf8)
        XCTAssertFalse(rawText.contains("pw"))

        // Reload in fresh store instance
        let reloaded = ProfileStore(persistence: persistence, secretStore: secrets)
        XCTAssertEqual(reloaded.selectedProfile?.name, "Ubuntu Corp")
        XCTAssertEqual(reloaded.selectedProfile?.server, TestNetworkFixtures.primaryServer)

        // Journal round-trip
        let jBytes = Data("{\"ok\":true}".utf8)
        XCTAssertNoThrow(try persistence.saveJournalData(jBytes).get())
        XCTAssertEqual(persistence.loadJournalData(), jBytes)
        XCTAssertNoThrow(try persistence.saveJournalData(nil).get())
        XCTAssertNil(persistence.loadJournalData())

        // Corrupted file creates backup without overwriting original
        try Data("not-valid-json".utf8).write(to: persistence.fileURL)
        let broken = ProfileStore(persistence: persistence, secretStore: secrets)
        XCTAssertEqual(broken.metadataState, .corrupted)
        XCTAssertTrue(FileManager.default.fileExists(atPath: persistence.corruptedBackupURL.path))
    }

    /// T53: Cross-OS export/import strips secrets, cert paths, context bindings, and backup consent.
    func testT53ProfilePortabilityStripsSensitiveFieldsAndRevalidates() throws {
        var profile = VPNProfile(
            name: "Portable",
            server: TestNetworkFixtures.primaryServer,
            backupServer: TestNetworkFixtures.backupServer,
            port: 443,
            protocolName: "anyconnect",
            username: TestNetworkFixtures.username,
            authGroup: "staff",
            certificatePath: "/opt/local-cert/client.p12",
            mtu: "1300",
            rememberPasswords: true,
            routingMode: .customRoutes,
            customIncludeRoutes: [TestNetworkFixtures.corpNetA],
            customExcludeRoutes: [TestNetworkFixtures.corpNetAExclude24],
            customDNSDomains: [TestNetworkFixtures.corpDomain],
            allowExtraDNSServerRoutes: false,
            savedCredentialContext: "bound-context",
            backupCredentialsConfirmed: true,
            backupConsentContext: "bound-context",
            secretVersion: UUID()
        )
        profile.confirmBackupCredentialsForCurrentContext()

        guard case .success(let exported) = ProfilePortability.exportProfiles([profile]) else {
            return XCTFail("Expected export success")
        }
        let jsonStr = try XCTUnwrap(String(data: exported.data, encoding: .utf8))
        XCTAssertFalse(jsonStr.contains("client.p12"))
        XCTAssertFalse(jsonStr.contains("savedCredentialContext"))
        XCTAssertFalse(jsonStr.contains("secretVersion"))
        XCTAssertFalse(jsonStr.contains("backupCredentialsConfirmed"))
        XCTAssertFalse(jsonStr.contains("backupConsentContext"))
        XCTAssertFalse(exported.warning.isEmpty)

        guard case .success(let imported) = ProfilePortability.importProfiles(from: exported.data) else {
            return XCTFail("Expected import success")
        }
        XCTAssertEqual(imported.importedProfiles.count, 1)
        let p = imported.importedProfiles[0]
        XCTAssertNotEqual(p.id, profile.id)
        XCTAssertEqual(p.server, TestNetworkFixtures.primaryServer)
        XCTAssertEqual(p.certificatePath, "")
        XCTAssertNil(p.secretVersion)
        XCTAssertNil(p.savedCredentialContext)
        XCTAssertFalse(p.backupCredentialsConfirmed)
        XCTAssertNil(p.backupConsentContext)
        XCTAssertFalse(p.isBackupCredentialsConsentValid)
        XCTAssertFalse(imported.warnings.isEmpty)
    }

    /// T54: XDG autostart writes/removes `.desktop` file safely and rejects unsafe executable paths.
    func testT54LinuxAutostartManagerToggleAndPathValidation() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ocvpn-autostart-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let mgr = LinuxAutostartManager(autostartDirectoryURL: tmpDir, executablePath: "/usr/bin/tunvireo-vpn")
        XCTAssertEqual(mgr.mainAppStatus(), .notRegistered)
        guard case .success(.enabled) = mgr.setMainAppEnabled(true) else {
            return XCTFail("Expected XDG autostart enable success")
        }
        XCTAssertEqual(mgr.mainAppStatus(), .enabled)
        let content = try String(contentsOf: mgr.desktopFileURL, encoding: .utf8)
        XCTAssertTrue(content.contains("Exec=/usr/bin/tunvireo-vpn"))

        guard case .success(.notRegistered) = mgr.setMainAppEnabled(false) else {
            return XCTFail("Expected XDG autostart disable success")
        }
        XCTAssertEqual(mgr.mainAppStatus(), .notRegistered)

        let badMgr = LinuxAutostartManager(autostartDirectoryURL: tmpDir, executablePath: "/usr/bin/bad\nExec=/bin/sh")
        if case .success = badMgr.setMainAppEnabled(true) {
            XCTFail("Expected newline in executablePath to be rejected")
        }
    }

    /// T55: `LinuxRouteTableParser` parses synthetic `ip -4/-6 route` and `ip -o addr show`.
    func testT55LinuxRouteAndAddressParsers() {
        let r4Text = """
        default via \(TestNetworkFixtures.secondVPNGatewayIPv4) dev tun0 proto static metric 50
        \(TestNetworkFixtures.corpNetA) dev ocvpn0 scope link
        \(TestNetworkFixtures.corpHost32Bare) via \(TestNetworkFixtures.tunnelIPv4) dev ocvpn0
        blackhole \(TestNetworkFixtures.corpNetB)
        """
        let r4 = LinuxRouteTableParser.parseIPRoutes(r4Text, family: .ipv4)
        XCTAssertEqual(r4.count, 3)
        XCTAssertEqual(r4[0].destination, "default")
        XCTAssertEqual(r4[0].gateway, TestNetworkFixtures.secondVPNGatewayIPv4)
        XCTAssertEqual(r4[0].interfaceName, "tun0")
        XCTAssertEqual(r4[1].destination, TestNetworkFixtures.corpNetA)
        XCTAssertEqual(r4[2].destination, TestNetworkFixtures.corpHost32)

        let r6Text = """
        default via \(TestNetworkFixtures.secondVPNGatewayIPv6) dev tun0 metric 1024
        \(TestNetworkFixtures.corpIPv6Net) dev ocvpn0 metric 256
        """
        let r6 = LinuxRouteTableParser.parseIPRoutes(r6Text, family: .ipv6)
        XCTAssertEqual(r6.count, 2)
        XCTAssertEqual(r6[0].addressFamily, .ipv6)

        let addrText = """
        5: ocvpn0    inet \(TestNetworkFixtures.tunnelIPv4)/32 scope global ocvpn0
        5: ocvpn0    inet6 \(TestNetworkFixtures.tunnelIPv6)/128 scope global
        """
        let addrs = LinuxRouteTableParser.parseIPAddresses(addrText)
        XCTAssertEqual(addrs.ipv4, [TestNetworkFixtures.tunnelIPv4])
        XCTAssertEqual(addrs.ipv6, [TestNetworkFixtures.tunnelIPv6])

        let routeGet = LinuxRouteTableParser.parseIPRouteGet(
            "\(TestNetworkFixtures.externalPeerIPv4) via \(TestNetworkFixtures.secondVPNGatewayIPv4) dev tun0 table 51820 src \(TestNetworkFixtures.tunnelIPv4)"
        )
        XCTAssertEqual(routeGet?.interfaceName, "tun0")
        XCTAssertEqual(routeGet?.gateway, TestNetworkFixtures.secondVPNGatewayIPv4)
        XCTAssertEqual(routeGet?.table, "51820")
    }

    /// T56: Policy routing rules (`fwmark`, `uidrange`, `prohibit` Kill Switch) are detected and refused safely.
    func testT56LinuxPolicyRoutingAndKillSwitchDetection() {
        let rules = LinuxRouteTableParser.parseIPRules("""
        0:      from all lookup local
        5210:   from all fwmark 0xca6c lookup 51820
        5230:   not from all fwmark 0xca6c prohibit
        32766:  from all lookup main
        32767:  from all lookup default
        """, family: .ipv4)
        XCTAssertEqual(rules.count, 5)
        let custom = rules.filter(\.isCustomPolicyRule)
        XCTAssertEqual(custom.count, 2)
        XCTAssertTrue(custom.contains { $0.isKillSwitchAction })
    }

    /// T57: `LinuxResolvedParser` parses `resolvectl status` route-only `~domain` and detects foreign hijacks.
    func testT57LinuxResolvectlParser() {
        let output = """
        Link 2 (eth0)
        Default Route: yes
        DNS Servers: \(TestNetworkFixtures.lanGatewayIPv4)
        Link 7 (ocvpn0)
        Default Route: no
        DNS Servers: \(TestNetworkFixtures.corpDNSIPv4)
        DNS Domain: ~\(TestNetworkFixtures.corpDomain)
        """
        let links = LinuxResolvedParser.parseResolvectlLinks(output)
        XCTAssertEqual(links.count, 2)
        XCTAssertEqual(links[0].defaultRoute, true)
        XCTAssertEqual(links[1].defaultRoute, false)
        XCTAssertEqual(links[1].routeOnlyDomains, [TestNetworkFixtures.corpDomain])

        let entries = LinuxResolvedParser.parseResolvectlStatus(output)
        XCTAssertTrue(entries.contains { $0.matchDomain == TestNetworkFixtures.corpDomain && $0.interfaceName == "ocvpn0" })
        XCTAssertTrue(entries.contains { $0.matchDomain == nil && $0.interfaceName == "eth0" })
    }

    /// T58 & T59: `LinuxCoexistenceSystemExecutor` full apply / diff-reconnect / rollback via mock runner,
    /// unsafe interface rejection, and external DNS modification guard.
    func testT58AndT59LinuxExecutorApplyReconnectRollbackAndGuards() {
        final class MockLinuxRunner: LinuxCommandExecuting, @unchecked Sendable {
            let lock = NSLock()
            var commands: [[String]] = []
            var routes4: [String] = ["default via \(TestNetworkFixtures.secondVPNGatewayIPv4) dev tun0"]
            var routes6: [String] = []
            var linkDNS: [String: (servers: [String], domains: [String], defaultRoute: Bool)] = [:]
            var customRuleLine = ""
            var externalTamperDNS = false

            func run(executable: String, arguments: [String], timeoutSeconds: TimeInterval) -> BoundedProcessResult {
                lock.lock()
                defer { lock.unlock() }
                commands.append([executable] + arguments)
                if executable == "/sbin/ip" {
                    if arguments.starts(with: ["-4", "route", "get"]) && arguments.count >= 4 {
                        let dest = arguments[3]
                        let snap = RouteTableSnapshot(entries: LinuxRouteTableParser.parseIPRoutes(routes4.joined(separator: "\n"), family: .ipv4))
                        let iface = snap.effectiveInterface(forDestination: dest) ?? "tun0"
                        let gw = (iface == "tun0") ? "via \(TestNetworkFixtures.secondVPNGatewayIPv4) " : ""
                        return BoundedProcessResult(exitCode: 0, stdout: "\(dest) \(gw)dev \(iface) table main src \(TestNetworkFixtures.tunnelIPv4)", stderr: "", timedOut: false, launchError: nil)
                    }
                    if arguments.starts(with: ["-4", "route", "show", "table"]) || arguments.starts(with: ["-6", "route", "show", "table"]) {
                        if arguments.starts(with: ["-4", "route", "show", "table", "main"]) {
                            return BoundedProcessResult(exitCode: 0, stdout: routes4.joined(separator: "\n"), stderr: "", timedOut: false, launchError: nil)
                        }
                        if arguments.starts(with: ["-6", "route", "show", "table", "main"]) {
                            return BoundedProcessResult(exitCode: 0, stdout: routes6.joined(separator: "\n"), stderr: "", timedOut: false, launchError: nil)
                        }
                        return BoundedProcessResult(exitCode: 0, stdout: "", stderr: "", timedOut: false, launchError: nil)
                    }
                    if arguments == ["-4", "rule", "show"] || arguments == ["-6", "rule", "show"] {
                        let out = arguments[0] == "-4" && !customRuleLine.isEmpty ? customRuleLine : "0:\tfrom all lookup local\n32766:\tfrom all lookup main"
                        return BoundedProcessResult(exitCode: 0, stdout: out, stderr: "", timedOut: false, launchError: nil)
                    }
                    if arguments.starts(with: ["-o", "addr", "show", "dev"]) {
                        return BoundedProcessResult(exitCode: 0, stdout: "5: ocvpn0 inet \(TestNetworkFixtures.tunnelIPv4)/32 scope global ocvpn0", stderr: "", timedOut: false, launchError: nil)
                    }
                    if arguments.starts(with: ["-4", "route", "add"]) {
                        let cidr = arguments[3]
                        let dev = arguments[5]
                        routes4.append("\(cidr) dev \(dev)")
                        return BoundedProcessResult(exitCode: 0, stdout: "", stderr: "", timedOut: false, launchError: nil)
                    }
                    if arguments.starts(with: ["-4", "route", "del"]) {
                        let cidr = arguments[3]
                        routes4.removeAll { $0.hasPrefix("\(cidr) ") }
                        return BoundedProcessResult(exitCode: 0, stdout: "", stderr: "", timedOut: false, launchError: nil)
                    }
                    return BoundedProcessResult(exitCode: 0, stdout: "", stderr: "", timedOut: false, launchError: nil)
                }
                if executable == "/usr/bin/resolvectl" {
                    if arguments == ["status"] {
                        var lines: [String] = ["Global"]
                        for (idx, kv) in linkDNS.enumerated() {
                            lines.append("Link \(idx + 10) (\(kv.key))")
                            lines.append("Default Route: \(kv.value.defaultRoute ? "yes" : "no")")
                            if !kv.value.servers.isEmpty { lines.append("DNS Servers: \(kv.value.servers.joined(separator: " "))") }
                            if !kv.value.domains.isEmpty { lines.append("DNS Domain: \(kv.value.domains.map { "~\($0)" }.joined(separator: " "))") }
                        }
                        return BoundedProcessResult(exitCode: 0, stdout: lines.joined(separator: "\n"), stderr: "", timedOut: false, launchError: nil)
                    }
                    if arguments.count == 2 && arguments[0] == "status" {
                        let dev = arguments[1]
                        if externalTamperDNS {
                            return BoundedProcessResult(exitCode: 0, stdout: "Link 7 (\(dev))\nDefault Route: yes\nDNS Servers: \(TestNetworkFixtures.rogueDNSIPv4)\nDNS Domain: ~\(TestNetworkFixtures.corpDomain)", stderr: "", timedOut: false, launchError: nil)
                        }
                        guard let st = linkDNS[dev] else {
                            return BoundedProcessResult(exitCode: 0, stdout: "Link 7 (\(dev))\nDefault Route: no", stderr: "", timedOut: false, launchError: nil)
                        }
                        return BoundedProcessResult(exitCode: 0, stdout: "Link 7 (\(dev))\nDefault Route: \(st.defaultRoute ? "yes" : "no")\nDNS Servers: \(st.servers.joined(separator: " "))\nDNS Domain: \(st.domains.map { "~\($0)" }.joined(separator: " "))", stderr: "", timedOut: false, launchError: nil)
                    }
                    if arguments.starts(with: ["dns"]) {
                        let dev = arguments[1]
                        var cur = linkDNS[dev] ?? ([], [], false)
                        cur.servers = Array(arguments.dropFirst(2))
                        linkDNS[dev] = cur
                        return BoundedProcessResult(exitCode: 0, stdout: "", stderr: "", timedOut: false, launchError: nil)
                    }
                    if arguments.starts(with: ["domain"]) {
                        let dev = arguments[1]
                        var cur = linkDNS[dev] ?? ([], [], false)
                        cur.domains = arguments.dropFirst(2).map { $0.hasPrefix("~") ? String($0.dropFirst()) : $0 }
                        linkDNS[dev] = cur
                        return BoundedProcessResult(exitCode: 0, stdout: "", stderr: "", timedOut: false, launchError: nil)
                    }
                    if arguments.starts(with: ["default-route"]) {
                        let dev = arguments[1]
                        var cur = linkDNS[dev] ?? ([], [], false)
                        cur.defaultRoute = (arguments[2] == "yes")
                        linkDNS[dev] = cur
                        return BoundedProcessResult(exitCode: 0, stdout: "", stderr: "", timedOut: false, launchError: nil)
                    }
                    if arguments.starts(with: ["revert"]) {
                        linkDNS.removeValue(forKey: arguments[1] == "7" ? "ocvpn0" : arguments[1])
                        return BoundedProcessResult(exitCode: 0, stdout: "", stderr: "", timedOut: false, launchError: nil)
                    }
                }
                return BoundedProcessResult(exitCode: 1, stdout: "", stderr: "unexpected command", timedOut: false, launchError: nil)
            }
        }

        struct FixedHostID: LinuxHostIdentityProviding {
            func currentIdentity() -> LinuxHostIdentity { LinuxHostIdentity(bootID: "boot-t58", networkNamespaceID: "net:[4026531992]") }
            func interfaceIndex(for interfaceName: String) -> Int? { interfaceName == "ocvpn0" ? 7 : nil }
        }
        let mock = MockLinuxRunner()
        let exec = LinuxCoexistenceSystemExecutor(commandRunner: mock, ipExecutable: "/sbin/ip", resolvectlExecutable: "/usr/bin/resolvectl", hostIdentityProvider: FixedHostID())
        let journal = HelperNetworkJournalStore(filePath: nil)
        let applier = CoexistenceNetworkApplier(executor: exec, journal: journal)
        let sid = UUID()

        // Unsafe interface name rejected
        if case .success = exec.configureInterface(name: "eth0;rm", ipv4: TestNetworkFixtures.tunnelIPv4, ipv6: nil, peerAddress: nil, mtu: nil) {
            XCTFail("Unsafe Linux interface name must be rejected")
        }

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
            return XCTFail("Expected Linux coexistence apply to succeed")
        }
        XCTAssertTrue(mock.commands.contains(["/usr/bin/resolvectl", "domain", "ocvpn0", "~\(TestNetworkFixtures.corpDomain)"]))
        XCTAssertTrue(mock.commands.contains(["/usr/bin/resolvectl", "default-route", "ocvpn0", "no"]))
        XCTAssertFalse(mock.commands.flatMap { $0 }.contains("/etc/resolv.conf"))

        // T59: External tampering with DNS skips revert and preserves journal warning
        mock.externalTamperDNS = true
        let tamperWarnings = applier.rollback(sessionID: sid, ownerUID: 1000)
        XCTAssertFalse(tamperWarnings.isEmpty)
        XCTAssertFalse(mock.commands.contains { $0.contains("revert") })
        XCTAssertTrue(journal.entries(for: sid).contains { $0.kind == .splitDNS })
        XCTAssertTrue(mock.routes4.contains { $0.hasPrefix("default via \(TestNetworkFixtures.secondVPNGatewayIPv4)") })

        // Clean revert succeeds once DNS state matches journal again
        mock.externalTamperDNS = false
        let cleanWarnings = applier.rollback(sessionID: sid, ownerUID: 1000)
        XCTAssertTrue(cleanWarnings.isEmpty)
        XCTAssertTrue(mock.commands.contains(["/usr/bin/resolvectl", "revert", "7"]))
        XCTAssertTrue(journal.entries(for: sid).isEmpty)

        // Policy-routing Kill Switch blocks apply cleanly
        mock.customRuleLine = "5230:\tnot from all fwmark 0x1 prohibit"
        if case .success = applier.apply(sessionID: UUID(), ownerUID: 1000, policy: policy) {
            XCTFail("Expected Kill Switch policy rule to block Linux coexistence apply")
        }
    }
}

#endif
