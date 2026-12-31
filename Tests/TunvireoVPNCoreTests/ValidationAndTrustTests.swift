import XCTest
#if os(macOS)
import Security
#endif
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
@testable import TunvireoVPNCore

private struct FakeRouteInspector: RouteTableInspecting {
    let tableSnapshot: RouteTableSnapshot?
    func snapshot() -> RouteTableSnapshot? { tableSnapshot }
}

private struct FakeDNSInspector: DNSConfigInspecting {
    let entries: [DNSResolverEntry]?
    func resolvers() -> [DNSResolverEntry]? { entries }
}

final class ValidationAndTrustTests: XCTestCase {
    func testValidProfilePasses() {
        let profile = VPNProfile(
            name: "Test",
            server: "vpn.example.test",
            port: 443,
            protocolName: "anyconnect",
            username: "testuser",
            authGroup: "default",
            certificatePath: "",
            mtu: "1200"
        )
        let result = ConnectionValidator.validate(profile, requireCertificateExistence: false)
        guard case .success(let params) = result else {
            return XCTFail("Expected valid profile to pass, got \(result)")
        }
        XCTAssertEqual(params.server, "vpn.example.test")
        XCTAssertEqual(params.port, 443)
        XCTAssertEqual(params.mtu, 1200)
    }

    func testRejectsShellCharactersAndLeadingDash() {
        let badServers = [
            "",
            "-bad.example.test",
            "vpn.example.test;id",
            "vpn.example.test|cat",
            "vpn.example.test$(whoami)",
            "vpn example.test",
            "vpn.example.test\n--script=/tmp/evil"
        ]
        for bad in badServers {
            let profile = VPNProfile(server: bad, protocolName: "anyconnect")
            if case .success = ConnectionValidator.validate(profile, requireCertificateExistence: false) {
                XCTFail("Expected server '\(bad)' to be rejected")
            }
        }
    }

    /// AUD-11: Exact UTF-8 multibyte boundaries and embedded NUL byte rejection.
    func testUTF8BoundariesAndNulRejection() {
        // 255 bytes ASCII ok; 256 fails
        let okUser = String(repeating: "u", count: 255)
        let badUser = String(repeating: "u", count: 256)
        let badCyrillicUser = String(repeating: "я", count: 128) // 256 UTF-8 bytes
        XCTAssertTrue(isSuccess(ConnectionValidator.validate(VPNProfile(server: "vpn.example.test", username: okUser), requireCertificateExistence: false)))
        XCTAssertFalse(isSuccess(ConnectionValidator.validate(VPNProfile(server: "vpn.example.test", username: badUser), requireCertificateExistence: false)))
        XCTAssertFalse(isSuccess(ConnectionValidator.validate(VPNProfile(server: "vpn.example.test", username: badCyrillicUser), requireCertificateExistence: false)))

        // Secrets exact boundaries
        XCTAssertTrue(isSuccess(ConnectionValidator.validateSecrets(
            vpnPassword: String(repeating: "p", count: 511),
            certPassword: String(repeating: "c", count: 511),
            otp: String(repeating: "1", count: 127)
        )))
        XCTAssertFalse(isSuccess(ConnectionValidator.validateSecrets(
            vpnPassword: String(repeating: "p", count: 512),
            certPassword: "",
            otp: ""
        )))
        XCTAssertFalse(isSuccess(ConnectionValidator.validateSecrets(
            vpnPassword: "abc\0def",
            certPassword: "",
            otp: ""
        )))
        XCTAssertFalse(isSuccess(ConnectionValidator.validateSecrets(
            vpnPassword: "",
            certPassword: "",
            otp: String(repeating: "9", count: 128)
        )))
    }

    func testRejectsInvalidProtocolPortAndMTU() {
        XCTAssertFalse(isSuccess(ConnectionValidator.validate(VPNProfile(server: "vpn.example.test", protocolName: "evil"), requireCertificateExistence: false)))
        XCTAssertFalse(isSuccess(ConnectionValidator.validate(VPNProfile(server: "vpn.example.test", port: 70000, protocolName: "anyconnect"), requireCertificateExistence: false)))
        XCTAssertFalse(isSuccess(ConnectionValidator.validate(VPNProfile(server: "vpn.example.test", protocolName: "anyconnect", mtu: "100"), requireCertificateExistence: false)))
    }

    func testParsePortInputEdgeCases() {
        XCTAssertEqual(try? ConnectionValidator.parsePortInput("").get(), .some(nil))
        XCTAssertEqual(try? ConnectionValidator.parsePortInput("   ").get(), .some(nil))
        XCTAssertEqual(try? ConnectionValidator.parsePortInput("1").get(), .some(1))
        XCTAssertEqual(try? ConnectionValidator.parsePortInput("65535").get(), .some(65535))
        XCTAssertEqual(try? ConnectionValidator.parsePortInput(" 8443 ").get(), .some(8443))

        for bad in ["0", "65536", "-1", "abc", "443abc", "99999999999999999999999", "+443", "443.0"] { // hygiene:allow-invalid
            guard case .failure = ConnectionValidator.parsePortInput(bad) else {
                XCTFail("Expected port '\(bad)' to fail parsing")
                continue
            }
        }
    }

    func testBinaryTrustRejectsHomebrewAndUserWritableFile() throws {
        guard case .failure(.trustVerificationFailed) = BinaryTrustVerifier.verifyTrustedRootExecutable(at: "/opt/homebrew/bin/openconnect") else {
            return XCTFail("Expected Homebrew path to be rejected")
        }
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("oc-trust-\(UUID().uuidString)")
        try "#!/bin/sh\n".write(to: tmp, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: tmp) }
        guard case .failure(.trustVerificationFailed) = BinaryTrustVerifier.verifyTrustedRootExecutable(at: tmp.path, requiredUID: 0) else {
            return XCTFail("Expected user-owned file to be rejected")
        }
    }

    func testCertificateLoaderValidation() throws {
        #if canImport(Darwin) || canImport(Glibc)
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("oc-cert-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let validFile = dir.appendingPathComponent("valid.p12")
        let expected = Data([0x30, 0x82, 0x01, 0x02])
        try expected.write(to: validFile)
        XCTAssertEqual(try CertificateLoader.loadUserCertificate(at: validFile.path).get(), expected)
        XCTAssertFalse(isSuccess(CertificateLoader.loadUserCertificate(at: dir.path)))

        #if canImport(Darwin) || canImport(Glibc)
        let fifoPath = dir.appendingPathComponent("pipe.fifo").path
        XCTAssertEqual(mkfifo(fifoPath, 0o600), 0)
        XCTAssertFalse(isSuccess(CertificateLoader.loadUserCertificate(at: fifoPath)))
        #endif

        let bigFile = dir.appendingPathComponent("big.p12")
        try Data(repeating: 0xAA, count: 1024).write(to: bigFile)
        XCTAssertFalse(isSuccess(CertificateLoader.loadUserCertificate(at: bigFile.path, maxBytes: 512)))
        XCTAssertFalse(isSuccess(CertificateLoader.loadUserCertificate(at: dir.appendingPathComponent("missing.p12").path)))
        #endif
    }

    func testXPCTrustRequirementsRequireValidTeamID() {
        XCTAssertNil(XPCTrustRequirements.clientRequirement(teamID: nil))
        XCTAssertNil(XPCTrustRequirements.clientRequirement(teamID: ""))
        XCTAssertNil(XPCTrustRequirements.helperRequirement(teamID: nil))
        XCTAssertNil(XPCTrustRequirements.helperRequirement(teamID: "bad\"inject"))
        XCTAssertTrue(XPCTrustRequirements.clientRequirement(teamID: "ABCDE12345")?.contains("ABCDE12345") == true)
        XCTAssertTrue(XPCTrustRequirements.helperRequirement(teamID: "ABCDE12345")?.contains("ABCDE12345") == true)
    }

    func testXPCTrustRequirementsAdHocCDHashValidation() {
        let validLower = "0123456789abcdef0123456789abcdef01234567"
        let validUpper = "0123456789ABCDEF0123456789ABCDEF01234567"

        XCTAssertFalse(XPCTrustRequirements.isValidCDHash(nil))
        XCTAssertFalse(XPCTrustRequirements.isValidCDHash(""))
        XCTAssertFalse(XPCTrustRequirements.isValidCDHash("012345"))
        XCTAssertFalse(XPCTrustRequirements.isValidCDHash(validLower + "0"))
        XCTAssertFalse(XPCTrustRequirements.isValidCDHash("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"))
        XCTAssertFalse(XPCTrustRequirements.isValidCDHash("bad\"inject0123456789abcdef0123456789abcd"))

        XCTAssertNil(XPCTrustRequirements.adHocClientRequirement(cdHashHex: nil))
        XCTAssertNil(XPCTrustRequirements.adHocHelperRequirement(cdHashHex: "not-a-hash"))

        let clientReq = XPCTrustRequirements.adHocClientRequirement(cdHashHex: validUpper)
        XCTAssertEqual(
            clientReq,
            "identifier \"\(VPNHelperConstants.appBundleIdentifier)\" and cdhash H\"\(validLower)\""
        )
        let helperReq = XPCTrustRequirements.adHocHelperRequirement(cdHashHex: validLower)
        XCTAssertEqual(
            helperReq,
            "identifier \"\(VPNHelperConstants.helperBundleIdentifier)\" and cdhash H\"\(validLower)\""
        )
    }

    #if os(macOS)
    func testAdHocSiblingCDHashVerificationAndSpoofRejection() throws {
        let fm = FileManager.default
        let tempRoot = fm.temporaryDirectory.appendingPathComponent("tunvireo-adhoc-test-\(UUID().uuidString)")
        try fm.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempRoot) }

        let appBundle = tempRoot.appendingPathComponent("TunvireoVPN.app")
        let macOSDir = appBundle.appendingPathComponent("Contents/MacOS")
        try fm.createDirectory(at: macOSDir, withIntermediateDirectories: true)

        let infoPlist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>CFBundleExecutable</key>
            <string>TunvireoVPN</string>
            <key>CFBundleIdentifier</key>
            <string>\(VPNHelperConstants.appBundleIdentifier)</string>
            <key>CFBundlePackageType</key>
            <string>APPL</string>
        </dict>
        </plist>
        """
        try infoPlist.write(
            to: appBundle.appendingPathComponent("Contents/Info.plist"),
            atomically: true,
            encoding: .utf8
        )

        let appExec = macOSDir.appendingPathComponent("TunvireoVPN")
        let helperExec = macOSDir.appendingPathComponent("TunvireoVPNHelper")
        let spoofExec = tempRoot.appendingPathComponent("SpoofApp")

        try fm.copyItem(atPath: "/usr/bin/true", toPath: appExec.path)
        try fm.copyItem(atPath: "/usr/bin/true", toPath: helperExec.path)
        try fm.copyItem(atPath: "/usr/bin/false", toPath: spoofExec.path)

        func runCodesign(_ args: [String]) throws {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
            p.arguments = args
            try p.run()
            p.waitUntilExit()
            XCTAssertEqual(p.terminationStatus, 0, "codesign \(args) failed")
        }

        try runCodesign(["--force", "--sign", "-", "--identifier", VPNHelperConstants.helperBundleIdentifier, helperExec.path])
        try runCodesign(["--force", "--sign", "-", "--identifier", VPNHelperConstants.appBundleIdentifier, appBundle.path])
        try runCodesign(["--force", "--sign", "-", "--identifier", VPNHelperConstants.appBundleIdentifier, spoofExec.path])

        XCTAssertEqual(
            XPCTrustRequirements.siblingHelperURL(forAppExecutableURL: appExec)?.path,
            helperExec.resolvingSymlinksInPath().path
        )
        XCTAssertEqual(
            XPCTrustRequirements.siblingAppURL(forHelperExecutableURL: helperExec)?.path,
            appBundle.resolvingSymlinksInPath().path
        )

        let helperHash = try XCTUnwrap(
            XPCTrustRequirements.verifiedAdHocCDHash(at: helperExec, expectedIdentifier: VPNHelperConstants.helperBundleIdentifier)
        )
        let appHash = try XCTUnwrap(
            XPCTrustRequirements.verifiedAdHocCDHash(at: appBundle, expectedIdentifier: VPNHelperConstants.appBundleIdentifier)
        )
        XCTAssertNil(
            XPCTrustRequirements.verifiedAdHocCDHash(at: helperExec, expectedIdentifier: "com.example.wrong")
        )

        let clientReqStr = try XCTUnwrap(XPCTrustRequirements.adHocClientRequirement(cdHashHex: appHash))
        let helperReqStr = try XCTUnwrap(XPCTrustRequirements.adHocHelperRequirement(cdHashHex: helperHash))

        func checkStaticValidity(url: URL, requirementString: String) -> OSStatus {
            var staticCode: SecStaticCode?
            XCTAssertEqual(SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode), errSecSuccess)
            var req: SecRequirement?
            XCTAssertEqual(SecRequirementCreateWithString(requirementString as CFString, [], &req), errSecSuccess)
            return SecStaticCodeCheckValidityWithErrors(staticCode!, [], req, nil)
        }

        XCTAssertEqual(checkStaticValidity(url: appBundle, requirementString: clientReqStr), errSecSuccess)
        XCTAssertEqual(checkStaticValidity(url: helperExec, requirementString: helperReqStr), errSecSuccess)
        // Spoofed binary with identical bundle identifier but different CDHash must be rejected.
        XCTAssertNotEqual(checkStaticValidity(url: spoofExec, requirementString: clientReqStr), errSecSuccess)
    }
    #endif

    /// AUD-03 & AUD-06: Dual-stack, longest-prefix override, exclusions, scoped DNS, and failed inspection.
    func testTunnelVerifierPolicyAwareRoutingAndScopedDNS() {
        let dualIface: SystemTunnelVerifier.InterfaceIPProvider = { _ in
            [(name: "utun4", ipv4: ["198.18.0.2"], ipv6: ["fd00::53"])]
        }

        // 1. Longest-prefix override on en0 MUST fail verification even if 10.200.0.0/16 points to utun4
        let hijackRoutes = RouteTableSnapshot(entries: [
            RouteEntry(destination: "10.200.0.0/16", gateway: "198.18.0.2", flags: "UGSc", interfaceName: "utun4"),
            RouteEntry(destination: "10.200.3.0/24", gateway: "192.168.1.1", flags: "UGSc", interfaceName: "en0")
        ])
        let hijackVerifier = SystemTunnelVerifier(
            routeInspector: FakeRouteInspector(tableSnapshot: hijackRoutes),
            dnsInspector: FakeDNSInspector(entries: []),
            interfaceIPProvider: dualIface
        )
        XCTAssertNil(hijackVerifier.verifyTunnel(policy: TunnelPolicyExpectation(
            interfaceName: "utun4",
            ipv4: "198.18.0.2",
            includeRoutes: ["10.200.3.0/24"]
        )))

        // 2. Excluded route pointing to utun4 MUST fail
        let badExcludeRoutes = RouteTableSnapshot(entries: [
            RouteEntry(destination: "10.200.0.0/16", gateway: "198.18.0.2", flags: "UGSc", interfaceName: "utun4")
        ])
        let excludeVerifier = SystemTunnelVerifier(
            routeInspector: FakeRouteInspector(tableSnapshot: badExcludeRoutes),
            dnsInspector: FakeDNSInspector(entries: []),
            interfaceIPProvider: dualIface
        )
        XCTAssertNil(excludeVerifier.verifyTunnel(policy: TunnelPolicyExpectation(
            interfaceName: "utun4",
            ipv4: "198.18.0.2",
            includeRoutes: ["10.200.0.0/16"],
            excludeRoutes: ["10.200.9.9/32"]
        )))

        // 3. Valid split tunnel + valid exclude on en0 + split DNS passes
        let goodRoutes = RouteTableSnapshot(entries: [
            RouteEntry(destination: "10.200.0.0/16", gateway: "198.18.0.2", flags: "UGSc", interfaceName: "utun4"),
            RouteEntry(destination: "192.0.2.1/32", gateway: "192.0.2.1", flags: "UHS", interfaceName: "en0")
        ])
        let splitDNSResolvers = SystemDNSConfigInspector.parseScutilOutput("""
        resolver #1
          search domain[0] : corp.example.test
          nameserver[0] : 198.18.53.10
          if_index : 20 (utun4)
        DNS configuration (for scoped queries)
        resolver #2
          nameserver[0] : 192.168.1.1
          if_index : 14 (en0)
        """)
        let goodVerifier = SystemTunnelVerifier(
            routeInspector: FakeRouteInspector(tableSnapshot: goodRoutes),
            dnsInspector: FakeDNSInspector(entries: splitDNSResolvers),
            interfaceIPProvider: dualIface
        )
        XCTAssertNotNil(goodVerifier.verifyTunnel(policy: TunnelPolicyExpectation(
            interfaceName: "utun4",
            ipv4: "198.18.0.2",
            includeRoutes: ["10.200.0.0/16"],
            excludeRoutes: ["192.0.2.1/32"],
            dnsServers: ["198.18.53.10"],
            splitDNSDomains: ["corp.example.test"]
        )))

        // 4. DNS present ONLY on unrelated scoped resolver MUST fail global DNS check
        let unrelatedOnly = [DNSResolverEntry(nameservers: ["198.18.53.10"], searchDomains: [], interfaceName: "en0", isScoped: true)]
        let unrelatedVerifier = SystemTunnelVerifier(
            routeInspector: FakeRouteInspector(tableSnapshot: goodRoutes),
            dnsInspector: FakeDNSInspector(entries: unrelatedOnly),
            interfaceIPProvider: dualIface
        )
        XCTAssertNil(unrelatedVerifier.verifyTunnel(policy: TunnelPolicyExpectation(
            interfaceName: "utun4",
            ipv4: "198.18.0.2",
            includeRoutes: ["10.200.0.0/16"],
            dnsServers: ["198.18.53.10"]
        )))

        // 5. Dual-stack: missing IPv6 route fails even when IPv4 matches
        XCTAssertNil(goodVerifier.verifyTunnel(policy: TunnelPolicyExpectation(
            interfaceName: "utun4",
            ipv4: "198.18.0.2",
            ipv6: "fd00::53",
            includeRoutes: ["10.200.0.0/16"]
        )))

        // 6. Inspector failure (nil) MUST NOT verify tunnel (AUD-06)
        let failedInspector = SystemTunnelVerifier(
            routeInspector: FakeRouteInspector(tableSnapshot: nil),
            dnsInspector: FakeDNSInspector(entries: []),
            interfaceIPProvider: dualIface
        )
        XCTAssertNil(failedInspector.verifyTunnel(policy: TunnelPolicyExpectation(
            interfaceName: "utun4",
            ipv4: "198.18.0.2",
            includeRoutes: ["10.200.0.0/16"]
        )))
    }

    /// Regression test: macOS netstat -rn outputs classful IPv4 prefixes without /N (e.g. "10", "10.200", "198.18.24").
    func testMacOSClassfulNetstatRoutesMatchCIDRIncludes() {
        let p8 = IPPrefixMatcher.parseIPv4Prefix("10")
        XCTAssertEqual(p8?.prefixLen, 8)
        let p16 = IPPrefixMatcher.parseIPv4Prefix("10.200")
        XCTAssertEqual(p16?.prefixLen, 16)
        let p24 = IPPrefixMatcher.parseIPv4Prefix("198.18.24")
        XCTAssertEqual(p24?.prefixLen, 24)
        let p32 = IPPrefixMatcher.parseIPv4Prefix("203.0.113.25")
        XCTAssertEqual(p32?.prefixLen, 32)

        let macOSRoutes = RouteTableSnapshot(entries: [
            RouteEntry(destination: "10.200", gateway: "198.18.0.2", flags: "UGSc", interfaceName: "utun4"),
            RouteEntry(destination: "198.18.24", gateway: "198.18.0.2", flags: "UGSc", interfaceName: "utun4"),
            RouteEntry(destination: "203.0.113.25", gateway: "198.18.0.2", flags: "UGSc", interfaceName: "utun4")
        ])
        let verifier = SystemTunnelVerifier(
            routeInspector: FakeRouteInspector(tableSnapshot: macOSRoutes),
            dnsInspector: FakeDNSInspector(entries: []),
            interfaceIPProvider: { _ in
                [(name: "utun4", ipv4: ["198.18.0.2"], ipv6: [])]
            }
        )
        let res = verifier.verifyTunnelDetailed(policy: TunnelPolicyExpectation(
            interfaceName: "utun4",
            ipv4: "198.18.0.2",
            includeRoutes: ["10.200.0.0/16", "198.18.24.0/24", "203.0.113.25/32"]
        ))
        guard case .success = res else {
            return XCTFail("Expected macOS classful netstat routes to satisfy CIDR includes, got \(res)")
        }
    }

    /// Regression test: macOS vpnc-script sets OverridePrimary=1 global VPN DNS without every CISCO_SPLIT_DNS entry.
    func testMacOSGlobalVPNResolverCoversSplitDNSUnlessHijacked() {
        let routes = RouteTableSnapshot(entries: [
            RouteEntry(destination: "10.200", gateway: "198.18.0.2", flags: "UGSc", interfaceName: "utun4")
        ])
        let iface: SystemTunnelVerifier.InterfaceIPProvider = { _ in
            [(name: "utun4", ipv4: ["198.18.0.2"], ipv6: [])]
        }

        // Global VPN resolver covers unit01 and lab01.test (matches real macOS scutil --dns without if_index en0)
        let globalVPNResolvers = SystemDNSConfigInspector.parseScutilOutput("""
        resolver #1
          search domain[0] : corp.example.test
          nameserver[0] : 198.18.53.10
        """)
        let okVerifier = SystemTunnelVerifier(
            routeInspector: FakeRouteInspector(tableSnapshot: routes),
            dnsInspector: FakeDNSInspector(entries: globalVPNResolvers),
            interfaceIPProvider: iface
        )
        XCTAssertNotNil(okVerifier.verifyTunnel(policy: TunnelPolicyExpectation(
            interfaceName: "utun4",
            ipv4: "198.18.0.2",
            includeRoutes: ["10.200.0.0/16"],
            dnsServers: ["198.18.53.10"],
            splitDNSDomains: ["unit01", "lab01.test"]
        )))

        // Non-VPN global resolver MUST still fail
        let nonVPNResolvers = SystemDNSConfigInspector.parseScutilOutput("""
        resolver #1
          nameserver[0] : 192.0.2.1
          if_index : 14 (en0)
        """)
        let badVerifier = SystemTunnelVerifier(
            routeInspector: FakeRouteInspector(tableSnapshot: routes),
            dnsInspector: FakeDNSInspector(entries: nonVPNResolvers),
            interfaceIPProvider: iface
        )
        XCTAssertNil(badVerifier.verifyTunnel(policy: TunnelPolicyExpectation(
            interfaceName: "utun4",
            ipv4: "198.18.0.2",
            includeRoutes: ["10.200.0.0/16"],
            dnsServers: ["198.18.53.10"],
            splitDNSDomains: ["unit01"]
        )))

        // Hijacked matchDomain resolver for unit01 pointing to non-VPN server MUST fail
        let hijackedResolvers = SystemDNSConfigInspector.parseScutilOutput("""
        resolver #1
          nameserver[0] : 198.18.53.10
        resolver #2
          domain   : unit01
          nameserver[0] : 8.8.8.8
        """)
        let hijackVerifier = SystemTunnelVerifier(
            routeInspector: FakeRouteInspector(tableSnapshot: routes),
            dnsInspector: FakeDNSInspector(entries: hijackedResolvers),
            interfaceIPProvider: iface
        )
        XCTAssertNil(hijackVerifier.verifyTunnel(policy: TunnelPolicyExpectation(
            interfaceName: "utun4",
            ipv4: "198.18.0.2",
            includeRoutes: ["10.200.0.0/16"],
            dnsServers: ["198.18.53.10"],
            splitDNSDomains: ["unit01"]
        )))
    }

    /// Regression test: macOS built-in Bonjour/mDNS resolver (`domain : local`, `options : mdns`) must not trigger
    /// a false Split DNS hijack for corporate domains like `intranet.local`.
    func testMacOSBuiltInMDNSLocalResolverDoesNotBlockSyntheticLocalZone() {
        let routes = RouteTableSnapshot(entries: [
            RouteEntry(destination: "10.200", gateway: "198.18.0.2", flags: "UGSc", interfaceName: "utun4")
        ])
        let iface: SystemTunnelVerifier.InterfaceIPProvider = { _ in
            [(name: "utun4", ipv4: ["198.18.0.2"], ipv6: [])]
        }

        let scutilWithMDNS = SystemDNSConfigInspector.parseScutilOutput("""
        resolver #1
          search domain[0] : corp.example.test
          nameserver[0] : 198.18.53.10
        resolver #2
          domain   : local
          options  : mdns
          timeout  : 5
          flags    : Request A records
          reach    : 0x00000000 (Not Reachable)
          order    : 300000
        """)
        XCTAssertTrue(scutilWithMDNS.contains { $0.matchDomain == "local" && $0.isMDNS })

        let okVerifier = SystemTunnelVerifier(
            routeInspector: FakeRouteInspector(tableSnapshot: routes),
            dnsInspector: FakeDNSInspector(entries: scutilWithMDNS),
            interfaceIPProvider: iface
        )
        let okResult = okVerifier.verifyTunnelDetailed(policy: TunnelPolicyExpectation(
            interfaceName: "utun4",
            ipv4: "198.18.0.2",
            includeRoutes: ["10.200.0.0/16"],
            dnsServers: ["198.18.53.10"],
            splitDNSDomains: ["intranet.local", "unit01"]
        ))
        guard case .success = okResult else {
            return XCTFail("Expected built-in mDNS local resolver not to block intranet.local, got \(okResult)")
        }

        // Real unicast resolver hijacking intranet.local MUST still fail closed
        let hijackedSolar = SystemDNSConfigInspector.parseScutilOutput("""
        resolver #1
          nameserver[0] : 198.18.53.10
        resolver #2
          domain   : local
          options  : mdns
          order    : 300000
        resolver #3
          domain   : intranet.local
          nameserver[0] : 8.8.8.8
        """)
        let badVerifier = SystemTunnelVerifier(
            routeInspector: FakeRouteInspector(tableSnapshot: routes),
            dnsInspector: FakeDNSInspector(entries: hijackedSolar),
            interfaceIPProvider: iface
        )
        XCTAssertNil(badVerifier.verifyTunnel(policy: TunnelPolicyExpectation(
            interfaceName: "utun4",
            ipv4: "198.18.0.2",
            includeRoutes: ["10.200.0.0/16"],
            dnsServers: ["198.18.53.10"],
            splitDNSDomains: ["intranet.local", "unit01"]
        )))
    }

    /// AUD-06: BoundedProcessRunner drains large stderr without deadlock, enforces timeout & exit code.
    func testBoundedProcessRunnerStderrTimeoutAndExitCode() {
        #if canImport(Darwin) || canImport(Glibc)
        // Large stderr + clean exit 0
        let bigErr = BoundedProcessRunner.run(
            executable: "/bin/sh",
            arguments: ["-c", "head -c 300000 /dev/zero | tr '\\0' 'E' >&2; echo ok"],
            timeoutSeconds: 3.0,
            maxBytes: 1024
        )
        guard case .success(let out) = bigErr else {
            return XCTFail("Expected success draining large stderr, got \(bigErr)")
        }
        XCTAssertTrue(out.contains("ok"))

        // Hanging process terminates on timeout
        let timedOut = BoundedProcessRunner.run(
            executable: "/bin/sleep",
            arguments: ["10"],
            timeoutSeconds: 0.3,
            maxBytes: 1024
        )
        guard case .failure(.networkError) = timedOut else {
            return XCTFail("Expected timeout failure, got \(timedOut)")
        }

        // Non-zero exit fails
        let badExit = BoundedProcessRunner.run(
            executable: "/bin/sh",
            arguments: ["-c", "exit 7"],
            timeoutSeconds: 2.0,
            maxBytes: 1024
        )
        guard case .failure(.unknown) = badExit else {
            return XCTFail("Expected non-zero exit failure, got \(badExit)")
        }
        #endif
    }

    /// REV-01: IPv4 and IPv6 routes are strictly separated by address family from netstat sections.
    func testRev01NetstatSeparatesIPv4AndIPv6DefaultAndHalfSpaceRoutes() {
        let netstatIPv6Only = """
        Routing tables

        Internet:
        Destination        Gateway            Flags               Netif Expire
        default            192.0.2.1       UGScg                 en0

        Internet6:
        Destination        Gateway            Flags               Netif Expire
        default            fe80::1%utun4      UGScg               utun4
        """
        let snapV6Only = SystemRouteTableInspector.parseNetstatOutput(netstatIPv6Only)
        XCTAssertTrue(snapV6Only.hasDefaultRoute(forInterface: "utun4", ipv6: true))
        XCTAssertFalse(snapV6Only.hasDefaultRoute(forInterface: "utun4", ipv6: false), "IPv6 default must NOT confirm IPv4")
        XCTAssertTrue(snapV6Only.hasDefaultRoute(forInterface: "en0", ipv6: false))
        XCTAssertFalse(snapV6Only.hasDefaultRoute(forInterface: "en0", ipv6: true), "IPv4 default must NOT confirm IPv6")

        let iface: SystemTunnelVerifier.InterfaceIPProvider = { _ in
            [(name: "utun4", ipv4: ["198.18.0.2"], ipv6: ["fd00::2"])]
        }
        let verifierV6Only = SystemTunnelVerifier(
            routeInspector: FakeRouteInspector(tableSnapshot: snapV6Only),
            dnsInspector: FakeDNSInspector(entries: []),
            interfaceIPProvider: iface
        )
        XCTAssertNil(verifierV6Only.verifyTunnel(policy: TunnelPolicyExpectation(interfaceName: "utun4", ipv4: "198.18.0.2")))
        XCTAssertNil(verifierV6Only.verifyTunnel(policy: TunnelPolicyExpectation(interfaceName: "utun4", ipv4: "198.18.0.2", ipv6: "fd00::2")))
        XCTAssertNotNil(verifierV6Only.verifyTunnel(policy: TunnelPolicyExpectation(interfaceName: "utun4", ipv4: nil, ipv6: "fd00::2")))

        // Half-space /1 defaults for IPv4 and IPv6
        let halfSpace = SystemRouteTableInspector.parseNetstatOutput("""
        Internet:
        Destination        Gateway            Flags               Netif Expire
        0.0.0.0/1                198.18.0.1         UGSc                utun4
        128.0.0.0/1            198.18.0.1         UGSc                utun4

        Internet6:
        Destination        Gateway            Flags               Netif Expire
        ::/1               fd00::1            UGSc                utun4
        8000::/1           fd00::1            UGSc                utun4
        """)
        XCTAssertTrue(halfSpace.hasDefaultRoute(forInterface: "utun4", ipv6: false))
        XCTAssertTrue(halfSpace.hasDefaultRoute(forInterface: "utun4", ipv6: true))
    }

    /// REV-02: Full-CIDR coverage catches sub-prefix leaks and nested routes inside exclusions (IPv4 & IPv6).
    func testRev02FullNetworkCoverageDetectsSubprefixLeakAndNestedExclusion() {
        let iface: SystemTunnelVerifier.InterfaceIPProvider = { _ in
            [(name: "utun1", ipv4: ["198.18.0.2"], ipv6: ["fd00::2"])]
        }

        // 10.0.0.0/8 via utun1, but 10.42.0.0/16 leaks to en0
        let v4Leak = RouteTableSnapshot(entries: [
            RouteEntry(destination: "10.0.0.0/8", gateway: "198.18.0.1", flags: "UGSc", interfaceName: "utun1", addressFamily: .ipv4),
            RouteEntry(destination: "10.42.0.0/16", gateway: "192.0.2.1", flags: "UGSc", interfaceName: "en0", addressFamily: .ipv4)
        ])
        let v4LeakVerifier = SystemTunnelVerifier(
            routeInspector: FakeRouteInspector(tableSnapshot: v4Leak),
            dnsInspector: FakeDNSInspector(entries: []),
            interfaceIPProvider: iface
        )
        XCTAssertNil(v4LeakVerifier.verifyTunnel(policy: TunnelPolicyExpectation(
            interfaceName: "utun1",
            ipv4: "198.18.0.2",
            includeRoutes: ["10.0.0.0/8"]
        )), "Sub-prefix leak to en0 must fail without explicit exclusion")

        XCTAssertNotNil(v4LeakVerifier.verifyTunnel(policy: TunnelPolicyExpectation(
            interfaceName: "utun1",
            ipv4: "198.18.0.2",
            includeRoutes: ["10.0.0.0/8"],
            excludeRoutes: ["10.42.0.0/16"]
        )), "Explicit exclusion matching en0 sub-prefix must pass")

        // Nested 10.42.1.0/24 routed back into utun1 inside excluded 10.42.0.0/16 must fail
        let v4Nested = RouteTableSnapshot(entries: [
            RouteEntry(destination: "10.0.0.0/8", gateway: "198.18.0.1", flags: "UGSc", interfaceName: "utun1", addressFamily: .ipv4),
            RouteEntry(destination: "10.42.0.0/16", gateway: "192.0.2.1", flags: "UGSc", interfaceName: "en0", addressFamily: .ipv4),
            RouteEntry(destination: "10.42.1.0/24", gateway: "198.18.0.1", flags: "UGSc", interfaceName: "utun1", addressFamily: .ipv4)
        ])
        let v4NestedVerifier = SystemTunnelVerifier(
            routeInspector: FakeRouteInspector(tableSnapshot: v4Nested),
            dnsInspector: FakeDNSInspector(entries: []),
            interfaceIPProvider: iface
        )
        XCTAssertNil(v4NestedVerifier.verifyTunnel(policy: TunnelPolicyExpectation(
            interfaceName: "utun1",
            ipv4: "198.18.0.2",
            includeRoutes: ["10.0.0.0/8"],
            excludeRoutes: ["10.42.0.0/16"]
        )))

        // IPv6 equivalent
        let v6Leak = RouteTableSnapshot(entries: [
            RouteEntry(destination: "fd00::/48", gateway: "fd00::1", flags: "UGSc", interfaceName: "utun1", addressFamily: .ipv6),
            RouteEntry(destination: "fd00:0:0:1::/64", gateway: "fe80::1", flags: "UGSc", interfaceName: "en0", addressFamily: .ipv6)
        ])
        let v6Verifier = SystemTunnelVerifier(
            routeInspector: FakeRouteInspector(tableSnapshot: v6Leak),
            dnsInspector: FakeDNSInspector(entries: []),
            interfaceIPProvider: iface
        )
        XCTAssertNil(v6Verifier.verifyTunnel(policy: TunnelPolicyExpectation(
            interfaceName: "utun1",
            ipv4: nil,
            ipv6: "fd00::2",
            includeRoutes: ["fd00::/48"]
        )))
        XCTAssertNotNil(v6Verifier.verifyTunnel(policy: TunnelPolicyExpectation(
            interfaceName: "utun1",
            ipv4: nil,
            ipv6: "fd00::2",
            includeRoutes: ["fd00::/48"],
            excludeRoutes: ["fd00:0:0:1::/64"]
        )))
    }

    /// REV-03: DNS resolver specificity, subdomain hijack, order tie-breaking, and interface checks.
    func testRev03DNSResolverSpecificityOrderAndInterface() {
        let routes = RouteTableSnapshot(entries: [
            RouteEntry(destination: "10.0.0.0/8", gateway: "198.18.0.1", flags: "UGSc", interfaceName: "utun4", addressFamily: .ipv4)
        ])
        let iface: SystemTunnelVerifier.InterfaceIPProvider = { _ in
            [(name: "utun4", ipv4: ["198.18.0.2"], ipv6: [])]
        }
        func check(_ scutil: String, splitDNS: [String] = ["example.test"]) -> Bool {
            let parsed = SystemDNSConfigInspector.parseScutilOutput(scutil)
            let v = SystemTunnelVerifier(
                routeInspector: FakeRouteInspector(tableSnapshot: routes),
                dnsInspector: FakeDNSInspector(entries: parsed),
                interfaceIPProvider: iface
            )
            return v.verifyTunnel(policy: TunnelPolicyExpectation(
                interfaceName: "utun4",
                ipv4: "198.18.0.2",
                includeRoutes: ["10.0.0.0/8"],
                dnsServers: ["198.18.53.10"],
                splitDNSDomains: splitDNS
            )) != nil
        }

        // Subdomain hijack: example.test -> VPN, sub.example.test -> en0 (8.8.8.8) -> FAIL
        XCTAssertFalse(check("""
        resolver #1
          domain   : example.test
          nameserver[0] : 198.18.53.10
        resolver #2
          domain   : sub.example.test
          nameserver[0] : 8.8.8.8
          if_index : 14 (en0)
        """))

        // Reverse: parent example.test -> 8.8.8.8, child sub.example.test -> VPN -> PASS for sub.example.test
        XCTAssertTrue(check("""
        resolver #1
          domain   : example.test
          nameserver[0] : 8.8.8.8
        resolver #2
          domain   : sub.example.test
          nameserver[0] : 198.18.53.10
        """, splitDNS: ["sub.example.test"]))

        // Equal specificity with conflicting / missing order -> FAIL
        XCTAssertFalse(check("""
        resolver #1
          domain   : example.test
          nameserver[0] : 198.18.53.10
        resolver #2
          domain   : example.test
          nameserver[0] : 8.8.8.8
        """))

        // Equal specificity where VPN has strictly lower order -> PASS
        XCTAssertTrue(check("""
        resolver #1
          domain   : example.test
          nameserver[0] : 198.18.53.10
          order    : 100
        resolver #2
          domain   : example.test
          nameserver[0] : 8.8.8.8
          order    : 200
        """))

        // Same DNS IP bound to en0 instead of utun4 -> FAIL
        XCTAssertFalse(check("""
        resolver #1
          nameserver[0] : 198.18.53.10
          if_index : 14 (en0)
        """, splitDNS: []))
    }

    /// REV-07: BoundedProcessRunner accepts exact limit, rejects overflow by 1 byte, handles drain timeout.
    func testRev07BoundedProcessRunnerExactLimitOverflowAndDrainTimeout() {
        #if canImport(Darwin) || canImport(Glibc)
        // Exact limit (10 bytes) passes
        let exact = BoundedProcessRunner.run(
            executable: "/bin/sh",
            arguments: ["-c", "printf '0123456789'"],
            timeoutSeconds: 2.0,
            maxBytes: 10
        )
        guard case .success(let exactOut) = exact else {
            return XCTFail("Expected exact limit to pass, got \(exact)")
        }
        XCTAssertEqual(exactOut, "0123456789")

        // Overflow by 1 byte (11 bytes > 10) fails
        let overflow = BoundedProcessRunner.run(
            executable: "/bin/sh",
            arguments: ["-c", "printf '0123456789X'"],
            timeoutSeconds: 2.0,
            maxBytes: 10
        )
        guard case .failure(.unknown) = overflow else {
            return XCTFail("Expected overflow to fail, got \(overflow)")
        }

        // Delayed drain when child exits but background grandchild holds stdout open
        #if os(macOS)
        let drainTimeout = BoundedProcessRunner.run(
            executable: "/bin/sh",
            arguments: ["-c", "sleep 1 & echo ok"],
            timeoutSeconds: 2.0,
            drainTimeoutSeconds: 0.2,
            maxBytes: 1024
        )
        #else
        // On Linux, swift-corelibs-foundation's Process delays terminationHandler while a
        // grandchild holds inherited fds, so bounded timeout enforcement triggers via timeoutSeconds.
        let drainTimeout = BoundedProcessRunner.run(
            executable: "/bin/sh",
            arguments: ["-c", "sleep 2 & echo ok"],
            timeoutSeconds: 0.4,
            drainTimeoutSeconds: 0.2,
            maxBytes: 1024
        )
        #endif
        guard case .failure(.networkError) = drainTimeout else {
            return XCTFail("Expected drain timeout failure, got \(drainTimeout)")
        }

        // Subsequent normal call succeeds
        let next = BoundedProcessRunner.run(
            executable: "/bin/sh",
            arguments: ["-c", "printf 'ok'"],
            timeoutSeconds: 2.0,
            maxBytes: 1024
        )
        guard case .success(let nextOut) = next else {
            return XCTFail("Expected subsequent call to pass, got \(next)")
        }
        XCTAssertEqual(nextOut, "ok")
        #endif
    }

    func testBackupServerValidationRejectsShellCharsAndAllowsEmpty() {
        let okEmpty = VPNProfile(server: "vpn.example.test", backupServer: "")
        XCTAssertTrue(isSuccess(ConnectionValidator.validate(okEmpty, requireCertificateExistence: false)))

        let okBackup = VPNProfile(server: "vpn.example.test", backupServer: "backup-vpn.example.test")
        if case .success(let params) = ConnectionValidator.validate(okBackup, requireCertificateExistence: false) {
            XCTAssertEqual(params.backupServer, "backup-vpn.example.test")
        } else {
            XCTFail("Expected valid backup server to pass")
        }

        for bad in ["-evil.example", "bad;id", "bad space", "bad$(whoami)"] {
            let p = VPNProfile(server: "vpn.example.test", backupServer: bad)
            XCTAssertFalse(isSuccess(ConnectionValidator.validate(p, requireCertificateExistence: false)), "Expected '\(bad)' to fail")
        }

        // Duplicate of primary server (case-insensitive) must be rejected
        let dup = VPNProfile(server: "vpn.example.test", backupServer: "VPN.EXAMPLE.TEST")
        switch ConnectionValidator.validate(dup, requireCertificateExistence: false) {
        case .success:
            XCTFail("Expected duplicate additional server to fail validation")
        case .failure(let err):
            XCTAssertTrue(err.displayMessage.contains(L10n.tr("error.additionalServerSameAsPrimary")))
        }
    }

    private func isSuccess<T, E>(_ result: Result<T, E>) -> Bool {
        if case .success = result { return true }
        return false
    }
}
