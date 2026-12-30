import XCTest
@testable import OpenConnectCore

final class SystemCertAndRoutesTests: XCTestCase {
    func testClientCertificateSourceBackwardCompatibleDecodingAndCredentialContext() throws {
        // Legacy profile without path -> .none
        let jsonNoCert = #"{"id":"00000000-0000-0000-0000-000000000001","name":"Legacy1","server":"vpn.example.test","protocolName":"anyconnect","username":"alice"}"#
        let pNoCert = try JSONDecoder().decode(VPNProfile.self, from: Data(jsonNoCert.utf8))
        XCTAssertEqual(pNoCert.clientCertificateSource, .none)
        XCTAssertFalse(pNoCert.allowLocalMachineCertificateStore)
        XCTAssertEqual(pNoCert.credentialContextKey, "vpn.example.test||443|alice")

        // Legacy profile with path -> .file
        let jsonWithPath = #"{"id":"00000000-0000-0000-0000-000000000002","name":"Legacy2","server":"vpn.example.test","protocolName":"anyconnect","username":"alice","certificatePath":"/tmp/client.p12"}"#
        let pFile = try JSONDecoder().decode(VPNProfile.self, from: Data(jsonWithPath.utf8))
        XCTAssertEqual(pFile.clientCertificateSource, .file)
        XCTAssertEqual(pFile.credentialContextKey, "vpn.example.test||443|alice")

        // System store profile has distinct credentialContextKey (and distinguishes LocalMachine opt-in)
        var pSys = VPNProfile(
            name: "Sys",
            server: "vpn.example.test",
            username: "alice",
            clientCertificateSource: .systemStoreAuto,
            allowLocalMachineCertificateStore: false
        )
        let ctxCU = pSys.credentialContextKey
        XCTAssertNotEqual(ctxCU, pNoCert.credentialContextKey)
        pSys.allowLocalMachineCertificateStore = true
        XCTAssertNotEqual(pSys.credentialContextKey, ctxCU)
    }

    func testSystemCertificateSelectorRules() {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        func makeCert(
            hexChar: Character,
            subject: String = "alice@example.test",
            issuer: String = "Corp CA",
            notBefore: TimeInterval = 1_690_000_000,
            notAfter: TimeInterval = 1_750_000_000,
            hasKey: Bool = true,
            clientAuth: Bool = true,
            digitalSig: Bool = true,
            usableAlg: Bool = true,
            scope: SystemCertificateStoreScope = .currentUser,
            needsUI: Bool = false
        ) -> SystemCertificateCandidate {
            SystemCertificateCandidate(
                uri: "system:win:id=\(String(repeating: hexChar, count: 40));type=cert",
                subjectName: subject,
                issuerName: issuer,
                serialHex: String(repeating: hexChar, count: 8),
                notBefore: notBefore,
                notAfter: notAfter,
                hasPrivateKey: hasKey,
                hasClientAuthEKU: clientAuth,
                hasDigitalSignatureUsage: digitalSig,
                isKeyUsableAlgorithm: usableAlg,
                storeScope: scope,
                requiresUserInteraction: needsUI
            )
        }

        // 0 candidates
        if case .noCandidates = SystemCertificateSelector.select(from: [], now: now) {} else {
            XCTFail("Expected noCandidates")
        }

        // Expired / missing private key / missing EKU / wrong scope are excluded
        let bad = [
            makeCert(hexChar: "1", notAfter: 1_699_000_000),
            makeCert(hexChar: "2", hasKey: false),
            makeCert(hexChar: "3", clientAuth: false),
            makeCert(hexChar: "4", scope: .localMachine)
        ]
        if case .noCandidates = SystemCertificateSelector.select(from: bad, now: now, allowLocalMachine: false) {} else {
            XCTFail("Expected invalid candidates to be rejected")
        }

        // Single valid candidate auto-selected
        let good1 = makeCert(hexChar: "a")
        let sameURIInMachineStore = makeCert(hexChar: "a", scope: .localMachine)
        if case .ambiguous(let choices) = SystemCertificateSelector.select(
            from: [good1, sameURIInMachineStore], now: now, allowLocalMachine: true
        ) {
            XCTAssertEqual(Set(choices.map(\.storeScope)), Set([.currentUser, .localMachine]))
        } else {
            XCTFail("The same URI in two stores must preserve both identities")
        }
        if case .selected(let picked) = SystemCertificateSelector.select(from: bad + [good1], now: now) {
            XCTAssertEqual(picked.uri, good1.uri)
        } else {
            XCTFail("Expected single valid candidate to be selected")
        }

        // Background mode rejects certificate requiring user interaction
        let uiCert = makeCert(hexChar: "b", needsUI: true)
        if case .noCandidates = SystemCertificateSelector.select(from: [uiCert], now: now, isBackground: true) {} else {
            XCTFail("Expected background selection to require interactive connect")
        }

        // Ambiguity returns .ambiguous interactively and .noCandidates in background
        let good2 = makeCert(hexChar: "c", issuer: "Other CA")
        if case .ambiguous(let list) = SystemCertificateSelector.select(from: [good1, good2], now: now, isBackground: false) {
            XCTAssertEqual(list.count, 2)
        } else {
            XCTFail("Expected ambiguous result for 2 matching candidates")
        }
        if case .noCandidates = SystemCertificateSelector.select(from: [good1, good2], now: now, isBackground: true) {} else {
            XCTFail("Expected background rejection on ambiguity")
        }

        // Allowed issuer filter resolves ambiguity
        if case .selected(let picked) = SystemCertificateSelector.select(from: [good1, good2], now: now, allowedIssuers: ["Corp CA"]) {
            XCTAssertEqual(picked.uri, good1.uri)
        } else {
            XCTFail("Expected issuer filter to select matching certificate")
        }

        // Remembered preference auto-selects exact URI among ambiguous candidates (both interactive and background)
        let pref1 = SystemCertificatePreference(candidate: good1, credentialContextKey: "vpn.example.test||443|alice")
        if case .selected(let picked) = SystemCertificateSelector.select(from: [good1, good2], now: now, isBackground: false, preferred: pref1) {
            XCTAssertEqual(picked.uri, good1.uri)
        } else {
            XCTFail("Expected preferred exact URI to be auto-selected")
        }
        if case .selected(let picked) = SystemCertificateSelector.select(from: [good1, good2], now: now, isBackground: true, preferred: pref1) {
            XCTAssertEqual(picked.uri, good1.uri)
        } else {
            XCTFail("Expected preferred exact URI to be auto-selected in background")
        }

        // Seamless renewal: when old URI is gone, single match with same scope + subject + issuer is auto-selected
        let renewedGood1 = makeCert(hexChar: "d", subject: good1.subjectName, issuer: good1.issuerName, notAfter: 1_800_000_000)
        if case .selected(let picked) = SystemCertificateSelector.select(from: [renewedGood1, good2], now: now, preferred: pref1) {
            XCTAssertEqual(picked.uri, renewedGood1.uri)
        } else {
            XCTFail("Expected renewed certificate matching scope+subject+issuer to be auto-selected")
        }

        // When neither exact URI nor unique renewal matches, still returns ambiguous
        let otherPref = SystemCertificatePreference(
            uri: "system:win:id=\(String(repeating: "e", count: 40));type=cert",
            subjectName: "other@example.test",
            issuerName: "Unknown CA",
            storeScope: .currentUser,
            credentialContextKey: "vpn.example.test||443|alice"
        )
        if case .ambiguous(let list) = SystemCertificateSelector.select(from: [good1, good2], now: now, preferred: otherPref) {
            XCTAssertEqual(list.count, 2)
        } else {
            XCTFail("Expected ambiguous result when preference does not match")
        }

        // Strict Windows URI validator (supports 8..128 even lowercase hex for CERT_KEY_IDENTIFIER_PROP_ID)
        XCTAssertTrue(SystemCertificateCandidate.isValidWindowsCertURI(good1.uri))
        let sha256URI = "system:win:id=\(String(repeating: "f", count: 64));type=cert"
        XCTAssertTrue(SystemCertificateCandidate.isValidWindowsCertURI(sha256URI))
        XCTAssertFalse(SystemCertificateCandidate.isValidWindowsCertURI("system:win:id=abcdef;type=cert")) // < 8 hex chars
        XCTAssertFalse(SystemCertificateCandidate.isValidWindowsCertURI("system:win:id=abcdef012;type=cert")) // odd length
        XCTAssertFalse(SystemCertificateCandidate.isValidWindowsCertURI("system:win:id=\(String(repeating: "a", count: 130));type=cert")) // > 128 hex chars
        XCTAssertFalse(SystemCertificateCandidate.isValidWindowsCertURI("system:win:id=ABCDEF01;type=cert")) // uppercase
        XCTAssertFalse(SystemCertificateCandidate.isValidWindowsCertURI("/etc/passwd"))
    }

    func testVPNRoutesReportFormatterConnectedAndDisconnected() {
        let profile = VPNProfile(
            name: "Corp",
            server: "vpn.example.test",
            routingMode: .customRoutes,
            customIncludeRoutes: ["10.200.0.0/16"],
            customExcludeRoutes: ["10.200.9.0/24"],
            customDNSDomains: ["corp.example.test"]
        )

        let disc = VPNRoutesReportFormatter.format(
            state: .disconnected,
            appliedPolicy: nil,
            lastServerOffer: nil,
            draftProfile: profile,
            activeServerAddress: nil
        )
        XCTAssertFalse(disc.isConnected)
        XCTAssertTrue(disc.body.contains("10.200.0.0/16"))
        XCTAssertTrue(disc.body.contains("10.200.9.0/24"))
        XCTAssertTrue(disc.body.contains("corp.example.test"))

        let policy = ComputedSessionPolicy(
            routingMode: .customRoutes,
            preservePrimaryDefaultRoute: true,
            interfaceName: "utun9",
            ipv4Address: "198.18.0.2",
            ipv4Includes: ["10.200.0.0/16"],
            ipv4Excludes: ["10.200.9.0/24"],
            dnsServers: ["10.200.0.53"],
            splitDNSDomains: ["corp.example.test"],
            dnsServerRoutes: ["10.200.0.53/32"],
            mtu: 1380
        )
        let session = VerifiedSession(
            sessionID: UUID(),
            profileName: "Corp",
            interfaceName: "utun9",
            ipAddress: "198.18.0.2",
            routes: ["10.200.0.0/16"],
            excludeRoutes: ["10.200.9.0/24"],
            dnsServers: ["10.200.0.53"],
            splitDNSDomains: ["corp.example.test"],
            routingMode: .customRoutes,
            connectedAt: Date()
        )
        let conn = VPNRoutesReportFormatter.format(
            state: .connected(session),
            appliedPolicy: policy,
            lastServerOffer: ServerNetworkOffer(includeRoutes: ["10.0.0.0/8"]),
            draftProfile: profile,
            activeServerAddress: "vpn.example.test"
        )
        XCTAssertTrue(conn.isConnected)
        XCTAssertTrue(conn.body.contains("utun9"))
        XCTAssertTrue(conn.body.contains("198.18.0.2"))
        XCTAssertTrue(conn.body.contains("10.200.0.0/16"))
        XCTAssertTrue(conn.body.contains("10.200.0.53/32"))
        XCTAssertTrue(conn.body.contains("10.200.9.0/24"))
        XCTAssertTrue(conn.body.contains("corp.example.test"))
        XCTAssertTrue(conn.body.contains("10.0.0.0/8"))
    }

    func testHelperCapabilitiesSystemCertStoreCheck() {
        XCTAssertTrue(VPNHelperConstants.supportsSystemCertStore(healthMessage: VPNHelperConstants.helperCapabilitiesToken))
        XCTAssertFalse(VPNHelperConstants.supportsSystemCertStore(healthMessage: "proto=3;modes=serverDefault,serverRoutesOnly,customRoutes;caps=strictDNSRoutes"))
        XCTAssertTrue(VPNHelperConstants.supportsMacOSKeychainCert(healthMessage: VPNHelperConstants.macOSHelperCapabilitiesToken))
        XCTAssertFalse(VPNHelperConstants.supportsMacOSKeychainCert(healthMessage: VPNHelperConstants.baseHelperCapabilitiesToken))
        XCTAssertFalse(VPNHelperConstants.supportsMacOSKeychainCert(healthMessage: VPNHelperConstants.helperCapabilitiesToken))
    }

    func testMacOSExplicitKeychainResolutionAndURIValidation() throws {
        let shaA = String(repeating: "a", count: 64)
        let shaB = String(repeating: "b", count: 64)
        let shaC = String(repeating: "c", count: 64)
        let uriA = "system:mac:sha256=\(shaA)"
        let uriC = "system:mac:sha256=\(shaC)"
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let ctx = "vpn.example.test||443|anyconnect|alice||cert=systemStoreAuto|lm=0"

        XCTAssertTrue(SystemCertificateCandidate.isValidMacCertURI(uriA))
        XCTAssertFalse(SystemCertificateCandidate.isValidMacCertURI("system:mac:serial=deadbeef"))
        XCTAssertTrue(SystemCertificateCandidate.isLegacyMacSerialURI("system:mac:serial=deadbeef"))
        XCTAssertFalse(SystemCertificateCandidate.isValidMacCertURI("system:mac:sha256=" + String(repeating: "A", count: 64)))
        XCTAssertFalse(SystemCertificateCandidate.isValidMacCertURI("system:mac:sha256=abcd"))
        XCTAssertFalse(SystemCertificateCandidate.isValidMacCertURI("/tmp/client.p12"))

        func makeMacCert(
            sha: String,
            subject: String = "alice@example.test",
            issuer: String = "Corp CA",
            serial: String = "01020304",
            notBefore: TimeInterval = 1_690_000_000,
            notAfter: TimeInterval = 1_750_000_000,
            hasKey: Bool = true,
            clientAuth: Bool = true,
            digitalSig: Bool = true,
            usableAlg: Bool = true,
            needsUI: Bool = false
        ) -> SystemCertificateCandidate {
            SystemCertificateCandidate(
                uri: "system:mac:sha256=\(sha)",
                subjectName: subject,
                issuerName: issuer,
                serialHex: serial,
                notBefore: notBefore,
                notAfter: notAfter,
                hasPrivateKey: hasKey,
                hasClientAuthEKU: clientAuth,
                hasDigitalSignatureUsage: digitalSig,
                isKeyUsableAlgorithm: usableAlg,
                storeScope: .userKeychain,
                requiresUserInteraction: needsUI,
                sha256Hex: sha
            )
        }

        let certA = makeMacCert(sha: shaA, issuer: "CA One", serial: "11223344")
        let certB = makeMacCert(sha: shaB, issuer: "CA Two", serial: "11223344") // Same serial, different issuer!

        // Display labels disambiguate identical subject+issuer
        let dupA = makeMacCert(sha: shaA, subject: "same@example.test", issuer: "Corp CA")
        let dupB = makeMacCert(sha: shaB, subject: "same@example.test", issuer: "Corp CA")
        let labels = SystemCertificateCandidate.displayLabels(for: [dupA, dupB])
        XCTAssertNotEqual(labels[0], labels[1])
        XCTAssertTrue(labels[0].contains("#AAAAAAAAAAAA"))
        XCTAssertTrue(labels[1].contains("#BBBBBBBBBBBB"))

        // Unpinned single candidate still requires explicit selection interactively and fails in background
        if case .requiresSelection(let list) = SystemCertificateSelector.resolveExplicit(
            from: [certA], now: now, isBackground: false, preferred: nil, expectedBindingContext: ctx
        ) {
            XCTAssertEqual(list, [certA])
        } else {
            XCTFail("Unpinned single candidate must require explicit selection on macOS")
        }
        if case .noCandidates = SystemCertificateSelector.resolveExplicit(
            from: [certA], now: now, isBackground: true, preferred: nil, expectedBindingContext: ctx
        ) {} else {
            XCTFail("Unpinned profile must fail cleanly in background")
        }

        // Exact pinned match selects chosen cert (even with duplicate serials)
        let prefA = SystemCertificatePreference(candidate: certA, credentialContextKey: ctx)
        if case .selected(let picked) = SystemCertificateSelector.resolveExplicit(
            from: [certA, certB], now: now, isBackground: true, preferred: prefA, expectedBindingContext: ctx
        ) {
            XCTAssertEqual(picked.uri, uriA)
        } else {
            XCTFail("Expected exact pinned SHA-256 identity to be selected")
        }

        // Deleted pinned cert does NOT auto-substitute another cert (even sole candidate or same CN+issuer renewal!)
        let renewedA = makeMacCert(sha: shaC, subject: certA.subjectName, issuer: certA.issuerName, notAfter: 1_800_000_000)
        if case .pinnedUnavailable(let reason, let choices) = SystemCertificateSelector.resolveExplicit(
            from: [renewedA], now: now, isBackground: false, preferred: prefA, expectedBindingContext: ctx
        ) {
            XCTAssertEqual(reason, .notFound)
            XCTAssertEqual(choices, [renewedA])
        } else {
            XCTFail("Must never auto-substitute renewed cert with same CN+issuer on macOS")
        }

        // Expired pinned cert reports .expired
        let expiredA = makeMacCert(sha: shaA, notAfter: 1_699_000_000)
        if case .pinnedUnavailable(let reason, _) = SystemCertificateSelector.resolveExplicit(
            from: [expiredA, certB], now: now, isBackground: false, preferred: prefA, expectedBindingContext: ctx
        ) {
            XCTAssertEqual(reason, .expired)
        } else {
            XCTFail("Expected .expired for expired pinned certificate")
        }

        // Missing private key reports .missingPrivateKey
        let noKeyA = makeMacCert(sha: shaA, hasKey: false)
        if case .pinnedUnavailable(let reason, _) = SystemCertificateSelector.resolveExplicit(
            from: [noKeyA, certB], now: now, isBackground: false, preferred: prefA, expectedBindingContext: ctx
        ) {
            XCTAssertEqual(reason, .missingPrivateKey)
        } else {
            XCTFail("Expected .missingPrivateKey")
        }

        // Token requiring interaction fails cleanly in background
        let tokenA = makeMacCert(sha: shaA, needsUI: true)
        let prefToken = SystemCertificatePreference(candidate: tokenA, credentialContextKey: ctx)
        if case .noCandidates = SystemCertificateSelector.resolveExplicit(
            from: [tokenA], now: now, isBackground: true, preferred: prefToken, expectedBindingContext: ctx
        ) {} else {
            XCTFail("Expected background failure when token requires interaction")
        }

        // Context change reports .contextMismatch
        if case .pinnedUnavailable(let reason, _) = SystemCertificateSelector.resolveExplicit(
            from: [certA], now: now, isBackground: false, preferred: prefA, expectedBindingContext: ctx + "-changed"
        ) {
            XCTAssertEqual(reason, .contextMismatch)
        } else {
            XCTFail("Expected .contextMismatch when profile destination changed")
        }

        // Legacy serial URI reports .legacyFormat
        let legacyPref = SystemCertificatePreference(
            uri: "system:mac:serial=11223344",
            subjectName: "alice@example.test",
            issuerName: "CA One",
            storeScope: .userKeychain,
            credentialContextKey: ctx
        )
        if case .pinnedUnavailable(let reason, _) = SystemCertificateSelector.resolveExplicit(
            from: [certA], now: now, isBackground: false, preferred: legacyPref, expectedBindingContext: ctx
        ) {
            XCTAssertEqual(reason, .legacyFormat)
        } else {
            XCTFail("Expected .legacyFormat for legacy serial URI")
        }
        XCTAssertNotEqual(uriC, uriA)
    }

    @MainActor
    func testVPNControllerSystemCertSelectionAndMinimizePreference() async throws {
        final class CapturingClient: VPNSessionClient, @unchecked Sendable {
            let lock = NSLock()
            var lastRequest: TypedConnectRequest?
            var health = VPNHelperConstants.helperCapabilitiesToken
            private func record(_ request: TypedConnectRequest) {
                lock.lock(); lastRequest = request; lock.unlock()
            }
            func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
                record(request)
                return .started(SessionStatusSnapshot(
                    sessionID: request.sessionID, phase: .connected, isRunning: true,
                    interfaceName: "utun7", ipAddress: "198.18.0.2",
                    routes: ["10.200.0.0/16"], routingMode: .serverDefault
                ))
            }
            func stopSession(sessionID: UUID) async -> Result<Void, VPNError> { .success(()) }
            func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
                .success(SessionStatusSnapshot(sessionID: sessionID, phase: .connected, isRunning: true, interfaceName: "utun7", ipAddress: "198.18.0.2"))
            }
            func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> { .success(nil) }
            func claimActiveSession(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> { .failure(.unknown("none")) }
            func healthCheck() async -> Result<String, VPNError> { .success(health) }
        }
        struct OkVerifier: TunnelVerifierProtocol {
            func verifyTunnel(policy: TunnelPolicyExpectation) -> VerifiedTunnelInfo? {
                VerifiedTunnelInfo(interfaceName: "utun7", ipAddress: "198.18.0.2", routes: policy.includeRoutes)
            }
        }
        struct OkLogin: LoginItemServiceProtocol {
            func mainAppStatus() -> ServiceRegistrationStatus { .enabled }
            func setMainAppEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> { .success(.enabled) }
            func helperDaemonStatus() -> ServiceRegistrationStatus { .enabled }
            func setHelperDaemonEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> { .success(.enabled) }
        }
        struct StaticCertProvider: SystemCertificateEnumerating {
            let result: Result<[SystemCertificateCandidate], VPNError>
            func enumerateCandidates(includeLocalMachine: Bool) -> Result<[SystemCertificateCandidate], VPNError> { result }
        }

        let suiteName = "com.fedoseenkoff.test.sys.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let certA = SystemCertificateCandidate(
            uri: "system:win:id=\(String(repeating: "a", count: 40));type=cert",
            subjectName: "alice@example.test", issuerName: "Corp CA", serialHex: "aaaaaaaa",
            notBefore: Date().timeIntervalSince1970 - 3600,
            notAfter: Date().timeIntervalSince1970 + 86400,
            hasPrivateKey: true, hasClientAuthEKU: true, hasDigitalSignatureUsage: true,
            isKeyUsableAlgorithm: true, storeScope: .currentUser
        )

        #if os(Windows)
        // 1. Default minimizeToTrayOnConnect == false, persists true
        let client = CapturingClient()
        let ctrl = VPNController(
            sessionClient: client,
            tunnelVerifier: OkVerifier(),
            loginItemService: OkLogin(),
            defaults: defaults,
            pollIntervalSeconds: 0,
            systemCertificateProvider: StaticCertProvider(result: .success([certA]))
        )
        XCTAssertFalse(ctrl.minimizeToTrayOnConnect)
        ctrl.minimizeToTrayOnConnect = true
        XCTAssertTrue(defaults.bool(forKey: "vpn.minimizeToTrayOnConnect.v1"))

        let profile = VPNProfile(
            name: "SysCert", server: "vpn.example.test", username: "alice",
            clientCertificateSource: .systemStoreAuto,
            allowLocalMachineCertificateStore: true
        )
        ctrl.connect(profile: profile, vpnPassword: "pw", certPassword: "", otp: "")
        for _ in 0..<50 {
            if ctrl.state.isConnected { break }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertTrue(ctrl.state.isConnected)
        XCTAssertEqual(client.lastRequest?.clientCertificateSource, .systemStoreAuto)
        XCTAssertEqual(client.lastRequest?.systemCertificateURI, certA.uri)
        // Actual selected candidate is CurrentUser\My, so request must remain false to trigger impersonation.
        XCTAssertEqual(client.lastRequest?.allowLocalMachineCertificateStore, false)

        // 2. Old helper without systemCertStore capability fails closed
        let oldClient = CapturingClient()
        oldClient.health = "proto=3;modes=serverDefault,serverRoutesOnly,customRoutes;caps=strictDNSRoutes"
        let ctrlOld = VPNController(
            sessionClient: oldClient,
            tunnelVerifier: OkVerifier(),
            loginItemService: OkLogin(),
            defaults: defaults,
            pollIntervalSeconds: 0,
            systemCertificateProvider: StaticCertProvider(result: .success([certA]))
        )
        ctrlOld.connect(profile: profile, vpnPassword: "pw", certPassword: "", otp: "")
        for _ in 0..<50 {
            if case .error = ctrlOld.state { break }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        if case .error(let err) = ctrlOld.state {
            XCTAssertTrue(err.displayMessage.contains(L10n.tr("cert.error.helperUnsupported")))
        } else {
            XCTFail("Expected helperUnsupported error")
        }

        // 3. Cancel during ambiguous chooser yields userCancelled
        let certB = SystemCertificateCandidate(
            uri: "system:win:id=\(String(repeating: "b", count: 40));type=cert",
            subjectName: "alice2@example.test", issuerName: "Corp CA", serialHex: "bbbbbbbb",
            notBefore: Date().timeIntervalSince1970 - 3600,
            notAfter: Date().timeIntervalSince1970 + 86400,
            hasPrivateKey: true, hasClientAuthEKU: true, hasDigitalSignatureUsage: true,
            isKeyUsableAlgorithm: true, storeScope: .currentUser
        )
        let ctrlAmb = VPNController(
            sessionClient: CapturingClient(),
            tunnelVerifier: OkVerifier(),
            loginItemService: OkLogin(),
            defaults: defaults,
            pollIntervalSeconds: 0,
            systemCertificateProvider: StaticCertProvider(result: .success([certA, certB])),
            systemCertificateChooser: { _ in nil }
        )
        ctrlAmb.connect(profile: profile, vpnPassword: "pw", certPassword: "", otp: "")
        if case .error(.userCancelled) = ctrlAmb.state {} else {
            XCTFail("Expected userCancelled when chooser returns nil, got \(ctrlAmb.state)")
        }

        // 4. Remembered choice avoids re-prompting across connects and restarts; clears on cert error / explicit reset
        let remSuite = "com.fedoseenkoff.test.sys.rem.\(UUID().uuidString)"
        let remDefaults = UserDefaults(suiteName: remSuite)!
        defer { remDefaults.removePersistentDomain(forName: remSuite) }

        var chooserCalls = 0
        final class RejectingCertClient: VPNSessionClient, @unchecked Sendable {
            func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
                .confirmedRejection(.certificateError("rejected cert"))
            }
            func stopSession(sessionID: UUID) async -> Result<Void, VPNError> { .success(()) }
            func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
                .failure(.unknown("none"))
            }
            func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> { .success(nil) }
            func claimActiveSession(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> { .failure(.unknown("none")) }
            func healthCheck() async -> Result<String, VPNError> { .success(VPNHelperConstants.helperCapabilitiesToken) }
        }

        let remProfile = VPNProfile(
            name: "RememberedSysCert", server: "vpn.example.test", username: "alice",
            clientCertificateSource: .systemStoreAuto
        )
        let remClient1 = CapturingClient()
        let remCtrl1 = VPNController(
            sessionClient: remClient1,
            tunnelVerifier: OkVerifier(),
            loginItemService: OkLogin(),
            defaults: remDefaults,
            pollIntervalSeconds: 0,
            systemCertificateProvider: StaticCertProvider(result: .success([certA, certB])),
            systemCertificateChooser: { list in
                chooserCalls += 1
                return list.first(where: { $0.uri == certB.uri })
            }
        )
        remCtrl1.connect(profile: remProfile, vpnPassword: "pw", certPassword: "", otp: "")
        for _ in 0..<50 {
            if remCtrl1.state.isConnected { break }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertTrue(remCtrl1.state.isConnected)
        XCTAssertEqual(chooserCalls, 1)
        XCTAssertEqual(remClient1.lastRequest?.systemCertificateURI, certB.uri)
        remCtrl1.disconnect()
        for _ in 0..<50 {
            if case .disconnected = remCtrl1.state { break }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }

        // New controller sharing UserDefaults simulates app restart: must NOT re-prompt
        let remClient2 = CapturingClient()
        let remCtrl2 = VPNController(
            sessionClient: remClient2,
            tunnelVerifier: OkVerifier(),
            loginItemService: OkLogin(),
            defaults: remDefaults,
            pollIntervalSeconds: 0,
            systemCertificateProvider: StaticCertProvider(result: .success([certA, certB])),
            systemCertificateChooser: { list in
                chooserCalls += 1
                return list.first
            }
        )
        remCtrl2.connect(profile: remProfile, vpnPassword: "pw", certPassword: "", otp: "")
        for _ in 0..<50 {
            if remCtrl2.state.isConnected { break }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertTrue(remCtrl2.state.isConnected)
        XCTAssertEqual(chooserCalls, 1, "Remembered certificate must be reused across restarts without re-prompting")
        XCTAssertEqual(remClient2.lastRequest?.systemCertificateURI, certB.uri)

        // Certificate error clears remembered choice so next connect prompts again
        let rejectCtrl = VPNController(
            sessionClient: RejectingCertClient(),
            tunnelVerifier: OkVerifier(),
            loginItemService: OkLogin(),
            defaults: remDefaults,
            pollIntervalSeconds: 0,
            systemCertificateProvider: StaticCertProvider(result: .success([certA, certB])),
            systemCertificateChooser: { list in
                chooserCalls += 1
                return list.first
            }
        )
        rejectCtrl.connect(profile: remProfile, vpnPassword: "pw", certPassword: "", otp: "")
        for _ in 0..<50 {
            if case .error = rejectCtrl.state { break }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertEqual(chooserCalls, 1) // used cached certB, then got rejected -> cleared

        let remCtrl3 = VPNController(
            sessionClient: CapturingClient(),
            tunnelVerifier: OkVerifier(),
            loginItemService: OkLogin(),
            defaults: remDefaults,
            pollIntervalSeconds: 0,
            systemCertificateProvider: StaticCertProvider(result: .success([certA, certB])),
            systemCertificateChooser: { list in
                chooserCalls += 1
                return list.first(where: { $0.uri == certA.uri })
            }
        )
        remCtrl3.connect(profile: remProfile, vpnPassword: "pw", certPassword: "", otp: "")
        for _ in 0..<50 {
            if remCtrl3.state.isConnected { break }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertTrue(remCtrl3.state.isConnected)
        XCTAssertEqual(chooserCalls, 2, "Must re-prompt after certificateError cleared the remembered choice")
        remCtrl3.clearPreferredSystemCertificate(for: remProfile.id)
        #elseif os(macOS)
        // macOS allows Keychain source in ConnectionValidator (rejecting LocalMachine) and strips bindings on import.
        var pSys = VPNProfile(
            name: "ImportedMacKeychain",
            server: "vpn.example.test",
            clientCertificateSource: .systemStoreAuto,
            allowLocalMachineCertificateStore: false,
            systemCertificatePreference: SystemCertificatePreference(
                uri: "system:mac:sha256=\(String(repeating: "a", count: 64))",
                subjectName: "alice@example.test",
                issuerName: "Corp CA",
                storeScope: .userKeychain,
                credentialContextKey: "ctx",
                persistentRefBase64: "secret-ref"
            )
        )
        XCTAssertTrue((try? ConnectionValidator.validate(pSys, requireCertificateExistence: false).get()) != nil)
        pSys.allowLocalMachineCertificateStore = true
        if case .failure = ConnectionValidator.validate(pSys, requireCertificateExistence: false) {} else {
            XCTFail("macOS must reject allowLocalMachineCertificateStore == true")
        }
        pSys.allowLocalMachineCertificateStore = false
        let exported = try ProfilePortability.exportProfiles([pSys]).get()
        let exportedText = String(decoding: exported.data, as: UTF8.self)
        XCTAssertFalse(exportedText.contains("systemCertificatePreference"))
        XCTAssertFalse(exportedText.contains(String(repeating: "a", count: 64)))
        XCTAssertFalse(exportedText.contains("secret-ref"))
        let imported = try ProfilePortability.importProfiles(from: exported.data).get()
        let importedProfile = try XCTUnwrap(imported.importedProfiles.first)
        XCTAssertEqual(importedProfile.clientCertificateSource, .systemStoreAuto)
        XCTAssertNil(importedProfile.systemCertificatePreference)
        XCTAssertFalse(importedProfile.allowLocalMachineCertificateStore)
        XCTAssertTrue(imported.warnings.contains(L10n.tr("portability.importKeychainReselectWarning")))

        // End-to-end VPNController macOS Keychain pinning, first-connect save, old helper rejection,
        // auto-connect guard, certificateError preservation, and Additional server consent guard.
        final class MacKeychainMockClient: VPNSessionClient, @unchecked Sendable {
            let lock = NSLock()
            var lastRequest: TypedConnectRequest?
            var lastCredentials: TypedCredentials?
            var startCount = 0
            var health = VPNHelperConstants.macOSHelperCapabilitiesToken
            var nextOutcome: XPCStartOutcome?
            var pendingSignReq: KeychainSignRequest?
            var receivedSignResp: KeychainSignResponse?

            private func recordStart(_ request: TypedConnectRequest, _ credentials: TypedCredentials) -> XPCStartOutcome? {
                lock.lock()
                defer { lock.unlock() }
                startCount += 1
                lastRequest = request
                lastCredentials = credentials
                return nextOutcome
            }
            private func recordSignResponse(_ response: KeychainSignResponse) {
                lock.lock()
                receivedSignResp = response
                lock.unlock()
            }
            func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
                if let override = recordStart(request, credentials) { return override }
                return .started(SessionStatusSnapshot(
                    sessionID: request.sessionID, phase: .connected, isRunning: true,
                    interfaceName: "utun7", ipAddress: "198.18.0.2",
                    routes: ["10.200.0.0/16"], routingMode: .serverDefault
                ))
            }
            func stopSession(sessionID: UUID) async -> Result<Void, VPNError> { .success(()) }
            func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
                .success(SessionStatusSnapshot(sessionID: sessionID, phase: .connected, isRunning: true, interfaceName: "utun7", ipAddress: "198.18.0.2"))
            }
            func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> { .success(nil) }
            func claimActiveSession(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> { .failure(.unknown("none")) }
            func healthCheck() async -> Result<String, VPNError> { .success(health) }
            func awaitKeychainSignRequest(sessionID: UUID, attemptID: UUID) async -> Result<KeychainSignRequest?, VPNError> {
                try? await Task.sleep(nanoseconds: 25_000_000)
                return .success(nil)
            }
            func submitKeychainSignResponse(_ response: KeychainSignResponse) async -> Result<Void, VPNError> {
                recordSignResponse(response)
                return .success(())
            }
        }
        struct StaticMacResolver: SystemCertificateIdentityResolving {
            let fakeChain = Data("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".utf8)
            func prepareIdentity(for candidate: SystemCertificateCandidate, preference: SystemCertificatePreference?, isBackground: Bool) -> Result<PreparedKeychainIdentity, VPNError> {
                .success(PreparedKeychainIdentity(
                    candidate: candidate,
                    publicChainPEM: fakeChain,
                    sign: { _, _, _ in .success(Data([0x01, 0x02, 0x03])) }
                ))
            }
        }

        let macSuite = "com.fedoseenkoff.test.mackc.\(UUID().uuidString)"
        let macDefaults = UserDefaults(suiteName: macSuite)!
        defer { macDefaults.removePersistentDomain(forName: macSuite) }
        let macCert1 = SystemCertificateCandidate(
            uri: "system:mac:sha256=\(String(repeating: "1", count: 64))",
            subjectName: "alice@example.test", issuerName: "Corp CA", serialHex: "11111111",
            notBefore: Date().timeIntervalSince1970 - 3600,
            notAfter: Date().timeIntervalSince1970 + 86400,
            hasPrivateKey: true, hasClientAuthEKU: true, hasDigitalSignatureUsage: true,
            isKeyUsableAlgorithm: true, storeScope: .userKeychain,
            sha256Hex: String(repeating: "1", count: 64)
        )
        let macProfile = VPNProfile(
            name: "MacKC", server: "vpn.example.test", username: "alice",
            clientCertificateSource: .systemStoreAuto,
            rememberPasswords: false
        )

        // 1. First manual connect prompts even for single candidate and saves preference
        var chooserCount = 0
        var savedPref: SystemCertificatePreference?
        let mockClient = MacKeychainMockClient()
        let macCtrl = VPNController(
            sessionClient: mockClient,
            tunnelVerifier: OkVerifier(),
            loginItemService: OkLogin(),
            defaults: macDefaults,
            pollIntervalSeconds: 0,
            systemCertificateProvider: StaticCertProvider(result: .success([macCert1])),
            systemCertificateIdentityResolver: StaticMacResolver(),
            systemCertificateChooser: { list in
                chooserCount += 1
                return list.first
            }
        )
        macCtrl.systemCertificatePreferenceSaver = { _, pref in
            savedPref = pref
            return .success(())
        }
        macCtrl.connect(profile: macProfile, vpnPassword: "pw", certPassword: "ignored-cert-password", otp: "")
        for _ in 0..<50 {
            if macCtrl.state.isConnected { break }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertTrue(macCtrl.state.isConnected)
        XCTAssertEqual(chooserCount, 1)
        XCTAssertEqual(savedPref?.uri, macCert1.uri)
        XCTAssertEqual(mockClient.lastRequest?.systemCertificateURI, macCert1.uri)
        XCTAssertNotNil(mockClient.lastRequest?.keychainAttemptID)
        XCTAssertNotNil(mockClient.lastRequest?.clientCertificateChainPEM)
        XCTAssertNil(mockClient.lastCredentials?.certificateData)
        XCTAssertEqual(mockClient.lastCredentials?.certPassword, "")
        macCtrl.disconnect()
        for _ in 0..<50 {
            if case .disconnected = macCtrl.state { break }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }

        // 2. Subsequent connect with saved preference does NOT re-prompt
        var pinnedProfile = macProfile
        pinnedProfile.systemCertificatePreference = savedPref
        macCtrl.connect(profile: pinnedProfile, vpnPassword: "pw", certPassword: "", otp: "")
        for _ in 0..<50 {
            if macCtrl.state.isConnected { break }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertTrue(macCtrl.state.isConnected)
        XCTAssertEqual(chooserCount, 1)
        macCtrl.disconnect()
        for _ in 0..<50 {
            if case .disconnected = macCtrl.state { break }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }

        // 3. Old helper without macosKeychainCert fails BEFORE startSession
        let oldMacClient = MacKeychainMockClient()
        oldMacClient.health = VPNHelperConstants.baseHelperCapabilitiesToken
        let oldMacCtrl = VPNController(
            sessionClient: oldMacClient,
            tunnelVerifier: OkVerifier(),
            loginItemService: OkLogin(),
            defaults: macDefaults,
            pollIntervalSeconds: 0,
            systemCertificateProvider: StaticCertProvider(result: .success([macCert1])),
            systemCertificateIdentityResolver: StaticMacResolver()
        )
        oldMacCtrl.connect(profile: pinnedProfile, vpnPassword: "pw", certPassword: "", otp: "")
        for _ in 0..<50 {
            if case .error = oldMacCtrl.state { break }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertEqual(oldMacClient.startCount, 0)
        if case .error(let err) = oldMacCtrl.state {
            XCTAssertTrue(err.displayMessage.contains(L10n.tr("cert.error.helperUnsupported")))
        } else {
            XCTFail("Expected helperUnsupported error")
        }

        // 4. Certificate error does NOT erase saved macOS preference
        let rejClient = MacKeychainMockClient()
        rejClient.nextOutcome = .confirmedRejection(.certificateError("gateway rejected"))
        var saverCleared = false
        let rejCtrl = VPNController(
            sessionClient: rejClient,
            tunnelVerifier: OkVerifier(),
            loginItemService: OkLogin(),
            defaults: macDefaults,
            pollIntervalSeconds: 0,
            systemCertificateProvider: StaticCertProvider(result: .success([macCert1])),
            systemCertificateIdentityResolver: StaticMacResolver()
        )
        rejCtrl.systemCertificatePreferenceSaver = { _, _ in
            saverCleared = true
            return .success(())
        }
        rejCtrl.connect(profile: pinnedProfile, vpnPassword: "pw", certPassword: "", otp: "")
        for _ in 0..<50 {
            if case .error = rejCtrl.state { break }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertFalse(saverCleared)

        // 5. Auto-launch with unpinned Keychain profile fails cleanly without invoking chooser
        var bgChooserCalls = 0
        let bgCtrl = VPNController(
            sessionClient: MacKeychainMockClient(),
            tunnelVerifier: OkVerifier(),
            loginItemService: OkLogin(),
            defaults: macDefaults,
            pollIntervalSeconds: 0,
            systemCertificateProvider: StaticCertProvider(result: .success([macCert1])),
            systemCertificateIdentityResolver: StaticMacResolver(),
            systemCertificateChooser: { _ in bgChooserCalls += 1; return macCert1 }
        )
        bgCtrl.connect(profile: macProfile, vpnPassword: "pw", certPassword: "", otp: "", isAutomaticLaunch: true)
        if case .error(.certificateError) = bgCtrl.state {} else {
            XCTFail("Expected certificateError in background when unpinned")
        }
        XCTAssertEqual(bgChooserCalls, 0)
        #else
        // Unsupported builds must preserve the authentication requirement.
        let pSys = VPNProfile(name: "ImportedSys", server: "vpn.example.test", clientCertificateSource: .systemStoreAuto)
        let exported = try ProfilePortability.exportProfiles([pSys]).get()
        guard case .failure(let error) = ProfilePortability.importProfiles(from: exported.data) else {
            return XCTFail("Import must reject unsupported system store authentication")
        }
        XCTAssertTrue(error.displayMessage.contains("ImportedSys"))
        #endif
    }
}
