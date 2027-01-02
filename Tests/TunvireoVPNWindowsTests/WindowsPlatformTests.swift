import XCTest
import Foundation
import TunvireoVPNCore
import TunvireoVPNHelperLib
import TunvireoVPNWindowsPlatform
import TunvireoVPNWindowsAppLib
import TunvireoVPNWindowsHelperLib
import CWindowsPlatform
import CWindowsUI

final class FakeWindowsSessionBackend: WindowsSessionBackendProtocol, @unchecked Sendable {
    var startCalls = 0
    var stopCalls = 0
    var stopResult: Result<Void, VPNError> = .success(())
    var lastOwner: SessionOwnerIdentity?
    var snapshotByID: [UUID: SessionStatusSnapshot] = [:]

    func start(request: TypedConnectRequest, credentials: TypedCredentials, owner: SessionOwnerIdentity) -> Result<SessionStatusSnapshot, VPNError> {
        startCalls += 1
        lastOwner = owner
        let snap = SessionStatusSnapshot(
            sessionID: request.sessionID,
            phase: .connected,
            isRunning: true,
            interfaceName: "{00000000-0000-0000-0000-000000000099}",
            ipAddress: "198.18.0.2",
            routes: ["10.200.0.0/16"],
            dnsServers: ["10.200.0.10"],
            splitDNS: ["corp.example.test"],
            routingMode: request.routingMode
        )
        snapshotByID[request.sessionID] = snap
        return .success(snap)
    }

    func stop(sessionID: UUID) -> Result<Void, VPNError> {
        stopCalls += 1
        if case .failure = stopResult {
            snapshotByID[sessionID] = SessionStatusSnapshot(sessionID: sessionID, phase: .stopping, isRunning: true)
            return stopResult
        }
        snapshotByID.removeValue(forKey: sessionID)
        return .success(())
    }

    func status(sessionID: UUID) -> SessionStatusSnapshot? {
        snapshotByID[sessionID]
    }

    func activeSnapshot() -> SessionStatusSnapshot? {
        snapshotByID.values.first
    }
}

final class FakeWindowsNetworkApplier: HelperNetworkApplierProtocol, @unchecked Sendable {
    var recoverCalls = 0
    var rollbackCalls = 0

    func applyPolicy(sessionID: UUID, owner: SessionOwnerIdentity, policy: ComputedSessionPolicy) -> Result<Void, HelperNetworkApplyFailure> {
        .success(())
    }

    func rollbackSession(sessionID: UUID, owner: SessionOwnerIdentity) -> [String] {
        rollbackCalls += 1
        return []
    }

    func recoverAbandonedSessions() -> [String] {
        recoverCalls += 1
        return []
    }
}

final class WindowsPlatformTests: XCTestCase {
    func testIPAddressCodecIPv4AndIPv6RoundTrip() {
        XCTAssertEqual(IPAddressCodec.canonicalizeIP("198.51.100.10")?.canonical, "198.51.100.10")
        XCTAssertEqual(IPAddressCodec.canonicalizeIP("2001:0db8:0000:0000::0001")?.canonical, "2001:db8::1") // hygiene:allow-invalid
        XCTAssertEqual(IPAddressCodec.canonicalizeIP("::ffff:192.0.2.1")?.canonical, "::ffff:192.0.2.1") // hygiene:allow-invalid
        XCTAssertEqual(IPAddressCodec.canonicalizeIP("fe80::1%12")?.canonical, "fe80::1")
        XCTAssertNil(IPAddressCodec.parseIPv4("999.0.0.1"))
        XCTAssertNil(IPAddressCodec.parseIPv4("01.02.03.04")) // hygiene:allow-invalid
        XCTAssertNil(IPAddressCodec.parseIPv6("2001::db8::1")) // hygiene:allow-invalid
    }

    func testSessionOwnerIdentityBackwardCompatAndWindowsSID() throws {
        let legacyData = Data("42".utf8)
        let decodedLegacy = try JSONDecoder().decode(SessionOwnerIdentity.self, from: legacyData)
        XCTAssertEqual(decodedLegacy, .unixUID(42))

        let sid = SessionOwnerIdentity.windowsSID("S-1-5-21-1000-2000-3000-1001")
        let encoded = try JSONEncoder().encode(sid)
        let decoded = try JSONDecoder().decode(SessionOwnerIdentity.self, from: encoded)
        XCTAssertEqual(decoded, sid)
    }

    func testIPCFrameCodecBoundsAndVersionCheck() {
        let req = WindowsIPCRequest(method: .healthCheck)
        guard case .success(let frame) = WindowsIPCFrameCodec.encode(req) else {
            return XCTFail("Expected frame encoding success")
        }
        guard case .success(let len) = WindowsIPCFrameCodec.decodeLengthHeader(frame.prefix(4)) else {
            return XCTFail("Expected header decode success")
        }
        XCTAssertEqual(len, frame.count - 4)
        guard case .success(let decoded) = WindowsIPCFrameCodec.decodeRequest(from: frame.dropFirst(4)) else {
            return XCTFail("Expected request decode success")
        }
        XCTAssertEqual(decoded.method, .healthCheck)

        // Reject 0-length and oversized (> 1 MiB) headers before allocating memory
        var zeroHdr = UInt32(0).littleEndian
        let zeroData = withUnsafeBytes(of: &zeroHdr) { Data($0) }
        if case .success = WindowsIPCFrameCodec.decodeLengthHeader(zeroData) {
            XCTFail("Expected zero-length header rejection")
        }
        var hugeHdr = UInt32(WindowsIPCConstants.maxFrameBytes + 1).littleEndian
        let hugeData = withUnsafeBytes(of: &hugeHdr) { Data($0) }
        if case .success = WindowsIPCFrameCodec.decodeLengthHeader(hugeData) {
            XCTFail("Expected oversized header rejection")
        }

        // Reject unsupported wireVersion
        let badReq = WindowsIPCRequest(wireVersion: 99, method: .healthCheck)
        guard case .success(let badFrame) = WindowsIPCFrameCodec.encode(badReq) else { return XCTFail() }
        if case .failure(.unsupportedWireVersion(99)) = WindowsIPCFrameCodec.decodeRequest(from: badFrame.dropFirst(4)) {
            // ok
        } else {
            XCTFail("Expected unsupportedWireVersion(99)")
        }
    }

    func testHelperCoordinatorUserIsolationAndIdempotency() throws {
        let backend = FakeWindowsSessionBackend()
        let applier = FakeWindowsNetworkApplier()
        let coord = WindowsHelperSessionCoordinator(backend: backend, networkApplier: applier)
        _ = coord.recoverOnStartup()
        XCTAssertEqual(applier.recoverCalls, 1)

        let alice = WindowsClientIdentity(pid: 100, sid: "S-1-5-21-1-1-1-1001", logonLUID: 11)
        let bob = WindowsClientIdentity(pid: 200, sid: "S-1-5-21-1-1-1-1002", logonLUID: 22)
        let sid = UUID()
        let startPayload = WindowsIPCStartPayload(
            request: TypedConnectRequest(
                sessionID: sid, server: "vpn.example.test", port: 443,
                protocolName: "anyconnect", username: "alice", authGroup: "",
                certificatePath: "", mtu: nil, routingMode: .serverRoutesOnly
            ),
            credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: "")
        )
        let startReq = WindowsIPCRequest(
            method: .startSession,
            sessionID: sid,
            payload: try JSONEncoder().encode(startPayload)
        )

        let r1 = coord.handle(request: startReq, client: alice)
        XCTAssertTrue(r1.ok)
        XCTAssertEqual(backend.startCalls, 1)

        // Idempotent repeat by same owner
        let r2 = coord.handle(request: startReq, client: alice)
        XCTAssertTrue(r2.ok)
        XCTAssertEqual(backend.startCalls, 1)

        // Bob cannot see, claim, or stop Alice's session
        let bobQuery = coord.handle(request: WindowsIPCRequest(method: .queryActiveSession), client: bob)
        XCTAssertTrue(bobQuery.ok)
        XCTAssertNil(bobQuery.status)

        let bobClaim = coord.handle(request: WindowsIPCRequest(method: .claimActiveSession, sessionID: sid), client: bob)
        XCTAssertFalse(bobClaim.ok)

        let bobStop = coord.handle(request: WindowsIPCRequest(method: .stopSession, sessionID: sid), client: bob)
        XCTAssertFalse(bobStop.ok)
        XCTAssertEqual(backend.stopCalls, 0)

        // Alice can stop cleanly
        let aliceStop = coord.handle(request: WindowsIPCRequest(method: .stopSession, sessionID: sid), client: alice)
        XCTAssertTrue(aliceStop.ok)
        XCTAssertEqual(backend.stopCalls, 1)
        XCTAssertEqual(applier.rollbackCalls, 1)
    }

    func testStopTimeoutRetainsSessionUntilBackendTermination() throws {
        let backend = FakeWindowsSessionBackend()
        let applier = FakeWindowsNetworkApplier()
        let coordinator = WindowsHelperSessionCoordinator(backend: backend, networkApplier: applier)
        let owner = WindowsClientIdentity(pid: 100, sid: "S-1-5-21-1-1-1-1001", logonLUID: 11)
        let sid = UUID()
        let payload = WindowsIPCStartPayload(
            request: TypedConnectRequest(sessionID: sid, server: "vpn.example.test", port: 443,
                protocolName: "anyconnect", username: "alice", authGroup: "",
                certificatePath: "", mtu: nil, routingMode: .serverRoutesOnly),
            credentials: TypedCredentials(vpnPassword: "synthetic-password", certPassword: "", otp: "")
        )
        let start = WindowsIPCRequest(method: .startSession, sessionID: sid, payload: try JSONEncoder().encode(payload))
        XCTAssertTrue(coordinator.handle(request: start, client: owner).ok)
        backend.stopResult = .failure(.stopFailed("synthetic timeout"))
        let stop = WindowsIPCRequest(method: .stopSession, sessionID: sid)
        let response = coordinator.handle(request: stop, client: owner)
        XCTAssertFalse(response.ok)
        XCTAssertEqual(response.status?.phase, .stopping)
        XCTAssertEqual(applier.rollbackCalls, 0)
        XCTAssertEqual(coordinator.handle(request: .init(method: .queryActiveSession), client: owner).status?.sessionID, sid)

        backend.snapshotByID[sid] = SessionStatusSnapshot(sessionID: sid, phase: .stopped,
            isRunning: false, cleanupWarning: "synthetic warning", routingMode: .serverRoutesOnly)
        coordinator.handleBackendSessionTerminated(sessionID: sid)
        coordinator.handleBackendSessionTerminated(sessionID: sid)
        XCTAssertEqual(applier.rollbackCalls, 1)
        let final = coordinator.handle(request: .init(method: .queryStatus, sessionID: sid), client: owner)
        XCTAssertEqual(final.status?.phase, .stopped)
        XCTAssertEqual(final.status?.cleanupWarning, "synthetic warning")
        XCTAssertTrue(coordinator.handle(request: stop, client: owner).ok)
        XCTAssertEqual(applier.rollbackCalls, 1)
    }

    func testWindowsRouteAndDNSSnapshotParsers() {
        let routesJSON = Data("""
        [
          {"guid":"{AAA}","luid":1,"ifIndex":3,"family":"ipv4","prefix":"0.0.0.0","prefixLength":0,"nextHop":"192.0.2.1","metric":25},
          {"guid":"{BBB}","luid":2,"ifIndex":9,"family":"ipv4","prefix":"10.200.0.0","prefixLength":16,"nextHop":"0.0.0.0","metric":5}
        ]
        """.utf8)
        let table = WindowsRouteInspector.parse(jsonData: routesJSON)
        XCTAssertEqual(table?.entries.count, 2)
        XCTAssertEqual(table?.effectiveInterface(forDestination: "10.200.5.5"), "{BBB}")
        XCTAssertEqual(table?.effectiveInterface(forDestination: "203.0.113.10"), "{AAA}")

        let dnsJSON = Data("""
        [{"guid":"{BBB}","luid":2,"ifIndex":9,"dnsSuffix":"corp.example.test","nameservers":["10.200.0.10"]}]
        """.utf8)
        let resolvers = WindowsDNSInspector.parse(jsonData: dnsJSON)
        XCTAssertEqual(resolvers?.first?.interfaceName, "{BBB}")
        XCTAssertEqual(resolvers?.first?.nameservers, ["10.200.0.10"])
    }

    func testNRPTNamespaceValidationRejectsInjection() {
        XCTAssertTrue(WindowsNRPTManager.isValidNamespace(".corp.example.test"))
        XCTAssertTrue(WindowsNRPTManager.isValidNamespace("corp.example.test"))
        XCTAssertFalse(WindowsNRPTManager.isValidNamespace("corp.example.test'; Remove-Item C:\\"))
        XCTAssertFalse(WindowsNRPTManager.isValidNamespace(""))
    }

    func testCrossOSProfilePortabilityRoundTrip() throws {
        var profile = VPNProfile.emptyDefault()
        profile.name = "Corp"
        profile.server = "vpn.example.test"
        profile.backupServer = "backup.example.test"
        profile.backupCredentialsConfirmed = true
        profile.certificatePath = #"C:\Users\alice\client.p12"#
        profile.rememberPasswords = true
        profile.routingMode = .customRoutes
        profile.customIncludeRoutes = ["10.200.0.0/16"]

        guard case .success(let exported) = ProfilePortability.exportProfiles([profile]) else {
            return XCTFail("Export failed")
        }
        guard case .success(let imported) = ProfilePortability.importProfiles(from: exported.data) else {
            return XCTFail("Import failed")
        }
        let item = try XCTUnwrap(imported.importedProfiles.first)
        XCTAssertEqual(item.server, "vpn.example.test")
        XCTAssertEqual(item.routingMode, .customRoutes)
        XCTAssertFalse(item.backupCredentialsConfirmed)
        XCTAssertEqual(item.certificatePath, "")
    }

    // MARK: - P0.2 Windows Revision Isolation & Conflict Protection Tests

    private final class InMemorySecretStore: SecretStore, @unchecked Sendable {
        private let lock = NSLock()
        private var map: [String: String] = [:]

        func save(secret: String, account: String) throws {
            lock.lock(); defer { lock.unlock() }
            map[account] = secret
        }
        func load(account: String) throws -> String {
            lock.lock(); defer { lock.unlock() }
            guard let v = map[account] else { throw SecretStoreError.itemNotFound }
            return v
        }
        func delete(account: String) throws {
            lock.lock(); defer { lock.unlock() }
            map.removeValue(forKey: account)
        }
        func exists(for account: String) -> Result<Bool, VPNError> {
            lock.lock(); defer { lock.unlock() }
            return .success(map[account] != nil)
        }
        func listAccounts() -> Result<[String], VPNError> {
            lock.lock(); defer { lock.unlock() }
            return .success(Array(map.keys))
        }
    }

    private func makeTempStoreDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("oc-wintest-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    @MainActor
    func testWindowsProfilePersistenceSequentialSavesWithoutFalseConflict() throws {
        let dir = try makeTempStoreDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = dir.appendingPathComponent("profiles.json").path
        let persistence = WindowsProfilePersistence(filePath: path)
        let secrets = InMemorySecretStore()

        // 1. First launch creates initial profile (revision 1)
        let store = ProfileStore(persistence: persistence, secretStore: secrets)
        XCTAssertEqual(store.profiles.count, 1)
        XCTAssertNil(store.loadError)

        // 2. Save with rememberPasswords=true (writes journal + lease + secrets + profile)
        var p1 = try XCTUnwrap(store.selectedProfile)
        p1.name = "Corp Primary"
        p1.server = "vpn.example.org"
        p1.port = 443
        p1.username = "alice"
        p1.rememberPasswords = true
        let s1 = store.save(profile: p1, vpnPasswordUpdate: .replace("test-pass-1"), certPasswordUpdate: .clear)
        if case .failure(let err) = s1 { return XCTFail("First save failed: \(err.displayMessage)") }

        // 3. Double save immediately after (must NOT cause revision conflict)
        p1 = try XCTUnwrap(store.selectedProfile)
        p1.authGroup = "engineering"
        let s2 = store.save(profile: p1, vpnPasswordUpdate: .keepExisting, certPasswordUpdate: .keepExisting)
        if case .failure(let err) = s2 { return XCTFail("Second save failed: \(err.displayMessage)") }

        // 4. Create second profile, switch back and forth, save again
        let p2 = store.addProfile()
        store.selectedProfileID = p1.id
        store.selectedProfileID = p2.id
        var p2Edit = p2
        p2Edit.name = "Backup Profile"
        p2Edit.server = "backup.example.org"
        p2Edit.rememberPasswords = true
        let s3 = store.save(profile: p2Edit, vpnPasswordUpdate: .replace("test-pass-2"), certPasswordUpdate: .clear)
        if case .failure(let err) = s3 { return XCTFail("Third save after switch failed: \(err.displayMessage)") }

        // 5. Verify no leftover .txlease-*.lock files remain
        let entries = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        let leftoverLeases = entries.filter { $0.hasPrefix(".txlease-") }
        XCTAssertTrue(leftoverLeases.isEmpty, "Found leftover lease lock files: \(leftoverLeases)")

        // 6. Restart reload restores profiles and selected ID
        let reloaded = ProfileStore(persistence: WindowsProfilePersistence(filePath: path), secretStore: secrets)
        XCTAssertEqual(reloaded.profiles.count, 2)
        XCTAssertEqual(reloaded.selectedProfile?.name, "Backup Profile")
        XCTAssertEqual(reloaded.selectedProfile?.server, "backup.example.org")
    }

    @MainActor
    func testWindowsProfilePersistenceRealExternalRevisionConflictPreservesBothVersions() throws {
        let dir = try makeTempStoreDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = dir.appendingPathComponent("profiles.json").path
        let secrets = InMemorySecretStore()

        let storeA = ProfileStore(persistence: WindowsProfilePersistence(filePath: path), secretStore: secrets)
        let storeB = ProfileStore(persistence: WindowsProfilePersistence(filePath: path), secretStore: secrets)

        var editB = try XCTUnwrap(storeB.selectedProfile)
        editB.name = "External Edit"
        editB.server = "external.example.org"
        if case .failure(let err) = storeB.save(profile: editB, vpnPasswordUpdate: .clear, certPasswordUpdate: .clear) {
            return XCTFail("storeB save failed: \(err.displayMessage)")
        }

        // Now storeA attempts to save stale revision — MUST return revisionConflict and NOT overwrite storeB
        var editA = try XCTUnwrap(storeA.selectedProfile)
        editA.name = "Local Draft"
        editA.server = "local.example.org"
        let resA = storeA.save(profile: editA, vpnPasswordUpdate: .clear, certPasswordUpdate: .clear)
        guard case .failure(.persistenceFailed(let msg)) = resA else {
            return XCTFail("Expected revision conflict error, got \(resA)")
        }
        XCTAssertTrue(msg.contains("Конфликт ревизии"), "Unexpected conflict message: \(msg)")

        // Verify disk still has storeB's external edit untouched
        let checkDisk = ProfileStore(persistence: WindowsProfilePersistence(filePath: path), secretStore: secrets)
        XCTAssertEqual(checkDisk.selectedProfile?.name, "External Edit")
        XCTAssertEqual(checkDisk.selectedProfile?.server, "external.example.org")
    }

    // MARK: - WindowsApp UI ViewModel Tests

    @MainActor
    private final class MockWindowsAppView: WindowsAppViewProtocol {
        var fields: [String: String] = [:]
        var checkboxes: [String: Bool] = [:]
        var lastStateKind: WindowsUIStateKind = .disconnected
        var lastStateTitle: String = ""
        var lastStateSubtitle: String = ""
        var lastPrimaryTitle: String = ""
        var lastPrimaryEnabled: Bool = true
        var lastBannerText: String = ""
        var lastBannerSeverity: WindowsUIBannerSeverity = .info
        var lastBannerAction1: String?
        var lastBannerAction2: String?
        var lastLogs: String = ""
        var lastExpandedSection: WindowsUISection?
        var lastFocusedField: String?
        var clearSecretsCalls = 0
        var applyLabelsCalls = 0
        var nextConfirmResult: WindowsUIConfirmResult = .no
        var clipboardText: String = ""
        var hideWindowCalls = 0
        var lastRoutesTitle: String = ""
        var lastRoutesBody: String = ""
        var lastCertSources: [String] = []
        var lastCertSourceIndex: Int = -1
        var lastLanguageIndex: Int = -1

        func applyLabels() { applyLabelsCalls += 1 }
        func setConnectionState(kind: WindowsUIStateKind, title: String, subtitle: String, primaryButtonTitle: String, primaryEnabled: Bool) {
            lastStateKind = kind; lastStateTitle = title; lastStateSubtitle = subtitle
            lastPrimaryTitle = primaryButtonTitle; lastPrimaryEnabled = primaryEnabled
        }
        func setBanner(text: String, severity: WindowsUIBannerSeverity, action1Title: String?, action2Title: String?) {
            lastBannerText = text; lastBannerSeverity = severity
            lastBannerAction1 = action1Title; lastBannerAction2 = action2Title
        }
        func setNetworkResult(text: String, isError: Bool) { lastBannerText = text }
        func setLogs(_ text: String) { lastLogs = text }
        func setPasswordPlaceholder(_ text: String) {}
        var lastProfiles: [String] = []
        var lastProtocols: [String] = []
        var lastProtocolIndex: Int = -1
        var lastRoutingModes: [String] = []
        var lastRoutingModeIndex: Int = -1
        func setProfiles(names: [String], selectedIndex: Int) { lastProfiles = names }
        func setProtocols(labels: [String], selectedIndex: Int) {
            lastProtocols = labels
            lastProtocolIndex = selectedIndex
        }
        func setRoutingModes(labels: [String], selectedIndex: Int) {
            lastRoutingModes = labels
            lastRoutingModeIndex = selectedIndex
        }
        func setCertificateSources(labels: [String], selectedIndex: Int) {
            lastCertSources = labels
            lastCertSourceIndex = selectedIndex
        }
        func showRoutesDialog(title: String, body: String) {
            lastRoutesTitle = title
            lastRoutesBody = body
        }
        func setFormFields(profile: VPNProfile) {
            let protoLabels = VPNProfile.supportedProtocols.map(\.label)
            let protoIdx = VPNProfile.supportedProtocols.firstIndex(where: { $0.id == profile.protocolName }) ?? 0
            setProtocols(labels: protoLabels, selectedIndex: protoIdx)
            let modeLabels = RoutingMode.selectableCases.map(\.displayName)
            let modeIdx = RoutingMode.selectableCases.firstIndex(of: profile.routingMode) ?? 0
            setRoutingModes(labels: modeLabels, selectedIndex: modeIdx)
            let certSrcLabels = ClientCertificateSource.selectableCases.map(\.displayName)
            let certSrcIdx = ClientCertificateSource.selectableCases.firstIndex(of: profile.clientCertificateSource) ?? 0
            setCertificateSources(labels: certSrcLabels, selectedIndex: certSrcIdx)
            fields["name"] = profile.name
            fields["server"] = profile.server
            fields["backup"] = profile.backupServer
            fields["port"] = profile.port.map(String.init) ?? ""
            fields["username"] = profile.username
            fields["authgroup"] = profile.authGroup
            fields["cert_path"] = profile.certificatePath
            fields["mtu"] = profile.mtu
            fields["custom_includes"] = profile.customIncludeRoutes.joined(separator: ", ")
            fields["custom_excludes"] = profile.customExcludeRoutes.joined(separator: ", ")
            fields["custom_domains"] = profile.customDNSDomains.joined(separator: ", ")
            checkboxes["remember"] = profile.rememberPasswords
            checkboxes["cert_local_machine"] = profile.allowLocalMachineCertificateStore
            checkboxes["allow_extra_dns"] = profile.allowExtraDNSServerRoutes
            checkboxes["backup_consent"] = profile.isBackupCredentialsConsentValid
        }
        func setCheckbox(id: String, checked: Bool) { checkboxes[id] = checked }
        func setLanguageSelection(index: Int) { lastLanguageIndex = index }
        func readField(_ id: String) -> String { fields[id] ?? "" }
        func clearSecrets() {
            clearSecretsCalls += 1
            fields["vpn_password"] = ""
            fields["cert_password"] = ""
            fields["otp"] = ""
        }
        func expandSection(_ section: WindowsUISection, focusField: String?) {
            lastExpandedSection = section
            lastFocusedField = focusField
        }
        func confirm(title: String, body: String, includeCancel: Bool) -> WindowsUIConfirmResult { nextConfirmResult }
        func copyToClipboard(_ text: String) -> Bool { clipboardText = text; return true }
        func showWindow() {}
        func hideWindow() { hideWindowCalls += 1 }
        func closeNow() {}
        func pickCertificatePath() -> String? { nil }
        func pickExportPath() -> String? { nil }
        func pickImportPath() -> String? { nil }
        func pickSaveLogPath() -> String? { nil }
    }

    private final class StubUnavailableSessionClient: VPNSessionClient, Sendable {
        func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
            .preSendFailure(.helperUnavailable("service stopped"))
        }
        func stopSession(sessionID: UUID) async -> Result<Void, VPNError> { .success(()) }
        func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
            .failure(.helperUnavailable("service stopped"))
        }
        func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> { .success(nil) }
        func claimActiveSession(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
            .failure(.helperUnavailable("service stopped"))
        }
        func healthCheck() async -> Result<String, VPNError> {
            .failure(.helperUnavailable("service stopped"))
        }
    }

    private struct StubRouteInspector: RouteTableInspecting {
        func snapshot() -> RouteTableSnapshot? {
            RouteTableSnapshot(entries: [])
        }
    }

    private struct StubDNSInspector: DNSConfigInspecting {
        func resolvers() -> [DNSResolverEntry]? { [] }
        func readResolvers(allowDirectResolvConf: Bool) -> Result<[DNSResolverEntry], VPNError> {
            .success([])
        }
    }

    private struct StubLoginItem: LoginItemServiceProtocol {
        func mainAppStatus() -> ServiceRegistrationStatus { .notRegistered }
        func setMainAppEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> {
            .success(enabled ? .enabled : .notRegistered)
        }
        func helperDaemonStatus() -> ServiceRegistrationStatus { .notFound }
        func setHelperDaemonEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> {
            .failure(.helperUnavailable("stub"))
        }
    }

    @MainActor
    func testWindowsAppConflictRecoveryAndDeleteCancelAndLocalization() throws {
        let dir = try makeTempStoreDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = dir.appendingPathComponent("profiles.json").path
        let secrets = InMemorySecretStore()

        let storeA = ProfileStore(persistence: WindowsProfilePersistence(filePath: path), secretStore: secrets)
        let storeB = ProfileStore(persistence: WindowsProfilePersistence(filePath: path), secretStore: secrets)
        let view = MockWindowsAppView()
        let defaults = UserDefaults(suiteName: "ocvpn.test.\(UUID().uuidString)")!
        let app = WindowsApp(
            store: storeA,
            view: view,
            sessionClient: StubUnavailableSessionClient(),
            routeInspector: StubRouteInspector(),
            dnsInspector: StubDNSInspector(),
            loginItemService: StubLoginItem(),
            defaults: defaults
        )

        // All 14 fields localization check in RU and EN
        let keys = [
            "win.field.name", "win.field.server", "win.field.port",
            "win.field.username", "win.field.authgroup", "win.field.password", "win.field.otp",
            "win.field.certPath", "win.field.certPassword",
            "win.field.backup", "win.field.mtu",
            "win.field.includes", "win.field.excludes", "win.field.domains"
        ]
        for code in ["ru", "en"] {
            let tbl = L10n.table(for: code)
            for k in keys {
                XCTAssertNotNil(tbl[k], "Missing \(code) localization key: \(k)")
                XCTAssertFalse(tbl[k]?.isEmpty ?? true, "Empty \(code) localization key: \(k)")
            }
        }

        // Simulate external modification then save from app -> conflict banner with 2 recovery buttons
        var ext = try XCTUnwrap(storeB.selectedProfile)
        ext.name = "From Other Window"
        ext.server = "other.example.org"
        _ = storeB.save(profile: ext, vpnPasswordUpdate: .clear, certPasswordUpdate: .clear)

        view.fields["name"] = "My Draft"
        view.fields["server"] = "draft.example.org"
        view.fields["port"] = "8443"
        XCTAssertFalse(app.saveDraft())
        XCTAssertEqual(view.lastBannerSeverity, .warning, "Unexpected banner: \(view.lastBannerText)")
        XCTAssertNotNil(view.lastBannerAction1)
        XCTAssertNotNil(view.lastBannerAction2)

        // Save draft as copy preserves both profiles!
        XCTAssertTrue(app.handleSaveDraftAsCopy())
        XCTAssertEqual(storeA.profiles.count, 2)
        XCTAssertTrue(storeA.profiles.contains { $0.name == "From Other Window" })
        XCTAssertTrue(storeA.profiles.contains { $0.server == "draft.example.org" })

        // Cancel delete leaves both profiles intact
        view.nextConfirmResult = .no
        app.handleDeleteProfile()
        XCTAssertEqual(storeA.profiles.count, 2)

        // Confirm delete removes selected profile
        view.nextConfirmResult = .yes
        app.handleDeleteProfile()
        XCTAssertEqual(storeA.profiles.count, 1)

        // Secret sanitization on copy logs
        app.vpn.logBuffer.append("Authorization: Bearer super-secret-token-xyz")
        app.handleCopyLogs()
        XCTAssertFalse(view.clipboardText.contains("super-secret-token-xyz"))
    }

    @MainActor
    func testWindowsMissingServiceShowsWindowsSpecificErrorMessage() throws {
        let dir = try makeTempStoreDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = dir.appendingPathComponent("profiles.json").path
        let secrets = InMemorySecretStore()
        let store = ProfileStore(persistence: WindowsProfilePersistence(filePath: path), secretStore: secrets)
        let view = MockWindowsAppView()
        let defaults = UserDefaults(suiteName: "ocvpn.test.\(UUID().uuidString)")!
        let app = WindowsApp(
            store: store,
            view: view,
            sessionClient: StubUnavailableSessionClient(),
            routeInspector: StubRouteInspector(),
            dnsInspector: StubDNSInspector(),
            loginItemService: StubLoginItem(),
            defaults: defaults
        )

        var profile = VPNProfile.emptyDefault()
        profile.name = "Test"
        profile.server = "vpn.example.org"
        profile.username = "alice"
        app.vpn.connect(profile: profile, vpnPassword: "pw", certPassword: "", otp: "")

        guard case .error(.helperUnavailable(let msg)) = app.vpn.state else {
            return XCTFail("Expected helperUnavailable error, got \(app.vpn.state)")
        }
        XCTAssertTrue(msg.contains("TunvireoVPNService"), "Expected Windows service name in: \(msg)")
        XCTAssertFalse(msg.contains("XPC"), "Must not mention macOS XPC on Windows: \(msg)")
        XCTAssertFalse(msg.contains("Register"), "Must not mention macOS Register button on Windows: \(msg)")
    }

    @MainActor
    func testWin32MainLoopBridgeDrainsMainActorAndRunLoopTimers() {
        final class FlagBox: @unchecked Sendable {
            var taskRan = false
            var timerRan = false
            var closed = false
            var appPtr: OpaquePointer?
            func maybeClose() {
                if taskRan && timerRan && !closed, let p = appPtr {
                    closed = true
                    oc_win_ui_close_now(p)
                }
            }
        }
        let box = FlagBox()
        let rawBox = Unmanaged.passUnretained(box).toOpaque()
        guard let ui = oc_win_ui_create({ ctx, evt, _, _ in
            guard let ctx, evt == OC_WIN_UI_EVT_READY else { return }
            let b = Unmanaged<FlagBox>.fromOpaque(ctx).takeUnretainedValue()
            Task { @MainActor in
                b.taskRan = true
                b.maybeClose()
            }
            _ = Timer.scheduledTimer(withTimeInterval: 0.05, repeats: false) { _ in
                b.timerRan = true
                b.maybeClose()
            }
            // Safety deadline so a broken bridge fails fast instead of hanging XCTest.
            DispatchQueue.global().asyncAfter(deadline: .now() + 3.0) {
                if let p = b.appPtr, !b.closed {
                    b.closed = true
                    oc_win_ui_close_now(p)
                }
            }
        }, rawBox) else {
            return XCTFail("oc_win_ui_create failed")
        }
        box.appPtr = ui
        WindowsMainLoopBridge.attach(to: ui)
        let rc = oc_win_ui_run(ui)
        oc_win_ui_destroy(ui)

        XCTAssertEqual(rc, 0)
        XCTAssertTrue(box.taskRan, "Swift concurrency Task { @MainActor } did not drain in oc_win_ui_run")
        XCTAssertTrue(box.timerRan, "RunLoop.main Timer did not fire in oc_win_ui_run")
    }

    func testPipeSessionClientHealthCheckDoesNotBlockMainActor() async {
        let client = WindowsPipeSessionClient(
            pipeName: #"\\.\pipe\TunvireoVPN.NonExistent.\#(UUID().uuidString)"#,
            timeoutMs: 500
        )
        let start = Date()
        let res = await client.healthCheck()
        let elapsed = Date().timeIntervalSince(start)
        if case .success = res {
            return XCTFail("Expected failure against non-existent pipe")
        }
        XCTAssertLessThan(elapsed, 3.0)
    }

    func testNamedPipeServerFlushDeliversFullResponseWithoutBrokenPipe() {
        let pipeName = #"\\.\pipe\TunvireoVPN.Test.\#(UUID().uuidString)"#
        let iterations = 30
        let ready = DispatchSemaphore(value: 0)
        let serverDone = DispatchSemaphore(value: 0)
        final class ErrBox: @unchecked Sendable { var error: String? }
        let serverErr = ErrBox()

        DispatchQueue.global(qos: .userInitiated).async {
            defer { serverDone.signal() }
            var srvPipe: oc_win_pipe_handle?
            let crc = oc_win_pipe_server_create(pipeName, 1, &srvPipe)
            guard crc == OC_WIN_OK, let h = srvPipe else {
                serverErr.error = "server create failed: \(crc)"
                ready.signal()
                return
            }
            defer { oc_win_pipe_close(h) }
            ready.signal()

            for i in 0..<iterations {
                var cinfo = oc_win_pipe_client_info()
                var arc: Int32 = OC_WIN_ERR_TIMEOUT
                var attempts = 0
                while arc == OC_WIN_ERR_TIMEOUT && attempts < 20 {
                    arc = oc_win_pipe_server_accept(h, &cinfo)
                    attempts += 1
                }
                guard arc == OC_WIN_OK else {
                    serverErr.error = "server accept failed at \(i): \(arc)"
                    return
                }

                var reqHdr = [UInt8](repeating: 0, count: 4)
                guard oc_win_pipe_read_exact(h, &reqHdr, 4, 5_000) == OC_WIN_OK,
                      case .success(let reqLen) = WindowsIPCFrameCodec.decodeLengthHeader(Data(reqHdr)) else {
                    oc_win_pipe_server_disconnect(h)
                    serverErr.error = "server read header failed at \(i)"
                    return
                }
                var reqBody = [UInt8](repeating: 0, count: reqLen)
                guard oc_win_pipe_read_exact(h, &reqBody, reqLen, 5_000) == OC_WIN_OK,
                      case .success(let req) = WindowsIPCFrameCodec.decodeRequest(from: Data(reqBody)) else {
                    oc_win_pipe_server_disconnect(h)
                    serverErr.error = "server read body failed at \(i)"
                    return
                }

                // Alternate small (~120 B) and large (~48 KiB) JSON responses to exercise pipe flush.
                let msg = (i % 2 == 0) ? "ok-\(i)" : String(repeating: "A", count: 48 * 1024)
                let resp = WindowsIPCResponse(requestID: req.requestID, ok: true, healthMessage: msg)
                guard case .success(let frame) = WindowsIPCFrameCodec.encode(resp) else {
                    oc_win_pipe_server_disconnect(h)
                    serverErr.error = "server encode failed at \(i)"
                    return
                }
                let wrc = frame.withUnsafeBytes { raw in
                    oc_win_pipe_write_exact(h, raw.baseAddress?.assumingMemoryBound(to: UInt8.self), raw.count, 5_000)
                }
                oc_win_pipe_server_disconnect(h)
                if wrc != OC_WIN_OK {
                    serverErr.error = "server write failed at \(i): \(wrc)"
                    return
                }
            }
        }

        XCTAssertEqual(ready.wait(timeout: .now() + 5.0), .success)

        for i in 0..<iterations {
            let req = WindowsIPCRequest(method: .healthCheck)
            guard case .success(let reqFrame) = WindowsIPCFrameCodec.encode(req) else {
                return XCTFail("encode failed at \(i)")
            }
            var cliPipe: oc_win_pipe_handle?
            let crc = oc_win_pipe_client_connect(pipeName, 5_000, &cliPipe)
            guard crc == OC_WIN_OK, let h = cliPipe else {
                return XCTFail("client connect failed at \(i): \(crc)")
            }
            let wrc = reqFrame.withUnsafeBytes { raw in
                oc_win_pipe_write_exact(h, raw.baseAddress?.assumingMemoryBound(to: UInt8.self), raw.count, 5_000)
            }
            XCTAssertEqual(wrc, OC_WIN_OK, "client write failed at \(i)")

            var hdr = [UInt8](repeating: 0, count: 4)
            let hrc = oc_win_pipe_read_exact(h, &hdr, 4, 5_000)
            XCTAssertEqual(hrc, OC_WIN_OK, "client read header failed at \(i)")
            guard case .success(let payloadLen) = WindowsIPCFrameCodec.decodeLengthHeader(Data(hdr)) else {
                oc_win_pipe_close(h)
                return XCTFail("invalid header at \(i)")
            }
            var payload = [UInt8](repeating: 0, count: payloadLen)
            let prc = oc_win_pipe_read_exact(h, &payload, payloadLen, 5_000)
            oc_win_pipe_close(h)
            XCTAssertEqual(prc, OC_WIN_OK, "client read payload broken pipe at \(i): \(prc)")

            guard case .success(let resp) = WindowsIPCFrameCodec.decodeResponse(from: Data(payload)) else {
                return XCTFail("decode response failed at \(i)")
            }
            XCTAssertEqual(resp.requestID, req.requestID)
            let expected = (i % 2 == 0) ? "ok-\(i)" : String(repeating: "A", count: 48 * 1024)
            XCTAssertEqual(resp.healthMessage, expected, "payload mismatch at \(i)")
        }

        XCTAssertEqual(serverDone.wait(timeout: .now() + 10.0), .success)
        XCTAssertNil(serverErr.error)
    }

    @MainActor
    func testWindowsAppCustomRoutingAndProtocolRoundTrip() throws {
        let dir = try makeTempStoreDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = dir.appendingPathComponent("profiles.json").path
        let secrets = InMemorySecretStore()

        let store = ProfileStore(persistence: WindowsProfilePersistence(filePath: path), secretStore: secrets)
        let view = MockWindowsAppView()
        let defaults = UserDefaults(suiteName: "ocvpn.test.\(UUID().uuidString)")!
        let app = WindowsApp(
            store: store,
            view: view,
            sessionClient: StubUnavailableSessionClient(),
            routeInspector: StubRouteInspector(),
            dnsInspector: StubDNSInspector(),
            loginItemService: StubLoginItem(),
            defaults: defaults
        )

        // Verify RU & EN localization keys for all new controls
        let newKeys = [
            "settings.protocol",
            "routing.mode.label",
            "routing.coex.note",
            "routing.custom.allowExtraDNS",
            "settings.backupCredentialsConfirmed",
            "win.field.includes",
            "win.field.excludes",
            "win.field.domains",
            "win.placeholder.includes",
            "win.placeholder.excludes",
            "win.placeholder.domains"
        ]
        for code in ["ru", "en"] {
            let tbl = L10n.table(for: code)
            for k in newKeys {
                XCTAssertNotNil(tbl[k], "Missing \(code) localization key: \(k)")
                XCTAssertFalse(tbl[k]?.isEmpty ?? true, "Empty \(code) localization key: \(k)")
            }
        }

        // Initialize view
        app.handleUIEvent(eventID: OC_WIN_UI_EVT_READY, intArg: 0)
        XCTAssertEqual(view.lastProtocols.count, VPNProfile.supportedProtocols.count)
        XCTAssertEqual(view.lastRoutingModes.count, RoutingMode.selectableCases.count)

        // Backup consent with empty backup server must stay false
        view.fields["backup"] = ""
        app.handleUIEvent(eventID: OC_WIN_UI_EVT_TOGGLE_BACKUP_CONSENT, intArg: 1)
        XCTAssertFalse(app.draftProfile.isBackupCredentialsConsentValid)
        XCTAssertEqual(view.checkboxes["backup_consent"], false)

        // Fill full custom routing + protocol + backup consent
        view.fields["name"] = "Custom Corp"
        view.fields["server"] = "vpn.example.org"
        view.fields["backup"] = "backup.example.org"
        view.fields["port"] = "443"
        view.fields["username"] = "alice"
        view.fields["custom_includes"] = "10.200.0.0/16, 10.200.3.0/24"
        view.fields["custom_excludes"] = "10.200.9.0/24"
        view.fields["custom_domains"] = "corp.example.test"

        let gpIdx = try XCTUnwrap(VPNProfile.supportedProtocols.firstIndex(where: { $0.id == "gp" }))
        let customIdx = try XCTUnwrap(RoutingMode.selectableCases.firstIndex(of: .customRoutes))
        app.handleUIEvent(eventID: OC_WIN_UI_EVT_PROTO_CHANGED, intArg: Int32(gpIdx))
        app.handleUIEvent(eventID: OC_WIN_UI_EVT_MODE_CHANGED, intArg: Int32(customIdx))
        app.handleUIEvent(eventID: OC_WIN_UI_EVT_TOGGLE_EXTRA_DNS, intArg: 1)
        app.handleUIEvent(eventID: OC_WIN_UI_EVT_TOGGLE_BACKUP_CONSENT, intArg: 1)

        XCTAssertTrue(app.draftProfile.isBackupCredentialsConsentValid)
        XCTAssertEqual(view.checkboxes["backup_consent"], true)
        XCTAssertTrue(app.saveDraft(), "Save failed: \(view.lastBannerText)")

        // Reload from disk and verify every setting round-tripped cleanly
        let reloadedStore = ProfileStore(persistence: WindowsProfilePersistence(filePath: path), secretStore: secrets)
        let saved = try XCTUnwrap(reloadedStore.selectedProfile)
        XCTAssertEqual(saved.protocolName, "gp")
        XCTAssertEqual(saved.routingMode, .customRoutes)
        XCTAssertEqual(saved.customIncludeRoutes, ["10.200.0.0/16", "10.200.3.0/24"])
        XCTAssertEqual(saved.customExcludeRoutes, ["10.200.9.0/24"])
        XCTAssertEqual(saved.customDNSDomains, ["corp.example.test"])
        XCTAssertTrue(saved.allowExtraDNSServerRoutes)
        XCTAssertEqual(saved.backupServer, "backup.example.org")
        XCTAssertTrue(saved.isBackupCredentialsConsentValid)

        // Check loading into fresh view reflects all controls
        let view2 = MockWindowsAppView()
        let app2 = WindowsApp(
            store: reloadedStore,
            view: view2,
            sessionClient: StubUnavailableSessionClient(),
            routeInspector: StubRouteInspector(),
            dnsInspector: StubDNSInspector(),
            loginItemService: StubLoginItem(),
            defaults: defaults
        )
        app2.handleUIEvent(eventID: OC_WIN_UI_EVT_READY, intArg: 0)
        XCTAssertEqual(view2.lastProtocolIndex, gpIdx)
        XCTAssertEqual(view2.lastRoutingModeIndex, customIdx)
        XCTAssertEqual(view2.fields["custom_includes"], "10.200.0.0/16, 10.200.3.0/24")
        XCTAssertEqual(view2.fields["custom_excludes"], "10.200.9.0/24")
        XCTAssertEqual(view2.fields["custom_domains"], "corp.example.test")
        XCTAssertEqual(view2.checkboxes["allow_extra_dns"], true)
        XCTAssertEqual(view2.checkboxes["backup_consent"], true)
    }

    func testWindowsServerDefaultAppliesAdapterIPBypassRouteDefaultRouteAndRollsBack() throws {
        final class FakeIPHelper: WindowsIPHelperOperations, @unchecked Sendable {
            let lock = NSLock()
            var ops: [String] = []
            var routes: [WindowsRouteRow] = []
            var dnsV4 = WindowsInterfaceDNSSettings(nameservers: [], searchDomains: [])
            var dnsV6 = WindowsInterfaceDNSSettings(nameservers: [], searchDomains: [])
            let adapters = [
                WindowsAdapterInfo(guid: "{WINTUN-1}", luid: 900, ifIndex: 9, mtu: 1500, up: true, friendlyName: "OpenConnect", ipv4: [], ipv6: []),
                WindowsAdapterInfo(guid: "{PHYS-1}", luid: 100, ifIndex: 3, mtu: 1500, up: true, friendlyName: "Ethernet", ipv4: ["192.0.2.10"], ipv6: [])
            ]
            var physicalBest = WindowsBestRouteInfo(guid: "{PHYS-1}", luid: 100, ifIndex: 3, prefix: "0.0.0.0", prefixLength: 0, nextHop: "192.0.2.1")

            func listAdapters() -> [WindowsAdapterInfo]? { adapters }
            func listRoutes() -> Result<[WindowsRouteRow], VPNError> {
                lock.lock(); defer { lock.unlock() }
                return .success(routes)
            }
            func addAddress(luid: UInt64, ip: String, prefixLength: Int) -> Result<Void, VPNError> {
                lock.lock(); ops.append("addAddr:\(luid):\(ip)/\(prefixLength)"); lock.unlock()
                return .success(())
            }
            func setMTU(luid: UInt64, ipv6: Bool, mtu: Int) -> Result<Void, VPNError> {
                lock.lock(); ops.append("setMTU:\(luid):\(ipv6 ? "v6" : "v4"):\(mtu)"); lock.unlock()
                return .success(())
            }
            func bestRoute(destinationIP: String) -> WindowsBestRouteInfo? { physicalBest }
            func addRoute(luid: UInt64, prefix: String, prefixLength: Int, nextHop: String, metric: UInt32) -> Result<Void, VPNError> {
                lock.lock()
                ops.append("addRoute:\(luid):\(prefix)/\(prefixLength):nh=\(nextHop):m=\(metric)")
                routes.append(WindowsRouteRow(guid: luid == 900 ? "{WINTUN-1}" : "{PHYS-1}", luid: luid, ifIndex: luid == 900 ? 9 : 3, family: prefix.contains(":") ? "ipv6" : "ipv4", prefix: prefix, prefixLength: prefixLength, nextHop: nextHop, metric: metric))
                lock.unlock()
                return .success(())
            }
            func deleteRoute(luid: UInt64, prefix: String, prefixLength: Int, nextHop: String) -> Result<Void, VPNError> {
                lock.lock()
                ops.append("delRoute:\(luid):\(prefix)/\(prefixLength):nh=\(nextHop)")
                routes.removeAll { $0.luid == luid && $0.prefix == prefix && $0.prefixLength == prefixLength && $0.nextHop == nextHop }
                lock.unlock()
                return .success(())
            }
            func setInterfaceDNS(guid: String, nameservers: [String], searchDomains: [String], ipv6: Bool) -> Result<Void, VPNError> {
                lock.lock()
                ops.append("setDNS:\(guid):\(ipv6 ? "v6" : "v4"):\(nameservers.joined(separator: ","))")
                let settings = WindowsInterfaceDNSSettings(nameservers: nameservers, searchDomains: searchDomains)
                if ipv6 { dnsV6 = settings } else { dnsV4 = settings }
                lock.unlock()
                return .success(())
            }
            func getInterfaceDNS(guid: String, ipv6: Bool) -> Result<WindowsInterfaceDNSSettings, VPNError> {
                lock.lock(); defer { lock.unlock() }
                return .success(ipv6 ? dnsV6 : dnsV4)
            }
            func clearInterfaceDNS(guid: String, ipv6: Bool) -> Result<Void, VPNError> {
                lock.lock()
                ops.append("clearDNS:\(guid):\(ipv6 ? "v6" : "v4")")
                let empty = WindowsInterfaceDNSSettings(nameservers: [], searchDomains: [])
                if ipv6 { dnsV6 = empty } else { dnsV4 = empty }
                lock.unlock()
                return .success(())
            }
        }

        final class FakeNRPT: WindowsNRPTManaging, @unchecked Sendable {
            let lock = NSLock()
            var added: [String] = []
            var removed: [String] = []
            func addRule(_ rule: WindowsNRPTRuleRecord) -> Result<Void, VPNError> {
                lock.lock(); added.append(rule.namespace); lock.unlock()
                return .success(())
            }
            func removeRule(_ rule: WindowsNRPTRuleRecord) -> Result<Void, VPNError> {
                lock.lock(); removed.append(rule.namespace); lock.unlock()
                return .success(())
            }
        }

        let dir = try makeTempStoreDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let journal = WindowsNetworkJournalStore(filePath: dir.appendingPathComponent("journal.json").path, systemOnly: false)
        let ipHelper = FakeIPHelper()
        let nrpt = FakeNRPT()
        let executor = WindowsCoexistenceExecutor(ipHelper: ipHelper, nrpt: nrpt, journal: journal)

        let sessionID = UUID()
        let owner = SessionOwnerIdentity.windowsSID("S-1-5-21-1-1-1-1001")
        let policy = ComputedSessionPolicy(
            routingMode: .serverDefault,
            preservePrimaryDefaultRoute: false,
            interfaceName: "{WINTUN-1}",
            ipv4Address: "198.18.0.2",
            ipv6Address: nil,
            peerAddress: "203.0.113.5",
            ipv4Includes: [],
            ipv6Includes: [],
            ipv4Excludes: ["198.51.100.0/24"],
            ipv6Excludes: [],
            dnsServers: ["10.200.0.10"],
            splitDNSDomains: ["corp.example.test"],
            dnsServerRoutes: [],
            mtu: 1380
        )

        let applyRes = executor.applyPolicy(sessionID: sessionID, owner: owner, policy: policy)
        if case .failure(let f) = applyRes {
            return XCTFail("Expected applyPolicy success, got \(f.error.displayMessage)")
        }

        XCTAssertTrue(ipHelper.ops.contains("addAddr:900:198.18.0.2/32"))
        XCTAssertTrue(ipHelper.ops.contains("setMTU:900:v4:1380"))
        let bypassIdx = try XCTUnwrap(ipHelper.ops.firstIndex(of: "addRoute:100:203.0.113.5/32:nh=192.0.2.1:m=1"))
        let excludeIdx = try XCTUnwrap(ipHelper.ops.firstIndex(of: "addRoute:100:198.51.100.0/24:nh=192.0.2.1:m=1"))
        let defaultIdx = try XCTUnwrap(ipHelper.ops.firstIndex(of: "addRoute:900:0.0.0.0/0:nh=:m=5"))
        XCTAssertLessThan(bypassIdx, defaultIdx, "Gateway bypass route must be added BEFORE default route")
        XCTAssertLessThan(excludeIdx, defaultIdx, "Exclude bypass route must be added BEFORE default route")
        XCTAssertTrue(ipHelper.ops.contains("setDNS:{WINTUN-1}:v4:10.200.0.10"))
        XCTAssertEqual(nrpt.added, [".corp.example.test"])

        let warnings = executor.rollbackSession(sessionID: sessionID, owner: owner)
        XCTAssertTrue(warnings.isEmpty, "Unexpected rollback warnings: \(warnings)")
        XCTAssertTrue(ipHelper.ops.contains("delRoute:900:0.0.0.0/0:nh="))
        XCTAssertTrue(ipHelper.ops.contains("delRoute:100:203.0.113.5/32:nh=192.0.2.1"))
        XCTAssertTrue(ipHelper.ops.contains("delRoute:100:198.51.100.0/24:nh=192.0.2.1"))
        XCTAssertTrue(ipHelper.ops.contains("clearDNS:{WINTUN-1}:v4"))
        XCTAssertEqual(nrpt.removed, [".corp.example.test"])
        XCTAssertTrue(journal.allEntries().isEmpty)
    }

    func testHelperCoordinatorAppliesAndRollsBackServerDefaultSession() throws {
        final class DefaultModeBackend: WindowsSessionBackendProtocol, @unchecked Sendable {
            var startCalls = 0
            var stopCalls = 0
            var snapshotByID: [UUID: SessionStatusSnapshot] = [:]

            func start(request: TypedConnectRequest, credentials: TypedCredentials, owner: SessionOwnerIdentity) -> Result<SessionStatusSnapshot, VPNError> {
                startCalls += 1
                let policy = ComputedSessionPolicy(
                    routingMode: .serverDefault,
                    preservePrimaryDefaultRoute: false,
                    interfaceName: "{WINTUN-1}",
                    ipv4Address: "198.18.0.2",
                    ipv6Address: nil,
                    peerAddress: "203.0.113.5",
                    ipv4Includes: ["10.200.0.0/16"],
                    ipv6Includes: [],
                    ipv4Excludes: [],
                    ipv6Excludes: [],
                    dnsServers: ["10.200.0.10"],
                    splitDNSDomains: ["corp.example.test"],
                    dnsServerRoutes: [],
                    mtu: 1400
                )
                let snap = SessionStatusSnapshot(
                    sessionID: request.sessionID,
                    phase: .connected,
                    isRunning: true,
                    interfaceName: "{WINTUN-1}",
                    ipAddress: "198.18.0.2",
                    routes: ["10.200.0.0/16"],
                    dnsServers: ["10.200.0.10"],
                    splitDNS: ["corp.example.test"],
                    routingMode: .serverDefault,
                    appliedPolicy: policy
                )
                snapshotByID[request.sessionID] = snap
                return .success(snap)
            }
            func stop(sessionID: UUID) -> Result<Void, VPNError> {
                stopCalls += 1
                snapshotByID.removeValue(forKey: sessionID)
                return .success(())
            }
            func status(sessionID: UUID) -> SessionStatusSnapshot? { snapshotByID[sessionID] }
            func activeSnapshot() -> SessionStatusSnapshot? { snapshotByID.values.first }
        }

        final class SpyApplier: HelperNetworkApplierProtocol, @unchecked Sendable {
            var applyCalls = 0
            var rollbackCalls = 0
            var shouldFailApply = false

            func applyPolicy(sessionID: UUID, owner: SessionOwnerIdentity, policy: ComputedSessionPolicy) -> Result<Void, HelperNetworkApplyFailure> {
                applyCalls += 1
                if shouldFailApply {
                    return .failure(HelperNetworkApplyFailure(error: .networkError("simulated apply failure")))
                }
                return .success(())
            }
            func rollbackSession(sessionID: UUID, owner: SessionOwnerIdentity) -> [String] {
                rollbackCalls += 1
                return []
            }
            func recoverAbandonedSessions() -> [String] { [] }
        }

        let backend = DefaultModeBackend()
        let applier = SpyApplier()
        let coord = WindowsHelperSessionCoordinator(backend: backend, networkApplier: applier)
        let client = WindowsClientIdentity(pid: 123, sid: "S-1-5-21-1-1-1-1001", logonLUID: 7)

        func makeStartReq(_ id: UUID) throws -> WindowsIPCRequest {
            let payload = WindowsIPCStartPayload(
                request: TypedConnectRequest(
                    sessionID: id, server: "vpn.example.test", port: 443,
                    protocolName: "anyconnect", username: "alice", authGroup: "",
                    certificatePath: "", mtu: nil, routingMode: .serverDefault
                ),
                credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: "")
            )
            return WindowsIPCRequest(method: .startSession, sessionID: id, payload: try JSONEncoder().encode(payload))
        }

        // 1. Failure in applyPolicy stops backend and clears active session (fail-closed)
        applier.shouldFailApply = true
        let sidFail = UUID()
        let rFail = coord.handle(request: try makeStartReq(sidFail), client: client)
        XCTAssertFalse(rFail.ok)
        XCTAssertEqual(applier.applyCalls, 1)
        XCTAssertEqual(backend.stopCalls, 1)
        XCTAssertEqual(applier.rollbackCalls, 1)
        XCTAssertNil(coord.handle(request: WindowsIPCRequest(method: .queryActiveSession), client: client).status)

        // 2. Success applies policy and rolls back on unexpected backend termination
        applier.shouldFailApply = false
        let sidOK = UUID()
        let rOK = coord.handle(request: try makeStartReq(sidOK), client: client)
        XCTAssertTrue(rOK.ok)
        XCTAssertEqual(applier.applyCalls, 2)

        coord.handleBackendSessionTerminated(sessionID: sidOK)
        XCTAssertEqual(applier.rollbackCalls, 2)
        XCTAssertNil(coord.handle(request: WindowsIPCRequest(method: .queryActiveSession), client: client).status)

        // 3. Stop session also rolls back cleanly
        let sidStop = UUID()
        XCTAssertTrue(coord.handle(request: try makeStartReq(sidStop), client: client).ok)
        XCTAssertTrue(coord.handle(request: WindowsIPCRequest(method: .stopSession, sessionID: sidStop), client: client).ok)
        XCTAssertEqual(applier.rollbackCalls, 3)
    }

    func testWindowsRouteResolutionUsesEffectiveMetricAndFlagsOnlyTrueTies() {
        let wintunGUID = "{11111111-1111-1111-1111-111111111111}"
        let otherVPNGUID = "{22222222-2222-2222-2222-222222222222}"
        let hostCIDR = "203.0.113.42/32"

        // 1. Different effective metrics: order-independent lowest-metric wins (both /32 and 0.0.0.0/0).
        let rLow = RouteEntry(destination: hostCIDR, gateway: "0.0.0.0", flags: "metric:10", interfaceName: wintunGUID, addressFamily: .ipv4, metric: 10)
        let rHigh = RouteEntry(destination: hostCIDR, gateway: "198.18.9.1", flags: "metric:50", interfaceName: otherVPNGUID, addressFamily: .ipv4, metric: 50)
        let dLow = RouteEntry(destination: "0.0.0.0/0", gateway: "0.0.0.0", flags: "metric:15", interfaceName: wintunGUID, addressFamily: .ipv4, metric: 15)
        let dHigh = RouteEntry(destination: "0.0.0.0/0", gateway: "192.0.2.1", flags: "metric:35", interfaceName: otherVPNGUID, addressFamily: .ipv4, metric: 35)

        for ordered in [[rLow, rHigh, dLow, dHigh], [dHigh, rHigh, dLow, rLow]] {
            let table = RouteTableSnapshot(entries: ordered)
            XCTAssertEqual(table.effectiveInterface(forDestination: "203.0.113.42"), wintunGUID)
            XCTAssertEqual(table.effectiveInterface(forDestination: "198.51.100.77"), wintunGUID)
            if case .failure(let err) = table.verifyIncludeNetwork(hostCIDR, expectedInterface: wintunGUID) {
                XCTFail("Expected metric-disambiguated verifyIncludeNetwork success, got: \(err.displayMessage)")
            }
        }

        // 2. Identical effective metrics: genuine ambiguity MUST still be reported.
        let tied = RouteTableSnapshot(entries: [
            RouteEntry(destination: hostCIDR, gateway: "0.0.0.0", flags: "metric:25", interfaceName: wintunGUID, addressFamily: .ipv4, metric: 25),
            RouteEntry(destination: hostCIDR, gateway: "198.18.9.1", flags: "metric:25", interfaceName: otherVPNGUID, addressFamily: .ipv4, metric: 25)
        ])
        if case .ambiguous(let matches) = tied.resolveEffectiveRoute(forDestination: "203.0.113.42") {
            XCTAssertEqual(matches.count, 2)
        } else {
            XCTFail("Expected ambiguous resolution on equal effective metric tie")
        }

        // 3. WindowsTunnelVerifier succeeds when Wintun has lower metric, ignores peerAddress/32 in serverDefault,
        //    and enriches true ties with friendly adapter names + coexistence guidance.
        let adapters = [
            WindowsAdapterInfo(guid: wintunGUID, luid: 900, ifIndex: 9, mtu: 1400, up: true, friendlyName: "OpenConnect", ipv4: ["198.18.0.2"], ipv6: []),
            WindowsAdapterInfo(guid: otherVPNGUID, luid: 901, ifIndex: 10, mtu: 1400, up: true, friendlyName: "SecondVPN", ipv4: ["198.18.9.2"], ipv6: [])
        ]
        let okVerifier = WindowsTunnelVerifier(
            routeInspector: WindowsRouteInspector(jsonProvider: {
                Data("""
                [
                  {"guid":"\(wintunGUID)","luid":900,"ifIndex":9,"family":"ipv4","prefix":"203.0.113.42","prefixLength":32,"nextHop":"0.0.0.0","metric":10},
                  {"guid":"\(otherVPNGUID)","luid":901,"ifIndex":10,"family":"ipv4","prefix":"203.0.113.42","prefixLength":32,"nextHop":"198.18.9.1","metric":50},
                  {"guid":"\(otherVPNGUID)","luid":901,"ifIndex":10,"family":"ipv4","prefix":"192.0.2.55","prefixLength":32,"nextHop":"192.0.2.1","metric":1}
                ]
                """.utf8)
            }),
            dnsInspector: WindowsDNSInspector(jsonProvider: { Data("[]".utf8) }),
            adapterProvider: { adapters }
        )
        let okPolicy = TunnelPolicyExpectation(
            interfaceName: wintunGUID,
            ipv4: "198.18.0.2",
            includeRoutes: [hostCIDR, "192.0.2.55/32"],
            routingMode: .serverDefault,
            preservePrimaryDefaultRoute: false,
            peerAddress: "192.0.2.55"
        )
        if case .verified = okVerifier.verifyTunnelClassified(policy: okPolicy) {
            // ok
        } else {
            XCTFail("Expected WindowsTunnelVerifier success with lower metric and peerAddress/32 excluded")
        }

        let tiedVerifier = WindowsTunnelVerifier(
            routeInspector: WindowsRouteInspector(jsonProvider: {
                Data("""
                [
                  {"guid":"\(wintunGUID)","luid":900,"ifIndex":9,"family":"ipv4","prefix":"203.0.113.42","prefixLength":32,"nextHop":"0.0.0.0","metric":25},
                  {"guid":"\(otherVPNGUID)","luid":901,"ifIndex":10,"family":"ipv4","prefix":"203.0.113.42","prefixLength":32,"nextHop":"198.18.9.1","metric":25}
                ]
                """.utf8)
            }),
            dnsInspector: WindowsDNSInspector(jsonProvider: { Data("[]".utf8) }),
            adapterProvider: { adapters }
        )
        let tiedPolicy = TunnelPolicyExpectation(
            interfaceName: wintunGUID,
            ipv4: "198.18.0.2",
            includeRoutes: [hostCIDR],
            routingMode: .serverDefault,
            preservePrimaryDefaultRoute: false
        )
        guard case .policyViolation(let err) = tiedVerifier.verifyTunnelClassified(policy: tiedPolicy) else {
            return XCTFail("Expected policyViolation on genuine equal-metric tie")
        }
        XCTAssertTrue(err.displayMessage.contains("OpenConnect (\(wintunGUID))"), "Missing friendly name in: \(err.displayMessage)")
        XCTAssertTrue(err.displayMessage.contains("SecondVPN (\(otherVPNGUID))"), "Missing friendly name in: \(err.displayMessage)")
        XCTAssertTrue(err.displayMessage.contains("Пользовательские маршруты"), "Missing coexistence hint in: \(err.displayMessage)")
        let serverRoutesPolicy = TunnelPolicyExpectation(
            interfaceName: wintunGUID, ipv4: "198.18.0.2", includeRoutes: [hostCIDR],
            routingMode: .serverRoutesOnly, preservePrimaryDefaultRoute: true
        )
        guard case .policyViolation(let serverError) = tiedVerifier.verifyTunnelClassified(policy: serverRoutesPolicy) else {
            return XCTFail("Expected policyViolation for a server host route during an unresolved tie")
        }
        XCTAssertFalse(serverError.displayMessage.contains("Пользовательские маршруты"))
        XCTAssertTrue(serverError.displayMessage.contains(hostCIDR))
    }

    // MARK: - P0 Audit Regression Tests

    func testCorruptedWindowsJournalPreservesDiskAndDNSSuffixRespectsUserEdits() throws {
        let dir = try makeTempStoreDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = dir.appendingPathComponent("corrupt-journal.json").path
        let rawCorrupt = Data("{not-valid-json!!!".utf8)
        try rawCorrupt.write(to: URL(fileURLWithPath: path))

        let badStore = WindowsNetworkJournalStore(filePath: path, systemOnly: false)
        XCTAssertNotNil(badStore.loadError)
        let dummy = WindowsNetworkJournalEntry(
            sessionID: UUID(), ownerSID: "S-1-5-21-1-1-1-1001",
            adapterGUID: "{WINTUN-1}", adapterLUID: 900,
            kind: .routeAdd, target: "10.200.0.0", prefixLength: 16
        )
        if case .success = badStore.recordIntent(dummy) {
            XCTFail("Corrupted journal must reject new writes")
        }
        let afterBytes = try Data(contentsOf: URL(fileURLWithPath: path))
        XCTAssertEqual(afterBytes, rawCorrupt, "Corrupted journal file must never be overwritten")

        final class SuffixIPHelper: WindowsIPHelperOperations, @unchecked Sendable {
            var domain = "corp.example.test"
            var search = "corp.example.test,sub.example.test"
            var setCalls: [(String, String)] = []
            let adapters = [
                WindowsAdapterInfo(guid: "{WINTUN-1}", luid: 900, ifIndex: 9, mtu: 1400, up: true, friendlyName: "OpenConnect", ipv4: ["198.18.0.2"], ipv6: [])
            ]
            func listAdapters() -> [WindowsAdapterInfo]? { adapters }
            func listRoutes() -> Result<[WindowsRouteRow], VPNError> { .success([]) }
            func addAddress(luid: UInt64, ip: String, prefixLength: Int) -> Result<Void, VPNError> { .success(()) }
            func setMTU(luid: UInt64, ipv6: Bool, mtu: Int) -> Result<Void, VPNError> { .success(()) }
            func bestRoute(destinationIP: String) -> WindowsBestRouteInfo? { nil }
            func addRoute(luid: UInt64, prefix: String, prefixLength: Int, nextHop: String, metric: UInt32) -> Result<Void, VPNError> { .success(()) }
            func deleteRoute(luid: UInt64, prefix: String, prefixLength: Int, nextHop: String) -> Result<Void, VPNError> { .success(()) }
            func setInterfaceDNS(guid: String, nameservers: [String], searchDomains: [String], ipv6: Bool) -> Result<Void, VPNError> { .success(()) }
            func getInterfaceDNS(guid: String, ipv6: Bool) -> Result<WindowsInterfaceDNSSettings, VPNError> {
                .success(WindowsInterfaceDNSSettings(nameservers: [], searchDomains: []))
            }
            func clearInterfaceDNS(guid: String, ipv6: Bool) -> Result<Void, VPNError> { .success(()) }
            func getInterfaceDNSSuffix(guid: String) -> (domain: String, searchList: String)? { (domain, search) }
            func setInterfaceDNSSuffix(guid: String, domain: String, searchList: String) -> Result<Void, VPNError> {
                self.domain = domain
                self.search = searchList
                setCalls.append((domain, searchList))
                return .success(())
            }
        }

        let jPath = dir.appendingPathComponent("suffix-journal.json").path
        let jStore = WindowsNetworkJournalStore(filePath: jPath, systemOnly: false)
        let sid = UUID()
        let entry = WindowsNetworkJournalEntry(
            sessionID: sid, ownerSID: "S-1-5-21-1-1-1-1001",
            adapterGUID: "{WINTUN-1}", adapterLUID: 900,
            kind: .dnsSuffix, target: "{WINTUN-1}",
            verified: true,
            previousValues: ["", ""],
            appliedValues: ["corp.example.test", "corp.example.test,sub.example.test"]
        )
        if case .failure(let err) = jStore.recordIntent(entry) { return XCTFail("\(err)") }

        // User modified suffix -> rollback must NOT overwrite user's setting
        let ip1 = SuffixIPHelper()
        ip1.domain = "user.example.test"
        ip1.search = "user.example.test"
        let exec1 = WindowsCoexistenceExecutor(ipHelper: ip1, journal: WindowsNetworkJournalStore(filePath: jPath, systemOnly: false))
        XCTAssertTrue(exec1.recoverAbandonedSessions().isEmpty)
        XCTAssertTrue(ip1.setCalls.isEmpty, "Must not clobber user-modified DNS suffix")

        // Second recovery on clean suffix restores previous values cleanly
        let jPath2 = dir.appendingPathComponent("suffix-journal2.json").path
        let jStore2 = WindowsNetworkJournalStore(filePath: jPath2, systemOnly: false)
        if case .failure(let err) = jStore2.recordIntent(entry) { return XCTFail("\(err)") }
        let ip2 = SuffixIPHelper()
        let exec2 = WindowsCoexistenceExecutor(ipHelper: ip2, journal: WindowsNetworkJournalStore(filePath: jPath2, systemOnly: false))
        XCTAssertTrue(exec2.recoverAbandonedSessions().isEmpty)
        XCTAssertEqual(ip2.setCalls.count, 1)
        XCTAssertEqual(ip2.setCalls[0].0, "")
        XCTAssertEqual(ip2.setCalls[0].1, "")
        // Idempotent second run
        XCTAssertTrue(exec2.recoverAbandonedSessions().isEmpty)
        XCTAssertEqual(ip2.setCalls.count, 1)
    }

    func testCoexistenceJournalDurableLoadOverrideRecoversAndBlocksCorruption() throws {
        var persisted: Data? = nil
        let sample = HelperNetworkJournalEntry(
            sessionID: UUID(), ownerUID: 0,
            interfaceName: "{WINTUN-1}", interfaceIPv4: "198.18.0.2", interfaceIPv6: nil,
            gateway: "", family: "ipv4", kind: .route, target: "10.200.0.0/16",
            expectedState: "{WINTUN-1}", existedBefore: false, phase: HelperJournalPhase.applied.rawValue
        )
        let store1 = HelperNetworkJournalStore(
            filePath: nil,
            expectedOwnerUID: nil,
            loadOverride: { .success([]) },
            persistOverride: { data in persisted = data; return .success(()) }
        )
        if case .failure(let err) = store1.append(sample) { return XCTFail("\(err)") }
        XCTAssertNotNil(persisted)

        let captured = persisted!
        let reloaded = HelperNetworkJournalStore(
            filePath: nil,
            expectedOwnerUID: nil,
            loadOverride: { .success(try! JSONDecoder().decode([HelperNetworkJournalEntry].self, from: captured)) },
            persistOverride: { data in persisted = data; return .success(()) }
        )
        XCTAssertNil(reloaded.loadError)
        XCTAssertEqual(reloaded.allEntries().count, 1)
        XCTAssertEqual(reloaded.allEntries().first?.target, "10.200.0.0/16")

        let corrupted = HelperNetworkJournalStore(
            filePath: nil,
            expectedOwnerUID: nil,
            loadOverride: { .failure(.unknown("corrupt")) },
            persistOverride: { _ in XCTFail("Must not persist over corrupted journal"); return .success(()) }
        )
        XCTAssertNotNil(corrupted.loadError)
        if case .success = corrupted.append(sample) {
            XCTFail("Corrupted coexistence journal must refuse append")
        }
    }

    func testWindowsServerDefaultMTUFailureFailsClosedAndTruncatedOfferNeverConnects() throws {
        final class FailingMTUHelper: WindowsIPHelperOperations, @unchecked Sendable {
            let adapters = [
                WindowsAdapterInfo(guid: "{WINTUN-1}", luid: 900, ifIndex: 9, mtu: 1500, up: true, friendlyName: "OpenConnect", ipv4: [], ipv6: [])
            ]
            func listAdapters() -> [WindowsAdapterInfo]? { adapters }
            func listRoutes() -> Result<[WindowsRouteRow], VPNError> { .success([]) }
            func addAddress(luid: UInt64, ip: String, prefixLength: Int) -> Result<Void, VPNError> { .success(()) }
            func setMTU(luid: UInt64, ipv6: Bool, mtu: Int) -> Result<Void, VPNError> {
                .failure(.networkError("simulated MTU failure"))
            }
            func bestRoute(destinationIP: String) -> WindowsBestRouteInfo? { nil }
            func addRoute(luid: UInt64, prefix: String, prefixLength: Int, nextHop: String, metric: UInt32) -> Result<Void, VPNError> { .success(()) }
            func deleteRoute(luid: UInt64, prefix: String, prefixLength: Int, nextHop: String) -> Result<Void, VPNError> { .success(()) }
            func setInterfaceDNS(guid: String, nameservers: [String], searchDomains: [String], ipv6: Bool) -> Result<Void, VPNError> { .success(()) }
            func getInterfaceDNS(guid: String, ipv6: Bool) -> Result<WindowsInterfaceDNSSettings, VPNError> {
                .success(WindowsInterfaceDNSSettings(nameservers: [], searchDomains: []))
            }
            func clearInterfaceDNS(guid: String, ipv6: Bool) -> Result<Void, VPNError> { .success(()) }
        }

        let exec = WindowsCoexistenceExecutor(
            ipHelper: FailingMTUHelper(),
            journal: WindowsNetworkJournalStore(filePath: nil, systemOnly: false)
        )
        let pol = ComputedSessionPolicy(
            routingMode: .serverDefault, preservePrimaryDefaultRoute: false,
            interfaceName: "{WINTUN-1}", ipv4Address: "198.18.0.2", mtu: 1380
        )
        if case .success = exec.applyPolicy(sessionID: UUID(), owner: .windowsSID("S-1-5-21-1-1-1-1001"), policy: pol) {
            XCTFail("Expected MTU failure to fail closed")
        }

        final class TruncatedShimBackend: ShimSessionBackend, @unchecked Sendable {
            func libraryVersion() -> String { "test" }
            func create(logContext: SessionLogContext) -> OpaquePointer? { OpaquePointer(bitPattern: 0x1234) }
            func connect(
                session: OpaquePointer, serverURL: String, protocolName: String,
                username: String, vpnPassword: String, authGroup: String,
                certData: Data?, certPassword: String, otp: String,
                vpncScript: String, mtu: Int32, skipVpncScript: Bool
            ) -> ShimConnectOutcome {
                ShimConnectOutcome(status: 0, listsTruncated: true, interfaceName: "{WINTUN-1}", ipAddress: "198.18.0.2")
            }
            func runMainloop(session: OpaquePointer) -> Int32 { 0 }
            func setReconnectHandler(session: OpaquePointer, handler: (@Sendable (ShimConnectOutcome) -> Void)?) {}
            func cancel(session: OpaquePointer) -> Int32 { 0 }
            func destroy(session: OpaquePointer, logContext: SessionLogContext) {}
        }

        let runner = LibOpenConnectRunner(backend: TruncatedShimBackend())
        let req = TypedConnectRequest(
            sessionID: UUID(), server: "vpn.example.test", port: 443,
            protocolName: "anyconnect", username: "alice", authGroup: "",
            certificatePath: "", mtu: nil, routingMode: .serverDefault
        )
        let start = runner.startSession(request: req, credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: ""), ownerUID: 0)
        XCTAssertFalse(start.ok, "Truncated serverDefault offer must never publish connected")
        XCTAssertFalse(start.snapshot.isRunning)
    }

    func testCoordinatorStopFailurePreservesOwnerAndSingleFlightRollbackDoesNotBlockQuery() throws {
        final class RaceBackend: WindowsSessionBackendProtocol, @unchecked Sendable {
            let lock = NSLock()
            var failStop = false
            var running = false
            var activeID: UUID?
            func start(request: TypedConnectRequest, credentials: TypedCredentials, owner: SessionOwnerIdentity) -> Result<SessionStatusSnapshot, VPNError> {
                lock.lock(); running = true; activeID = request.sessionID; lock.unlock()
                let pol = ComputedSessionPolicy(
                    routingMode: .serverDefault, preservePrimaryDefaultRoute: false,
                    interfaceName: "{WINTUN-1}", ipv4Address: "198.18.0.2", ipv4Includes: ["10.200.0.0/16"]
                )
                return .success(SessionStatusSnapshot(
                    sessionID: request.sessionID, phase: .connected, isRunning: true,
                    interfaceName: "{WINTUN-1}", ipAddress: "198.18.0.2", routingMode: .serverDefault, appliedPolicy: pol
                ))
            }
            func stop(sessionID: UUID) -> Result<Void, VPNError> {
                lock.lock(); let f = failStop; if !f { running = false }; lock.unlock()
                return f ? .failure(.stopFailed("stop timeout")) : .success(())
            }
            func status(sessionID: UUID) -> SessionStatusSnapshot? {
                lock.lock(); let r = running; lock.unlock()
                return SessionStatusSnapshot(sessionID: sessionID, phase: r ? .connected : .stopped, isRunning: r)
            }
            func activeSnapshot() -> SessionStatusSnapshot? { nil }
        }

        final class BlockingRollbackApplier: HelperNetworkApplierProtocol, @unchecked Sendable {
            let lock = NSLock()
            var failApply = false
            var rollbackCalls = 0
            let enteredRollback = DispatchSemaphore(value: 0)
            let releaseRollback = DispatchSemaphore(value: 0)
            var blockRollback = false

            func applyPolicy(sessionID: UUID, owner: SessionOwnerIdentity, policy: ComputedSessionPolicy) -> Result<Void, HelperNetworkApplyFailure> {
                failApply ? .failure(HelperNetworkApplyFailure(error: .networkError("apply failed"))) : .success(())
            }
            func rollbackSession(sessionID: UUID, owner: SessionOwnerIdentity) -> [String] {
                lock.lock(); rollbackCalls += 1; let b = blockRollback; lock.unlock()
                if b {
                    enteredRollback.signal()
                    _ = releaseRollback.wait(timeout: .now() + 5.0)
                }
                return []
            }
            func recoverAbandonedSessions() -> [String] { [] }
        }

        // 1. Apply failure + stop timeout keeps owner intact
        let backend1 = RaceBackend(); backend1.failStop = true
        let applier1 = BlockingRollbackApplier(); applier1.failApply = true
        let coord1 = WindowsHelperSessionCoordinator(backend: backend1, networkApplier: applier1)
        let client = WindowsClientIdentity(pid: 1, sid: "S-1-5-21-1-1-1-1001", logonLUID: 7)
        let sid1 = UUID()
        let startPayload1 = try JSONEncoder().encode(WindowsIPCStartPayload(
            request: TypedConnectRequest(sessionID: sid1, server: "vpn.example.test", port: 443, protocolName: "anyconnect", username: "alice", authGroup: "", certificatePath: "", mtu: nil, routingMode: .serverDefault),
            credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: "")
        ))
        let r1 = coord1.handle(request: WindowsIPCRequest(method: .startSession, sessionID: sid1, payload: startPayload1), client: client)
        XCTAssertFalse(r1.ok)
        XCTAssertEqual(coord1.activeOwnerSID(for: sid1), client.sid, "Owner must stay intact while backend transport is still running")

        // 2. Concurrent stop + termination callback -> single rollback, queryStatus NOT blocked!
        let backend2 = RaceBackend()
        let applier2 = BlockingRollbackApplier(); applier2.blockRollback = true
        let coord2 = WindowsHelperSessionCoordinator(backend: backend2, networkApplier: applier2)
        let sid2 = UUID()
        let startPayload2 = try JSONEncoder().encode(WindowsIPCStartPayload(
            request: TypedConnectRequest(sessionID: sid2, server: "vpn.example.test", port: 443, protocolName: "anyconnect", username: "alice", authGroup: "", certificatePath: "", mtu: nil, routingMode: .serverDefault),
            credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: "")
        ))
        XCTAssertTrue(coord2.handle(request: WindowsIPCRequest(method: .startSession, sessionID: sid2, payload: startPayload2), client: client).ok)

        let stopDone = DispatchGroup()
        stopDone.enter()
        DispatchQueue.global().async {
            _ = coord2.handle(request: WindowsIPCRequest(method: .stopSession, sessionID: sid2), client: client)
            stopDone.leave()
        }
        XCTAssertEqual(applier2.enteredRollback.wait(timeout: .now() + 5.0), .success)

        // Concurrent termination event & queryStatus while rollback is blocked
        let termDone = DispatchGroup()
        termDone.enter()
        DispatchQueue.global().async {
            coord2.handleBackendSessionTerminated(sessionID: sid2)
            termDone.leave()
        }
        let queryResp = coord2.handle(request: WindowsIPCRequest(method: .queryStatus, sessionID: sid2), client: client)
        XCTAssertTrue(queryResp.ok, "queryStatus must not deadlock while rollback runs outside coordinator lock")

        applier2.releaseRollback.signal()
        XCTAssertEqual(stopDone.wait(timeout: .now() + 5.0), .success)
        XCTAssertEqual(termDone.wait(timeout: .now() + 5.0), .success)
        XCTAssertEqual(applier2.rollbackCalls, 1, "Rollback must execute strictly once per session")
        XCTAssertNil(coord2.activeOwnerSID(for: sid2))
    }

    // MARK: - P0 Regression Tests (audit follow-up)

    func testWindowsAtomicWriteFaultInjectionPreservesLastConsistentStateAndReportsStageAndWin32Error() throws {
        let dir = try makeTempStoreDir()
        defer {
            oc_win_test_set_atomic_write_fault(nil, 0)
            try? FileManager.default.removeItem(at: dir)
        }
        let path = dir.appendingPathComponent("profiles.json").path
        let persistence = WindowsProfilePersistence(filePath: path)
        let v1 = Data("{\"v\":1}".utf8)
        let v2 = Data("{\"v\":2}".utf8)

        let first = persistence.commitTransaction(
            profilesData: v1, selectedProfileID: nil, journalData: nil,
            updateProfiles: true, updateSelectedID: false, updateJournal: false, expectedRevision: 0
        )
        guard case .committed(let rev1) = first else { return XCTFail("Initial commit failed: \(first)") }
        XCTAssertEqual(rev1, 1)

        // Inject failures at every stage and verify stage/win32 diagnostics + untouched v1 data.
        for stage in ["create_tmp", "write", "flush", "replace"] {
            oc_win_test_set_atomic_write_fault(stage, 32 /* ERROR_SHARING_VIOLATION */)
            let outcome = persistence.commitTransaction(
                profilesData: v2, selectedProfileID: nil, journalData: nil,
                updateProfiles: true, updateSelectedID: false, updateJournal: false, expectedRevision: 1
            )
            switch outcome {
            case .uncertainAfterRename(let err), .notCommitted(let err):
                XCTAssertTrue(err.displayMessage.contains("этап \(stage)"), "Missing stage in: \(err.displayMessage)")
                XCTAssertTrue(err.displayMessage.contains("win32=32"), "Missing win32 error in: \(err.displayMessage)")
            default:
                XCTFail("Expected fault-injected failure at stage \(stage), got \(outcome)")
            }
            let reloaded = persistence.loadAll()
            guard case .loaded(let data, _, _, let rev) = reloaded else {
                return XCTFail("Expected consistent v1 after failure at \(stage), got \(reloaded)")
            }
            XCTAssertEqual(rev, 1)
            XCTAssertEqual(data, v1)
        }
        oc_win_test_set_atomic_write_fault(nil, 0)
        // Ensure no leftover .tmp files exist.
        let leftover = try FileManager.default.contentsOfDirectory(atPath: dir.path).filter { $0.contains(".tmp.") }
        XCTAssertTrue(leftover.isEmpty, "Unexpected leftover temp files: \(leftover)")
    }

    func testWindowsRollbackPreservesUserModifiedInterfaceDNSAndDistinguishesEnumerationFailureAndNRPTReadFailure() throws {
        final class ControlledIPHelper: WindowsIPHelperOperations, @unchecked Sendable {
            var returnNilAdapters = false
            var failListRoutes = false
            var dnsV4 = WindowsInterfaceDNSSettings(nameservers: ["10.200.0.10"], searchDomains: ["corp.example.test"])
            var clearCalls = 0
            var setCalls: [WindowsInterfaceDNSSettings] = []
            var deleteRouteCalls = 0
            var routes: [WindowsRouteRow] = []
            let adapters = [
                WindowsAdapterInfo(guid: "{WINTUN-1}", luid: 900, ifIndex: 9, mtu: 1400, up: true, friendlyName: "OpenConnect", ipv4: ["198.18.0.2"], ipv6: [])
            ]
            func listAdapters() -> [WindowsAdapterInfo]? { returnNilAdapters ? nil : adapters }
            func listRoutes() -> Result<[WindowsRouteRow], VPNError> {
                failListRoutes ? .failure(.networkError("routes read failed")) : .success(routes)
            }
            func addAddress(luid: UInt64, ip: String, prefixLength: Int) -> Result<Void, VPNError> { .success(()) }
            func setMTU(luid: UInt64, ipv6: Bool, mtu: Int) -> Result<Void, VPNError> { .success(()) }
            func bestRoute(destinationIP: String) -> WindowsBestRouteInfo? { nil }
            func addRoute(luid: UInt64, prefix: String, prefixLength: Int, nextHop: String, metric: UInt32) -> Result<Void, VPNError> { .success(()) }
            func deleteRoute(luid: UInt64, prefix: String, prefixLength: Int, nextHop: String) -> Result<Void, VPNError> {
                deleteRouteCalls += 1
                return .success(())
            }
            func setInterfaceDNS(guid: String, nameservers: [String], searchDomains: [String], ipv6: Bool) -> Result<Void, VPNError> {
                let s = WindowsInterfaceDNSSettings(nameservers: nameservers, searchDomains: searchDomains)
                setCalls.append(s)
                dnsV4 = s
                return .success(())
            }
            func getInterfaceDNS(guid: String, ipv6: Bool) -> Result<WindowsInterfaceDNSSettings, VPNError> { .success(dnsV4) }
            func clearInterfaceDNS(guid: String, ipv6: Bool) -> Result<Void, VPNError> {
                clearCalls += 1
                dnsV4 = WindowsInterfaceDNSSettings(nameservers: [], searchDomains: [])
                return .success(())
            }
        }
        final class FailingReadNRPT: WindowsNRPTManaging, @unchecked Sendable {
            func addRule(_ rule: WindowsNRPTRuleRecord) -> Result<Void, VPNError> { .success(()) }
            func removeRule(_ rule: WindowsNRPTRuleRecord) -> Result<Void, VPNError> { .success(()) }
            func readRules(sessionID: UUID) -> Result<[WindowsNRPTRuleRecord], VPNError> {
                .failure(.networkError("nrpt read error"))
            }
        }

        let dir = try makeTempStoreDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let sid = UUID()
        let owner = SessionOwnerIdentity.windowsSID("S-1-5-21-1-1-1-1001")

        // 1. Adapter enumeration failure keeps journal entries instead of assuming adapter disappeared.
        let j1 = WindowsNetworkJournalStore(filePath: dir.appendingPathComponent("j1.json").path, systemOnly: false)
        _ = j1.recordIntent(WindowsNetworkJournalEntry(
            sessionID: sid, ownerSID: "S-1-5-21-1-1-1-1001", adapterGUID: "{WINTUN-1}", adapterLUID: 900,
            kind: .routeAdd, target: "10.200.0.0", prefixLength: 16
        ))
        let ip1 = ControlledIPHelper()
        ip1.returnNilAdapters = true
        let exec1 = WindowsCoexistenceExecutor(ipHelper: ip1, journal: j1)
        XCTAssertFalse(exec1.rollbackSession(sessionID: sid, owner: owner).isEmpty)
        XCTAssertEqual(j1.allEntries().count, 1, "Journal entry must remain when adapter enumeration fails")

        // 2. NRPT read error after remove keeps journal entry for retry.
        let j2 = WindowsNetworkJournalStore(filePath: dir.appendingPathComponent("j2.json").path, systemOnly: false)
        _ = j2.recordIntent(WindowsNetworkJournalEntry(
            sessionID: sid, ownerSID: "S-1-5-21-1-1-1-1001", adapterGUID: "{WINTUN-1}", adapterLUID: 900,
            kind: .nrptRule, target: ".corp.example.test", values: ["10.200.0.10"]
        ))
        let exec2 = WindowsCoexistenceExecutor(ipHelper: ControlledIPHelper(), nrpt: FailingReadNRPT(), journal: j2)
        XCTAssertFalse(exec2.rollbackSession(sessionID: sid, owner: owner).isEmpty)
        XCTAssertEqual(j2.allEntries().count, 1, "NRPT entry must stay when post-delete verification fails")

        // 3. User-modified interface DNS is NOT clobbered; matching DNS restores previous values.
        let j3 = WindowsNetworkJournalStore(filePath: dir.appendingPathComponent("j3.json").path, systemOnly: false)
        _ = j3.recordIntent(WindowsNetworkJournalEntry(
            sessionID: sid, ownerSID: "S-1-5-21-1-1-1-1001", adapterGUID: "{WINTUN-1}", adapterLUID: 900,
            kind: .interfaceDNS, target: "ipv4", values: ["10.200.0.10"],
            previousValues: ["192.0.2.53", "home.example.test"],
            appliedValues: ["10.200.0.10", "corp.example.test"]
        ))
        let ipUser = ControlledIPHelper()
        ipUser.dnsV4 = WindowsInterfaceDNSSettings(nameservers: ["198.51.100.53"], searchDomains: ["custom.example.test"])
        let exec3 = WindowsCoexistenceExecutor(ipHelper: ipUser, journal: j3)
        XCTAssertTrue(exec3.rollbackSession(sessionID: sid, owner: owner).isEmpty)
        XCTAssertEqual(ipUser.clearCalls, 0)
        XCTAssertTrue(ipUser.setCalls.isEmpty, "Must not overwrite user-modified DNS")

        // 4. Matching DNS restores previous servers instead of wiping blindly.
        let j4 = WindowsNetworkJournalStore(filePath: dir.appendingPathComponent("j4.json").path, systemOnly: false)
        _ = j4.recordIntent(WindowsNetworkJournalEntry(
            sessionID: sid, ownerSID: "S-1-5-21-1-1-1-1001", adapterGUID: "{WINTUN-1}", adapterLUID: 900,
            kind: .interfaceDNS, target: "ipv4", values: ["10.200.0.10"],
            previousValues: ["192.0.2.53", "home.example.test"],
            appliedValues: ["10.200.0.10", "corp.example.test"]
        ))
        let ipMatch = ControlledIPHelper()
        let exec4 = WindowsCoexistenceExecutor(ipHelper: ipMatch, journal: j4)
        XCTAssertTrue(exec4.rollbackSession(sessionID: sid, owner: owner).isEmpty)
        XCTAssertEqual(ipMatch.clearCalls, 0)
        XCTAssertEqual(ipMatch.setCalls.first?.nameservers, ["192.0.2.53"])
        XCTAssertEqual(ipMatch.setCalls.first?.searchDomains, ["home.example.test"])
        XCTAssertNotNil(exec4.lastRollbackTimings)
    }

    func testWindowsCoordinatorClampsPrematureConnectedDuringSlowApplyPolicyAndBoundsRollbackWaitTimeout() throws {
        final class AlwaysConnectedBackend: WindowsSessionBackendProtocol, @unchecked Sendable {
            func start(request: TypedConnectRequest, credentials: TypedCredentials, owner: SessionOwnerIdentity) -> Result<SessionStatusSnapshot, VPNError> {
                let pol = ComputedSessionPolicy(
                    routingMode: .serverDefault, preservePrimaryDefaultRoute: false,
                    interfaceName: "{WINTUN-1}", ipv4Address: "198.18.0.2", ipv4Includes: ["10.200.0.0/16"]
                )
                return .success(SessionStatusSnapshot(
                    sessionID: request.sessionID, phase: .connected, isRunning: true,
                    interfaceName: "{WINTUN-1}", ipAddress: "198.18.0.2", routingMode: .serverDefault, appliedPolicy: pol
                ))
            }
            func stop(sessionID: UUID) -> Result<Void, VPNError> { .success(()) }
            func status(sessionID: UUID) -> SessionStatusSnapshot? {
                SessionStatusSnapshot(sessionID: sessionID, phase: .connected, isRunning: true, interfaceName: "{WINTUN-1}", ipAddress: "198.18.0.2")
            }
            func activeSnapshot() -> SessionStatusSnapshot? { nil }
        }

        final class SlowApplier: HelperNetworkApplierProtocol, @unchecked Sendable {
            let applyEntered = DispatchSemaphore(value: 0)
            let releaseApply = DispatchSemaphore(value: 0)
            let rollbackEntered = DispatchSemaphore(value: 0)
            let releaseRollback = DispatchSemaphore(value: 0)
            var blockRollback = false
            var rollbackWarnings: [String] = []
            var applyCount = 0

            func applyPolicy(sessionID: UUID, owner: SessionOwnerIdentity, policy: ComputedSessionPolicy) -> Result<Void, HelperNetworkApplyFailure> {
                applyCount += 1
                if applyCount == 1 {
                    applyEntered.signal()
                    _ = releaseApply.wait(timeout: .now() + 5.0)
                }
                return .success(())
            }
            func rollbackSession(sessionID: UUID, owner: SessionOwnerIdentity) -> [String] {
                if blockRollback {
                    rollbackEntered.signal()
                    _ = releaseRollback.wait(timeout: .now() + 5.0)
                }
                return rollbackWarnings
            }
            func recoverAbandonedSessions() -> [String] { ["stale-entry-warning"] }
        }

        let client = WindowsClientIdentity(pid: 1, sid: "S-1-5-21-1-1-1-1001", logonLUID: 9)
        let applier = SlowApplier()
        let coord = WindowsHelperSessionCoordinator(
            backend: AlwaysConnectedBackend(),
            networkApplier: applier,
            rollbackWaitTimeoutSeconds: 0.2
        )
        _ = coord.recoverOnStartup(additionalWarnings: ["coex-warning"])
        let hc = coord.handle(request: WindowsIPCRequest(method: .healthCheck), client: client)
        XCTAssertEqual(hc.warnings, ["coex-warning", "stale-entry-warning"])

        let sid = UUID()
        let payload = try JSONEncoder().encode(WindowsIPCStartPayload(
            request: TypedConnectRequest(sessionID: sid, server: "vpn.example.test", port: 443, protocolName: "anyconnect", username: "alice", authGroup: "", certificatePath: "", mtu: nil, routingMode: .serverDefault),
            credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: "")
        ))
        let startDone = DispatchGroup()
        startDone.enter()
        DispatchQueue.global().async {
            _ = coord.handle(request: WindowsIPCRequest(method: .startSession, sessionID: sid, payload: payload), client: client)
            startDone.leave()
        }
        XCTAssertEqual(applier.applyEntered.wait(timeout: .now() + 5.0), .success)

        // While applyPolicy is still running, backend.status reports .connected, but coordinator MUST clamp to .starting.
        let q1 = coord.handle(request: WindowsIPCRequest(method: .queryStatus, sessionID: sid), client: client)
        XCTAssertEqual(q1.status?.phase, .starting, "Must never expose premature .connected during applyPolicy")
        let qa = coord.handle(request: WindowsIPCRequest(method: .queryActiveSession), client: client)
        XCTAssertEqual(qa.status?.phase, .starting)

        applier.releaseApply.signal()
        XCTAssertEqual(startDone.wait(timeout: .now() + 5.0), .success)
        XCTAssertEqual(coord.handle(request: WindowsIPCRequest(method: .queryStatus, sessionID: sid), client: client).status?.phase, .connected)

        // Reconnect with rollback warning must fail closed and NOT call applyPolicy again.
        applier.rollbackWarnings = ["old rule stuck"]
        let beforeApply = applier.applyCount
        let reconnPolicy = ComputedSessionPolicy(routingMode: .serverDefault, preservePrimaryDefaultRoute: false, interfaceName: "{WINTUN-1}", ipv4Address: "198.18.0.2")
        if case .success = coord.handleServerDefaultReconnect(sessionID: sid, oldPolicy: nil, newPolicy: reconnPolicy) {
            XCTFail("Reconnect must fail closed when rollback emits warnings")
        }
        XCTAssertEqual(applier.applyCount, beforeApply)

        // Bounded wait timeout during concurrent stop keeps owner intact.
        applier.rollbackWarnings = []
        applier.blockRollback = true
        let stop1 = DispatchGroup()
        stop1.enter()
        DispatchQueue.global().async {
            _ = coord.handle(request: WindowsIPCRequest(method: .stopSession, sessionID: sid), client: client)
            stop1.leave()
        }
        XCTAssertEqual(applier.rollbackEntered.wait(timeout: .now() + 5.0), .success)
        let stop2 = coord.handle(request: WindowsIPCRequest(method: .stopSession, sessionID: sid), client: client)
        XCTAssertFalse(stop2.ok, "Second stop waiting on hung rollback must time out")
        XCTAssertEqual(coord.activeOwnerSID(for: sid), client.sid)
        applier.releaseRollback.signal()
        XCTAssertEqual(stop1.wait(timeout: .now() + 5.0), .success)
        XCTAssertNil(coord.activeOwnerSID(for: sid))
        XCTAssertNotNil(coord.lastStopTimings)
    }

    func testWindowsDNSSuffixAtomicJournalReplacementPreservesPreviousValuesOnFailure() throws {
        let dir = try makeTempStoreDir()
        defer {
            oc_win_test_set_atomic_write_fault(nil, 0)
            try? FileManager.default.removeItem(at: dir)
        }
        let path = dir.appendingPathComponent("suffix-replace.json").path
        let store = WindowsNetworkJournalStore(filePath: path, systemOnly: false)
        let sid = UUID()
        let entry1 = WindowsNetworkJournalEntry(
            sessionID: sid, ownerSID: "S-1-5-21-1-1-1-1001",
            adapterGUID: "{WINTUN-1}", adapterLUID: 900,
            kind: .dnsSuffix, target: "{WINTUN-1}",
            previousValues: ["orig.example.test", "orig.example.test"],
            appliedValues: ["a.example.test", "a.example.test"]
        )
        if case .failure(let err) = store.recordIntent(entry1) { return XCTFail("\(err)") }

        // Fail atomic replacement -> previous entry remains intact in journal!
        oc_win_test_set_atomic_write_fault("replace", 5 /* ERROR_ACCESS_DENIED */)
        let entry2 = WindowsNetworkJournalEntry(
            id: entry1.id, sessionID: sid, ownerSID: "S-1-5-21-1-1-1-1001",
            adapterGUID: "{WINTUN-1}", adapterLUID: 900,
            kind: .dnsSuffix, target: "{WINTUN-1}",
            previousValues: ["orig.example.test", "orig.example.test"],
            appliedValues: ["b.example.test", "b.example.test"]
        )
        if case .success = store.replaceEntry(id: entry1.id, with: entry2) {
            XCTFail("Expected replaceEntry to fail on injected fault")
        }
        XCTAssertEqual(store.allEntries().count, 1)
        XCTAssertEqual(store.allEntries().first?.appliedValues.first, "a.example.test")

        oc_win_test_set_atomic_write_fault(nil, 0)
        if case .failure(let err) = store.replaceEntry(id: entry1.id, with: entry2) { return XCTFail("\(err)") }
        let reloaded = WindowsNetworkJournalStore(filePath: path, systemOnly: false)
        XCTAssertEqual(reloaded.allEntries().count, 1)
        XCTAssertEqual(reloaded.allEntries().first?.previousValues.first, "orig.example.test")
        XCTAssertEqual(reloaded.allEntries().first?.appliedValues.first, "b.example.test")
    }

    @MainActor
    func testWindowsAppCertSourceMinimizeOnConnectAndRoutesViewer() async throws {
        final class ConnectedClient: VPNSessionClient, @unchecked Sendable {
            func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
                .started(SessionStatusSnapshot(
                    sessionID: request.sessionID, phase: .connected, isRunning: true,
                    interfaceName: "{WINTUN-9}", ipAddress: "198.18.0.5",
                    routes: ["10.200.0.0/16"], excludeRoutes: ["10.200.9.0/24"],
                    dnsServers: ["10.200.0.53"],
                    routingMode: .serverRoutesOnly
                ))
            }
            func stopSession(sessionID: UUID) async -> Result<Void, VPNError> { .success(()) }
            func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
                .success(SessionStatusSnapshot(sessionID: sessionID, phase: .connected, isRunning: true, interfaceName: "{WINTUN-9}", ipAddress: "198.18.0.5"))
            }
            func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> { .success(nil) }
            func claimActiveSession(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> { .failure(.unknown("none")) }
            func healthCheck() async -> Result<String, VPNError> { .success(VPNHelperConstants.helperCapabilitiesToken) }
        }
        struct OkVerifier: TunnelVerifierProtocol {
            func verifyTunnel(policy: TunnelPolicyExpectation) -> VerifiedTunnelInfo? {
                VerifiedTunnelInfo(interfaceName: "{WINTUN-9}", ipAddress: "198.18.0.5", routes: policy.includeRoutes)
            }
        }
        struct OkLogin: LoginItemServiceProtocol {
            func mainAppStatus() -> ServiceRegistrationStatus { .enabled }
            func setMainAppEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> { .success(.enabled) }
            func helperDaemonStatus() -> ServiceRegistrationStatus { .enabled }
            func setHelperDaemonEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> { .success(.enabled) }
        }

        let dir = try makeTempStoreDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let suiteName = "com.fedoseenkoff.win.ui.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let store = ProfileStore(persistence: WindowsProfilePersistence(filePath: dir.appendingPathComponent("profiles.json").path), secretStore: InMemorySecretStore())
        let vpn = VPNController(sessionClient: ConnectedClient(), tunnelVerifier: OkVerifier(), loginItemService: OkLogin(), defaults: defaults, pollIntervalSeconds: 0)
        let view = MockWindowsAppView()
        let app = WindowsApp(store: store, vpn: vpn, view: view, loginItemService: OkLogin(), defaults: defaults)
        app.handleUIEvent(eventID: OC_WIN_UI_EVT_READY, intArg: 0)

        // 1. Certificate source switch + LocalMachine checkbox round-trip
        app.handleUIEvent(eventID: OC_WIN_UI_EVT_CERT_SOURCE_CHANGED, intArg: 2)
        app.handleUIEvent(eventID: OC_WIN_UI_EVT_TOGGLE_CERT_LM, intArg: 1)
        XCTAssertEqual(app.draftProfile.clientCertificateSource, .systemStoreAuto)
        XCTAssertTrue(app.draftProfile.allowLocalMachineCertificateStore)
        XCTAssertEqual(view.lastCertSourceIndex, 2)
        XCTAssertEqual(view.checkboxes["cert_local_machine"], true)

        // 2. Minimize to tray on connect hides window strictly once on transition
        app.handleUIEvent(eventID: OC_WIN_UI_EVT_TOGGLE_MIN_ON_CONNECT, intArg: 1)
        XCTAssertTrue(vpn.minimizeToTrayOnConnect)
        XCTAssertEqual(view.hideWindowCalls, 0)

        view.fields["name"] = "Corp"
        view.fields["server"] = "vpn.example.test"
        view.fields["vpn_password"] = "demo-pass"
        app.handleUIEvent(eventID: OC_WIN_UI_EVT_CERT_SOURCE_CHANGED, intArg: 0)
        app.handleConnect()
        for _ in 0..<50 {
            if vpn.state.isConnected { break }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertTrue(vpn.state.isConnected)
        XCTAssertEqual(view.hideWindowCalls, 1)
        // Subsequent log update while already connected must NOT re-hide
        vpn.logBuffer.append("still connected")
        XCTAssertEqual(view.hideWindowCalls, 1)

        // 3. View VPN routes button opens dialog with covered routes
        app.handleUIEvent(eventID: OC_WIN_UI_EVT_SHOW_ROUTES, intArg: 0)
        XCTAssertFalse(view.lastRoutesTitle.isEmpty)
        XCTAssertTrue(view.lastRoutesBody.contains("10.200.0.0/16"))
        XCTAssertTrue(view.lastRoutesBody.contains("{WINTUN-9}"))

        // 4. Native Windows cert store enumerator succeeds without crashing
        switch WindowsSystemCertificateProvider().enumerateCandidates(includeLocalMachine: false) {
        case .success:
            break
        case .failure(let err):
            XCTFail("WindowsSystemCertificateProvider failed: \(err.displayMessage)")
        }
    }

    func testWindowsPipeImpersonationLevelFlag() throws {
        func runProbe(allowImpersonation: Int32) -> (acceptRC: Int32, hasToken: Bool) {
            let pipeName = #"\\.\pipe\TunvireoVPN.ImpTest.\#(UUID().uuidString)"#
            var serverHandle: oc_win_pipe_handle?
            let crc = oc_win_pipe_server_create(pipeName, 1, &serverHandle)
            guard crc == OC_WIN_OK, let srv = serverHandle else {
                XCTFail("oc_win_pipe_server_create failed: \(crc)")
                return (crc, false)
            }
            defer { oc_win_pipe_close(srv) }

            final class ResultBox: @unchecked Sendable {
                let lock = NSLock()
                var acceptRC: Int32 = -999
                var hasToken = false
            }
            let box = ResultBox()
            let done = DispatchSemaphore(value: 0)
            let srvAddr = UInt(bitPattern: srv)
            DispatchQueue.global(qos: .userInitiated).async {
                guard let server = oc_win_pipe_handle(bitPattern: srvAddr) else {
                    done.signal()
                    return
                }
                var cinfo = oc_win_pipe_client_info()
                let arc = oc_win_pipe_server_accept(server, &cinfo)
                let nonNull = (cinfo.impersonation_token != nil)
                if let tok = cinfo.impersonation_token {
                    oc_win_pipe_close_token(tok)
                }
                if arc == OC_WIN_OK {
                    oc_win_pipe_server_disconnect(server)
                }
                box.lock.lock()
                box.acceptRC = arc
                box.hasToken = nonNull
                box.lock.unlock()
                done.signal()
            }

            Thread.sleep(forTimeInterval: 0.05)
            var clientHandle: oc_win_pipe_handle?
            let ccrc = oc_win_pipe_client_connect_ex(pipeName, 5_000, allowImpersonation, &clientHandle)
            XCTAssertEqual(ccrc, OC_WIN_OK)
            if let cli = clientHandle {
                oc_win_pipe_close(cli)
            }
            XCTAssertEqual(done.wait(timeout: .now() + 5.0), .success)
            box.lock.lock()
            defer { box.lock.unlock() }
            return (box.acceptRC, box.hasToken)
        }

        let ident = runProbe(allowImpersonation: 0)
        XCTAssertEqual(ident.acceptRC, OC_WIN_OK)
        XCTAssertFalse(ident.hasToken, "SECURITY_IDENTIFICATION must NOT yield an impersonation token")

        let imp = runProbe(allowImpersonation: 1)
        XCTAssertEqual(imp.acceptRC, OC_WIN_OK)
        XCTAssertTrue(imp.hasToken, "SECURITY_IMPERSONATION must yield a duplicable impersonation token")
    }

    func testWindowsSystemCertCurrentUserFailsClosedWithoutImpersonationToken() throws {
        let backend = LiveShimBackend()
        let logCtx = SessionLogContext(redacting: [])
        guard let session = backend.create(logContext: logCtx) else {
            XCTFail("LiveShimBackend.create failed")
            return
        }
        defer { backend.destroy(session: session, logContext: logCtx) }

        let sha256URI = "system:win:id=\(String(repeating: "a", count: 64));type=cert"
        let outcome = backend.connectWithSystemCert(
            session: session,
            serverURL: "https://vpn.example.test",
            protocolName: "anyconnect",
            username: "alice",
            vpnPassword: "",
            authGroup: "",
            certData: nil,
            certPassword: "",
            otp: "",
            vpncScript: "",
            mtu: 0,
            skipVpncScript: true,
            systemCertURI: sha256URI,
            certStoreLocalMachine: false,
            impersonationToken: nil
        )
        XCTAssertEqual(outcome.status, 3 /* OC_SHIM_STATUS_CERT_ERROR */)
        XCTAssertTrue(outcome.errorMessage.contains("Missing client impersonation token"), "Unexpected error: \(outcome.errorMessage)")
    }

    @MainActor
    func testWindowsAutostartStartInTrayCommandUpgradeAndAutoConnectToggle() async throws {
        // 1. Command quoting & --start-in-tray flag
        let cmdWithSpaces = WindowsLoginItemService.autostartCommand(executablePath: #"C:\Program Files\TunvireoVPN\TunvireoVPNWindows.exe"#)
        XCTAssertEqual(cmdWithSpaces, #""C:\Program Files\TunvireoVPN\TunvireoVPNWindows.exe" --start-in-tray"#)

        // 2. Idempotent upgrade of legacy HKCU\Run entry (isolated synthetic value name)
        let testValueName = "TunvireoVPN_Test_\(UUID().uuidString)"
        let exePath = #"C:\Program Files\TunvireoVPN\TunvireoVPNWindows.exe"#
        let legacyCmd = "\"\(exePath)\""
        XCTAssertEqual(oc_win_autostart_set(testValueName, legacyCmd, 1), OC_WIN_OK)
        defer { _ = oc_win_autostart_set(testValueName, "", 0) }

        let svc = WindowsLoginItemService(executablePathProvider: { exePath }, registryValueName: testValueName)
        XCTAssertEqual(svc.mainAppStatus(), .enabled)
        XCTAssertTrue(svc.upgradeAutostartCommandIfNeeded(), "Legacy entry without --start-in-tray must be upgraded")
        XCTAssertEqual(svc.readAutostartCommand(), cmdWithSpaces)
        XCTAssertFalse(svc.upgradeAutostartCommandIfNeeded(), "Second call must be a no-op")
        XCTAssertEqual(svc.setMainAppEnabled(false), .success(.notRegistered))
        XCTAssertEqual(svc.mainAppStatus(), .notRegistered)

        // 3. Four combinations & independent persistence of autoConnectOnLaunch vs autostart vs minimizeToTrayOnConnect
        struct OkVerifier: TunnelVerifierProtocol {
            func verifyTunnel(policy: TunnelPolicyExpectation) -> VerifiedTunnelInfo? {
                VerifiedTunnelInfo(interfaceName: "{WINTUN-7}", ipAddress: "198.18.0.2", routes: policy.includeRoutes)
            }
        }
        struct OkLogin: LoginItemServiceProtocol {
            let enabled: Bool
            func mainAppStatus() -> ServiceRegistrationStatus { enabled ? .enabled : .notRegistered }
            func setMainAppEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> { .success(enabled ? .enabled : .notRegistered) }
            func helperDaemonStatus() -> ServiceRegistrationStatus { .enabled }
            func setHelperDaemonEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> { .success(.enabled) }
        }
        final class IdleClient: VPNSessionClient, @unchecked Sendable {
            func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
                .confirmedRejection(.networkError("offline"))
            }
            func stopSession(sessionID: UUID) async -> Result<Void, VPNError> { .success(()) }
            func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> { .failure(.unknown("none")) }
            func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> { .success(nil) }
            func claimActiveSession(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> { .failure(.unknown("none")) }
            func healthCheck() async -> Result<String, VPNError> { .success(VPNHelperConstants.helperCapabilitiesToken) }
        }

        let suiteName = "com.fedoseenkoff.win.startup.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let store = ProfileStore(persistence: UserDefaultsProfilePersistence(defaults: defaults), secretStore: InMemorySecretStore())
        let vpn1 = VPNController(sessionClient: IdleClient(), tunnelVerifier: OkVerifier(), loginItemService: OkLogin(enabled: false), defaults: defaults, pollIntervalSeconds: 0)
        let view1 = MockWindowsAppView()
        let app1 = WindowsApp(store: store, vpn: vpn1, view: view1, loginItemService: OkLogin(enabled: false), defaults: defaults, startInTray: false)
        app1.handleUIEvent(eventID: OC_WIN_UI_EVT_READY, intArg: 0)
        XCTAssertFalse(app1.startInTray)
        XCTAssertEqual(view1.checkboxes["autoconnect"], false)
        XCTAssertEqual(view1.checkboxes["autostart"], false)
        XCTAssertEqual(view1.checkboxes["minimize_on_connect"], false)

        app1.handleUIEvent(eventID: OC_WIN_UI_EVT_TOGGLE_AUTOCONN, intArg: 1)
        XCTAssertTrue(vpn1.autoConnectOnLaunch)
        XCTAssertTrue(defaults.bool(forKey: "vpn.autoConnectOnLaunch.v1"))
        XCTAssertEqual(view1.checkboxes["autoconnect"], true)
        XCTAssertFalse(vpn1.minimizeToTrayOnConnect)

        // Restart with startInTray: true restores autoConnectOnLaunch independently
        let vpn2 = VPNController(sessionClient: IdleClient(), tunnelVerifier: OkVerifier(), loginItemService: OkLogin(enabled: true), defaults: defaults, pollIntervalSeconds: 0)
        let view2 = MockWindowsAppView()
        let app2 = WindowsApp(store: store, vpn: vpn2, view: view2, loginItemService: OkLogin(enabled: true), defaults: defaults, startInTray: true)
        app2.handleUIEvent(eventID: OC_WIN_UI_EVT_READY, intArg: 0)
        XCTAssertTrue(app2.startInTray)
        XCTAssertEqual(view2.checkboxes["autoconnect"], true)
        XCTAssertEqual(view2.checkboxes["autostart"], true)
        XCTAssertEqual(view2.checkboxes["minimize_on_connect"], false)
    }

    @MainActor
    func testWindowsCredentialPromptOnConnectAndAuthErrorCategoryPreserved() async throws {
        final class AuthRejectBackend: WindowsSessionBackendProtocol, @unchecked Sendable {
            func start(request: TypedConnectRequest, credentials: TypedCredentials, owner: SessionOwnerIdentity) -> Result<SessionStatusSnapshot, VPNError> {
                .failure(.authenticationFailed("invalid password"))
            }
            func startDetailedWithToken(
                request: TypedConnectRequest,
                credentials: TypedCredentials,
                owner: SessionOwnerIdentity,
                impersonationToken: UInt?
            ) -> WindowsStartOutcome {
                let snap = SessionStatusSnapshot(
                    sessionID: request.sessionID,
                    phase: .failed,
                    isRunning: false,
                    errorCategory: "authenticationFailed",
                    errorMessage: "invalid password"
                )
                return WindowsStartOutcome(ok: false, snapshot: snap, error: .authenticationFailed("invalid password"))
            }
            func stop(sessionID: UUID) -> Result<Void, VPNError> { .success(()) }
            func status(sessionID: UUID) -> SessionStatusSnapshot? { nil }
            func activeSnapshot() -> SessionStatusSnapshot? { nil }
        }
        final class FakeApplier: HelperNetworkApplierProtocol, @unchecked Sendable {
            func applyPolicy(sessionID: UUID, owner: SessionOwnerIdentity, policy: ComputedSessionPolicy) -> Result<Void, HelperNetworkApplyFailure> { .success(()) }
            func rollbackSession(sessionID: UUID, owner: SessionOwnerIdentity) -> [String] { [] }
            func recoverAbandonedSessions() -> [String] { [] }
        }

        let coordinator = WindowsHelperSessionCoordinator(backend: AuthRejectBackend(), networkApplier: FakeApplier())
        let req = TypedConnectRequest(
            sessionID: UUID(),
            server: "vpn.example.test",
            port: nil,
            protocolName: "anyconnect",
            username: "demo",
            authGroup: "",
            certificatePath: "",
            mtu: nil
        )
        let payload = try JSONEncoder().encode(WindowsIPCStartPayload(request: req, credentials: TypedCredentials(vpnPassword: "bad", certPassword: "", otp: "")))
        let ipcResp = coordinator.handle(
            request: WindowsIPCRequest(method: .startSession, sessionID: req.sessionID, payload: payload),
            client: WindowsClientIdentity(pid: 100, sid: "S-1-5-21-1-2-3-1001", logonLUID: 42)
        )
        XCTAssertFalse(ipcResp.ok)
        XCTAssertEqual(ipcResp.errorCategory, "authenticationFailed")
        XCTAssertEqual(ipcResp.status?.mappedError(), .authenticationFailed("invalid password"))

        final class PromptMockView: WindowsAppViewProtocol {
            private let base = MockWindowsAppView()
            var promptedRequests: [CredentialPromptRequest] = []
            var nextResponse: CredentialPromptResponse? = CredentialPromptResponse(vpnPassword: "prompted-password", savePassword: false)
            func applyLabels() { base.applyLabels() }
            func setConnectionState(kind: WindowsUIStateKind, title: String, subtitle: String, primaryButtonTitle: String, primaryEnabled: Bool) {
                base.setConnectionState(kind: kind, title: title, subtitle: subtitle, primaryButtonTitle: primaryButtonTitle, primaryEnabled: primaryEnabled)
            }
            func setBanner(text: String, severity: WindowsUIBannerSeverity, action1Title: String?, action2Title: String?) {
                base.setBanner(text: text, severity: severity, action1Title: action1Title, action2Title: action2Title)
            }
            func setNetworkResult(text: String, isError: Bool) { base.setNetworkResult(text: text, isError: isError) }
            func setLogs(_ text: String) { base.setLogs(text) }
            func setPasswordPlaceholder(_ text: String) { base.setPasswordPlaceholder(text) }
            func setProfiles(names: [String], selectedIndex: Int) { base.setProfiles(names: names, selectedIndex: selectedIndex) }
            func setProtocols(labels: [String], selectedIndex: Int) { base.setProtocols(labels: labels, selectedIndex: selectedIndex) }
            func setRoutingModes(labels: [String], selectedIndex: Int) { base.setRoutingModes(labels: labels, selectedIndex: selectedIndex) }
            func setFormFields(profile: VPNProfile) { base.setFormFields(profile: profile) }
            func setCheckbox(id: String, checked: Bool) { base.setCheckbox(id: id, checked: checked) }
            func setLanguageSelection(index: Int) { base.setLanguageSelection(index: index) }
            func readField(_ id: String) -> String { base.readField(id) }
            func clearSecrets() { base.clearSecrets() }
            func expandSection(_ section: WindowsUISection, focusField: String?) { base.expandSection(section, focusField: focusField) }
            func confirm(title: String, body: String, includeCancel: Bool) -> WindowsUIConfirmResult { base.confirm(title: title, body: body, includeCancel: includeCancel) }
            func copyToClipboard(_ text: String) -> Bool { base.copyToClipboard(text) }
            func showWindow() { base.showWindow() }
            func hideWindow() { base.hideWindow() }
            func closeNow() { base.closeNow() }
            func pickCertificatePath() -> String? { base.pickCertificatePath() }
            func pickExportPath() -> String? { base.pickExportPath() }
            func pickImportPath() -> String? { base.pickImportPath() }
            func pickSaveLogPath() -> String? { base.pickSaveLogPath() }
            func promptCredentials(_ request: CredentialPromptRequest) -> CredentialPromptResponse? {
                promptedRequests.append(request)
                return nextResponse
            }
        }
        final class CapturingClient: VPNSessionClient, @unchecked Sendable {
            private let lock = NSLock()
            private var storedPassword: String?
            var lastPassword: String? {
                lock.lock(); defer { lock.unlock() }
                return storedPassword
            }
            private func record(_ pw: String) {
                lock.lock(); storedPassword = pw; lock.unlock()
            }
            func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
                record(credentials.vpnPassword)
                return .started(SessionStatusSnapshot(
                    sessionID: request.sessionID, phase: .connected, isRunning: true,
                    interfaceName: "{WINTUN-7}", ipAddress: "198.18.0.8", routes: ["10.200.0.0/16"]
                ))
            }
            func stopSession(sessionID: UUID) async -> Result<Void, VPNError> { .success(()) }
            func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
                .success(SessionStatusSnapshot(sessionID: sessionID, phase: .connected, isRunning: true, interfaceName: "{WINTUN-7}", ipAddress: "198.18.0.8"))
            }
            func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> { .success(nil) }
            func healthCheck() async -> Result<String, VPNError> { .success(VPNHelperConstants.helperCapabilitiesToken) }
        }
        struct OkVerifier: TunnelVerifierProtocol {
            func verifyTunnel(policy: TunnelPolicyExpectation) -> VerifiedTunnelInfo? {
                VerifiedTunnelInfo(interfaceName: "{WINTUN-7}", ipAddress: "198.18.0.8", routes: policy.includeRoutes)
            }
        }
        struct OkLogin: LoginItemServiceProtocol {
            func mainAppStatus() -> ServiceRegistrationStatus { .enabled }
            func setMainAppEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> { .success(.enabled) }
            func helperDaemonStatus() -> ServiceRegistrationStatus { .enabled }
            func setHelperDaemonEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> { .success(.enabled) }
        }

        let suiteName = "com.fedoseenkoff.win.prompt.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let store = ProfileStore(persistence: UserDefaultsProfilePersistence(defaults: defaults), secretStore: InMemorySecretStore())
        var p = store.selectedProfile!
        p.name = "Work"
        p.server = "vpn.example.test"
        p.username = "demo"
        p.rememberPasswords = false
        _ = store.save(profile: p, vpnPasswordUpdate: .clear, certPasswordUpdate: .clear)

        let client = CapturingClient()
        let vpn = VPNController(sessionClient: client, tunnelVerifier: OkVerifier(), loginItemService: OkLogin(), defaults: defaults, pollIntervalSeconds: 0)
        vpn.autoConnectOnLaunch = true
        let view = PromptMockView()
        let app = WindowsApp(store: store, vpn: vpn, view: view, loginItemService: OkLogin(), defaults: defaults, startInTray: true)
        app.handleUIEvent(eventID: OC_WIN_UI_EVT_READY, intArg: 0)
        try? await Task.sleep(nanoseconds: 250_000_000)

        XCTAssertTrue(app.startInTray)
        XCTAssertEqual(view.promptedRequests.count, 1)
        XCTAssertEqual(view.promptedRequests[0].reason, .missingPassword)
        XCTAssertEqual(client.lastPassword, "prompted-password")
    }

    func testWindowsCoordinatorSubmitAuthChallengeEnforcesOwnerIsolation() throws {
        final class ChallengeBackend: WindowsSessionBackendProtocol, @unchecked Sendable {
            private let lock = NSLock()
            var received: [AuthFormChallengeResponse] = []
            func start(request: TypedConnectRequest, credentials: TypedCredentials, owner: SessionOwnerIdentity) -> Result<SessionStatusSnapshot, VPNError> {
                .success(SessionStatusSnapshot(
                    sessionID: request.sessionID,
                    phase: .connected,
                    isRunning: true,
                    appliedPolicy: ComputedSessionPolicy(routingMode: .serverDefault, preservePrimaryDefaultRoute: false)
                ))
            }
            func stop(sessionID: UUID) -> Result<Void, VPNError> { .success(()) }
            func status(sessionID: UUID) -> SessionStatusSnapshot? { nil }
            func activeSnapshot() -> SessionStatusSnapshot? { nil }
            func submitAuthChallenge(_ response: AuthFormChallengeResponse) -> Result<Void, VPNError> {
                lock.lock(); received.append(response); lock.unlock()
                return .success(())
            }
        }
        final class FakeApplier: HelperNetworkApplierProtocol, @unchecked Sendable {
            func applyPolicy(sessionID: UUID, owner: SessionOwnerIdentity, policy: ComputedSessionPolicy) -> Result<Void, HelperNetworkApplyFailure> { .success(()) }
            func rollbackSession(sessionID: UUID, owner: SessionOwnerIdentity) -> [String] { [] }
            func recoverAbandonedSessions() -> [String] { [] }
        }

        let backend = ChallengeBackend()
        let coordinator = WindowsHelperSessionCoordinator(backend: backend, networkApplier: FakeApplier())
        let owner = WindowsClientIdentity(pid: 100, sid: "S-1-5-21-1-2-3-1001", logonLUID: 42)
        let intruder = WindowsClientIdentity(pid: 200, sid: "S-1-5-21-1-2-3-1002", logonLUID: 99)
        let sid = UUID()
        let startReq = TypedConnectRequest(sessionID: sid, server: "vpn.example.test", port: nil, protocolName: "anyconnect", username: "demo", authGroup: "", certificatePath: "", mtu: nil)
        let startPayload = try JSONEncoder().encode(WindowsIPCStartPayload(request: startReq, credentials: TypedCredentials(vpnPassword: "", certPassword: "", otp: "")))
        XCTAssertTrue(coordinator.handle(request: WindowsIPCRequest(method: .startSession, sessionID: sid, payload: startPayload), client: owner).ok)

        let challengeResp = AuthFormChallengeResponse(sessionID: sid, attemptID: UUID(), formID: "f1", fieldValues: ["password": "secret"])
        let chPayload = try JSONEncoder().encode(challengeResp)

        let denied = coordinator.handle(request: WindowsIPCRequest(method: .submitAuthChallenge, sessionID: sid, payload: chPayload), client: intruder)
        XCTAssertFalse(denied.ok)
        XCTAssertEqual(denied.errorCategory, "trustVerificationFailed")
        XCTAssertTrue(backend.received.isEmpty)

        let allowed = coordinator.handle(request: WindowsIPCRequest(method: .submitAuthChallenge, sessionID: sid, payload: chPayload), client: owner)
        XCTAssertTrue(allowed.ok)
        XCTAssertEqual(backend.received.count, 1)
    }

    @MainActor
    func testWindowsLanguageSwitchAcrossAllSixOptionsPreservesDraftAndConnection() async throws {
        final class ConnectedClient: VPNSessionClient, @unchecked Sendable {
            func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
                .started(SessionStatusSnapshot(
                    sessionID: request.sessionID, phase: .connected, isRunning: true,
                    interfaceName: "{WINTUN-5}", ipAddress: "198.18.0.5", routes: ["10.200.0.0/16"]
                ))
            }
            func stopSession(sessionID: UUID) async -> Result<Void, VPNError> { .success(()) }
            func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
                .success(SessionStatusSnapshot(sessionID: sessionID, phase: .connected, isRunning: true, interfaceName: "{WINTUN-5}", ipAddress: "198.18.0.5"))
            }
            func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> { .success(nil) }
            func healthCheck() async -> Result<String, VPNError> { .success(VPNHelperConstants.helperCapabilitiesToken) }
        }
        struct OkVerifier: TunnelVerifierProtocol {
            func verifyTunnel(policy: TunnelPolicyExpectation) -> VerifiedTunnelInfo? {
                VerifiedTunnelInfo(interfaceName: "{WINTUN-5}", ipAddress: "198.18.0.5", routes: policy.includeRoutes)
            }
        }
        struct OkLogin: LoginItemServiceProtocol {
            func mainAppStatus() -> ServiceRegistrationStatus { .enabled }
            func setMainAppEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> { .success(.enabled) }
            func helperDaemonStatus() -> ServiceRegistrationStatus { .enabled }
            func setHelperDaemonEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> { .success(.enabled) }
        }

        let suiteName = "com.fedoseenkoff.win.lang.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let store = ProfileStore(persistence: UserDefaultsProfilePersistence(defaults: defaults), secretStore: InMemorySecretStore())
        let vpn = VPNController(sessionClient: ConnectedClient(), tunnelVerifier: OkVerifier(), loginItemService: OkLogin(), defaults: defaults, pollIntervalSeconds: 0)
        let view = MockWindowsAppView()
        let loc = LocalizationStore(defaults: defaults)
        let app = WindowsApp(store: store, vpn: vpn, localization: loc, view: view, loginItemService: OkLogin(), defaults: defaults)
        app.handleUIEvent(eventID: OC_WIN_UI_EVT_READY, intArg: 0)

        view.fields["name"] = "Corp Draft"
        view.fields["server"] = "vpn.example.test"
        view.fields["vpn_password"] = "demo-pass"
        app.handleConnect()
        for _ in 0..<50 {
            if vpn.state.isConnected { break }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertTrue(vpn.state.isConnected)
        let expected: [AppLanguage] = [.system, .russian, .english, .chineseSimplified, .turkish, .german]
        for (idx, lang) in expected.enumerated() {
            app.handleUIEvent(eventID: OC_WIN_UI_EVT_LANG_CHANGED, intArg: Int32(idx))
            XCTAssertEqual(loc.language, lang)
            XCTAssertEqual(view.lastLanguageIndex, idx)
            XCTAssertTrue(vpn.state.isConnected)
            XCTAssertEqual(app.draftProfile.name, "Corp Draft")
        }
    }

    func testTrustedInstallDirNormalizationAndFallback() {
        XCTAssertEqual(
            WindowsIPCConstants.normalizeTrustedInstallDirPrefix(#"D:\Apps\TunvireoVPN"#),
            #"D:\Apps\TunvireoVPN\"#
        )
        XCTAssertEqual(
            WindowsIPCConstants.normalizeTrustedInstallDirPrefix(#"C:\Program Files\TunvireoVPN\"#),
            #"C:\Program Files\TunvireoVPN\"#
        )
        XCTAssertEqual(
            WindowsIPCConstants.normalizeTrustedInstallDirPrefix(#"  "D:/Custom Apps/TunvireoVPN/"  "#),
            #"D:\Custom Apps\TunvireoVPN\"#
        )

        let invalidInputs = [
            "",
            "   ",
            #"TunvireoVPN\"#,
            #"C:\"#,
            #"C:"#,
            #"\\server\share\TunvireoVPN"#,
            #"C:\Program Files\..\Temp\TunvireoVPN"#,
            #"C:\Program Files\.\TunvireoVPN"#,
            #"C:\Program Files\\TunvireoVPN"#,
            "C:\\Apps\\TunvireoVPN\n"
        ]
        for bad in invalidInputs {
            XCTAssertNil(
                WindowsIPCConstants.normalizeTrustedInstallDirPrefix(bad),
                "Expected rejection for: \(bad.debugDescription)"
            )
            XCTAssertEqual(
                WindowsIPCConstants.resolveTrustedInstallDirPrefix(registryReader: { bad }),
                WindowsIPCConstants.trustedInstallDirPrefix
            )
        }

        XCTAssertEqual(
            WindowsIPCConstants.resolveTrustedInstallDirPrefix(registryReader: { nil }),
            WindowsIPCConstants.trustedInstallDirPrefix
        )
        XCTAssertEqual(
            WindowsIPCConstants.resolveTrustedInstallDirPrefix(registryReader: { #"E:\VPN\TunvireoVPN"# }),
            #"E:\VPN\TunvireoVPN\"#
        )
    }

    @MainActor
    func testWindowsSettingsPersistAcrossReinstantiationAndSynchronize() throws {
        let suiteName = "com.fedoseenkoff.win.persist.\(UUID().uuidString)"
        let cleanupDefaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer {
            cleanupDefaults.removePersistentDomain(forName: suiteName)
            cleanupDefaults.persistImmediately()
        }

        let dir = try makeTempStoreDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let storePath = dir.appendingPathComponent("profiles.json").path

        // Session 1: toggle all 3 reported settings ON (minimize_to_tray means disconnectOnClose=false) + language.
        do {
            let d1 = try XCTUnwrap(UserDefaults(suiteName: suiteName))
            let store1 = ProfileStore(persistence: WindowsProfilePersistence(filePath: storePath), secretStore: InMemorySecretStore())
            let view1 = MockWindowsAppView()
            let app1 = WindowsApp(
                store: store1,
                view: view1,
                sessionClient: StubUnavailableSessionClient(),
                routeInspector: StubRouteInspector(),
                dnsInspector: StubDNSInspector(),
                loginItemService: StubLoginItem(),
                defaults: d1
            )
            app1.handleUIEvent(eventID: OC_WIN_UI_EVT_READY, intArg: 0)
            app1.handleUIEvent(eventID: OC_WIN_UI_EVT_TOGGLE_DISC_CLOSE, intArg: 0)
            app1.handleUIEvent(eventID: OC_WIN_UI_EVT_TOGGLE_MIN_ON_CONNECT, intArg: 1)
            app1.handleUIEvent(eventID: OC_WIN_UI_EVT_TOGGLE_AUTOCONN, intArg: 1)
            app1.handleUIEvent(eventID: OC_WIN_UI_EVT_LANG_CHANGED, intArg: 1)
        }

        // Session 2: fresh UserDefaults & WindowsApp (no vpn injected -> verifies makeController forwards defaults).
        do {
            let d2 = try XCTUnwrap(UserDefaults(suiteName: suiteName))
            let store2 = ProfileStore(persistence: WindowsProfilePersistence(filePath: storePath), secretStore: InMemorySecretStore())
            let view2 = MockWindowsAppView()
            let app2 = WindowsApp(
                store: store2,
                view: view2,
                sessionClient: StubUnavailableSessionClient(),
                routeInspector: StubRouteInspector(),
                dnsInspector: StubDNSInspector(),
                loginItemService: StubLoginItem(),
                defaults: d2
            )
            app2.handleUIEvent(eventID: OC_WIN_UI_EVT_READY, intArg: 0)

            XCTAssertFalse(app2.disconnectOnClose)
            XCTAssertTrue(app2.vpn.minimizeToTrayOnConnect)
            XCTAssertTrue(app2.vpn.autoConnectOnLaunch)
            XCTAssertEqual(app2.localization.language, .russian)
            XCTAssertEqual(view2.checkboxes["minimize_to_tray"], true)
            XCTAssertEqual(view2.checkboxes["minimize_on_connect"], true)
            XCTAssertEqual(view2.checkboxes["autoconnect"], true)

            // Toggle all 3 back to OFF (disconnectOnClose=true).
            app2.handleUIEvent(eventID: OC_WIN_UI_EVT_TOGGLE_DISC_CLOSE, intArg: 1)
            app2.handleUIEvent(eventID: OC_WIN_UI_EVT_TOGGLE_MIN_ON_CONNECT, intArg: 0)
            app2.handleUIEvent(eventID: OC_WIN_UI_EVT_TOGGLE_AUTOCONN, intArg: 0)
        }

        // Session 3: confirm OFF values also persisted.
        do {
            let d3 = try XCTUnwrap(UserDefaults(suiteName: suiteName))
            let store3 = ProfileStore(persistence: WindowsProfilePersistence(filePath: storePath), secretStore: InMemorySecretStore())
            let view3 = MockWindowsAppView()
            let app3 = WindowsApp(
                store: store3,
                view: view3,
                sessionClient: StubUnavailableSessionClient(),
                routeInspector: StubRouteInspector(),
                dnsInspector: StubDNSInspector(),
                loginItemService: StubLoginItem(),
                defaults: d3
            )
            app3.handleUIEvent(eventID: OC_WIN_UI_EVT_READY, intArg: 0)

            XCTAssertTrue(app3.disconnectOnClose)
            XCTAssertFalse(app3.vpn.minimizeToTrayOnConnect)
            XCTAssertFalse(app3.vpn.autoConnectOnLaunch)
            XCTAssertEqual(view3.checkboxes["minimize_to_tray"], false)
            XCTAssertEqual(view3.checkboxes["minimize_on_connect"], false)
            XCTAssertEqual(view3.checkboxes["autoconnect"], false)
        }
    }

    func testHelperCoordinatorAllowsSameUserAcrossLogonLUIDWhileIsolatingDifferentSID() throws {
        let backend = FakeWindowsSessionBackend()
        let applier = FakeWindowsNetworkApplier()
        let coord = WindowsHelperSessionCoordinator(backend: backend, networkApplier: applier)

        let aliceLogon1 = WindowsClientIdentity(pid: 100, sid: "S-1-5-21-1-1-1-1001", logonLUID: 11)
        let aliceLogon2 = WindowsClientIdentity(pid: 101, sid: "S-1-5-21-1-1-1-1001", logonLUID: 22)
        let bob = WindowsClientIdentity(pid: 200, sid: "S-1-5-21-1-1-1-1002", logonLUID: 22)

        func makeStartReq(_ sid: UUID) throws -> WindowsIPCRequest {
            let payload = WindowsIPCStartPayload(
                request: TypedConnectRequest(
                    sessionID: sid, server: "vpn.example.test", port: 443,
                    protocolName: "anyconnect", username: "alice", authGroup: "",
                    certificatePath: "", mtu: nil, routingMode: .serverRoutesOnly
                ),
                credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: "")
            )
            return WindowsIPCRequest(method: .startSession, sessionID: sid, payload: try JSONEncoder().encode(payload))
        }

        let sid1 = UUID()
        XCTAssertTrue(coord.handle(request: try makeStartReq(sid1), client: aliceLogon1).ok)

        // Same SID with different Logon LUID can see, claim, query, and stop the session.
        let aliceQuery = coord.handle(request: WindowsIPCRequest(method: .queryActiveSession), client: aliceLogon2)
        XCTAssertTrue(aliceQuery.ok)
        XCTAssertEqual(aliceQuery.status?.sessionID, sid1)

        let aliceClaim = coord.handle(request: WindowsIPCRequest(method: .claimActiveSession, sessionID: sid1), client: aliceLogon2)
        XCTAssertTrue(aliceClaim.ok)
        XCTAssertEqual(aliceClaim.status?.sessionID, sid1)

        let aliceStatus = coord.handle(request: WindowsIPCRequest(method: .queryStatus, sessionID: sid1), client: aliceLogon2)
        XCTAssertTrue(aliceStatus.ok)
        XCTAssertEqual(aliceStatus.status?.phase, .connected)

        // Different SID (even sharing a logonLUID value) must remain isolated.
        let bobActive = coord.handle(request: WindowsIPCRequest(method: .queryActiveSession), client: bob)
        XCTAssertTrue(bobActive.ok)
        XCTAssertNil(bobActive.status)

        let bobClaim = coord.handle(request: WindowsIPCRequest(method: .claimActiveSession, sessionID: sid1), client: bob)
        XCTAssertFalse(bobClaim.ok)
        XCTAssertEqual(bobClaim.errorCategory, "trustVerificationFailed")

        let bobStatus = coord.handle(request: WindowsIPCRequest(method: .queryStatus, sessionID: sid1), client: bob)
        XCTAssertFalse(bobStatus.ok)
        XCTAssertEqual(bobStatus.errorCategory, "trustVerificationFailed")

        let bobStop = coord.handle(request: WindowsIPCRequest(method: .stopSession, sessionID: sid1), client: bob)
        XCTAssertFalse(bobStop.ok)
        XCTAssertEqual(bobStop.errorCategory, "trustVerificationFailed")
        XCTAssertEqual(backend.stopCalls, 0)

        // Same SID stops cleanly and can immediately start a new session.
        let aliceStop = coord.handle(request: WindowsIPCRequest(method: .stopSession, sessionID: sid1), client: aliceLogon2)
        XCTAssertTrue(aliceStop.ok)
        XCTAssertEqual(backend.stopCalls, 1)

        let sid2 = UUID()
        XCTAssertTrue(coord.handle(request: try makeStartReq(sid2), client: aliceLogon1).ok)
    }

    func testHelperCoordinatorReconcilesStaleDeadBackendSessionOnStartAndQuery() throws {
        let backend = FakeWindowsSessionBackend()
        let applier = FakeWindowsNetworkApplier()
        let coord = WindowsHelperSessionCoordinator(backend: backend, networkApplier: applier)
        let alice = WindowsClientIdentity(pid: 100, sid: "S-1-5-21-1-1-1-1001", logonLUID: 11)

        func makeStartReq(_ sid: UUID) throws -> WindowsIPCRequest {
            let payload = WindowsIPCStartPayload(
                request: TypedConnectRequest(
                    sessionID: sid, server: "vpn.example.test", port: 443,
                    protocolName: "anyconnect", username: "alice", authGroup: "",
                    certificatePath: "", mtu: nil, routingMode: .serverRoutesOnly
                ),
                credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: "")
            )
            return WindowsIPCRequest(method: .startSession, sessionID: sid, payload: try JSONEncoder().encode(payload))
        }

        // 1. Dead sid1 (missed termination callback) is reconciled automatically on startSession(sid2).
        let sid1 = UUID()
        XCTAssertTrue(coord.handle(request: try makeStartReq(sid1), client: alice).ok)
        backend.snapshotByID[sid1] = SessionStatusSnapshot(
            sessionID: sid1,
            phase: .stopped,
            isRunning: false,
            routingMode: .serverRoutesOnly
        )

        let sid2 = UUID()
        let r2 = coord.handle(request: try makeStartReq(sid2), client: alice)
        XCTAssertTrue(r2.ok, "Expected stale dead session to be reconciled, got: \(r2.errorMessage ?? "nil")")
        XCTAssertEqual(applier.rollbackCalls, 1)

        // 2. Dead sid2 is reconciled automatically on queryActiveSession.
        backend.snapshotByID[sid2] = SessionStatusSnapshot(
            sessionID: sid2,
            phase: .failed,
            isRunning: false,
            errorCategory: "networkError",
            errorMessage: "dropped",
            routingMode: .serverRoutesOnly
        )
        let qa = coord.handle(request: WindowsIPCRequest(method: .queryActiveSession), client: alice)
        XCTAssertTrue(qa.ok)
        XCTAssertNil(qa.status)
        XCTAssertEqual(applier.rollbackCalls, 2)
    }

    func testHelperCoordinatorStartApplyFailureWithStopTimeoutReturnsActiveSnapshotAsUncertain() throws {
        final class StuckBackend: WindowsSessionBackendProtocol, @unchecked Sendable {
            func start(request: TypedConnectRequest, credentials: TypedCredentials, owner: SessionOwnerIdentity) -> Result<SessionStatusSnapshot, VPNError> {
                let pol = ComputedSessionPolicy(
                    routingMode: .serverDefault, preservePrimaryDefaultRoute: false,
                    interfaceName: "{WINTUN-1}", ipv4Address: "198.18.0.2", ipv4Includes: ["10.200.0.0/16"]
                )
                return .success(SessionStatusSnapshot(
                    sessionID: request.sessionID, phase: .connected, isRunning: true,
                    interfaceName: "{WINTUN-1}", ipAddress: "198.18.0.2", routingMode: .serverDefault, appliedPolicy: pol
                ))
            }
            func stop(sessionID: UUID) -> Result<Void, VPNError> {
                .failure(.stopFailed("stop timeout"))
            }
            func status(sessionID: UUID) -> SessionStatusSnapshot? {
                SessionStatusSnapshot(sessionID: sessionID, phase: .stopping, isRunning: true)
            }
            func activeSnapshot() -> SessionStatusSnapshot? { nil }
        }
        final class FailingApplyApplier: HelperNetworkApplierProtocol, @unchecked Sendable {
            func applyPolicy(sessionID: UUID, owner: SessionOwnerIdentity, policy: ComputedSessionPolicy) -> Result<Void, HelperNetworkApplyFailure> {
                .failure(HelperNetworkApplyFailure(error: .networkError("apply failed")))
            }
            func rollbackSession(sessionID: UUID, owner: SessionOwnerIdentity) -> [String] { [] }
            func recoverAbandonedSessions() -> [String] { [] }
        }

        let coord = WindowsHelperSessionCoordinator(backend: StuckBackend(), networkApplier: FailingApplyApplier())
        let alice = WindowsClientIdentity(pid: 100, sid: "S-1-5-21-1-1-1-1001", logonLUID: 11)
        let sid = UUID()
        let payload = try JSONEncoder().encode(WindowsIPCStartPayload(
            request: TypedConnectRequest(
                sessionID: sid, server: "vpn.example.test", port: 443,
                protocolName: "anyconnect", username: "alice", authGroup: "",
                certificatePath: "", mtu: nil, routingMode: .serverDefault
            ),
            credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: "")
        ))
        let resp = coord.handle(request: WindowsIPCRequest(method: .startSession, sessionID: sid, payload: payload), client: alice)
        XCTAssertFalse(resp.ok)
        XCTAssertEqual(resp.errorCategory, "stopFailed")
        XCTAssertEqual(resp.status?.isRunning, true)
        XCTAssertEqual(resp.status?.sessionID, sid)

        if case .uncertainAfterSend = WindowsPipeSessionClient.startOutcome(from: resp) {
            // ok
        } else {
            XCTFail("Expected uncertainAfterSend when helper start failure leaves session active")
        }
    }

    @MainActor
    func testWindowsAppPrimaryActionInUncertainStateChecksUncertainSession() async throws {
        final class UncertainOnceClient: VPNSessionClient, @unchecked Sendable {
            private let lock = NSLock()
            var queryStatusCount = 0

            func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
                .uncertainAfterSend(reason: "synthetic stop timeout")
            }
            func stopSession(sessionID: UUID) async -> Result<Void, VPNError> { .success(()) }
            func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
                lock.lock()
                queryStatusCount += 1
                let call = queryStatusCount
                lock.unlock()
                if call == 1 {
                    return .failure(.helperUnavailable("temporary pipe failure"))
                }
                return .success(SessionStatusSnapshot(sessionID: sessionID, phase: .stopped, isRunning: false))
            }
            func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> { .success(nil) }
            func healthCheck() async -> Result<String, VPNError> { .success(VPNHelperConstants.helperCapabilitiesToken) }
        }
        struct OkVerifier: TunnelVerifierProtocol {
            func verifyTunnel(policy: TunnelPolicyExpectation) -> VerifiedTunnelInfo? { nil }
        }
        struct OkLogin: LoginItemServiceProtocol {
            func mainAppStatus() -> ServiceRegistrationStatus { .enabled }
            func setMainAppEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> { .success(.enabled) }
            func helperDaemonStatus() -> ServiceRegistrationStatus { .enabled }
            func setHelperDaemonEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> { .success(.enabled) }
        }

        let suiteName = "com.fedoseenkoff.win.uncertain.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let store = ProfileStore(persistence: UserDefaultsProfilePersistence(defaults: defaults), secretStore: InMemorySecretStore())
        var p = try XCTUnwrap(store.selectedProfile)
        p.name = "Work"
        p.server = "vpn.example.test"
        p.username = "alice"
        p.rememberPasswords = false
        _ = store.save(profile: p, vpnPasswordUpdate: .clear, certPasswordUpdate: .clear)

        let client = UncertainOnceClient()
        let vpn = VPNController(
            sessionClient: client,
            tunnelVerifier: OkVerifier(),
            loginItemService: OkLogin(),
            defaults: defaults,
            pollIntervalSeconds: 0
        )
        let app = WindowsApp(store: store, vpn: vpn, view: MockWindowsAppView(), loginItemService: OkLogin(), defaults: defaults)
        vpn.connect(profile: p, vpnPassword: "pw", certPassword: "", otp: "")

        for _ in 0..<40 {
            if vpn.state.isUncertain { break }
            try? await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertTrue(vpn.state.isUncertain, "Expected .uncertain state, got \(vpn.state)")

        app.handlePrimaryAction()
        for _ in 0..<40 {
            if vpn.state == .disconnected { break }
            try? await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertEqual(vpn.state, .disconnected)
        XCTAssertGreaterThanOrEqual(client.queryStatusCount, 2)
    }

    func testWindowsMenusPlaceCheckForUpdatesBeforeAbout() {
        XCTAssertEqual(oc_win_ui_test_menu_update_before_about(0), 1, "Main menu must place Check for updates immediately before About")
        XCTAssertEqual(oc_win_ui_test_menu_update_before_about(1), 1, "Tray menu must place Check for updates immediately before About")
    }
}
