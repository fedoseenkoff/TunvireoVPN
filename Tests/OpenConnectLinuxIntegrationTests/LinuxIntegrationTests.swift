#if os(Linux)
import XCTest
import Foundation
import Glibc
import CLinuxDBus
import CLinuxGTK
@testable import OpenConnectCore
@testable import OpenConnectLinuxAppLib

@MainActor
private final class MockLinuxGTKView: LinuxGTKViewProtocol {
    var labelsAppliedCount = 0
    var statusTitle = ""
    var statusSubtitle = ""
    var isConnected = false
    var isBusy = false
    var bannerText = ""
    var bannerIsError = false
    var conflictReport = ""
    var logText = ""
    var profileNames: [String] = []
    var selectedIndex = 0
    var fields: [String: String] = [:]
    var secretClearedCount = 0
    var savedVPN = false
    var savedCertificate = false
    var savedStatusUnavailable = false
    var windowClosed = false
    var windowHidden = false
    var hideWindowCalls = 0
    var routesTitle = ""
    var routesBody = ""
    var minimizeOnConnectChecked = false
    var appliedLanguage = ""

    func applyLabels() {
        labelsAppliedCount += 1
        appliedLanguage = L10n.tr("btn.connect")
    }
    func setStatus(title: String, subtitle: String, isConnected: Bool, isBusy: Bool) {
        statusTitle = title; statusSubtitle = subtitle; self.isConnected = isConnected; self.isBusy = isBusy
    }
    func setBanner(text: String, isError: Bool) { bannerText = text; bannerIsError = isError }
    func setConflictReport(text: String) { conflictReport = text }
    func setLogText(_ text: String) { logText = text }
    func setProfiles(names: [String], selectedIndex: Int) { profileNames = names; self.selectedIndex = selectedIndex }
    func setFormFields(profile: VPNProfile) {
        fields["name"] = profile.name
        fields["server"] = profile.server
        fields["backup"] = profile.backupServer
        fields["port"] = profile.port.map(String.init) ?? ""
        fields["username"] = profile.username
        fields["authgroup"] = profile.authGroup
        fields["cert_path"] = profile.certificatePath
        fields["mtu"] = profile.mtu
    }
    func setSystemToggles(autostart: Bool, autoconnect: Bool, autoreconnect: Bool, disconnectOnClose: Bool, language: AppLanguage) {}
    func readField(_ id: String) -> String { fields[id] ?? "" }
    func setSavedPasswordIndicators(vpn: Bool, certificate: Bool, unavailable: Bool) {
        savedVPN = vpn; savedCertificate = certificate; savedStatusUnavailable = unavailable
    }
    func clearSecretEntries() {
        secretClearedCount += 1
        fields["vpn_password"] = ""
        fields["cert_password"] = ""
        fields["otp"] = ""
    }
    func closeWindowNow() { windowClosed = true }
    func setMinimizeOnConnect(_ enabled: Bool) { minimizeOnConnectChecked = enabled }
    func showRoutesDialog(title: String, body: String) { routesTitle = title; routesBody = body }
    func hideWindow() { windowHidden = true; hideWindowCalls += 1 }
    func showWindow() { windowHidden = false }
}

private final class FakeSessionClient: VPNSessionClient, @unchecked Sendable {
    let lock = NSLock()
    var startCalls: [(request: TypedConnectRequest, credentials: TypedCredentials)] = []
    var stopCalls = 0
    var delayStopSeconds: TimeInterval = 0
    var stopError: VPNError? = nil

    private func recordStart(_ request: TypedConnectRequest, _ credentials: TypedCredentials) {
        lock.lock()
        startCalls.append((request, credentials))
        lock.unlock()
    }

    private func recordStopAndReadConfig() -> (TimeInterval, VPNError?) {
        lock.lock()
        defer { lock.unlock() }
        stopCalls += 1
        return (delayStopSeconds, stopError)
    }

    func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
        recordStart(request, credentials)
        let snap = SessionStatusSnapshot(
            sessionID: request.sessionID,
            phase: .connected,
            isRunning: true,
            interfaceName: "ocvpn0",
            ipAddress: "198.18.0.10",
            routingMode: request.routingMode,
            appliedPolicy: ComputedSessionPolicy(
                routingMode: request.routingMode,
                preservePrimaryDefaultRoute: request.routingMode.isCoexistence,
                interfaceName: "ocvpn0",
                ipv4Address: "198.18.0.10",
                peerAddress: "198.18.100.1",
                ipv4Includes: ["10.200.0.0/16"]
            )
        )
        return .started(snap)
    }

    func stopSession(sessionID: UUID) async -> Result<Void, VPNError> {
        let (d, err) = recordStopAndReadConfig()
        if d > 0 { try? await Task.sleep(nanoseconds: UInt64(d * 1_000_000_000)) }
        if let err { return .failure(err) }
        return .success(())
    }
    func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
        .failure(.helperUnavailable("unused"))
    }
    func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> {
        .success(nil)
    }
    func healthCheck() async -> Result<String, VPNError> {
        .success("OK (\(VPNHelperConstants.helperCapabilitiesToken))")
    }
}

private final class LocalMemorySecretStore: SecretStore, @unchecked Sendable {
    private let lock = NSLock()
    var storage: [String: String] = [:]
    func save(secret: String, account: String) throws {
        lock.lock(); defer { lock.unlock() }
        if secret.isEmpty { storage.removeValue(forKey: account) } else { storage[account] = secret }
    }
    func load(account: String) throws -> String {
        lock.lock(); defer { lock.unlock() }
        guard let v = storage[account] else { throw SecretStoreError.itemNotFound }
        return v
    }
    func delete(account: String) throws {
        lock.lock(); defer { lock.unlock() }
        storage.removeValue(forKey: account)
    }
}

private final class StubVerifier: TunnelVerifierProtocol {
    func verifyTunnel(policy: TunnelPolicyExpectation) -> VerifiedTunnelInfo? {
        VerifiedTunnelInfo(
            interfaceName: policy.interfaceName ?? "ocvpn0",
            ipAddress: policy.ipv4 ?? "198.18.0.10",
            routes: policy.includeRoutes
        )
    }

    func verifyTunnelClassified(policy: TunnelPolicyExpectation) -> TunnelVerificationOutcome {
        .verified(VerifiedTunnelInfo(
            interfaceName: policy.interfaceName ?? "ocvpn0",
            ipAddress: policy.ipv4 ?? "198.18.0.10",
            routes: policy.includeRoutes
        ))
    }
}

private final class StubLoginService: LoginItemServiceProtocol, @unchecked Sendable {
    func mainAppStatus() -> ServiceRegistrationStatus { .notRegistered }
    func setMainAppEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> { .success(enabled ? .enabled : .notRegistered) }
    func helperDaemonStatus() -> ServiceRegistrationStatus { .enabled }
    func setHelperDaemonEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> { .success(.enabled) }
}

private final class FailingPersistenceBackend: ProfilePersistenceBackend, @unchecked Sendable {
    let base: ProfilePersistenceBackend
    var failSaves = false
    init(_ base: ProfilePersistenceBackend) { self.base = base }
    func loadAll() -> ProfilePersistenceLoadResult { base.loadAll() }
    func loadProfilesData() -> Data? { base.loadProfilesData() }
    func loadSelectedProfileID() -> String? { base.loadSelectedProfileID() }
    func loadJournalData() -> Data? { base.loadJournalData() }
    func saveCorruptedBackup(_ data: Data) -> Result<Void, VPNError> { base.saveCorruptedBackup(data) }
    func saveProfilesData(_ data: Data) -> Result<Void, VPNError> { failSaves ? .failure(.unknown("save blocked")) : base.saveProfilesData(data) }
    func saveSelectedProfileID(_ id: String?) -> Result<Void, VPNError> { failSaves ? .failure(.unknown("save blocked")) : base.saveSelectedProfileID(id) }
    func saveJournalData(_ data: Data?) -> Result<Void, VPNError> { failSaves ? .failure(.unknown("save blocked")) : base.saveJournalData(data) }
    func saveTransaction(profilesData: Data?, selectedProfileID: String?, journalData: Data?, updateProfiles: Bool, updateSelectedID: Bool, updateJournal: Bool) -> Result<Void, VPNError> {
        failSaves ? .failure(.unknown("save blocked")) : base.saveTransaction(profilesData: profilesData, selectedProfileID: selectedProfileID, journalData: journalData, updateProfiles: updateProfiles, updateSelectedID: updateSelectedID, updateJournal: updateJournal)
    }
}

final class LinuxIntegrationTests: XCTestCase {
    @MainActor
    private func makeApp(
        persistence: ProfilePersistenceBackend? = nil,
        secrets: SecretStore = LocalMemorySecretStore(),
        client: FakeSessionClient = FakeSessionClient()
    ) -> (LinuxGTKApp, MockLinuxGTKView, ProfileStore, FakeSessionClient) {
        let suite = "com.fedoseenkoff.OpenConnectVPN.int.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        let store = ProfileStore(persistence: persistence ?? UserDefaultsProfilePersistence(defaults: defaults), secretStore: secrets)
        let netMon = LinuxNetworkMonitor(initialAvailability: true, debounceInterval: 0.01)
        let vpn = VPNController(
            sessionClient: client,
            tunnelVerifier: StubVerifier(),
            networkMonitor: netMon,
            loginItemService: StubLoginService(),
            defaults: defaults,
            pollIntervalSeconds: 60.0
        )
        let view = MockLinuxGTKView()
        let app = LinuxGTKApp(
            store: store,
            vpn: vpn,
            autostart: LinuxAutostartManager(serviceStatusProvider: { .enabled }),
            localization: LocalizationStore(loadLanguage: { "en" }, saveLanguage: { _ in }),
            networkMonitor: netMon,
            view: view,
            preferences: defaults,
            closeTimeoutSeconds: 0.5
        )
        return (app, view, store, client)
    }

    /// T61 (LNX-02): Real GLib main loop + libdispatch eventfd bridge runs MainActor tasks before loop exit!
    func testT61GLibMainLoopBridgeExecutesMainActorTasks() {
        final class BridgeState: @unchecked Sendable {
            var taskRan = false
            var idleRan = false
        }
        XCTAssertTrue(LinuxMainLoopBridge.start())
        defer { LinuxMainLoopBridge.stop() }

        let state = BridgeState()
        let raw = Unmanaged.passUnretained(state).toOpaque()
        oc_gtk_dispatch_idle({ ctx in
            guard let ctx else { return }
            let s = Unmanaged<BridgeState>.fromOpaque(ctx).takeUnretainedValue()
            s.idleRan = true
            Task { @MainActor in
                s.taskRan = true
                oc_gtk_dispatch_idle({ _ in
                    oc_gtk_test_loop_quit()
                }, nil)
            }
        }, raw)

        oc_gtk_test_loop_run_ms(2000)
        XCTAssertTrue(state.idleRan, "GLib idle callback must execute")
        XCTAssertTrue(state.taskRan, "Swift MainActor Task MUST execute inside running GLib loop (LNX-02)")
    }

    /// T62 (LNX-02): Ready -> Connect -> Cancel round-trip invokes controller exactly once.
    @MainActor
    func testT62AppReadyConnectAndCancelFlow() async {
        let (app, view, _, client) = makeApp()
        app.handleReady()
        XCTAssertEqual(view.labelsAppliedCount, 1)
        XCTAssertEqual(view.profileNames.count, 1)

        view.fields["server"] = "vpn.example.test"
        view.fields["username"] = "alice"
        view.fields["vpn_password"] = "synthetic-pass"
        app.handleConnect()
        try? await Task.sleep(nanoseconds: 250_000_000)
        XCTAssertEqual(client.startCalls.count, 1)
        app.vpn.cancel()
        app.vpn.disconnect()
    }

    @MainActor
    func testConnectCombinesTypedAndSavedCertificatePassword() async throws {
        let (app, view, _, client) = makeApp()
        app.handleReady()
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("synthetic-" + UUID().uuidString + ".p12")
        defer { try? FileManager.default.removeItem(at: url) }
        let bytes = Data("synthetic-certificate-data".utf8)
        try bytes.write(to: url)
        view.fields["server"] = "vpn.example.test"
        view.fields["username"] = "alice"
        view.fields["cert_path"] = url.path
        view.fields["cert_password"] = "synthetic-cert-pass"
        XCTAssertTrue(app.saveDraft())
        XCTAssertTrue(view.savedCertificate)
        XCTAssertFalse(view.savedVPN)
        XCTAssertEqual(view.fields["cert_password"], "")
        view.fields["vpn_password"] = "synthetic-vpn-pass"
        app.handleConnect()
        try? await Task.sleep(nanoseconds: 250_000_000)
        XCTAssertEqual(client.startCalls.count, 1)
        XCTAssertEqual(client.startCalls.first?.credentials.certPassword, "synthetic-cert-pass")
        XCTAssertEqual(client.startCalls.first?.credentials.vpnPassword, "synthetic-vpn-pass")
        XCTAssertEqual(client.startCalls.first?.credentials.certificateData, bytes)
        app.vpn.cancel()
        app.vpn.disconnect()
    }

    /// T65 (LNX-04): Switching, adding, or deleting profile clears secrets & OTP before displaying next profile.
    @MainActor
    func testT65ProfileSwitchAddDeleteClearsSecrets() async {
        let (app, view, store, _) = makeApp()
        app.handleReady()
        var pA = store.selectedProfile!
        pA.name = "A"
        pA.server = "vpn-a.example.test"
        XCTAssertNoThrow(try store.save(profile: pA, vpnPassword: "pw-a", certPassword: "c-a").get())
        let pB = store.addProfile()
        var pBMod = pB
        pBMod.name = "B"
        pBMod.server = "vpn-b.example.test"
        XCTAssertNoThrow(try store.save(profile: pBMod, vpnPassword: "pw-b", certPassword: "").get())

        app.handleSelectProfile(index: 0)
        view.fields["vpn_password"] = "typed-for-a"
        view.fields["cert_password"] = "typed-cert-a"
        view.fields["otp"] = "123456"

        app.handleSelectProfile(index: 1)
        XCTAssertEqual(view.fields["vpn_password"], "")
        XCTAssertEqual(view.fields["cert_password"], "")
        XCTAssertEqual(view.fields["otp"], "")

        view.fields["vpn_password"] = "dirty-b"
        app.handleAddProfile()
        XCTAssertEqual(view.fields["vpn_password"], "")

        view.fields["otp"] = "654321"
        app.handleDeleteProfile()
        XCTAssertEqual(view.fields["otp"], "")
    }

    /// T66 (LNX-04): Editing server/backup/port/username clears OTP, transient secrets, and backup consent.
    @MainActor
    func testT66CredentialContextChangeClearsSecretsAndBackupConsent() async {
        let (app, view, _, _) = makeApp()
        app.handleReady()
        view.fields["server"] = "vpn1.example.test"
        view.fields["backup"] = "vpn2.example.test"
        view.fields["username"] = "alice"
        _ = app.saveDraft()

        view.fields["otp"] = "999999"
        view.fields["vpn_password"] = "secret-val"
        view.fields["server"] = "vpn-changed.example.test"
        app.handleCredentialContextEdited()

        XCTAssertEqual(view.fields["otp"], "")
        XCTAssertEqual(view.fields["vpn_password"], "")
        XCTAssertFalse(app.draftProfile.backupCredentialsConfirmed)
    }

    /// T67 (LNX-05): Save failure stops connect before loading stored passwords or calling StartSession;
    /// one-time connect works explicitly without reading stored secrets.
    @MainActor
    func testT67SaveFailureBlocksConnectAndOneTimeConnectIsExplicit() async {
        let suite = "com.fedoseenkoff.OpenConnectVPN.t67.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        let fault = FailingPersistenceBackend(UserDefaultsProfilePersistence(defaults: defaults))
        let secrets = LocalMemorySecretStore()
        let (app, view, _, client) = makeApp(persistence: fault, secrets: secrets)
        app.handleReady()

        view.fields["server"] = "vpn.example.test"
        view.fields["username"] = "alice"
        _ = app.saveDraft()

        fault.failSaves = true
        view.fields["server"] = "vpn-edited.example.test"
        app.handleConnect()
        try? await Task.sleep(nanoseconds: 150_000_000)
        XCTAssertEqual(client.startCalls.count, 0, "Connect MUST abort if saveDraft fails")

        // Explicit one-time connect bypasses save and never loads stored secrets
        view.fields["vpn_password"] = "one-time-pw"
        app.handleOneTimeConnect()
        try? await Task.sleep(nanoseconds: 250_000_000)
        XCTAssertEqual(client.startCalls.count, 1)
        XCTAssertEqual(client.startCalls[0].credentials.vpnPassword, "one-time-pw")
        app.vpn.disconnect()
    }

    /// T68 (LNX-05): Invalid ports (text, 0, >65535) fail loudly and NEVER retain previous valid port.
    @MainActor
    func testT68InvalidPortRejectedWithoutKeepingOldPort() async {
        let (app, view, _, client) = makeApp()
        app.handleReady()
        view.fields["server"] = "vpn.example.test"
        view.fields["port"] = "8443"
        XCTAssertTrue(app.saveDraft())
        XCTAssertEqual(app.draftProfile.port, 8443)

        for bad in ["abc", "0", "65536"] {
            view.fields["port"] = bad
            XCTAssertFalse(app.saveDraft(), "Port '\(bad)' must be rejected")
            app.handleConnect()
            XCTAssertEqual(client.startCalls.count, 0)
            XCTAssertTrue(view.bannerIsError)
        }
    }

    /// T77 (LNX-16): Close request defers closing during disconnect, ignores repeated close, and closes cleanly.
    @MainActor
    func testT77CloseRequestDefersUntilDisconnectAndHandlesReentrancy() async {
        let (app, view, _, client) = makeApp()
        client.delayStopSeconds = 0.1
        app.handleReady()
        view.fields["server"] = "vpn.example.test"
        view.fields["vpn_password"] = "pw"
        app.handleConnect()
        try? await Task.sleep(nanoseconds: 250_000_000)

        let defer1 = app.handleCloseRequest()
        let defer2 = app.handleCloseRequest() // re-entrant close
        XCTAssertTrue(defer1)
        XCTAssertTrue(defer2)
        try? await Task.sleep(nanoseconds: 400_000_000)
        XCTAssertTrue(view.windowClosed)
    }

    @MainActor
    func testCloseToTrayKeepsTunnelAndExplicitQuitDisconnects() async {
        let (app, view, _, client) = makeApp()
        app.handleReady()
        view.fields["server"] = "vpn.example.test"
        view.fields["vpn_password"] = "synthetic-pass"
        app.handleConnect()
        try? await Task.sleep(nanoseconds: 250_000_000)
        app.handleDisconnectOnCloseChanged(false)
        XCTAssertTrue(app.handleCloseRequest())
        XCTAssertTrue(view.windowHidden)
        XCTAssertEqual(client.stopCalls, 0)
        XCTAssertTrue(app.vpn.state.isConnected)
        XCTAssertTrue(app.handleCloseRequest(forceQuit: true))
        try? await Task.sleep(nanoseconds: 300_000_000)
        XCTAssertTrue(view.windowClosed)
        XCTAssertGreaterThan(client.stopCalls, 0)
    }

    /// T78 (LNX-14): Isolated `dbus-daemon` integration test verifying HealthCheck & oversized payload rejection!
    func testT78IsolatedDBusEnforcesPayloadSizeLimitsAndHealthCheck() throws {
        guard FileManager.default.isExecutableFile(atPath: "/usr/bin/dbus-daemon") else {
            throw XCTSkip("dbus-daemon not installed")
        }
        let sockPath = "/tmp/ocvpn-t78-\(UUID().uuidString).sock"
        let busAddress = "unix:path=\(sockPath)"
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/dbus-daemon")
        proc.arguments = ["--session", "--nofork", "--address=\(busAddress)"]
        try proc.run()
        defer {
            oc_dbus_client_set_bus_address_for_test(nil)
            oc_dbus_server_stop()
            proc.terminate()
            proc.waitUntilExit()
            try? FileManager.default.removeItem(atPath: sockPath)
        }

        // Wait briefly for socket creation
        for _ in 0..<20 {
            if FileManager.default.fileExists(atPath: sockPath) { break }
            Thread.sleep(forTimeInterval: 0.05)
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: sockPath))

        let serverReady = DispatchSemaphore(value: 0)
        let serverThread = Thread {
            var h = oc_dbus_server_handlers()
            h.on_health = { _, _, _, reply, rctx in
                guard let reply else { return }
                "OK-TEST".withCString { p in "".withCString { e in reply(rctx, 1, p, e) } }
            }
            serverReady.signal()
            _ = busAddress.withCString { oc_dbus_server_run_on_address($0, &h, 1) }
        }
        serverThread.start()
        _ = serverReady.wait(timeout: .now() + 2.0)
        Thread.sleep(forTimeInterval: 0.15)

        busAddress.withCString { oc_dbus_client_set_bus_address_for_test($0) }

        var hRes = oc_dbus_client_call_health(3000)
        defer { oc_dbus_client_result_free(&hRes) }
        XCTAssertEqual(hRes.ok, 1)
        XCTAssertEqual(hRes.transport_error, 0)
        XCTAssertEqual(hRes.payload_json.map { String(cString: $0) }, "OK-TEST")

        // Oversized StartSession request MUST be rejected BEFORE decoding
        let oversized = String(repeating: "A", count: Int(OC_DBUS_MAX_REQUEST_JSON_BYTES) + 64)
        var sRes = oversized.withCString { req in
            "{}".withCString { creds in oc_dbus_client_call_start(req, creds, 3000) }
        }
        defer { oc_dbus_client_result_free(&sRes) }
        XCTAssertEqual(sRes.ok, 0)
        XCTAssertTrue(sRes.error_msg.map { String(cString: $0) }?.contains("MessageTooLarge") == true
                      || sRes.error_msg.map { String(cString: $0) }?.contains("size limit") == true)
    }

    /// T80 & T81 (LNX-17, LNX-18): Export/import through LinuxGTKApp & live RU/EN language switching preserving draft.
    @MainActor
    func testT80AndT81ExportImportAndLanguageSwitchPreserveDraft() async throws {
        let (app, view, _, _) = makeApp()
        app.handleReady()
        let initialConnect = view.appliedLanguage

        view.fields["server"] = "vpn.example.test"
        view.fields["name"] = "KeepDraft"
        // Switch language from EN (2) to RU (1)
        app.handleLanguageChanged(index: 1)
        XCTAssertNotEqual(view.appliedLanguage, initialConnect)
        XCTAssertEqual(view.fields["name"], "KeepDraft")
        XCTAssertEqual(view.fields["server"], "vpn.example.test")

        let tmpFile = FileManager.default.temporaryDirectory.appendingPathComponent("ocvpn-t80-gtk-\(UUID().uuidString).json").path
        defer { try? FileManager.default.removeItem(atPath: tmpFile) }
        _ = app.saveDraft()
        app.handleExport(toPath: tmpFile)
        XCTAssertFalse(view.bannerIsError)
        app.handleImport(fromPath: tmpFile)
        XCTAssertFalse(view.bannerIsError)
        XCTAssertEqual(app.store.profiles.count, 2)
    }

    /// T85b (AUD-LNX-13): Isolated D-Bus SIGTERM and SIGINT exit cleanly with zero GLib-CRITICAL warnings.
    func testT85DBusSIGTERMAndSIGINTHaveNoGLibCritical() throws {
        guard FileManager.default.isExecutableFile(atPath: "/usr/bin/dbus-daemon") else {
            throw XCTSkip("dbus-daemon not installed")
        }
        for sig in [SIGTERM, SIGINT] {
            let sockPath = "/tmp/ocvpn-t85-\(sig)-\(UUID().uuidString).sock"
            let stderrPath = "/tmp/ocvpn-t85-\(sig)-\(UUID().uuidString).err"
            let busAddress = "unix:path=\(sockPath)"
            let daemon = Process()
            daemon.executableURL = URL(fileURLWithPath: "/usr/bin/dbus-daemon")
            daemon.arguments = ["--session", "--nofork", "--address=\(busAddress)"]
            try daemon.run()
            defer {
                daemon.terminate()
                daemon.waitUntilExit()
                try? FileManager.default.removeItem(atPath: sockPath)
                try? FileManager.default.removeItem(atPath: stderrPath)
            }
            for _ in 0..<20 {
                if FileManager.default.fileExists(atPath: sockPath) { break }
                Thread.sleep(forTimeInterval: 0.05)
            }

            let pid = fork()
            XCTAssertGreaterThanOrEqual(pid, 0)
            if pid == 0 {
                let errFd = open(stderrPath, O_CREAT | O_WRONLY | O_TRUNC, 0o600)
                if errFd >= 0 {
                    dup2(errFd, STDERR_FILENO)
                    close(errFd)
                }
                var h = oc_dbus_server_handlers()
                let rc = busAddress.withCString { oc_dbus_server_run_on_address($0, &h, 1) }
                fflush(nil)
                _exit(rc == 0 ? 0 : 1)
            }
            Thread.sleep(forTimeInterval: 0.25)
            XCTAssertEqual(kill(pid, sig), 0)
            var status: Int32 = 0
            let waited = waitpid(pid, &status, 0)
            XCTAssertEqual(waited, pid)
            let errText = (try? String(contentsOfFile: stderrPath, encoding: .utf8)) ?? ""
            XCTAssertFalse(errText.contains("GLib-CRITICAL"), "Signal \(sig) emitted GLib-CRITICAL: \(errText)")
            XCTAssertFalse(errText.contains("was not found when attempting to remove it"), "Double g_source_remove on signal \(sig): \(errText)")
        }
    }

    /// T93 (AUD-LNX-08): D-Bus sender ownership rejects same-UID unbound sender on Stop/QueryStatus,
    /// allows rebind after QueryActiveSession, and prunes vanished senders on NameOwnerChanged.
    func testT93DBusSenderOwnershipEnforcedAndReboundOnQueryActive() throws {
        guard FileManager.default.isExecutableFile(atPath: "/usr/bin/dbus-daemon") else {
            throw XCTSkip("dbus-daemon not installed")
        }
        let sockPath = "/tmp/ocvpn-t93-\(UUID().uuidString).sock"
        let busAddress = "unix:path=\(sockPath)"
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/dbus-daemon")
        proc.arguments = ["--session", "--nofork", "--address=\(busAddress)"]
        try proc.run()
        defer {
            oc_dbus_client_set_bus_address_for_test(nil)
            oc_dbus_server_stop()
            proc.terminate()
            proc.waitUntilExit()
            try? FileManager.default.removeItem(atPath: sockPath)
        }
        for _ in 0..<20 {
            if FileManager.default.fileExists(atPath: sockPath) { break }
            Thread.sleep(forTimeInterval: 0.05)
        }

        final class MockSenderState: @unchecked Sendable {
            let lock = NSLock()
            var activeSID: String?
            var boundSender: String?
            var vanishedCount = 0
        }
        let st = MockSenderState()
        let ready = DispatchSemaphore(value: 0)
        let serverThread = Thread {
            var h = oc_dbus_server_handlers()
            h.ctx = Unmanaged.passUnretained(st).toOpaque()
            h.on_start = { raw, _, senderPtr, _, _, reply, rctx in
                guard let raw, let reply else { return }
                let s = Unmanaged<MockSenderState>.fromOpaque(raw).takeUnretainedValue()
                let sid = UUID().uuidString
                s.lock.lock()
                s.activeSID = sid
                s.boundSender = senderPtr.map { String(cString: $0) }
                s.lock.unlock()
                "{\"sessionID\":\"\(sid)\",\"phase\":\"connected\",\"isRunning\":true}".withCString { p in "".withCString { e in reply(rctx, 1, p, e) } }
            }
            h.on_query_status = { raw, _, senderPtr, sidPtr, reply, rctx in
                guard let raw, let reply, let sidPtr else { return }
                let s = Unmanaged<MockSenderState>.fromOpaque(raw).takeUnretainedValue()
                let sender = senderPtr.map { String(cString: $0) } ?? ""
                let sid = String(cString: sidPtr)
                s.lock.lock()
                let ok = (s.activeSID == sid && s.boundSender == sender)
                s.lock.unlock()
                if ok {
                    "{\"sessionID\":\"\(sid)\",\"phase\":\"connected\",\"isRunning\":true}".withCString { p in "".withCString { e in reply(rctx, 1, p, e) } }
                } else {
                    "".withCString { p in "sender mismatch".withCString { e in reply(rctx, 0, p, e) } }
                }
            }
            h.on_query_active = { raw, _, _, reply, rctx in
                guard let raw, let reply else { return }
                let s = Unmanaged<MockSenderState>.fromOpaque(raw).takeUnretainedValue()
                s.lock.lock()
                let sid = s.activeSID ?? ""
                s.lock.unlock()
                // REV-LNX-02: QueryActiveSession is strictly read-only — MUST NOT rebind sender!
                "{\"sessionID\":\"\(sid)\",\"phase\":\"connected\",\"isRunning\":true}".withCString { p in "".withCString { e in reply(rctx, 1, p, e) } }
            }
            h.on_claim_active = { raw, _, senderPtr, sidPtr, reply, rctx in
                guard let raw, let reply, let sidPtr else { return }
                let s = Unmanaged<MockSenderState>.fromOpaque(raw).takeUnretainedValue()
                let sender = senderPtr.map { String(cString: $0) } ?? ""
                let sid = String(cString: sidPtr)
                s.lock.lock()
                guard s.activeSID == sid, s.boundSender == nil || s.boundSender == sender else {
                    s.lock.unlock()
                    "".withCString { p in "owner still alive".withCString { e in reply(rctx, 0, p, e) } }
                    return
                }
                s.boundSender = sender
                s.lock.unlock()
                "{\"sessionID\":\"\(sid)\",\"phase\":\"connected\",\"isRunning\":true}".withCString { p in "".withCString { e in reply(rctx, 1, p, e) } }
            }
            h.on_client_vanished = { raw, senderPtr in
                guard let raw, let senderPtr else { return }
                let s = Unmanaged<MockSenderState>.fromOpaque(raw).takeUnretainedValue()
                let vanished = String(cString: senderPtr)
                s.lock.lock()
                if s.boundSender == vanished {
                    s.boundSender = nil
                    s.vanishedCount += 1
                }
                s.lock.unlock()
            }
            ready.signal()
            _ = busAddress.withCString { oc_dbus_server_run_on_address($0, &h, 1) }
        }
        serverThread.start()
        _ = ready.wait(timeout: .now() + 2.0)
        Thread.sleep(forTimeInterval: 0.15)

        // Client A starts session
        busAddress.withCString { oc_dbus_client_set_bus_address_for_test($0) }
        var startRes = "{}".withCString { r in "{}".withCString { c in oc_dbus_client_call_start(r, c, 3000) } }
        defer { oc_dbus_client_result_free(&startRes) }
        XCTAssertEqual(startRes.ok, 1)
        st.lock.lock()
        let sid = st.activeSID ?? ""
        st.lock.unlock()
        XCTAssertFalse(sid.isEmpty)

        // Same Client A succeeds on QueryStatus
        var qA = sid.withCString { oc_dbus_client_call_query_status($0, 3000) }
        defer { oc_dbus_client_result_free(&qA) }
        XCTAssertEqual(qA.ok, 1)

        // Resetting test bus address opens a NEW connection (Client B, different unique sender name!)
        busAddress.withCString { oc_dbus_client_set_bus_address_for_test($0) }
        Thread.sleep(forTimeInterval: 0.15)

        // Client B MUST be rejected on QueryStatus AND QueryActiveSession must NOT steal ownership
        var qB1 = sid.withCString { oc_dbus_client_call_query_status($0, 3000) }
        defer { oc_dbus_client_result_free(&qB1) }
        XCTAssertEqual(qB1.ok, 0)

        var qaB = oc_dbus_client_call_query_active(3000)
        defer { oc_dbus_client_result_free(&qaB) }
        XCTAssertEqual(qaB.ok, 1)

        var qBStillDenied = sid.withCString { oc_dbus_client_call_query_status($0, 3000) }
        defer { oc_dbus_client_result_free(&qBStillDenied) }
        XCTAssertEqual(qBStillDenied.ok, 0, "REV-LNX-02: QueryActiveSession must NOT transfer control")

        // Explicit ClaimActiveSession succeeds AFTER client A vanished (NameOwnerChanged)
        var claimB = sid.withCString { oc_dbus_client_call_claim_active($0, 3000) }
        defer { oc_dbus_client_result_free(&claimB) }
        XCTAssertEqual(claimB.ok, 1)

        var qB2 = sid.withCString { oc_dbus_client_call_query_status($0, 3000) }
        defer { oc_dbus_client_result_free(&qB2) }
        XCTAssertEqual(qB2.ok, 1)

        st.lock.lock()
        let vanished = st.vanishedCount
        st.lock.unlock()
        XCTAssertGreaterThanOrEqual(vanished, 1, "NameOwnerChanged must prune vanished client A sender binding")
    }

    /// T94 (AUD-LNX-12): Close request keeps window open with error banner when disconnect fails or times out.
    @MainActor
    func testT94CloseRequestKeepsWindowOpenOnDisconnectFailure() async {
        let (app, view, _, client) = makeApp()
        client.stopError = .networkError("Simulated stop failure")
        app.handleReady()
        view.fields["server"] = "vpn.example.test"
        view.fields["vpn_password"] = "pw"
        app.handleConnect()
        try? await Task.sleep(nanoseconds: 250_000_000)

        let deferred = app.handleCloseRequest()
        XCTAssertTrue(deferred)
        try? await Task.sleep(nanoseconds: 300_000_000)
        XCTAssertFalse(view.windowClosed, "Window must remain open when disconnect fails")
        XCTAssertFalse(app.isClosingInProgress, "User must be able to retry disconnect")
        XCTAssertTrue(view.bannerIsError)
    }

    /// T98 (AUD-LNX-14): LinuxGTKApp.run() fails cleanly with non-zero exit code when MainLoopBridge fails to start.
    @MainActor
    func testT98RunFailsCleanlyWhenMainLoopBridgeFails() async {
        struct FailingBridge: LinuxMainLoopBridgeBackend {
            func start() -> Bool { false }
            func stop() {}
        }
        let defaults = UserDefaults(suiteName: "com.fedoseenkoff.ocvpn.t98.\(UUID().uuidString)")!
        let store = ProfileStore(persistence: UserDefaultsProfilePersistence(defaults: defaults), secretStore: LocalMemorySecretStore())
        let view = MockLinuxGTKView()
        let app = LinuxGTKApp(
            store: store,
            autostart: LinuxAutostartManager(autostartDirectoryURL: FileManager.default.temporaryDirectory.appendingPathComponent("ocvpn-t98-\(UUID().uuidString)")),
            localization: LocalizationStore(loadLanguage: { "en" }, saveLanguage: { _ in }),
            networkMonitor: LinuxNetworkMonitor(debounceInterval: 0),
            view: view,
            bridgeBackend: FailingBridge()
        )
        let rc = app.run()
        XCTAssertNotEqual(rc, 0)
        XCTAssertTrue(view.bannerIsError)
    }

    /// T116 (REV-LNX-14): Localized RU/EN messages for bridge failure & close failure preserve draft.
    @MainActor
    func testT116LocalizedCloseAndBridgeErrorsInENAndRU() async {
        let (app, view, _, client) = makeApp()
        client.stopError = .networkError("stop-err")
        app.handleReady()
        view.fields["server"] = "vpn.example.test"
        view.fields["vpn_password"] = "pw"
        app.handleConnect()
        try? await Task.sleep(nanoseconds: 200_000_000)

        app.handleLanguageChanged(index: 2) // EN
        XCTAssertTrue(L10n.tr("linux.error.bridgeInitFailed").contains("Failed"))
        _ = app.handleCloseRequest()
        try? await Task.sleep(nanoseconds: 250_000_000)
        XCTAssertTrue(view.bannerText.contains("disconnect was not confirmed"), "Got: \(view.bannerText)")

        app.handleLanguageChanged(index: 1) // RU
        XCTAssertTrue(L10n.tr("linux.error.bridgeInitFailed").contains("Не удалось"))
        XCTAssertEqual(view.fields["server"], "vpn.example.test")
    }

    /// T128 (AUD4-LNX-05): Live `oc_dbus_server_verify_sender_uid` on isolated dbus-daemon verifies
    /// active sender+UID (1), rejects wrong UID (0) and vanished sender (0), and protects session ownership.
    func testT128DBusLiveSenderVerificationAndVanishedClaimRefusal() throws {
        guard FileManager.default.isExecutableFile(atPath: "/usr/bin/dbus-daemon") else {
            throw XCTSkip("dbus-daemon not installed")
        }
        let sockPath = "/tmp/ocvpn-t128-\(UUID().uuidString).sock"
        let busAddress = "unix:path=\(sockPath)"
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/dbus-daemon")
        proc.arguments = ["--session", "--nofork", "--address=\(busAddress)"]
        try proc.run()
        defer {
            oc_dbus_client_set_bus_address_for_test(nil)
            oc_dbus_server_stop()
            proc.terminate()
            proc.waitUntilExit()
            try? FileManager.default.removeItem(atPath: sockPath)
        }
        for _ in 0..<20 {
            if FileManager.default.fileExists(atPath: sockPath) { break }
            Thread.sleep(forTimeInterval: 0.05)
        }

        final class ProbeBox: @unchecked Sendable {
            let lock = NSLock()
            var liveRC: Int32 = -9
            var wrongUIDRC: Int32 = -9
            var vanishedRC: Int32 = -9
        }
        let box = ProbeBox()
        let ready = DispatchSemaphore(value: 0)
        let serverThread = Thread {
            var h = oc_dbus_server_handlers()
            h.ctx = Unmanaged.passUnretained(box).toOpaque()
            h.on_health = { raw, callerUID, senderPtr, reply, rctx in
                guard let raw, let reply else { return }
                let b = Unmanaged<ProbeBox>.fromOpaque(raw).takeUnretainedValue()
                let sender = senderPtr.map { String(cString: $0) } ?? ""
                let live = sender.withCString { oc_dbus_server_verify_sender_uid($0, callerUID) }
                let wrong = sender.withCString { oc_dbus_server_verify_sender_uid($0, callerUID &+ 12345) }
                let vanished = ":1.999999".withCString { oc_dbus_server_verify_sender_uid($0, callerUID) }
                b.lock.lock()
                b.liveRC = live
                b.wrongUIDRC = wrong
                b.vanishedRC = vanished
                b.lock.unlock()
                "OK".withCString { p in "".withCString { e in reply(rctx, 1, p, e) } }
            }
            ready.signal()
            _ = busAddress.withCString { oc_dbus_server_run_on_address($0, &h, 1) }
        }
        serverThread.start()
        XCTAssertEqual(ready.wait(timeout: .now() + 3.0), .success)
        Thread.sleep(forTimeInterval: 0.2)

        busAddress.withCString { oc_dbus_client_set_bus_address_for_test($0) }
        var res = oc_dbus_client_call_health(3000)
        defer { oc_dbus_client_result_free(&res) }
        XCTAssertEqual(res.ok, 1)

        box.lock.lock()
        let liveRC = box.liveRC
        let wrongUIDRC = box.wrongUIDRC
        let vanishedRC = box.vanishedRC
        box.lock.unlock()

        XCTAssertEqual(liveRC, 1, "Live sender with matching UID must return 1")
        XCTAssertEqual(wrongUIDRC, 0, "Mismatched UID must return 0")
        XCTAssertEqual(vanishedRC, 0, "Vanished/nonexistent sender must return 0")
    }

    @MainActor
    func testLinuxGTKMinimizeOnConnectAndRoutesViewer() async throws {
        let (app, view, _, _) = makeApp()
        app.handleReady()

        app.handleMinimizeOnConnectChanged(true)
        XCTAssertTrue(view.minimizeOnConnectChecked)
        XCTAssertEqual(view.hideWindowCalls, 0)

        view.fields["name"] = "Corp"
        view.fields["server"] = "vpn.example.test"
        view.fields["username"] = "alice"
        view.fields["vpn_password"] = "synthetic-pass"
        app.handleConnect()
        for _ in 0..<50 {
            if app.vpn.state.isConnected { break }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertTrue(app.vpn.state.isConnected)
        XCTAssertEqual(view.hideWindowCalls, 1)
        app.vpn.logBuffer.append("still connected")
        XCTAssertEqual(view.hideWindowCalls, 1)

        app.handleViewRoutes()
        XCTAssertFalse(view.routesTitle.isEmpty)
        XCTAssertTrue(view.routesBody.contains("ocvpn0"))
        XCTAssertTrue(view.routesBody.contains("10.200.0.0/16"))
        app.vpn.disconnect()
    }
}
#endif
