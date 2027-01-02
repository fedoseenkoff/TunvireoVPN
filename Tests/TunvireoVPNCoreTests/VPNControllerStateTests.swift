import XCTest
@testable import TunvireoVPNCore

final class FakeSessionClient: VPNSessionClient, @unchecked Sendable {
    var startOutcomes: [XPCStartOutcome] = []
    var stopResult: Result<Void, VPNError> = .success(())
    var statusResult: Result<SessionStatusSnapshot, VPNError> = .success(SessionStatusSnapshot(sessionID: nil, phase: .stopped, isRunning: false))
    var activeSessionResult: Result<SessionStatusSnapshot?, VPNError> = .success(nil)
    var activeSessionResults: [Result<SessionStatusSnapshot?, VPNError>] = []
    var activeSessionCallCount = 0
    var startDelayNs: UInt64 = 0
    var healthCallCount = 0
    var startCallCount = 0
    var stopCallCount = 0
    var stoppedSessionIDs: [UUID] = []
    var lastCredentials: TypedCredentials?
    var requestedServers: [String] = []

    func startSession(
        request: TypedConnectRequest,
        credentials: TypedCredentials
    ) async -> XPCStartOutcome {
        startCallCount += 1
        requestedServers.append(request.server)
        lastCredentials = credentials
        if startDelayNs > 0 {
            try? await Task.sleep(nanoseconds: startDelayNs)
        }
        if !startOutcomes.isEmpty {
            return startOutcomes.removeFirst()
        }
        return .started(SessionStatusSnapshot(
            sessionID: request.sessionID,
            phase: .connected,
            isRunning: true,
            interfaceName: "utun9",
            ipAddress: "10.0.0.2",
            routes: ["10.0.0.0/8"]
        ))
    }

    func stopSession(sessionID: UUID) async -> Result<Void, VPNError> {
        stopCallCount += 1
        stoppedSessionIDs.append(sessionID)
        return stopResult
    }

    func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
        return statusResult
    }

    func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> {
        activeSessionCallCount += 1
        if !activeSessionResults.isEmpty {
            return activeSessionResults.removeFirst()
        }
        return activeSessionResult
    }

    func claimActiveSession(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
        if case .success(let snap) = activeSessionResult, let snap, snap.sessionID == sessionID {
            return .success(snap)
        }
        return statusResult
    }

    func healthCheck() async -> Result<String, VPNError> {
        healthCallCount += 1
        return .success("OK")
    }
}

final class FakeTunnelVerifier: TunnelVerifierProtocol, @unchecked Sendable {
    var shouldVerify = true
    var verifyDelayNs: UInt64 = 0
    func verifyTunnel(policy: TunnelPolicyExpectation) -> VerifiedTunnelInfo? {
        if verifyDelayNs > 0 {
            Thread.sleep(forTimeInterval: Double(verifyDelayNs) / 1_000_000_000.0)
        }
        guard shouldVerify, let iface = policy.interfaceName, let ip = policy.ipv4 else { return nil }
        return VerifiedTunnelInfo(
            interfaceName: iface,
            ipAddress: ip,
            ip6Address: policy.ipv6,
            routes: policy.includeRoutes,
            excludeRoutes: policy.excludeRoutes,
            dnsServers: policy.dnsServers,
            splitDNS: policy.splitDNSDomains
        )
    }
}

final class FakeNetworkMonitor: NetworkMonitorProtocol, @unchecked Sendable {
    var isAvailable: Bool = true
    private var handler: (@Sendable (Bool) -> Void)?

    func start(handler: @escaping @Sendable (Bool) -> Void) {
        self.handler = handler
    }

    func emit(_ available: Bool) {
        isAvailable = available
        handler?(available)
    }

    func cancel() {
        handler = nil
    }
}

final class FakeLoginItemService: LoginItemServiceProtocol, @unchecked Sendable {
    var mainStatus: ServiceRegistrationStatus = .notRegistered
    var daemonStatus: ServiceRegistrationStatus = .enabled

    func mainAppStatus() -> ServiceRegistrationStatus { mainStatus }
    func setMainAppEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> {
        mainStatus = enabled ? .enabled : .notRegistered
        return .success(mainStatus)
    }
    func helperDaemonStatus() -> ServiceRegistrationStatus { daemonStatus }
    func setHelperDaemonEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> {
        daemonStatus = enabled ? .enabled : .notRegistered
        return .success(daemonStatus)
    }
}

final class InstantClock: ClockProtocol, @unchecked Sendable {
    func now() -> Date { Date(timeIntervalSince1970: 1_700_000_000) }
    func sleep(seconds: UInt64) async throws {
        try await Task.sleep(nanoseconds: 20_000_000)
    }
}

@MainActor
final class VPNControllerStateTests: XCTestCase {
    private func makeController(
        client: FakeSessionClient = FakeSessionClient(),
        verifier: FakeTunnelVerifier = FakeTunnelVerifier(),
        network: FakeNetworkMonitor = FakeNetworkMonitor(),
        login: FakeLoginItemService = FakeLoginItemService(),
        retryPolicy: RetryPolicy = RetryPolicy(maxAttempts: 2, delaysSeconds: [1, 1]),
        certLoader: @escaping (String) -> Result<Data, VPNError> = { _ in .success(Data([0x30, 0x01])) }
    ) -> (VPNController, UserDefaults, String) {
        let suite = "com.fedoseenkoff.TunvireoVPN.ctrl.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        let controller = VPNController(
            sessionClient: client,
            tunnelVerifier: verifier,
            networkMonitor: network,
            loginItemService: login,
            retryPolicy: retryPolicy,
            clock: InstantClock(),
            logBuffer: LogBuffer(maxLines: 5, maxChars: 200),
            defaults: defaults,
            pollIntervalSeconds: 0,
            certificateLoader: certLoader,
            previousHelperActiveProvider: { false }
        )
        return (controller, defaults, suite)
    }

    private let sampleProfile = VPNProfile(
        name: "Test",
        server: "vpn.example.test",
        port: 443,
        protocolName: "anyconnect",
        username: "testuser"
    )

    func testHelperHealthCheckDoesNotStartVPNSession() async {
        let client = FakeSessionClient()
        let (ctrl, defaults, suite) = makeController(client: client)
        defer { defaults.removePersistentDomain(forName: suite) }

        await ctrl.checkHelperHealth()
        XCTAssertEqual(client.healthCallCount, 1)
        XCTAssertEqual(client.startCallCount, 0)
        XCTAssertEqual(client.stopCallCount, 0)
        XCTAssertTrue(ctrl.logBuffer.text.contains("OK"))
    }

    func testBlocksConnectWhenHelperDaemonDisabled() async {
        let login = FakeLoginItemService()
        login.daemonStatus = .notRegistered
        let client = FakeSessionClient()
        let (ctrl, defaults, suite) = makeController(client: client, login: login)
        defer { defaults.removePersistentDomain(forName: suite) }

        ctrl.connect(profile: sampleProfile, vpnPassword: "synthetic-password", certPassword: "", otp: "")
        XCTAssertEqual(client.startCallCount, 0)
        guard case .error(.helperUnavailable) = ctrl.state else {
            return XCTFail("Expected helperUnavailable error, got \(ctrl.state)")
        }
    }

    /// AUD-11: Controller rejects oversized passwords before calling XPC.
    func testRejectsOversizedPasswordBeforeXPC() async {
        let client = FakeSessionClient()
        let (ctrl, defaults, suite) = makeController(client: client)
        defer { defaults.removePersistentDomain(forName: suite) }

        ctrl.connect(profile: sampleProfile, vpnPassword: String(repeating: "x", count: 512), certPassword: "", otp: "")
        XCTAssertEqual(client.startCallCount, 0)
        guard case .error(.validationFailed) = ctrl.state else {
            return XCTFail("Expected validationFailed, got \(ctrl.state)")
        }
    }

    /// AUD-02: uncertainAfterSend retains sessionID, checks helper status, and prevents duplicate start.
    func testUncertainAfterSendRetainsSessionIDAndChecksHelper() async {
        let client = FakeSessionClient()
        client.startOutcomes = [.uncertainAfterSend(reason: "transport interrupted")]
        client.statusResult = .success(SessionStatusSnapshot(sessionID: nil, phase: .authenticating, isRunning: true))
        let (ctrl, defaults, suite) = makeController(client: client)
        defer { defaults.removePersistentDomain(forName: suite) }

        ctrl.connect(profile: sampleProfile, vpnPassword: "synthetic-password", certPassword: "", otp: "")
        try? await Task.sleep(nanoseconds: 80_000_000)

        XCTAssertTrue(ctrl.state.isUncertain)
        XCTAssertNotNil(ctrl.currentSessionID)

        // Duplicate start blocked
        ctrl.connect(profile: sampleProfile, vpnPassword: "synthetic-password", certPassword: "", otp: "")
        XCTAssertEqual(client.startCallCount, 1)
    }

    /// AUD-02: preSendFailure and confirmedRejection clear sessionID cleanly.
    func testPreSendAndConfirmedRejectionClearSessionID() async {
        for outcome: XPCStartOutcome in [
            .preSendFailure(.trustVerificationFailed("no team id")),
            .confirmedRejection(.authenticationFailed("bad creds"))
        ] {
            let client = FakeSessionClient()
            client.startOutcomes = [outcome]
            let (ctrl, defaults, suite) = makeController(client: client)
            defer { defaults.removePersistentDomain(forName: suite) }

            ctrl.connect(profile: sampleProfile, vpnPassword: "synthetic-password", certPassword: "", otp: "")
            try? await Task.sleep(nanoseconds: 80_000_000)

            XCTAssertNil(ctrl.currentSessionID)
            guard case .error = ctrl.state else {
                return XCTFail("Expected error for \(outcome), got \(ctrl.state)")
            }
        }
    }

    /// AUD-01: In-progress helper phases keep sessionID and stay uncertain during poll.
    func testPollPreservesSessionDuringAuthenticatingAndStopping() async {
        let client = FakeSessionClient()
        let (ctrl, defaults, suite) = makeController(client: client)
        defer { defaults.removePersistentDomain(forName: suite) }

        ctrl.connect(profile: sampleProfile, vpnPassword: "synthetic-password", certPassword: "", otp: "")
        try? await Task.sleep(nanoseconds: 80_000_000)
        let sid = ctrl.currentSessionID
        XCTAssertNotNil(sid)

        for phase: HelperSessionPhase in [.starting, .authenticating, .stopping] {
            client.statusResult = .success(SessionStatusSnapshot(sessionID: sid, phase: phase, isRunning: true))
            await ctrl.pollActiveSessionOnce()
            XCTAssertTrue(ctrl.state.isUncertain)
            XCTAssertEqual(ctrl.currentSessionID, sid)
        }
    }

    /// AUD-07: Manual connect without network fails immediately if autoReconnect is disabled;
    /// disabling autoReconnect during waiting terminates waiting state and clears secrets.
    func testAutoReconnectDisabledStopsWaitingState() async {
        let client = FakeSessionClient()
        let network = FakeNetworkMonitor()
        network.isAvailable = false
        let (ctrl, defaults, suite) = makeController(client: client, network: network)
        defer { defaults.removePersistentDomain(forName: suite) }

        // Manual start without network + autoReconnect = false -> immediate error
        ctrl.autoReconnect = false
        ctrl.connect(profile: sampleProfile, vpnPassword: "pw", certPassword: "", otp: "")
        guard case .error(.networkError) = ctrl.state else {
            return XCTFail("Expected immediate networkError when autoReconnect=false, got \(ctrl.state)")
        }

        // Manual start without network + autoReconnect = true -> waitingForNetwork
        ctrl.autoReconnect = true
        ctrl.connect(profile: sampleProfile, vpnPassword: "pw", certPassword: "", otp: "")
        guard case .waitingForNetwork = ctrl.state else {
            return XCTFail("Expected waitingForNetwork, got \(ctrl.state)")
        }

        // Disabling autoReconnect while waiting resets to disconnected
        ctrl.autoReconnect = false
        XCTAssertEqual(ctrl.state, .disconnected)

        // Network recovery must NOT trigger spontaneous start
        ctrl.handleNetworkStatusChanged(true)
        try? await Task.sleep(nanoseconds: 60_000_000)
        XCTAssertEqual(client.startCallCount, 0)
    }

    /// NEW-09: Unknown errors must NOT retry.
    func testAuthOtpCertAndUnknownErrorsDoNotRetry() async {
        let nonRetryable: [VPNError] = [
            .authenticationFailed("bad pass"),
            .otpRequired("otp needed"),
            .certificateError("bad cert"),
            .userCancelled,
            .unknown("localized server refusal")
        ]

        for expectedErr in nonRetryable {
            let client = FakeSessionClient()
            client.startOutcomes = [.confirmedRejection(expectedErr)]
            let (ctrl, defaults, suite) = makeController(client: client)
            defer { defaults.removePersistentDomain(forName: suite) }

            ctrl.connect(profile: sampleProfile, vpnPassword: "synthetic-password", certPassword: "", otp: "123456")
            try? await Task.sleep(nanoseconds: 120_000_000)

            XCTAssertEqual(client.startCallCount, 1)
            XCTAssertEqual(ctrl.state, .error(expectedErr))
        }
    }

    func testUnverifiedTunnelStopFailureTransitionsToUncertainAndBlocksReconnect() async {
        let client = FakeSessionClient()
        client.stopResult = .failure(.stopFailed("busy"))
        let verifier = FakeTunnelVerifier()
        verifier.shouldVerify = false
        let (ctrl, defaults, suite) = makeController(client: client, verifier: verifier)
        defer { defaults.removePersistentDomain(forName: suite) }

        ctrl.connect(profile: sampleProfile, vpnPassword: "synthetic-password", certPassword: "", otp: "")
        guard await waitForTestCondition({ ctrl.state.isUncertain }) else {
            return XCTFail("Expected uncertain state after stop failure, got \(ctrl.state)")
        }

        XCTAssertEqual(client.stopCallCount, 1)
        XCTAssertTrue(ctrl.state.isUncertain)
        XCTAssertNotNil(ctrl.currentSessionID)

        ctrl.connect(profile: sampleProfile, vpnPassword: "synthetic-password", certPassword: "", otp: "")
        XCTAssertEqual(client.startCallCount, 1)
    }

    func testUnverifiedTunnelFailsClosedWhenStopSucceeds() async {
        let client = FakeSessionClient()
        let verifier = FakeTunnelVerifier()
        verifier.shouldVerify = false
        let (ctrl, defaults, suite) = makeController(client: client, verifier: verifier)
        defer { defaults.removePersistentDomain(forName: suite) }

        ctrl.connect(profile: sampleProfile, vpnPassword: "synthetic-password", certPassword: "", otp: "")
        guard await waitForTestCondition({
            if case .error = ctrl.state { return true }
            return false
        }) else {
            return XCTFail("Expected verification error after successful stop, got \(ctrl.state)")
        }

        XCTAssertEqual(client.stopCallCount, 1)
        XCTAssertFalse(ctrl.state.isConnected)
        XCTAssertNil(ctrl.currentSessionID)
    }

    func testPollXPCFailureAndMissingInterfaceTransitionToUncertain() async {
        let client = FakeSessionClient()
        let verifier = FakeTunnelVerifier()
        let (ctrl, defaults, suite) = makeController(client: client, verifier: verifier)
        defer { defaults.removePersistentDomain(forName: suite) }

        ctrl.connect(profile: sampleProfile, vpnPassword: "synthetic-password", certPassword: "", otp: "")
        try? await Task.sleep(nanoseconds: 80_000_000)
        let sid = ctrl.currentSessionID
        XCTAssertNotNil(sid)

        client.statusResult = .failure(.helperUnavailable("xpc interrupted"))
        await ctrl.pollActiveSessionOnce()
        XCTAssertTrue(ctrl.state.isUncertain)
        XCTAssertEqual(ctrl.currentSessionID, sid)

        client.statusResult = .success(SessionStatusSnapshot(
            sessionID: sid,
            phase: .connected,
            isRunning: true,
            interfaceName: "utun9",
            ipAddress: "10.0.0.2",
            routes: ["10.0.0.0/8"]
        ))
        await ctrl.pollActiveSessionOnce()
        XCTAssertTrue(ctrl.state.isConnected)

        // SEC-07: Confirmed verification failure stops the session and reports .error instead of staying stuck in .uncertain
        verifier.shouldVerify = false
        await ctrl.pollActiveSessionOnce()
        if case .error = ctrl.state {
            // expected
        } else {
            XCTFail("Expected .error after confirmed verification failure stop, got \(ctrl.state)")
        }
        XCTAssertNil(ctrl.currentSessionID)
    }

    func testRecoverActiveSessionAfterRestart() async {
        let client = FakeSessionClient()
        let existingID = UUID()
        client.activeSessionResult = .success(SessionStatusSnapshot(
            sessionID: existingID,
            phase: .connected,
            isRunning: true,
            interfaceName: "utun5",
            ipAddress: "198.18.0.10",
            routes: ["10.0.0.0/8"]
        ))
        let (ctrl, defaults, suite) = makeController(client: client)
        defer { defaults.removePersistentDomain(forName: suite) }

        await ctrl.recoverActiveSessionIfNeeded()
        XCTAssertEqual(ctrl.currentSessionID, existingID)
        XCTAssertTrue(ctrl.state.isConnected)
    }

    func testNetworkLossTransitionsToWaitingAndRecoveryTriggersSingleReconnect() async {
        let client = FakeSessionClient()
        let network = FakeNetworkMonitor()
        network.isAvailable = true
        let (ctrl, defaults, suite) = makeController(client: client, network: network)
        defer { defaults.removePersistentDomain(forName: suite) }

        client.startOutcomes = [.confirmedRejection(.networkError("offline"))]
        ctrl.connect(profile: sampleProfile, vpnPassword: "synthetic-password", certPassword: "", otp: "999999")
        for _ in 0..<20 {
            if case .waitingForRetry = ctrl.state { break }
            try? await Task.sleep(nanoseconds: 5_000_000)
        }

        ctrl.handleNetworkStatusChanged(false)
        guard case .waitingForNetwork = ctrl.state else {
            return XCTFail("Expected waitingForNetwork, got \(ctrl.state)")
        }

        ctrl.handleNetworkStatusChanged(true)
        try? await Task.sleep(nanoseconds: 100_000_000)

        XCTAssertEqual(client.startCallCount, 2)
        XCTAssertEqual(client.lastCredentials?.otp, "")
        XCTAssertTrue(ctrl.state.isConnected)
    }

    func testCancelDuringConnectStopsLateSession() async {
        let client = FakeSessionClient()
        client.startDelayNs = 150_000_000
        let (ctrl, defaults, suite) = makeController(client: client)
        defer { defaults.removePersistentDomain(forName: suite) }

        ctrl.connect(profile: sampleProfile, vpnPassword: "synthetic-password", certPassword: "", otp: "")
        try? await Task.sleep(nanoseconds: 20_000_000)
        ctrl.cancel()

        try? await Task.sleep(nanoseconds: 220_000_000)
        XCTAssertEqual(ctrl.state, .disconnected)
        XCTAssertFalse(ctrl.state.isConnected)
        XCTAssertGreaterThanOrEqual(client.stopCallCount, 1)
    }

    func testStopFailureAndTerminationReportErrorInsteadOfQuitting() async {
        let client = FakeSessionClient()
        client.stopResult = .failure(.stopFailed("process stuck"))
        let (ctrl, defaults, suite) = makeController(client: client)
        defer { defaults.removePersistentDomain(forName: suite) }

        ctrl.connect(profile: sampleProfile, vpnPassword: "synthetic-password", certPassword: "", otp: "")
        try? await Task.sleep(nanoseconds: 80_000_000)
        XCTAssertTrue(ctrl.state.isConnected)

        let exp = expectation(description: "termination callback")
        var receivedResult: Result<Void, VPNError>?
        ctrl.disconnectForTermination { res in
            receivedResult = res
            exp.fulfill()
        }
        await fulfillment(of: [exp], timeout: 2.0)

        guard case .failure(.stopFailed) = receivedResult else {
            return XCTFail("Expected stopFailed, got \(String(describing: receivedResult))")
        }
        XCTAssertTrue(ctrl.state.isUncertain)
        XCTAssertNotNil(ctrl.currentSessionID)
    }

    func testManualStopTimeoutThenConfirmedStopReturnsDisconnected() async throws {
        let client = FakeSessionClient()
        client.stopResult = .failure(.stopFailed("synthetic timeout"))
        let (ctrl, defaults, suite) = makeController(client: client)
        defer { defaults.removePersistentDomain(forName: suite) }

        ctrl.connect(profile: sampleProfile, vpnPassword: "synthetic-password", certPassword: "", otp: "")
        try? await Task.sleep(nanoseconds: 80_000_000)
        let sid = try XCTUnwrap(ctrl.currentSessionID)
        ctrl.disconnect()
        try? await Task.sleep(nanoseconds: 80_000_000)
        XCTAssertTrue(ctrl.state.isUncertain)
        client.statusResult = .success(SessionStatusSnapshot(sessionID: sid, phase: .stopped, isRunning: false))
        await ctrl.pollActiveSessionOnce()
        XCTAssertEqual(ctrl.state, .disconnected)
        XCTAssertNil(ctrl.currentSessionID)
        XCTAssertFalse(ctrl.logBuffer.text.contains("Туннель был прерван"))
    }

    func testTerminationSuccessConfirmsQuit() async {
        let client = FakeSessionClient()
        let (ctrl, defaults, suite) = makeController(client: client)
        defer { defaults.removePersistentDomain(forName: suite) }

        ctrl.connect(profile: sampleProfile, vpnPassword: "synthetic-password", certPassword: "", otp: "")
        try? await Task.sleep(nanoseconds: 80_000_000)

        let exp = expectation(description: "termination ok")
        var receivedResult: Result<Void, VPNError>?
        ctrl.disconnectForTermination { res in
            receivedResult = res
            exp.fulfill()
        }
        await fulfillment(of: [exp], timeout: 2.0)

        guard case .success = receivedResult else {
            return XCTFail("Expected success, got \(String(describing: receivedResult))")
        }
        XCTAssertEqual(ctrl.state, .disconnected)
        XCTAssertNil(ctrl.currentSessionID)
    }

    func testLogBufferIsBoundedAndClearDoesNotRestoreLogs() async {
        let buffer = LogBuffer(maxLines: 3, maxChars: 100)
        for i in 1...10 {
            buffer.append("line \(i)")
        }
        let lines = buffer.text.components(separatedBy: "\n")
        XCTAssertEqual(lines.count, 3)
        XCTAssertEqual(lines.last, "line 10")
        buffer.clear()
        XCTAssertEqual(buffer.text, "")
    }

    /// REV-08: Delayed recovery verification must NOT override a subsequent disconnect or new session.
    func testRev08StaleRecoveryResultIgnoredAfterDisconnectOrSessionSwitch() async {
        let client = FakeSessionClient()
        let verifier = FakeTunnelVerifier()
        verifier.verifyDelayNs = 180_000_000
        let staleID = UUID()
        client.activeSessionResult = .success(SessionStatusSnapshot(
            sessionID: staleID,
            phase: .connected,
            isRunning: true,
            interfaceName: "utun5",
            ipAddress: "198.18.0.10",
            routes: ["10.0.0.0/8"]
        ))
        let (ctrl, defaults, suite) = makeController(client: client, verifier: verifier)
        defer { defaults.removePersistentDomain(forName: suite) }

        let recoveryTask = Task {
            await ctrl.recoverActiveSessionIfNeeded()
        }
        try? await Task.sleep(nanoseconds: 40_000_000)
        // User disconnects while verifier is still running
        ctrl.disconnect()
        let outcome = await recoveryTask.value
        XCTAssertEqual(outcome, .skipped)
        XCTAssertEqual(ctrl.state, .disconnected)
        XCTAssertNil(ctrl.currentSessionID)
    }

    /// Backup server failover: switches automatically after 3 failed network attempts to primary,
    /// and never fails over on non-retryable auth errors.
    func testFailoverToBackupServerAfterThreePrimaryNetworkFailures() async {
        // 1. Three network errors on primary -> 4th attempt connects to backup
        do {
            let client = FakeSessionClient()
            client.startOutcomes = [
                .confirmedRejection(.networkError("down 1")),
                .confirmedRejection(.networkError("down 2")),
                .confirmedRejection(.networkError("down 3"))
            ]
            let (ctrl, defaults, suite) = makeController(client: client, retryPolicy: RetryPolicy(maxAttempts: 5, delaysSeconds: [1, 1, 1, 1, 1]))
            defer { defaults.removePersistentDomain(forName: suite) }

            var profile = sampleProfile
            profile.server = "primary.example.test"
            profile.backupServer = "backup.example.test"
            profile.confirmBackupCredentialsForCurrentContext()
            ctrl.connect(profile: profile, vpnPassword: "pw", certPassword: "", otp: "")

            for _ in 0..<40 {
                if ctrl.state.isConnected { break }
                try? await Task.sleep(nanoseconds: 25_000_000)
            }

            XCTAssertEqual(client.requestedServers, [
                "primary.example.test",
                "primary.example.test",
                "primary.example.test",
                "backup.example.test"
            ])
            XCTAssertTrue(ctrl.state.isConnected)
            XCTAssertTrue(ctrl.isUsingBackupServer)
            XCTAssertEqual(ctrl.activeServerAddress, "backup.example.test")
        }

        // 2. Auth failure on primary must NOT switch to backup
        do {
            let client = FakeSessionClient()
            client.startOutcomes = [.confirmedRejection(.authenticationFailed("bad pass"))]
            let (ctrl, defaults, suite) = makeController(client: client)
            defer { defaults.removePersistentDomain(forName: suite) }

            var profile = sampleProfile
            profile.server = "primary.example.test"
            profile.backupServer = "backup.example.test"
            profile.confirmBackupCredentialsForCurrentContext()
            ctrl.connect(profile: profile, vpnPassword: "pw", certPassword: "", otp: "")
            try? await Task.sleep(nanoseconds: 80_000_000)

            XCTAssertEqual(client.requestedServers, ["primary.example.test"])
            XCTAssertFalse(ctrl.isUsingBackupServer)
            guard case .error(.authenticationFailed) = ctrl.state else {
                return XCTFail("Expected authenticationFailed, got \(ctrl.state)")
            }
        }

        // 3. Trust/validation/cert/cancel errors must NOT trigger failover
        for nonRetryable in [VPNError.certificateError("bad cert"), VPNError.userCancelled, VPNError.trustVerificationFailed("tls untrusted"), VPNError.validationFailed("conflict")] {
            let client = FakeSessionClient()
            client.startOutcomes = [.confirmedRejection(nonRetryable)]
            let (ctrl, defaults, suite) = makeController(client: client)
            defer { defaults.removePersistentDomain(forName: suite) }

            var profile = sampleProfile
            profile.server = "primary.example.test"
            profile.additionalServer = "additional.example.test"
            profile.confirmBackupCredentialsForCurrentContext()
            ctrl.connect(profile: profile, vpnPassword: "pw", certPassword: "", otp: "123456")
            try? await Task.sleep(nanoseconds: 60_000_000)

            XCTAssertEqual(client.requestedServers, ["primary.example.test"])
            XCTAssertFalse(ctrl.isUsingBackupServer)
        }

        // 4. Both primary and additional servers unavailable -> clear error mentioning both servers
        do {
            let client = FakeSessionClient()
            client.startOutcomes = [
                .confirmedRejection(.networkError("primary down 1")),
                .confirmedRejection(.networkError("primary down 2")),
                .confirmedRejection(.networkError("primary down 3")),
                .confirmedRejection(.networkError("additional down"))
            ]
            let (ctrl, defaults, suite) = makeController(client: client, retryPolicy: RetryPolicy(maxAttempts: 5, delaysSeconds: [1, 1, 1, 1, 1]))
            defer { defaults.removePersistentDomain(forName: suite) }
            ctrl.autoReconnect = false

            var profile = sampleProfile
            profile.server = "primary.example.test"
            profile.additionalServer = "additional.example.test"
            profile.confirmBackupCredentialsForCurrentContext()
            ctrl.connect(profile: profile, vpnPassword: "pw", certPassword: "", otp: "654321")

            for _ in 0..<40 {
                if case .error = ctrl.state { break }
                try? await Task.sleep(nanoseconds: 25_000_000)
            }

            XCTAssertEqual(client.requestedServers, [
                "primary.example.test",
                "primary.example.test",
                "primary.example.test",
                "additional.example.test"
            ])
            guard case .error(.networkError(let msg)) = ctrl.state else {
                return XCTFail("Expected networkError when both servers fail, got \(ctrl.state)")
            }
            XCTAssertTrue(msg.contains("additional down"), "Unexpected error: \(msg)")
        }
    }

    /// REV-08: Auto-connect must NOT launch a duplicate session when queryActiveSession fails,
    /// and proceeds normally when absence of an active session is confirmed.
    func testRev08AutoConnectDoesNotLaunchDuplicateWhenRecoveryQueryFails() async throws {
        // Case 1: queryActiveSession fails -> startSession NOT called
        do {
            let client = FakeSessionClient()
            client.activeSessionResult = .failure(.helperUnavailable("timeout"))
            let (ctrl, defaults, suite) = makeController(client: client)
            defer { defaults.removePersistentDomain(forName: suite) }
            let store = ProfileStore(defaults: defaults, secretStore: InMemorySecretStore())
            var p = store.selectedProfile!
            p.server = "vpn.example.test"
            p.rememberPasswords = false
            XCTAssertNoThrow(try store.save(profile: p, vpnPassword: "", certPassword: "").get())

            ctrl.autoConnectOnLaunch = true
            ctrl.performAutoConnectIfNeeded(store: store)
            try? await Task.sleep(nanoseconds: 120_000_000)
            XCTAssertEqual(client.startCallCount, 0)
        }

        // Case 2: queryActiveSession confirms nil -> auto-connect proceeds
        do {
            let client = FakeSessionClient()
            client.activeSessionResult = .success(nil)
            let (ctrl, defaults, suite) = makeController(client: client)
            defer { defaults.removePersistentDomain(forName: suite) }
            let store = ProfileStore(defaults: defaults, secretStore: InMemorySecretStore())
            var p = store.selectedProfile!
            p.server = "vpn.example.test"
            p.rememberPasswords = false
            XCTAssertNoThrow(try store.save(profile: p, vpnPassword: "", certPassword: "").get())

            ctrl.autoConnectOnLaunch = true
            ctrl.performAutoConnectIfNeeded(store: store)
            try? await Task.sleep(nanoseconds: 120_000_000)
            XCTAssertEqual(client.startCallCount, 1)
        }
    }

    /// Boot-time race: transient queryActiveSession failure retries and succeeds once helper comes up.
    func testAutoConnectRetriesTransientRecoveryFailure() async throws {
        let client = FakeSessionClient()
        client.activeSessionResults = [
            .failure(.helperUnavailable("cold spawn 1")),
            .failure(.helperUnavailable("cold spawn 2")),
            .success(nil)
        ]
        let (ctrl, defaults, suite) = makeController(client: client)
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = ProfileStore(defaults: defaults, secretStore: InMemorySecretStore())
        var p = store.selectedProfile!
        p.server = "vpn.example.test"
        p.rememberPasswords = false
        XCTAssertNoThrow(try store.save(profile: p, vpnPassword: "", certPassword: "").get())

        ctrl.autoConnectOnLaunch = true
        ctrl.performAutoConnectIfNeeded(store: store)

        for _ in 0..<40 {
            if ctrl.state.isConnected { break }
            try? await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertEqual(client.activeSessionCallCount, 3)
        XCTAssertEqual(client.startCallCount, 1)
        XCTAssertTrue(ctrl.state.isConnected)
    }

    func testConnectConflictAutomaticallyRecoversSameUserSessionAndErrorsOnForeignSession() async {
        let conflictError = VPNError.unknown("Другая активная VPN-сессия уже запущена в системе")

        // Case 1: Same user's active session exists -> connect recovers into .connected
        do {
            let client = FakeSessionClient()
            let existingID = UUID()
            let existingSnap = SessionStatusSnapshot(
                sessionID: existingID,
                phase: .connected,
                isRunning: true,
                interfaceName: "utun9",
                ipAddress: "10.0.0.2",
                routes: ["10.0.0.0/8"]
            )
            client.startOutcomes = [.confirmedRejection(conflictError)]
            client.activeSessionResult = .success(existingSnap)
            let (ctrl, defaults, suite) = makeController(client: client)
            defer { defaults.removePersistentDomain(forName: suite) }

            ctrl.connect(profile: sampleProfile, vpnPassword: "pw", certPassword: "", otp: "")
            for _ in 0..<40 {
                if ctrl.state.isConnected { break }
                try? await Task.sleep(nanoseconds: 25_000_000)
            }
            XCTAssertEqual(client.activeSessionCallCount, 1)
            guard case .connected(let session) = ctrl.state else {
                return XCTFail("Expected recovery into .connected, got \(ctrl.state)")
            }
            XCTAssertEqual(session.sessionID, existingID)
        }

        // Case 2: Foreign user's session (queryActiveSession returns nil) -> connect reports error
        do {
            let client = FakeSessionClient()
            client.startOutcomes = [.confirmedRejection(conflictError)]
            client.activeSessionResult = .success(nil)
            let (ctrl, defaults, suite) = makeController(client: client)
            defer { defaults.removePersistentDomain(forName: suite) }

            ctrl.connect(profile: sampleProfile, vpnPassword: "pw", certPassword: "", otp: "")
            for _ in 0..<40 {
                if case .error = ctrl.state { break }
                try? await Task.sleep(nanoseconds: 25_000_000)
            }
            XCTAssertEqual(client.activeSessionCallCount, 1)
            guard case .error(let err) = ctrl.state else {
                return XCTFail("Expected .error for foreign session, got \(ctrl.state)")
            }
            XCTAssertEqual(err, conflictError)
        }
    }
}
