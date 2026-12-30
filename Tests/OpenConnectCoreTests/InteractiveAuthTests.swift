import XCTest
@testable import OpenConnectCore
import COpenConnect
import OpenConnectHelperLib

final class InteractiveAuthTests: XCTestCase {
    private final class ScriptedSessionClient: VPNSessionClient, @unchecked Sendable {
        let lock = NSLock()
        var outcomes: [XPCStartOutcome] = []
        var capturedCredentials: [TypedCredentials] = []
        var capturedRequests: [TypedConnectRequest] = []
        var healthMessage: String = VPNHelperConstants.helperCapabilitiesToken

        private func next(req: TypedConnectRequest, creds: TypedCredentials) -> XPCStartOutcome {
            lock.lock()
            defer { lock.unlock() }
            capturedRequests.append(req)
            capturedCredentials.append(creds)
            if !outcomes.isEmpty {
                return outcomes.removeFirst()
            }
            return .started(SessionStatusSnapshot(
                sessionID: req.sessionID,
                phase: .connected,
                isRunning: true,
                interfaceName: "utun9",
                ipAddress: "198.18.0.10",
                routes: ["10.200.0.0/16"],
                routingMode: .serverDefault
            ))
        }

        func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
            next(req: request, creds: credentials)
        }
        func stopSession(sessionID: UUID) async -> Result<Void, VPNError> { .success(()) }
        func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
            .success(SessionStatusSnapshot(sessionID: sessionID, phase: .stopped, isRunning: false))
        }
        func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> { .success(nil) }
        func healthCheck() async -> Result<String, VPNError> { .success(healthMessage) }
    }

    private struct FakeVerifier: TunnelVerifierProtocol {
        func verifyTunnel(policy: TunnelPolicyExpectation) -> VerifiedTunnelInfo? {
            VerifiedTunnelInfo(interfaceName: "utun9", ipAddress: "198.18.0.10", routes: policy.includeRoutes)
        }
    }

    private struct EnabledLogin: LoginItemServiceProtocol {
        func mainAppStatus() -> ServiceRegistrationStatus { .enabled }
        func setMainAppEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> { .success(.enabled) }
        func helperDaemonStatus() -> ServiceRegistrationStatus { .enabled }
        func setHelperDaemonEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> { .success(.enabled) }
    }

    private final class FailingSecretStore: SecretStore, @unchecked Sendable {
        var shouldFail = false
        private var storage: [String: String] = [:]
        func save(secret: String, account: String) throws {
            if shouldFail { throw SecretStoreError.systemError(-1) }
            storage[account] = secret
        }
        func load(account: String) throws -> String {
            if shouldFail { throw SecretStoreError.systemError(-25308) }
            guard let v = storage[account] else { throw SecretStoreError.itemNotFound }
            return v
        }
        func delete(account: String) throws {
            if shouldFail { throw SecretStoreError.systemError(-1) }
            storage.removeValue(forKey: account)
        }
    }

    private func makeDefaults() -> (UserDefaults, String) {
        let suite = "com.fedoseenkoff.interactive.auth.\(UUID().uuidString)"
        return (UserDefaults(suiteName: suite)!, suite)
    }

    private func makeProfile(backup: String = "") -> VPNProfile {
        var p = VPNProfile.emptyDefault()
        p.name = "Lab"
        p.server = "vpn.example.test"
        p.backupServer = backup
        p.username = "demo-user"
        p.rememberPasswords = false
        return p
    }

    @MainActor
    func testMissingPasswordPromptsAndMemoryOnlyDoesNotSave() async {
        let (defaults, suite) = makeDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }
        let client = ScriptedSessionClient()
        let vpn = VPNController(sessionClient: client, tunnelVerifier: FakeVerifier(), loginItemService: EnabledLogin(), defaults: defaults, pollIntervalSeconds: 0)

        var prompts: [CredentialPromptRequest] = []
        var saved: [(UUID, String)] = []
        vpn.credentialPrompter = { req in
            prompts.append(req)
            return CredentialPromptResponse(vpnPassword: "temp-password-\(prompts.count)", savePassword: false)
        }
        vpn.passwordSaver = { id, pw in
            saved.append((id, pw))
            return .success(())
        }

        let profile = makeProfile()
        vpn.connect(profile: profile, vpnPassword: "", certPassword: "", otp: "", allowPromptIfMissing: true)
        try? await Task.sleep(nanoseconds: 120_000_000)

        XCTAssertEqual(prompts.count, 1)
        XCTAssertEqual(prompts[0].reason, .missingPassword)
        XCTAssertEqual(client.capturedCredentials.first?.vpnPassword, "temp-password-1")
        XCTAssertTrue(saved.isEmpty)

        vpn.disconnect()
        try? await Task.sleep(nanoseconds: 80_000_000)

        vpn.connect(profile: profile, vpnPassword: "", certPassword: "", otp: "", allowPromptIfMissing: true)
        try? await Task.sleep(nanoseconds: 120_000_000)
        XCTAssertEqual(prompts.count, 2)
        XCTAssertEqual(client.capturedCredentials.last?.vpnPassword, "temp-password-2")
        XCTAssertTrue(saved.isEmpty)
    }

    @MainActor
    func testSavePasswordPersistsOnlyAfterConfirmedConnect() async {
        let (defaults, suite) = makeDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }
        let client = ScriptedSessionClient()
        client.outcomes = [
            .confirmedRejection(.authenticationFailed("bad password")),
            .started(SessionStatusSnapshot(
                sessionID: UUID(), phase: .connected, isRunning: true,
                interfaceName: "utun9", ipAddress: "198.18.0.10", routes: ["10.200.0.0/16"]
            ))
        ]
        let vpn = VPNController(sessionClient: client, tunnelVerifier: FakeVerifier(), loginItemService: EnabledLogin(), defaults: defaults, pollIntervalSeconds: 0)

        var callIdx = 0
        var saved: [(UUID, String)] = []
        vpn.credentialPrompter = { _ in
            callIdx += 1
            return CredentialPromptResponse(vpnPassword: callIdx == 1 ? "wrong-pass" : "right-pass", savePassword: true)
        }
        vpn.passwordSaver = { id, pw in
            saved.append((id, pw))
            return .success(())
        }

        let profile = makeProfile(backup: "vpn2.example.test")
        vpn.connect(profile: profile, vpnPassword: "", certPassword: "", otp: "", allowPromptIfMissing: true)
        try? await Task.sleep(nanoseconds: 200_000_000)

        // Never fail over to additional server on auth failure.
        XCTAssertEqual(client.capturedRequests.count, 2)
        XCTAssertTrue(client.capturedRequests.allSatisfy { $0.server == "vpn.example.test" })
        // Only the confirmed password is saved.
        XCTAssertEqual(saved.count, 1)
        XCTAssertEqual(saved[0].1, "right-pass")
    }

    @MainActor
    func testAutoConnectWithSecretStoreErrorShowsStorageReasonInPrompt() async {
        let (defaults, suite) = makeDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }
        let secretStore = FailingSecretStore()
        let store = ProfileStore(
            persistence: UserDefaultsProfilePersistence(defaults: defaults),
            secretStore: secretStore
        )
        var profile = store.selectedProfile!
        profile.name = "Lab"
        profile.server = "vpn.example.test"
        profile.username = "demo-user"
        profile.rememberPasswords = true
        _ = store.save(profile: profile, vpnPasswordUpdate: .replace("saved-secret"), certPasswordUpdate: .clear)
        secretStore.shouldFail = true

        let client = ScriptedSessionClient()
        let vpn = VPNController(sessionClient: client, tunnelVerifier: FakeVerifier(), loginItemService: EnabledLogin(), defaults: defaults, pollIntervalSeconds: 0)
        vpn.autoConnectOnLaunch = true

        var capturedPrompt: CredentialPromptRequest?
        vpn.credentialPrompter = { req in
            capturedPrompt = req
            return CredentialPromptResponse(vpnPassword: "manual-session-pass", savePassword: false)
        }

        vpn.performAutoConnectIfNeeded(store: store)
        try? await Task.sleep(nanoseconds: 250_000_000)

        XCTAssertEqual(capturedPrompt?.reason, .secretStoreUnavailable)
        XCTAssertEqual(capturedPrompt?.isError, true)
        XCTAssertEqual(
            capturedPrompt?.message,
            L10n.tr("auth.prompt.reason.secretStoreUnavailable", SecretStoreError.systemError(-25308).displayMessage)
        )
        XCTAssertEqual(client.capturedCredentials.first?.vpnPassword, "manual-session-pass")
    }

    @MainActor
    func testIntentionallyEmptyPasswordDoesNotLoop() async {
        let (defaults, suite) = makeDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }
        let client = ScriptedSessionClient()
        let vpn = VPNController(sessionClient: client, tunnelVerifier: FakeVerifier(), loginItemService: EnabledLogin(), defaults: defaults, pollIntervalSeconds: 0)

        var promptCount = 0
        vpn.credentialPrompter = { _ in
            promptCount += 1
            return CredentialPromptResponse(vpnPassword: "", savePassword: false)
        }

        vpn.connect(profile: makeProfile(), vpnPassword: "", certPassword: "", otp: "", allowPromptIfMissing: true)
        try? await Task.sleep(nanoseconds: 150_000_000)

        XCTAssertEqual(promptCount, 1)
        XCTAssertEqual(client.capturedCredentials.first?.vpnPassword, "")
        XCTAssertTrue(vpn.state.isConnected)
    }

    @MainActor
    func testOTPRequiredPromptsOTPWithoutRepromptingPassword() async {
        let (defaults, suite) = makeDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }
        let client = ScriptedSessionClient()
        client.outcomes = [
            .confirmedRejection(.otpRequired("Enter OTP")),
            .started(SessionStatusSnapshot(
                sessionID: UUID(), phase: .connected, isRunning: true,
                interfaceName: "utun9", ipAddress: "198.18.0.10", routes: ["10.200.0.0/16"]
            ))
        ]
        let vpn = VPNController(sessionClient: client, tunnelVerifier: FakeVerifier(), loginItemService: EnabledLogin(), defaults: defaults, pollIntervalSeconds: 0)

        var modes: [CredentialPromptMode] = []
        vpn.credentialPrompter = { req in
            modes.append(req.mode)
            return CredentialPromptResponse(otp: "123456", savePassword: false)
        }

        vpn.connect(profile: makeProfile(), vpnPassword: "existing-password", certPassword: "", otp: "", allowPromptIfMissing: true)
        try? await Task.sleep(nanoseconds: 180_000_000)

        XCTAssertEqual(modes, [.otp])
        XCTAssertEqual(client.capturedCredentials.count, 2)
        XCTAssertEqual(client.capturedCredentials[1].vpnPassword, "existing-password")
        XCTAssertEqual(client.capturedCredentials[1].otp, "123456")
        XCTAssertTrue(vpn.state.isConnected)
    }

    @MainActor
    func testCancelAndStalePromptReplyAreDiscarded() async {
        let (defaults, suite) = makeDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }
        let client = ScriptedSessionClient()
        let vpn = VPNController(sessionClient: client, tunnelVerifier: FakeVerifier(), loginItemService: EnabledLogin(), defaults: defaults, pollIntervalSeconds: 0)

        var savedCount = 0
        var resumePrompt: ((CredentialPromptResponse?) -> Void)?
        var cancelHookCalled = false
        vpn.onCancelActivePrompt = { cancelHookCalled = true }
        vpn.passwordSaver = { _, _ in savedCount += 1; return .success(()) }
        vpn.credentialPrompter = { _ in
            await withCheckedContinuation { cont in
                resumePrompt = { cont.resume(returning: $0) }
            }
        }

        vpn.connect(profile: makeProfile(), vpnPassword: "", certPassword: "", otp: "", allowPromptIfMissing: true)
        try? await Task.sleep(nanoseconds: 60_000_000)
        XCTAssertNotNil(resumePrompt)

        vpn.cancel()
        XCTAssertTrue(cancelHookCalled)
        XCTAssertEqual(vpn.state, .disconnected)

        // Late reply must be ignored completely.
        resumePrompt?(CredentialPromptResponse(vpnPassword: "stale-password", savePassword: true))
        try? await Task.sleep(nanoseconds: 100_000_000)

        XCTAssertTrue(client.capturedRequests.isEmpty)
        XCTAssertEqual(savedCount, 0)
        XCTAssertEqual(vpn.state, .disconnected)
    }

    // MARK: - Stage 4: C Classifier Tests

    private func setCStr<T>(_ field: inout T, _ text: String) {
        withUnsafeMutableBytes(of: &field) { raw in
            memset(raw.baseAddress!, 0, raw.count)
            let bytes = Array(text.utf8.prefix(raw.count - 1))
            for i in 0..<bytes.count {
                raw[i] = bytes[i]
            }
        }
    }

    private func makeField(name: String, label: String = "", type: Int32, ignored: Bool = false) -> oc_shim_auth_field {
        var f = oc_shim_auth_field()
        setCStr(&f.name, name)
        setCStr(&f.label, label)
        f.type = type
        f.is_ignored = ignored ? 1 : 0
        return f
    }

    private func classify(_ fields: [oc_shim_auth_field], authID: String = "", message: String = "") -> (kind: Int32, roles: [Int32]) {
        var info = oc_shim_auth_form_info()
        setCStr(&info.auth_id, authID)
        setCStr(&info.message, message)
        info.field_count = Int32(fields.count)
        withUnsafeMutableBytes(of: &info.fields) { raw in
            let base = raw.baseAddress!.assumingMemoryBound(to: oc_shim_auth_field.self)
            for (i, f) in fields.enumerated() {
                base[i] = f
            }
        }
        let kind = oc_shim_classify_auth_form(&info)
        var roles: [Int32] = []
        withUnsafeBytes(of: info.fields) { raw in
            let base = raw.baseAddress!.assumingMemoryBound(to: oc_shim_auth_field.self)
            for i in 0..<fields.count {
                roles.append(base[i].role)
            }
        }
        return (kind, roles)
    }

    func testCAuthFormClassifierRules() {
        // 1. Standard credentials (single password with misleading prose must NOT be classified as password change).
        let cred = classify(
            [
                makeField(name: "username", type: OC_SHIM_FIELD_TEXT),
                makeField(name: "password", label: "Change your password now", type: OC_SHIM_FIELD_PASSWORD)
            ],
            message: "Your password has expired. Please change your password."
        )
        XCTAssertEqual(cred.kind, OC_SHIM_FORM_KIND_CREDENTIALS)
        XCTAssertEqual(cred.roles, [OC_SHIM_ROLE_USERNAME, OC_SHIM_ROLE_PASSWORD])

        // 2. OTP via TOKEN field and canonical name.
        let otp1 = classify([makeField(name: "passcode", type: OC_SHIM_FIELD_TOKEN)])
        XCTAssertEqual(otp1.kind, OC_SHIM_FORM_KIND_OTP)
        XCTAssertEqual(otp1.roles, [OC_SHIM_ROLE_OTP])

        let otp2 = classify([makeField(name: "secondary_password", type: OC_SHIM_FIELD_PASSWORD)])
        XCTAssertEqual(otp2.kind, OC_SHIM_FORM_KIND_OTP)
        XCTAssertEqual(otp2.roles, [OC_SHIM_ROLE_OTP])

        // 3. 3-field domain password change (plus ignored field skipped).
        let pwChange3 = classify([
            makeField(name: "ignored_hint", type: OC_SHIM_FIELD_PASSWORD, ignored: true),
            makeField(name: "current_password", type: OC_SHIM_FIELD_PASSWORD),
            makeField(name: "new_password", type: OC_SHIM_FIELD_PASSWORD),
            makeField(name: "confirm_password", type: OC_SHIM_FIELD_PASSWORD)
        ])
        XCTAssertEqual(pwChange3.kind, OC_SHIM_FORM_KIND_PASSWORD_CHANGE)
        XCTAssertEqual(pwChange3.roles, [
            OC_SHIM_ROLE_OTHER,
            OC_SHIM_ROLE_CURRENT_PASSWORD,
            OC_SHIM_ROLE_NEW_PASSWORD,
            OC_SHIM_ROLE_CONFIRM_PASSWORD
        ])

        // 4. 2-field explicit new + confirm password change.
        let pwChange2 = classify([
            makeField(name: "new_password", type: OC_SHIM_FIELD_PASSWORD),
            makeField(name: "verify_password", type: OC_SHIM_FIELD_PASSWORD)
        ])
        XCTAssertEqual(pwChange2.kind, OC_SHIM_FORM_KIND_PASSWORD_CHANGE)
        XCTAssertEqual(pwChange2.roles, [OC_SHIM_ROLE_NEW_PASSWORD, OC_SHIM_ROLE_CONFIRM_PASSWORD])

        // 5. SSO / SAML form classified as unsupported.
        let sso = classify([makeField(name: "sso", type: OC_SHIM_FIELD_SSO)], authID: "saml_auth")
        XCTAssertEqual(sso.kind, OC_SHIM_FORM_KIND_UNSUPPORTED)

        // 6. Helper capability check detects old helper without interactiveAuth.
        XCTAssertTrue(VPNHelperConstants.supportsInteractiveAuth(healthMessage: VPNHelperConstants.helperCapabilitiesToken))
        XCTAssertFalse(VPNHelperConstants.supportsInteractiveAuth(healthMessage: "proto=3;modes=serverDefault,serverRoutesOnly,customRoutes;caps=strictDNSRoutes,systemCertStore"))
    }

    // MARK: - Stage 4: LibOpenConnectRunner Interactive Challenge Tests

    private final class InteractiveShimBackend: ShimSessionBackend, @unchecked Sendable {
        private let lock = NSLock()
        private var challengeHandler: ShimAuthChallengeHandler?
        private let cancelSem = DispatchSemaphore(value: 0)
        private let connectLogic: @Sendable (ShimAuthChallengeHandler?, DispatchSemaphore) -> ShimConnectOutcome
        var mainloopBlock = DispatchSemaphore(value: 0)
        var didDestroy = false

        init(connectLogic: @escaping @Sendable (ShimAuthChallengeHandler?, DispatchSemaphore) -> ShimConnectOutcome) {
            self.connectLogic = connectLogic
        }

        func libraryVersion() -> String { "test-9.12" }
        func create(logContext: SessionLogContext) -> OpaquePointer? {
            OpaquePointer(bitPattern: 0x1000)
        }
        func setAuthChallengeHandler(session: OpaquePointer, handler: ShimAuthChallengeHandler?) {
            lock.lock(); challengeHandler = handler; lock.unlock()
        }
        func connect(
            session: OpaquePointer, serverURL: String, protocolName: String,
            username: String, vpnPassword: String, authGroup: String,
            certData: Data?, certPassword: String, otp: String,
            vpncScript: String, mtu: Int32, skipVpncScript: Bool
        ) -> ShimConnectOutcome {
            lock.lock(); let h = challengeHandler; lock.unlock()
            return connectLogic(h, cancelSem)
        }
        func runMainloop(session: OpaquePointer) -> Int32 {
            _ = mainloopBlock.wait(timeout: .now() + 2.0)
            return 0
        }
        func cancel(session: OpaquePointer) -> Int32 {
            cancelSem.signal()
            mainloopBlock.signal()
            return 0
        }
        func destroy(session: OpaquePointer, logContext: SessionLogContext) {
            lock.lock(); didDestroy = true; lock.unlock()
            logContext.releaseRetainedPointerOnce()
        }
    }

    func testRunnerPasswordChangeRetryValidationAndConfirmedFlag() async {
        final class RunnerBox: @unchecked Sendable { var value: LibOpenConnectRunner? }
        let runnerBox = RunnerBox()
        let sid = UUID()
        let backend = InteractiveShimBackend { handler, _ in
            guard let handler else {
                return ShimConnectOutcome(status: OC_SHIM_STATUS_AUTH_FAILED, errorMessage: "no handler")
            }
            let form1 = ShimRawAuthForm(
                sequence: 1,
                kind: .passwordChange,
                message: "Password expired",
                fields: [
                    ShimRawAuthField(name: "current_password", label: "Current", type: .password, role: .currentPassword),
                    ShimRawAuthField(name: "new_password", label: "New", type: .password, role: .newPassword),
                    ShimRawAuthField(name: "confirm_password", label: "Confirm", type: .password, role: .confirmPassword)
                ]
            )
            guard case .submitted(let resp1) = handler(form1) else {
                return ShimConnectOutcome(status: OC_SHIM_STATUS_CANCELLED)
            }
            XCTAssertEqual(resp1.fieldValues["new_password"], "weak")
            // Server rejects policy and sends form 2.
            let form2 = ShimRawAuthForm(
                sequence: 2,
                kind: .passwordChange,
                error: "Password does not meet complexity rules",
                fields: form1.fields
            )
            guard case .submitted(let resp2) = handler(form2) else {
                return ShimConnectOutcome(status: OC_SHIM_STATUS_CANCELLED)
            }
            XCTAssertEqual(resp2.fieldValues["new_password"], "Strong!Pass2")
            return ShimConnectOutcome(
                status: OC_SHIM_STATUS_OK,
                interfaceName: "utun9",
                ipAddress: "198.18.0.10",
                routes: ["10.200.0.0/16"],
                passwordChangedConfirmed: true
            )
        }
        let runner = LibOpenConnectRunner(
            backend: backend,
            authChallengeTimeoutSeconds: 2.0,
            vpncScriptResolver: { .success("/usr/bin/true") }
        )
        runnerBox.value = runner

        let req = TypedConnectRequest(
            sessionID: sid, server: "vpn.example.test", port: nil, protocolName: "anyconnect",
            username: "demo", authGroup: "", certificatePath: "", mtu: nil
        )
        let creds = TypedCredentials(vpnPassword: "old", certPassword: "", otp: "")
        let startTask = Task.detached {
            runner.startSession(request: req, credentials: creds, ownerUID: 501)
        }

        // Wait for form 1.
        var c1: AuthFormChallenge?
        for _ in 0..<50 {
            if let ch = runner.queryStatus(sessionID: sid, callerUID: 501).snapshot?.pendingAuthChallenge {
                c1 = ch; break
            }
            try? await Task.sleep(nanoseconds: 15_000_000)
        }
        let form1 = try! XCTUnwrap(c1)

        // Wrong UID and disallowed field name must be rejected.
        let badUID = runner.submitAuthChallenge(
            response: AuthFormChallengeResponse(sessionID: sid, attemptID: form1.attemptID, formID: form1.formID, fieldValues: ["new_password": "x"]),
            callerUID: 999
        )
        XCTAssertFalse(badUID.ok)
        let badField = runner.submitAuthChallenge(
            response: AuthFormChallengeResponse(sessionID: sid, attemptID: form1.attemptID, formID: form1.formID, fieldValues: ["evil_field": "x"]),
            callerUID: 501
        )
        XCTAssertFalse(badField.ok)
        let badFormID = runner.submitAuthChallenge(
            response: AuthFormChallengeResponse(sessionID: sid, attemptID: form1.attemptID, formID: "stale", fieldValues: ["new_password": "x"]),
            callerUID: 501
        )
        XCTAssertFalse(badFormID.ok)

        XCTAssertTrue(runner.submitAuthChallenge(
            response: AuthFormChallengeResponse(sessionID: sid, attemptID: form1.attemptID, formID: form1.formID, fieldValues: [
                "current_password": "old", "new_password": "weak", "confirm_password": "weak"
            ]),
            callerUID: 501
        ).ok)

        // Wait for form 2 (policy retry).
        var c2: AuthFormChallenge?
        for _ in 0..<50 {
            if let ch = runner.queryStatus(sessionID: sid, callerUID: 501).snapshot?.pendingAuthChallenge, ch.formID != form1.formID {
                c2 = ch; break
            }
            try? await Task.sleep(nanoseconds: 15_000_000)
        }
        let form2 = try! XCTUnwrap(c2)
        XCTAssertTrue(form2.error.contains("complexity"))
        XCTAssertTrue(runner.submitAuthChallenge(
            response: AuthFormChallengeResponse(sessionID: sid, attemptID: form2.attemptID, formID: form2.formID, fieldValues: [
                "current_password": "old", "new_password": "Strong!Pass2", "confirm_password": "Strong!Pass2"
            ]),
            callerUID: 501
        ).ok)

        let res = await startTask.value
        XCTAssertTrue(res.ok)
        XCTAssertTrue(res.snapshot.passwordChangedConfirmed)
        XCTAssertTrue(runner.stopSession(sessionID: sid, callerUID: 501).ok)
    }

    func testRunnerStopUnblocksWaitingChallengeAndTimeoutAborts() async {
        // 1. Stop while waiting unblocks promptly without deadlock.
        let sid1 = UUID()
        let backend1 = InteractiveShimBackend { handler, _ in
            guard let handler else { return ShimConnectOutcome(status: OC_SHIM_STATUS_CANCELLED) }
            let form = ShimRawAuthForm(sequence: 1, kind: .credentials, fields: [
                ShimRawAuthField(name: "password", label: "Password", type: .password, role: .password)
            ])
            let decision = handler(form)
            XCTAssertEqual(decision, .cancelled)
            return ShimConnectOutcome(status: OC_SHIM_STATUS_CANCELLED)
        }
        let runner1 = LibOpenConnectRunner(backend: backend1, authChallengeTimeoutSeconds: 30.0, vpncScriptResolver: { .success("/usr/bin/true") })
        let req1 = TypedConnectRequest(sessionID: sid1, server: "vpn.example.test", port: nil, protocolName: "anyconnect", username: "demo", authGroup: "", certificatePath: "", mtu: nil)
        let start1 = Task.detached { runner1.startSession(request: req1, credentials: TypedCredentials(vpnPassword: "", certPassword: "", otp: ""), ownerUID: 501) }

        for _ in 0..<50 {
            if runner1.queryStatus(sessionID: sid1, callerUID: 501).snapshot?.pendingAuthChallenge != nil { break }
            try? await Task.sleep(nanoseconds: 15_000_000)
        }
        let stopStart = Date()
        XCTAssertTrue(runner1.stopSession(sessionID: sid1, callerUID: 501).ok)
        let r1 = await start1.value
        XCTAssertFalse(r1.ok)
        XCTAssertLessThan(Date().timeIntervalSince(stopStart), 2.0)

        // 2. Timeout aborts cleanly.
        let sid2 = UUID()
        let backend2 = InteractiveShimBackend { handler, _ in
            guard let handler else { return ShimConnectOutcome(status: OC_SHIM_STATUS_AUTH_FAILED) }
            let form = ShimRawAuthForm(sequence: 1, kind: .credentials, fields: [
                ShimRawAuthField(name: "password", label: "Password", type: .password, role: .password)
            ])
            let decision = handler(form)
            XCTAssertEqual(decision, .timedOut)
            return ShimConnectOutcome(status: OC_SHIM_STATUS_AUTH_FAILED, errorMessage: "timeout")
        }
        let runner2 = LibOpenConnectRunner(backend: backend2, authChallengeTimeoutSeconds: 0.15, vpncScriptResolver: { .success("/usr/bin/true") })
        let req2 = TypedConnectRequest(sessionID: sid2, server: "vpn.example.test", port: nil, protocolName: "anyconnect", username: "demo", authGroup: "", certificatePath: "", mtu: nil)
        let r2 = await Task.detached {
            runner2.startSession(request: req2, credentials: TypedCredentials(vpnPassword: "", certPassword: "", otp: ""), ownerUID: 501)
        }.value
        XCTAssertFalse(r2.ok)
        XCTAssertFalse(r2.snapshot.passwordChangedConfirmed)
    }

    // MARK: - Stage 4: VPNController Password-Change Persistence Tests

    @MainActor
    func testControllerPasswordChangeSavesAndHandlesLaterTunnelFailure() async {
        final class ChallengeSessionClient: VPNSessionClient, @unchecked Sendable {
            private let lock = NSLock()
            var pending: AuthFormChallenge?
            var submitted: [AuthFormChallengeResponse] = []
            var confirmedOnFailure = false
            var succeedStart = true
            var activeSID: UUID?

            func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
                lock.lock()
                activeSID = request.sessionID
                let ch = AuthFormChallenge(
                    sessionID: request.sessionID,
                    attemptID: request.sessionID,
                    formID: "f1",
                    sequence: 1,
                    kind: .passwordChange,
                    message: "Password expired",
                    fields: [
                        AuthChallengeField(name: "current_password", label: "Current", type: .password, role: .currentPassword),
                        AuthChallengeField(name: "new_password", label: "New", type: .password, role: .newPassword),
                        AuthChallengeField(name: "confirm_password", label: "Confirm", type: .password, role: .confirmPassword)
                    ],
                    expiresAt: Date().addingTimeInterval(30)
                )
                pending = ch
                lock.unlock()

                for _ in 0..<80 {
                    lock.lock(); let done = !submitted.isEmpty; lock.unlock()
                    if done { break }
                    try? await Task.sleep(nanoseconds: 25_000_000)
                }
                lock.lock()
                pending = nil
                let ok = succeedStart
                lock.unlock()
                if ok {
                    return .started(SessionStatusSnapshot(
                        sessionID: request.sessionID, phase: .connected, isRunning: true,
                        interfaceName: "utun9", ipAddress: "198.18.0.10", routes: ["10.200.0.0/16"],
                        passwordChangedConfirmed: true
                    ))
                }
                return .confirmedRejection(.networkError("tunnel setup failed"))
            }

            func stopSession(sessionID: UUID) async -> Result<Void, VPNError> { .success(()) }
            func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
                lock.lock()
                let ch = pending
                let conf = confirmedOnFailure
                lock.unlock()
                return .success(SessionStatusSnapshot(
                    sessionID: sessionID,
                    phase: ch != nil ? .authenticating : .failed,
                    isRunning: ch != nil,
                    passwordChangedConfirmed: conf,
                    pendingAuthChallenge: ch
                ))
            }
            func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> { .success(nil) }
            func healthCheck() async -> Result<String, VPNError> { .success(VPNHelperConstants.helperCapabilitiesToken) }
            func submitAuthChallenge(_ response: AuthFormChallengeResponse) async -> Result<Void, VPNError> {
                lock.lock()
                submitted.append(response)
                pending = nil
                lock.unlock()
                return .success(())
            }
        }

        // Case A: Confirmed change + later tunnel failure still saves new password & records warning.
        let (defaults, suite) = makeDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }
        let client = ChallengeSessionClient()
        client.succeedStart = false
        client.confirmedOnFailure = true

        let vpn = VPNController(sessionClient: client, tunnelVerifier: FakeVerifier(), loginItemService: EnabledLogin(), defaults: defaults, pollIntervalSeconds: 0)
        var saved: [String] = []
        vpn.passwordSaver = { _, pw in saved.append(pw); return .success(()) }
        vpn.credentialPrompter = { req in
            XCTAssertEqual(req.mode, .passwordChange)
            return CredentialPromptResponse(vpnPassword: "old", newPassword: "New!Password9", confirmNewPassword: "New!Password9", savePassword: true)
        }

        vpn.connect(profile: makeProfile(), vpnPassword: "old", certPassword: "", otp: "", allowPromptIfMissing: true)
        for _ in 0..<60 {
            if case .error = vpn.state { break }
            try? await Task.sleep(nanoseconds: 30_000_000)
        }
        XCTAssertEqual(saved, ["New!Password9"])
        XCTAssertNotNil(vpn.helperCleanupWarning)

        // Case B: Confirmed change + storage save failure warns without dropping connected tunnel.
        let client2 = ChallengeSessionClient()
        client2.succeedStart = true
        let vpn2 = VPNController(sessionClient: client2, tunnelVerifier: FakeVerifier(), loginItemService: EnabledLogin(), defaults: defaults, pollIntervalSeconds: 0)
        vpn2.passwordSaver = { _, _ in .failure(.unknown("disk locked")) }
        vpn2.credentialPrompter = { _ in
            CredentialPromptResponse(vpnPassword: "old", newPassword: "New!Password10", confirmNewPassword: "New!Password10", savePassword: true)
        }
        vpn2.connect(profile: makeProfile(), vpnPassword: "old", certPassword: "", otp: "", allowPromptIfMissing: true)
        for _ in 0..<60 {
            if vpn2.state.isConnected { break }
            try? await Task.sleep(nanoseconds: 30_000_000)
        }
        XCTAssertTrue(vpn2.state.isConnected)
        XCTAssertNotNil(vpn2.helperCleanupWarning)
    }
}
