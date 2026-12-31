import XCTest
import COpenConnect
import TunvireoVPNHelperLib
@testable import TunvireoVPNCore

final class FakeShimBackend: ShimSessionBackend, @unchecked Sendable {
    private let lock = NSLock()
    var createCount = 0
    var destroyCount = 0
    var cancelCount = 0
    var connectCount = 0
    var mainloopStarted = DispatchSemaphore(value: 0)
    var mainloopRelease = DispatchSemaphore(value: 0)
    var connectStarted = DispatchSemaphore(value: 0)
    var connectRelease = DispatchSemaphore(value: 0)
    var blockMainloop = false
    var blockConnect = false
    var connectOutcome = ShimConnectOutcome(
        status: OC_SHIM_STATUS_OK,
        interfaceName: "utun9",
        ipAddress: "10.0.0.2",
        routes: ["10.0.0.0/8"]
    )
    var shouldFailCreate = false
    var destroyedPointers: [Int] = []

    private func recordDestroy(_ ptr: OpaquePointer) {
        lock.lock()
        destroyCount += 1
        destroyedPointers.append(Int(bitPattern: ptr))
        lock.unlock()
    }

    func libraryVersion() -> String { "fake-1.0" }

    func create(logContext: SessionLogContext) -> OpaquePointer? {
        lock.lock()
        defer { lock.unlock() }
        if shouldFailCreate { return nil }
        createCount += 1
        return OpaquePointer(bitPattern: 0x1000 + createCount)
    }

    var lastSkipVpncScript: Bool?
    func connect(
        session: OpaquePointer,
        serverURL: String,
        protocolName: String,
        username: String,
        vpnPassword: String,
        authGroup: String,
        certData: Data?,
        certPassword: String,
        otp: String,
        vpncScript: String,
        mtu: Int32,
        skipVpncScript: Bool
    ) -> ShimConnectOutcome {
        lock.lock()
        connectCount += 1
        lastSkipVpncScript = skipVpncScript
        let shouldBlock = blockConnect
        let outcome = connectOutcome
        lock.unlock()

        if shouldBlock {
            connectStarted.signal()
            _ = connectRelease.wait(timeout: .now() + 5)
        }
        return outcome
    }

    func runMainloop(session: OpaquePointer) -> Int32 {
        mainloopStarted.signal()
        if blockMainloop {
            _ = mainloopRelease.wait(timeout: .now() + 5)
        }
        return 0
    }

    func cancel(session: OpaquePointer) -> Int32 {
        lock.lock()
        cancelCount += 1
        lock.unlock()
        connectRelease.signal()
        mainloopRelease.signal()
        return 0
    }

    func destroy(session: OpaquePointer, logContext: SessionLogContext) {
        recordDestroy(session)
        logContext.releaseRetainedPointerOnce()
    }

    var snapshotDestroyCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return destroyCount
    }

    var snapshotCancelCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return cancelCount
    }
}

final class SessionLifecycleTests: XCTestCase {
    private func makeRequest(sessionID: UUID = UUID(), certPath: String = "", username: String = "alice") -> TypedConnectRequest {
        TypedConnectRequest(
            sessionID: sessionID,
            server: "vpn.example.test",
            port: 443,
            protocolName: "anyconnect",
            username: username,
            authGroup: "",
            certificatePath: certPath,
            mtu: nil
        )
    }

    func testResolverPrerequisiteStopsBeforeAuthenticationAndTunnelCreation() {
        let backend = FakeShimBackend()
        let runner = LibOpenConnectRunner(backend: backend, dnsPrerequisite: {
            .failure(.unknown("synthetic resolver unavailable"))
        }, vpncScriptResolver: { .success("/bin/true") })
        let result = runner.startSession(request: makeRequest(),
            credentials: TypedCredentials(vpnPassword: "", certPassword: "", otp: ""), ownerUID: 1000)
        XCTAssertFalse(result.ok)
        XCTAssertEqual(result.errorMessage, "synthetic resolver unavailable")
        XCTAssertEqual(backend.createCount, 0)
        XCTAssertEqual(backend.connectCount, 0)
    }

    /// NEW-01: Concurrent mainloop exit, cancel, and repeated destroyOnce destroy exactly once.
    func testManagedSessionHandleDestroysExactlyOnceUnderConcurrentRace() {
        for _ in 0..<25 {
            let backend = FakeShimBackend()
            backend.blockMainloop = true
            let logCtx = SessionLogContext(redacting: ["secret"])
            guard let ptr = backend.create(logContext: logCtx) else {
                return XCTFail("create failed")
            }
            let handle = ManagedSessionHandle(sessionPtr: ptr, logContext: logCtx, backend: backend)

            let group = DispatchGroup()
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                _ = handle.runMainloop()
                handle.destroyOnce()
                group.leave()
            }

            XCTAssertEqual(backend.mainloopStarted.wait(timeout: .now() + 2), .success)

            for _ in 0..<4 {
                group.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    _ = handle.cancel()
                    handle.destroyOnce()
                    group.leave()
                }
            }

            XCTAssertEqual(group.wait(timeout: .now() + 5), .success)
            XCTAssertEqual(backend.snapshotDestroyCount, 1)
        }
    }

    /// NEW-01 & NEW-03: Repeated stopSession during active mainloop wakes ALL waiters and destroys once.
    func testRunnerStopRaceAndRepeatedStop() {
        let backend = FakeShimBackend()
        backend.blockMainloop = true
        let runner = LibOpenConnectRunner(
            backend: backend,
            stopTimeoutSeconds: 3.0,
            vpncScriptResolver: { .success("/bin/sh") }
        )

        let sid = UUID()
        let startRes = runner.startSession(
            request: makeRequest(sessionID: sid),
            credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: ""),
            ownerUID: 501
        )
        XCTAssertTrue(startRes.ok)
        XCTAssertEqual(startRes.snapshot.phase, .connected)
        XCTAssertEqual(backend.mainloopStarted.wait(timeout: .now() + 2), .success)

        let group = DispatchGroup()
        let okCounter = OkCounter()
        for _ in 0..<3 {
            group.enter()
            DispatchQueue.global().async {
                let res = runner.stopSession(sessionID: sid, callerUID: 501)
                if res.ok { okCounter.increment() }
                group.leave()
            }
        }
        XCTAssertEqual(group.wait(timeout: .now() + 5), .success)
        XCTAssertEqual(okCounter.value, 3)
        XCTAssertEqual(backend.snapshotDestroyCount, 1)
    }

    /// AUD-01: During auth, queryStatus and queryActiveSession return IDENTICAL active phase and isRunning == true.
    func testQueryStatusAndActiveSessionAgreeDuringAuthentication() {
        let backend = FakeShimBackend()
        backend.blockConnect = true
        let runner = LibOpenConnectRunner(
            backend: backend,
            stopTimeoutSeconds: 3.0,
            vpncScriptResolver: { .success("/bin/sh") }
        )

        let sid = UUID()
        let req = makeRequest(sessionID: sid)
        let doneSem = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            _ = runner.startSession(
                request: req,
                credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: ""),
                ownerUID: 501
            )
            doneSem.signal()
        }

        XCTAssertEqual(backend.connectStarted.wait(timeout: .now() + 2), .success)

        let statusSnap = runner.queryStatus(sessionID: sid, callerUID: 501).snapshot
        let activeSnap = runner.queryActiveSession(callerUID: 501).snapshot
        XCTAssertNotNil(statusSnap)
        XCTAssertNotNil(activeSnap)
        XCTAssertEqual(statusSnap?.phase, .authenticating)
        XCTAssertEqual(activeSnap?.phase, .authenticating)
        XCTAssertEqual(statusSnap?.isRunning, true)
        XCTAssertEqual(activeSnap?.isRunning, true)
        XCTAssertEqual(statusSnap?.sessionID, sid)
        XCTAssertEqual(activeSnap?.sessionID, sid)

        XCTAssertTrue(runner.stopSession(sessionID: sid, callerUID: 501).ok)
        XCTAssertEqual(doneSem.wait(timeout: .now() + 2), .success)

        let afterStopStatus = runner.queryStatus(sessionID: sid, callerUID: 501).snapshot
        XCTAssertEqual(afterStopStatus?.phase, .stopped)
        XCTAssertEqual(afterStopStatus?.isRunning, false)
        XCTAssertNil(runner.queryActiveSession(callerUID: 501).snapshot)
    }

    /// NEW-03: Cancel while startSession is blocked in connect returns promptly and destroys once.
    func testCancelDuringConnectReturnsPromptly() {
        let backend = FakeShimBackend()
        backend.blockConnect = true
        let runner = LibOpenConnectRunner(
            backend: backend,
            stopTimeoutSeconds: 3.0,
            vpncScriptResolver: { .success("/bin/sh") }
        )

        let sid = UUID()
        let req = makeRequest(sessionID: sid)
        let doneSem = DispatchSemaphore(value: 0)
        let box = ResultBox()
        DispatchQueue.global().async {
            let res = runner.startSession(
                request: req,
                credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: ""),
                ownerUID: 501
            )
            box.set(ok: res.ok, error: res.errorMessage)
            doneSem.signal()
        }

        XCTAssertEqual(backend.connectStarted.wait(timeout: .now() + 2), .success)
        let stopRes = runner.stopSession(sessionID: sid, callerUID: 501)
        XCTAssertTrue(stopRes.ok)
        XCTAssertEqual(doneSem.wait(timeout: .now() + 2), .success)
        XCTAssertFalse(box.ok)
        XCTAssertEqual(backend.snapshotCancelCount, 1)
        XCTAssertEqual(backend.snapshotDestroyCount, 1)
    }

    /// NEW-06: Session operations strictly enforce owner UID matching.
    func testSessionOwnershipRejectsDifferentUID() {
        let backend = FakeShimBackend()
        backend.blockMainloop = true
        let runner = LibOpenConnectRunner(
            backend: backend,
            stopTimeoutSeconds: 3.0,
            vpncScriptResolver: { .success("/bin/sh") }
        )

        let sid = UUID()
        let startRes = runner.startSession(
            request: makeRequest(sessionID: sid),
            credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: ""),
            ownerUID: 501
        )
        XCTAssertTrue(startRes.ok)
        XCTAssertEqual(backend.mainloopStarted.wait(timeout: .now() + 2), .success)

        XCTAssertFalse(runner.stopSession(sessionID: sid, callerUID: 502).ok)
        XCTAssertNil(runner.queryStatus(sessionID: sid, callerUID: 502).snapshot)
        XCTAssertNil(runner.queryActiveSession(callerUID: 502).snapshot)

        XCTAssertEqual(runner.queryActiveSession(callerUID: 501).snapshot?.sessionID, sid)
        XCTAssertTrue(runner.stopSession(sessionID: sid, callerUID: 501).ok)
        XCTAssertEqual(backend.snapshotDestroyCount, 1)
    }

    /// NEW-05: Helper refuses startSession when cert path is set without certificateData bytes.
    func testRunnerRefusesCertificatePathWithoutDataBytes() {
        let backend = FakeShimBackend()
        let runner = LibOpenConnectRunner(
            backend: backend,
            vpncScriptResolver: { .success("/bin/sh") }
        )

        let res = runner.startSession(
            request: makeRequest(certPath: "/tmp/should-not-be-opened.p12"),
            credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: "", certificateData: nil),
            ownerUID: 501
        )
        XCTAssertFalse(res.ok)
        XCTAssertEqual(res.snapshot.errorCategory, "certificateError")
        XCTAssertEqual(backend.connectCount, 0)
    }

    /// AUD-11: Helper rejects oversized secrets before calling C backend.
    func testRunnerRejectsOversizedSecrets() {
        let backend = FakeShimBackend()
        let runner = LibOpenConnectRunner(
            backend: backend,
            vpncScriptResolver: { .success("/bin/sh") }
        )

        let tooLongPassword = String(repeating: "a", count: 512)
        let res = runner.startSession(
            request: makeRequest(),
            credentials: TypedCredentials(vpnPassword: tooLongPassword, certPassword: "", otp: ""),
            ownerUID: 501
        )
        XCTAssertFalse(res.ok)
        XCTAssertEqual(res.snapshot.errorCategory, "validationFailed")
        XCTAssertEqual(backend.connectCount, 0)
    }

    /// NEW-01 real C shim smoke test: concurrent cancel and destroy on real oc_shim_session.
    func testRealCShimCancelAndDestroyAreClean() {
        for _ in 0..<5 {
            let logCtx = SessionLogContext(redacting: ["dummy"])
            let backend = LiveShimBackend()
            guard let ptr = backend.create(logContext: logCtx) else {
                return XCTFail("Live oc_shim_create failed")
            }
            let handle = ManagedSessionHandle(sessionPtr: ptr, logContext: logCtx, backend: backend)
            let group = DispatchGroup()
            for _ in 0..<3 {
                group.enter()
                DispatchQueue.global().async {
                    _ = handle.cancel()
                    handle.destroyOnce()
                    group.leave()
                }
            }
            XCTAssertEqual(group.wait(timeout: .now() + 3), .success)
        }
    }

    /// Regression test: native handle destroy (which closes TUN fd) MUST complete strictly before
    /// `onSessionTerminated` fires and before `queryActiveSession` reports no active session,
    /// on both early start failure (`clearAndDestroy`) and normal mainloop exit.
    func testDestroyCompletesStrictlyBeforeSessionSlotReleaseAndTerminationCallback() {
        final class OrderingBackend: ShimSessionBackend, @unchecked Sendable {
            let lock = NSLock()
            let mainloopGate = DispatchSemaphore(value: 0)
            var events: [String] = []
            var failPolicyAfterConnect = false
            weak var runnerRef: LibOpenConnectRunner?
            var activeAtDestroy: UUID?

            func record(_ event: String) {
                lock.lock(); events.append(event); lock.unlock()
            }
            func libraryVersion() -> String { "9.12-test" }
            func create(logContext: SessionLogContext) -> OpaquePointer? { OpaquePointer(bitPattern: 0x4444) }
            func connect(session: OpaquePointer, serverURL: String, protocolName: String, username: String, vpnPassword: String, authGroup: String, certData: Data?, certPassword: String, otp: String, vpncScript: String, mtu: Int32, skipVpncScript: Bool) -> ShimConnectOutcome {
                if failPolicyAfterConnect {
                    // Missing IP/routes causes coexistence policy compute failure -> clearAndDestroy path
                    return ShimConnectOutcome(status: 0, interfaceName: "tun0", ipAddress: nil, peerAddress: nil, routes: [])
                }
                return ShimConnectOutcome(status: 0, interfaceName: "tun0", ipAddress: "198.18.0.10", peerAddress: "192.0.2.1", routes: ["10.200.0.0/16"])
            }
            func runMainloop(session: OpaquePointer) -> Int32 {
                _ = mainloopGate.wait(timeout: .now() + 5.0)
                return 0
            }
            func cancel(session: OpaquePointer) -> Int32 {
                mainloopGate.signal()
                return 0
            }
            func destroy(session: OpaquePointer, logContext: SessionLogContext) {
                let snap = runnerRef?.queryActiveSession(callerUID: 1000).snapshot
                lock.lock()
                activeAtDestroy = snap?.sessionID
                events.append("destroy")
                lock.unlock()
            }
        }

        // Case 1: Early failure after connect() succeeded (`clearAndDestroy` path)
        let b1 = OrderingBackend()
        b1.failPolicyAfterConnect = true
        let r1 = LibOpenConnectRunner(
            backend: b1,
            coexistenceApplier: CoexistenceNetworkApplier(journal: HelperNetworkJournalStore(filePath: nil)),
            vpncScriptResolver: { .success("/bin/true") }
        )
        b1.runnerRef = r1
        let sid1 = UUID()
        let terminated1 = DispatchSemaphore(value: 0)
        r1.onSessionTerminated = { _, _ in
            b1.record("terminated")
            terminated1.signal()
        }
        let req1 = TypedConnectRequest(
            sessionID: sid1,
            server: "vpn.example.test",
            port: 443,
            protocolName: "anyconnect",
            username: "user",
            authGroup: "",
            certificatePath: "",
            mtu: nil,
            routingMode: .serverRoutesOnly
        )
        let creds = TypedCredentials(vpnPassword: "pw", certPassword: "", otp: "", certificateData: nil)
        XCTAssertFalse(r1.startSession(request: req1, credentials: creds, ownerUID: 1000).ok)
        XCTAssertEqual(terminated1.wait(timeout: .now() + 2.0), .success)
        XCTAssertEqual(b1.events, ["destroy", "terminated"])
        XCTAssertEqual(b1.activeAtDestroy, sid1, "Session slot must remain occupied until native destroy finishes")

        // Case 2: Normal mainloop exit path
        let b2 = OrderingBackend()
        let r2 = LibOpenConnectRunner(
            backend: b2,
            coexistenceApplier: CoexistenceNetworkApplier(journal: HelperNetworkJournalStore(filePath: nil)),
            vpncScriptResolver: { .success("/bin/true") }
        )
        b2.runnerRef = r2
        let sid2 = UUID()
        let terminated2 = DispatchSemaphore(value: 0)
        r2.onSessionTerminated = { _, _ in
            b2.record("terminated")
            terminated2.signal()
        }
        let req2 = TypedConnectRequest(
            sessionID: sid2,
            server: "vpn.example.test",
            port: 443,
            protocolName: "anyconnect",
            username: "user",
            authGroup: "",
            certificatePath: "",
            mtu: nil,
            routingMode: .serverDefault
        )
        XCTAssertTrue(r2.startSession(request: req2, credentials: creds, ownerUID: 1000).ok)
        XCTAssertTrue(r2.stopSession(sessionID: sid2, callerUID: 1000).ok)
        XCTAssertEqual(terminated2.wait(timeout: .now() + 2.0), .success)
        XCTAssertEqual(b2.events, ["destroy", "terminated"])
        XCTAssertEqual(b2.activeAtDestroy, sid2, "Session slot must remain occupied until native destroy finishes")
    }
}

private final class OkCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var _value = 0
    func increment() {
        lock.lock()
        _value += 1
        lock.unlock()
    }
    var value: Int {
        lock.lock()
        defer { lock.unlock() }
        return _value
    }
}

private final class ResultBox: @unchecked Sendable {
    private let lock = NSLock()
    private var _ok = false
    private var _error: String?
    func set(ok: Bool, error: String?) {
        lock.lock()
        _ok = ok
        _error = error
        lock.unlock()
    }
    var ok: Bool {
        lock.lock()
        defer { lock.unlock() }
        return _ok
    }
}
