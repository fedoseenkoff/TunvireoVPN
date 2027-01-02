import Foundation
import TunvireoVPNCore
import TunvireoVPNWindowsPlatform
import CWindowsPlatform

public struct WindowsClientIdentity: Equatable, Sendable {
    public let pid: UInt32
    public let sid: String
    public let logonLUID: UInt64
    public let impersonationToken: UInt?

    public init(pid: UInt32, sid: String, logonLUID: UInt64, impersonationToken: UInt? = nil) {
        self.pid = pid
        self.sid = sid
        self.logonLUID = logonLUID
        self.impersonationToken = impersonationToken
    }
}

public struct WindowsStartOutcome: Sendable {
    public let ok: Bool
    public let snapshot: SessionStatusSnapshot?
    public let error: VPNError?

    public init(ok: Bool, snapshot: SessionStatusSnapshot?, error: VPNError? = nil) {
        self.ok = ok
        self.snapshot = snapshot
        self.error = error
    }
}

public protocol WindowsSessionBackendProtocol: Sendable {
    func start(
        request: TypedConnectRequest,
        credentials: TypedCredentials,
        owner: SessionOwnerIdentity
    ) -> Result<SessionStatusSnapshot, VPNError>
    func startWithToken(
        request: TypedConnectRequest,
        credentials: TypedCredentials,
        owner: SessionOwnerIdentity,
        impersonationToken: UInt?
    ) -> Result<SessionStatusSnapshot, VPNError>
    func startDetailedWithToken(
        request: TypedConnectRequest,
        credentials: TypedCredentials,
        owner: SessionOwnerIdentity,
        impersonationToken: UInt?
    ) -> WindowsStartOutcome
    func stop(sessionID: UUID) -> Result<Void, VPNError>
    func status(sessionID: UUID) -> SessionStatusSnapshot?
    func activeSnapshot() -> SessionStatusSnapshot?
    func submitAuthChallenge(_ response: AuthFormChallengeResponse) -> Result<Void, VPNError>
}

public extension WindowsSessionBackendProtocol {
    func startWithToken(
        request: TypedConnectRequest,
        credentials: TypedCredentials,
        owner: SessionOwnerIdentity,
        impersonationToken: UInt?
    ) -> Result<SessionStatusSnapshot, VPNError> {
        _ = impersonationToken
        return start(request: request, credentials: credentials, owner: owner)
    }

    func startDetailedWithToken(
        request: TypedConnectRequest,
        credentials: TypedCredentials,
        owner: SessionOwnerIdentity,
        impersonationToken: UInt?
    ) -> WindowsStartOutcome {
        switch startWithToken(request: request, credentials: credentials, owner: owner, impersonationToken: impersonationToken) {
        case .success(let snap):
            return WindowsStartOutcome(ok: true, snapshot: snap, error: nil)
        case .failure(let err):
            return WindowsStartOutcome(ok: false, snapshot: nil, error: err)
        }
    }

    func submitAuthChallenge(_ response: AuthFormChallengeResponse) -> Result<Void, VPNError> {
        .failure(.helperUnavailable(L10n.tr("auth.prompt.error.helperNoInteractiveAuth")))
    }
}

public struct WindowsStopTimings: Equatable, Sendable {
    public let transportStopMs: Int
    public let rollbackMs: Int
}

/// Manages single-active-session ownership, SID isolation, idempotent start/stop,
/// stale-session reconciliation, and startup journal recovery for `TunvireoVPNWindowsHelper`.
public final class WindowsHelperSessionCoordinator: @unchecked Sendable {
    private let lock = NSLock()
    private let backend: WindowsSessionBackendProtocol
    private let networkApplier: HelperNetworkApplierProtocol
    private let advertisedCapabilities: String
    private let rollbackWaitTimeoutSeconds: TimeInterval

    private var activeSessionID: UUID?
    private var activeOwner: WindowsClientIdentity?
    private var activePhase: HelperSessionPhase = .stopped
    private var lastSnapshot: SessionStatusSnapshot?
    private var startupWarnings: [String] = []
    private var cancelRequestedSessionIDs: Set<UUID> = []
    private var rollbackInFlightSessionID: UUID?
    private var rollbackWaitGroup: DispatchGroup?
    private var storedLastStopTimings: WindowsStopTimings?

    public var lastStopTimings: WindowsStopTimings? {
        lock.lock()
        defer { lock.unlock() }
        return storedLastStopTimings
    }

    public init(
        backend: WindowsSessionBackendProtocol,
        networkApplier: HelperNetworkApplierProtocol,
        advertisedCapabilities: String = VPNHelperConstants.helperCapabilitiesToken,
        rollbackWaitTimeoutSeconds: TimeInterval = 35.0
    ) {
        self.backend = backend
        self.networkApplier = networkApplier
        self.advertisedCapabilities = advertisedCapabilities
        self.rollbackWaitTimeoutSeconds = rollbackWaitTimeoutSeconds
    }

    public func activeOwnerSID(for sessionID: UUID) -> String? {
        lock.lock()
        defer { lock.unlock() }
        guard activeSessionID == sessionID else { return nil }
        return activeOwner?.sid
    }

    public func currentStartupWarnings() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return startupWarnings
    }

    public func recoverOnStartup(additionalWarnings: [String] = []) -> [String] {
        let warnings = additionalWarnings + networkApplier.recoverAbandonedSessions()
        lock.lock()
        startupWarnings = warnings
        lock.unlock()
        return warnings
    }

    /// Re-applies `serverDefault` policy on reconnect after verifying ownership and clean rollback.
    /// Never mixes old and new policies when rollback returns warnings.
    public func handleServerDefaultReconnect(
        sessionID: UUID,
        oldPolicy: ComputedSessionPolicy?,
        newPolicy: ComputedSessionPolicy
    ) -> Result<Void, VPNError> {
        _ = oldPolicy
        lock.lock()
        guard activeSessionID == sessionID,
              activePhase == .connected,
              !cancelRequestedSessionIDs.contains(sessionID),
              let ownerSID = activeOwner?.sid, !ownerSID.isEmpty else {
            lock.unlock()
            return .failure(.networkError("Сеанс недоступен или завершается при переподключении"))
        }
        lock.unlock()

        let owner = SessionOwnerIdentity.windowsSID(ownerSID)
        let rollbackWarnings = networkApplier.rollbackSession(sessionID: sessionID, owner: owner)
        if !rollbackWarnings.isEmpty {
            return .failure(.networkError("Неполный откат предыдущей политики при reconnect: \(rollbackWarnings.joined(separator: " "))"))
        }
        switch networkApplier.applyPolicy(sessionID: sessionID, owner: owner, policy: newPolicy) {
        case .success:
            return .success(())
        case .failure(let failure):
            return .failure(failure.error)
        }
    }

    public func handle(request: WindowsIPCRequest, client: WindowsClientIdentity) -> WindowsIPCResponse {
        guard request.wireVersion == WindowsIPCConstants.wireVersion else {
            return WindowsIPCResponse(
                requestID: request.requestID,
                ok: false,
                errorCategory: "validationFailed",
                errorMessage: "Unsupported wireVersion: \(request.wireVersion)"
            )
        }

        switch request.method {
        case .healthCheck:
            let w = currentStartupWarnings()
            return WindowsIPCResponse(
                requestID: request.requestID,
                ok: true,
                healthMessage: advertisedCapabilities,
                warnings: w.isEmpty ? nil : w
            )

        case .startSession:
            guard let payload = request.payload else {
                return fail(request.requestID, "validationFailed", "Missing startSession payload")
            }
            let decoded: WindowsIPCStartPayload
            do {
                decoded = try JSONDecoder().decode(WindowsIPCStartPayload.self, from: payload)
            } catch {
                return fail(request.requestID, "validationFailed", "Malformed startSession payload: \(error.localizedDescription)")
            }

            guard !client.sid.isEmpty else {
                return fail(request.requestID, "trustVerificationFailed", "Не удалось определить SID пользователя")
            }

            let sessionID = decoded.request.sessionID
            while true {
                lock.lock()
                if let existingID = activeSessionID {
                    let existingOwner = activeOwner
                    let canCheckDead = (activePhase != .starting && rollbackInFlightSessionID != existingID)
                    let isIdempotentRepeat = (
                        existingID == sessionID &&
                        existingOwner.map { isSameOwner($0, client) } == true &&
                        activePhase != .starting
                    )
                    let idempotentSnap = (isIdempotentRepeat && lastSnapshot?.sessionID == existingID) ? lastSnapshot : nil
                    lock.unlock()

                    if canCheckDead && reconcileStaleSessionIfDead(sessionID: existingID) {
                        continue
                    }
                    if let snap = idempotentSnap {
                        return WindowsIPCResponse(requestID: request.requestID, ok: true, status: snap)
                    }
                    return fail(request.requestID, "networkError", "Другая активная VPN-сессия уже запущена в системе")
                }
                cancelRequestedSessionIDs.remove(sessionID)
                activeSessionID = sessionID
                activeOwner = storedOwner(from: client)
                activePhase = .starting
                lock.unlock()
                break
            }

            let startOutcome = backend.startDetailedWithToken(
                request: decoded.request,
                credentials: decoded.credentials,
                owner: .windowsSID(client.sid),
                impersonationToken: (decoded.request.clientCertificateSource == .systemStoreAuto && !decoded.request.allowLocalMachineCertificateStore) ? client.impersonationToken : nil
            )
            if startOutcome.ok, let snap = startOutcome.snapshot {
                if isCancelRequested(sessionID: sessionID) {
                    let stopOutcome = stopAndFinalize(sessionID: sessionID, failureMessage: nil)
                    return failStartAfterStop(
                        request.requestID,
                        sessionID: sessionID,
                        stopOutcome: stopOutcome,
                        fallbackCategory: "userCancelled",
                        message: stopOutcome.errorMessage ?? VPNError.userCancelled.displayMessage
                    )
                }
                if !decoded.request.routingMode.isCoexistence {
                    guard let policy = snap.appliedPolicy else {
                        let stopOutcome = stopAndFinalize(sessionID: sessionID, failureMessage: "Не удалось рассчитать политику serverDefault")
                        let msg = stopOutcome.errorMessage ?? "Не удалось рассчитать политику serverDefault"
                        return failStartAfterStop(
                            request.requestID,
                            sessionID: sessionID,
                            stopOutcome: stopOutcome,
                            fallbackCategory: "networkError",
                            message: msg
                        )
                    }
                    if case .failure(let failure) = networkApplier.applyPolicy(
                        sessionID: sessionID,
                        owner: .windowsSID(client.sid),
                        policy: policy
                    ) {
                        let stopOutcome = stopAndFinalize(sessionID: sessionID, failureMessage: failure.error.displayMessage)
                        let msg = stopOutcome.errorMessage ?? failure.error.displayMessage
                        return failStartAfterStop(
                            request.requestID,
                            sessionID: sessionID,
                            stopOutcome: stopOutcome,
                            fallbackCategory: "networkError",
                            message: msg
                        )
                    }
                }
                lock.lock()
                let cancelledDuringApply = cancelRequestedSessionIDs.contains(sessionID) || activeSessionID != sessionID
                if !cancelledDuringApply {
                    activePhase = .connected
                    lastSnapshot = snap
                }
                lock.unlock()
                if cancelledDuringApply {
                    let stopOutcome = stopAndFinalize(sessionID: sessionID, failureMessage: nil)
                    return failStartAfterStop(
                        request.requestID,
                        sessionID: sessionID,
                        stopOutcome: stopOutcome,
                        fallbackCategory: "userCancelled",
                        message: stopOutcome.errorMessage ?? VPNError.userCancelled.displayMessage
                    )
                }
                return WindowsIPCResponse(requestID: request.requestID, ok: true, status: snap)
            } else {
                lock.lock()
                if activeSessionID == sessionID {
                    activeSessionID = nil
                    activeOwner = nil
                    activePhase = .failed
                    lastSnapshot = startOutcome.snapshot
                }
                cancelRequestedSessionIDs.remove(sessionID)
                lock.unlock()
                let errSnap = startOutcome.snapshot
                let errCategory = errSnap?.errorCategory ?? Self.errorCategory(for: startOutcome.error)
                let errMessage = errSnap?.errorMessage ?? startOutcome.error?.displayMessage ?? "Failed to start OpenConnect session"
                return WindowsIPCResponse(
                    requestID: request.requestID,
                    ok: false,
                    status: errSnap,
                    errorCategory: errCategory,
                    errorMessage: errMessage
                )
            }

        case .stopSession:
            guard let sid = request.sessionID else {
                return fail(request.requestID, "validationFailed", "Missing sessionID")
            }
            lock.lock()
            guard let currentID = activeSessionID, currentID == sid else {
                cancelRequestedSessionIDs.insert(sid)
                if cancelRequestedSessionIDs.count > 64 { cancelRequestedSessionIDs.removeFirst() }
                lock.unlock()
                return WindowsIPCResponse(requestID: request.requestID, ok: true)
            }
            guard let owner = activeOwner, isSameOwner(owner, client) else {
                lock.unlock()
                return fail(request.requestID, "trustVerificationFailed", "Сессия принадлежит другому пользователю")
            }
            cancelRequestedSessionIDs.insert(sid)
            activePhase = .stopping
            lock.unlock()

            let outcome = stopAndFinalize(sessionID: sid, failureMessage: nil)
            if outcome.ok {
                return WindowsIPCResponse(requestID: request.requestID, ok: true, status: outcome.snapshot)
            }
            return WindowsIPCResponse(
                requestID: request.requestID,
                ok: false,
                status: outcome.snapshot,
                errorCategory: "stopFailed",
                errorMessage: outcome.errorMessage ?? "Не удалось остановить сессию"
            )

        case .queryStatus:
            guard let sid = request.sessionID else {
                return fail(request.requestID, "validationFailed", "Missing sessionID")
            }
            lock.lock()
            if let owner = activeOwner, activeSessionID == sid, !isSameOwner(owner, client) {
                lock.unlock()
                return fail(request.requestID, "trustVerificationFailed", "Нет доступа к сессии другого пользователя")
            }
            let isNonActiveLast = (activeSessionID != sid && lastSnapshot?.sessionID == sid)
            let savedLast = (lastSnapshot?.sessionID == sid) ? lastSnapshot : nil
            let canCheckDead = (activeSessionID == sid && activePhase != .starting && rollbackInFlightSessionID != sid)
            lock.unlock()

            let backendSnap = isNonActiveLast ? nil : backend.status(sessionID: sid)
            if canCheckDead,
               let snap = backendSnap,
               snap.sessionID == sid,
               !snap.isRunning,
               !snap.phase.isActive {
                switch finishTerminatedSession(sessionID: sid) {
                case .finished(let final):
                    return WindowsIPCResponse(requestID: request.requestID, ok: true, status: final ?? snap)
                case .timedOut(let stoppingSnap):
                    return WindowsIPCResponse(
                        requestID: request.requestID,
                        ok: true,
                        status: stoppingSnap ?? SessionStatusSnapshot(sessionID: sid, phase: .stopping, isRunning: true)
                    )
                }
            }
            lock.lock()
            let reconciled = reconcileSnapshotLocked(targetSessionID: sid, candidate: backendSnap ?? savedLast ?? ((lastSnapshot?.sessionID == sid) ? lastSnapshot : nil))
            lock.unlock()

            if let snap = reconciled {
                return WindowsIPCResponse(requestID: request.requestID, ok: true, status: snap)
            }
            return WindowsIPCResponse(
                requestID: request.requestID,
                ok: true,
                status: SessionStatusSnapshot(sessionID: sid, phase: .stopped, isRunning: false)
            )

        case .queryActiveSession:
            lock.lock()
            guard let currentID = activeSessionID, let owner = activeOwner else {
                let w = startupWarnings
                lock.unlock()
                return WindowsIPCResponse(requestID: request.requestID, ok: true, status: nil, warnings: w.isEmpty ? nil : w)
            }
            guard isSameOwner(owner, client) else {
                // Never disclose another user's active session metadata.
                lock.unlock()
                return WindowsIPCResponse(requestID: request.requestID, ok: true, status: nil)
            }
            let savedLast = (lastSnapshot?.sessionID == currentID) ? lastSnapshot : nil
            let canCheckDead = (activePhase != .starting && rollbackInFlightSessionID != currentID)
            let w = startupWarnings
            lock.unlock()

            let backendSnap = backend.status(sessionID: currentID)
            if canCheckDead,
               let snap = backendSnap,
               snap.sessionID == currentID,
               !snap.isRunning,
               !snap.phase.isActive {
                _ = finishTerminatedSession(sessionID: currentID)
                lock.lock()
                let updatedWarnings = startupWarnings
                lock.unlock()
                return WindowsIPCResponse(requestID: request.requestID, ok: true, status: nil, warnings: updatedWarnings.isEmpty ? nil : updatedWarnings)
            }
            lock.lock()
            let reconciled = reconcileSnapshotLocked(targetSessionID: currentID, candidate: backendSnap ?? savedLast)
            lock.unlock()
            return WindowsIPCResponse(requestID: request.requestID, ok: true, status: reconciled, warnings: w.isEmpty ? nil : w)

        case .claimActiveSession:
            guard let sid = request.sessionID else {
                return fail(request.requestID, "validationFailed", "Missing sessionID")
            }
            lock.lock()
            guard let currentID = activeSessionID, currentID == sid, let owner = activeOwner else {
                lock.unlock()
                return fail(request.requestID, "validationFailed", "Активная сессия не найдена")
            }
            guard isSameOwner(owner, client) else {
                lock.unlock()
                return fail(request.requestID, "trustVerificationFailed", "Нельзя присвоить сессию другого пользователя")
            }
            activeOwner = storedOwner(from: client)
            let savedLast = (lastSnapshot?.sessionID == currentID) ? lastSnapshot : nil
            lock.unlock()

            let backendSnap = backend.status(sessionID: currentID)
            lock.lock()
            let reconciled = reconcileSnapshotLocked(targetSessionID: currentID, candidate: backendSnap ?? savedLast)
            lock.unlock()
            if let snap = reconciled {
                return WindowsIPCResponse(requestID: request.requestID, ok: true, status: snap)
            }
            return fail(request.requestID, "validationFailed", "Статус сессии недоступен")

        case .submitAuthChallenge:
            guard let payload = request.payload else {
                return fail(request.requestID, "validationFailed", "Missing submitAuthChallenge payload")
            }
            let decoded: AuthFormChallengeResponse
            do {
                decoded = try JSONDecoder().decode(AuthFormChallengeResponse.self, from: payload)
            } catch {
                return fail(request.requestID, "validationFailed", "Malformed submitAuthChallenge payload: \(error.localizedDescription)")
            }
            lock.lock()
            guard let currentID = activeSessionID, currentID == decoded.sessionID, let owner = activeOwner else {
                lock.unlock()
                return fail(request.requestID, "validationFailed", "Активная сессия не найдена")
            }
            guard isSameOwner(owner, client) else {
                lock.unlock()
                return fail(request.requestID, "trustVerificationFailed", "Нет доступа к сессии другого пользователя")
            }
            lock.unlock()

            switch backend.submitAuthChallenge(decoded) {
            case .success:
                return WindowsIPCResponse(requestID: request.requestID, ok: true)
            case .failure(let err):
                return fail(request.requestID, Self.errorCategory(for: err), err.displayMessage)
            }
        }
    }

    public func handleBackendSessionTerminated(sessionID: UUID) {
        _ = finishTerminatedSession(sessionID: sessionID)
    }

    @discardableResult
    public func stopActiveForShutdown() -> Result<Void, VPNError> {
        lock.lock()
        let sid = activeSessionID
        if let sid {
            cancelRequestedSessionIDs.insert(sid)
            activePhase = .stopping
        }
        lock.unlock()
        guard let sid else { return .success(()) }
        let outcome = stopAndFinalize(sessionID: sid, failureMessage: nil)
        return outcome.ok ? .success(()) : .failure(.stopFailed(outcome.errorMessage ?? "Не удалось остановить активную сессию при завершении службы"))
    }

    /// Clamps snapshots during active `.starting` or `.stopping`/rollback phases so callers never
    /// observe a premature `.connected` during slow `applyPolicy` or a stale snapshot of another session.
    private func reconcileSnapshotLocked(targetSessionID sid: UUID, candidate: SessionStatusSnapshot?) -> SessionStatusSnapshot? {
        let validCandidate = (candidate?.sessionID == sid) ? candidate : nil
        if activeSessionID == sid {
            if rollbackInFlightSessionID == sid || activePhase == .stopping {
                return SessionStatusSnapshot(
                    sessionID: sid,
                    phase: .stopping,
                    isRunning: true,
                    interfaceName: validCandidate?.interfaceName,
                    ipAddress: validCandidate?.ipAddress,
                    routingMode: validCandidate?.routingMode ?? .serverDefault
                )
            }
            if activePhase == .starting {
                let effectivePhase: HelperSessionPhase = (validCandidate?.phase == .authenticating || validCandidate?.pendingAuthChallenge != nil) ? .authenticating : .starting
                return SessionStatusSnapshot(
                    sessionID: sid,
                    phase: effectivePhase,
                    isRunning: true,
                    interfaceName: validCandidate?.interfaceName,
                    ipAddress: validCandidate?.ipAddress,
                    routingMode: validCandidate?.routingMode ?? .serverDefault,
                    pendingAuthChallenge: validCandidate?.pendingAuthChallenge
                )
            }
        }
        return validCandidate
    }

    private func isCancelRequested(sessionID: UUID) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelRequestedSessionIDs.contains(sessionID) || activeSessionID != sessionID
    }

    private struct StopOutcome {
        let ok: Bool
        let snapshot: SessionStatusSnapshot?
        let errorMessage: String?
    }

    private enum FinalizeOutcome {
        case finished(SessionStatusSnapshot?)
        case timedOut(SessionStatusSnapshot?)
    }

    /// Unified stop path for manual disconnect, start/apply failure, late cancel, and SCM shutdown.
    /// Keeps ownership intact while backend transport is still running or rollback wait times out.
    private func stopAndFinalize(sessionID sid: UUID, failureMessage: String?) -> StopOutcome {
        lock.lock()
        if activeSessionID == sid {
            cancelRequestedSessionIDs.insert(sid)
            activePhase = .stopping
        }
        lock.unlock()

        let stopStart = Date()
        let stopRes = backend.stop(sessionID: sid)
        let transportStopMs = Int((Date().timeIntervalSince(stopStart) * 1000.0).rounded())
        if case .failure(let err) = stopRes {
            lock.lock()
            let alreadyFinished = activeSessionID != sid && lastSnapshot?.sessionID == sid
                && lastSnapshot?.isRunning == false
            let savedLast = alreadyFinished ? lastSnapshot : nil
            lock.unlock()
            let snap = savedLast ?? backend.status(sessionID: sid)
            if alreadyFinished || snap?.isRunning == false {
                switch finishTerminatedSession(sessionID: sid, transportStopMs: transportStopMs) {
                case .finished(let final):
                    return StopOutcome(ok: failureMessage == nil, snapshot: final ?? snap, errorMessage: failureMessage)
                case .timedOut(let stoppingSnap):
                    let combined = failureMessage.map { "\($0); Таймаут ожидания завершения отката сети" } ?? "Таймаут ожидания завершения отката сети"
                    return StopOutcome(ok: false, snapshot: stoppingSnap, errorMessage: combined)
                }
            }
            // Keep activeSessionID and activeOwner intact so caller can retry or inspect status!
            let combined = failureMessage.map { "\($0); \(err.displayMessage)" } ?? err.displayMessage
            return StopOutcome(ok: false, snapshot: snap, errorMessage: combined)
        }
        switch finishTerminatedSession(sessionID: sid, transportStopMs: transportStopMs) {
        case .finished(let final):
            return StopOutcome(ok: true, snapshot: final, errorMessage: failureMessage)
        case .timedOut(let stoppingSnap):
            let combined = failureMessage.map { "\($0); Таймаут ожидания завершения отката сети" } ?? "Таймаут ожидания завершения отката сети"
            return StopOutcome(ok: false, snapshot: stoppingSnap, errorMessage: combined)
        }
    }

    /// Cleanup and release ownership strictly once per session, executing rollback OUTSIDE `lock`.
    private func finishTerminatedSession(sessionID: UUID, transportStopMs: Int = 0) -> FinalizeOutcome {
        var waitGroup: DispatchGroup?
        var ownerSID = ""
        lock.lock()
        if rollbackInFlightSessionID == sessionID, let existingGroup = rollbackWaitGroup {
            waitGroup = existingGroup
            lock.unlock()
            let waitRes = existingGroup.wait(timeout: .now() + rollbackWaitTimeoutSeconds)
            lock.lock()
            defer { lock.unlock() }
            if waitRes == .timedOut {
                let stoppingSnap = SessionStatusSnapshot(sessionID: sessionID, phase: .stopping, isRunning: true)
                return .timedOut(stoppingSnap)
            }
            return .finished(lastSnapshot?.sessionID == sessionID ? lastSnapshot : nil)
        }
        guard activeSessionID == sessionID else {
            let snap = lastSnapshot?.sessionID == sessionID ? lastSnapshot : nil
            lock.unlock()
            return .finished(snap)
        }
        ownerSID = activeOwner?.sid ?? ""
        let group = DispatchGroup()
        group.enter()
        rollbackInFlightSessionID = sessionID
        rollbackWaitGroup = group
        waitGroup = group
        lock.unlock()

        defer {
            group.leave()
        }

        let terminal = backend.status(sessionID: sessionID)
        let rollbackStart = Date()
        let warnings = networkApplier.rollbackSession(sessionID: sessionID, owner: .windowsSID(ownerSID))
        let rollbackMs = Int((Date().timeIntervalSince(rollbackStart) * 1000.0).rounded())
        var cleanup = warnings
        if let warning = terminal?.cleanupWarning { cleanup.insert(warning, at: 0) }

        lock.lock()
        defer { lock.unlock() }
        storedLastStopTimings = WindowsStopTimings(transportStopMs: transportStopMs, rollbackMs: rollbackMs)
        let snap = SessionStatusSnapshot(
            sessionID: sessionID,
            phase: terminal?.phase == .failed ? .failed : .stopped,
            isRunning: false,
            exitCode: terminal?.exitCode,
            errorCategory: terminal?.errorCategory,
            errorMessage: terminal?.errorMessage,
            cleanupWarning: cleanup.isEmpty ? nil : cleanup.joined(separator: " "),
            routingMode: terminal?.routingMode ?? lastSnapshot?.routingMode ?? .serverDefault,
            conflictDetails: terminal?.conflictDetails ?? []
        )
        lastSnapshot = snap
        if activeSessionID == sessionID {
            activeSessionID = nil
            activeOwner = nil
            activePhase = snap.phase
        }
        cancelRequestedSessionIDs.remove(sessionID)
        if rollbackInFlightSessionID == sessionID {
            rollbackInFlightSessionID = nil
            rollbackWaitGroup = nil
        }
        _ = waitGroup
        return .finished(snap)
    }

    private func storedOwner(from client: WindowsClientIdentity) -> WindowsClientIdentity {
        WindowsClientIdentity(pid: client.pid, sid: client.sid, logonLUID: client.logonLUID, impersonationToken: nil)
    }

    private func reconcileStaleSessionIfDead(sessionID existingID: UUID) -> Bool {
        lock.lock()
        guard activeSessionID == existingID,
              activePhase != .starting,
              rollbackInFlightSessionID != existingID else {
            lock.unlock()
            return false
        }
        lock.unlock()

        guard let snap = backend.status(sessionID: existingID),
              snap.sessionID == existingID,
              !snap.isRunning,
              !snap.phase.isActive else {
            return false
        }

        if case .finished = finishTerminatedSession(sessionID: existingID) {
            lock.lock()
            let cleared = (activeSessionID != existingID)
            lock.unlock()
            return cleared
        }
        return false
    }

    private func failStartAfterStop(
        _ requestID: UUID,
        sessionID: UUID,
        stopOutcome: StopOutcome,
        fallbackCategory: String,
        message: String
    ) -> WindowsIPCResponse {
        lock.lock()
        let stillActive = (activeSessionID == sessionID)
        lock.unlock()
        if !stopOutcome.ok || stillActive {
            let snap = stopOutcome.snapshot ?? SessionStatusSnapshot(sessionID: sessionID, phase: .stopping, isRunning: true)
            return WindowsIPCResponse(
                requestID: requestID,
                ok: false,
                status: snap,
                errorCategory: "stopFailed",
                errorMessage: message
            )
        }
        return fail(requestID, fallbackCategory, message)
    }

    private func isSameOwner(_ a: WindowsClientIdentity, _ b: WindowsClientIdentity) -> Bool {
        !a.sid.isEmpty && a.sid == b.sid
    }

    private static func errorCategory(for error: VPNError?) -> String {
        guard let error else { return "networkError" }
        switch error {
        case .validationFailed: return "validationFailed"
        case .trustVerificationFailed: return "trustVerificationFailed"
        case .helperUnavailable: return "helperUnavailable"
        case .authenticationFailed: return "authenticationFailed"
        case .otpRequired: return "otpRequired"
        case .certificateError: return "certificateError"
        case .networkError: return "networkError"
        case .userCancelled: return "userCancelled"
        case .stopFailed: return "stopFailed"
        case .unknown: return "unknown"
        }
    }

    private func fail(_ requestID: UUID, _ category: String, _ message: String) -> WindowsIPCResponse {
        WindowsIPCResponse(
            requestID: requestID,
            ok: false,
            errorCategory: category,
            errorMessage: message
        )
    }
}
