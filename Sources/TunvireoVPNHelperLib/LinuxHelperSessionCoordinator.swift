import Foundation
import TunvireoVPNCore

/// REV-LNX-01 / REV-LNX-02 / AUD4-LNX-05: Coordinates D-Bus sender ownership with `LibOpenConnectRunner`
/// atomically from reservation (enabling cancel during `starting`/`authenticating`) through explicit
/// recovery (`ClaimActiveSession`), verifying sender existence & UID outside `stateLock` and scoping
/// termination callbacks strictly to `(sessionID, generation)`.
public final class LinuxHelperSessionCoordinator: @unchecked Sendable {
    public struct SessionBinding: Equatable, Sendable {
        public let sessionID: UUID
        public let generation: UUID
        public let uid: uid_t
        public var sender: String?
    }

    public enum DBusSenderProbeResult: Equatable, Sendable {
        case alive
        case absent
        case uncertain
    }

    public typealias SenderOwnershipProbe = @Sendable (_ sender: String, _ expectedUID: uid_t) -> DBusSenderProbeResult

    public let runner: LibOpenConnectRunner
    private let stateLock = NSLock()
    private var boundSession: SessionBinding?
    private var vanishEpoch: UInt64 = 0
    private var vanishedCounts: [String: UInt64] = [:]
    private let senderOwnershipProbe: SenderOwnershipProbe?

    public init(
        runner: LibOpenConnectRunner,
        senderOwnershipProbe: SenderOwnershipProbe? = nil
    ) {
        self.runner = runner
        self.senderOwnershipProbe = senderOwnershipProbe
        self.runner.onSessionTerminated = { [weak self] sessionID, generation in
            self?.clearBinding(sessionID: sessionID, generation: generation)
        }
    }

    public convenience init(
        runner: LibOpenConnectRunner,
        senderAliveProbe: (@Sendable (String) -> Bool)?
    ) {
        if let senderAliveProbe {
            self.init(runner: runner, senderOwnershipProbe: { sender, _ in
                senderAliveProbe(sender) ? .alive : .absent
            })
        } else {
            self.init(runner: runner, senderOwnershipProbe: nil)
        }
    }

    public func currentBinding() -> SessionBinding? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return boundSession
    }

    /// REV-LNX-01 / AUD4-LNX-05: Verifies sender outside `stateLock`, atomically reserves
    /// `(sessionID, generation, uid, sender)` BEFORE calling blocking `runner.startSession(...)`,
    /// and clears strictly matching `(sessionID, generation)` on failure or exit.
    public func handleStart(
        request: TypedConnectRequest,
        credentials: TypedCredentials,
        callerUID: uid_t,
        sender: String
    ) -> (ok: Bool, snapshot: SessionStatusSnapshot, errorMessage: String?) {
        guard !sender.isEmpty else {
            let err = VPNError.helperUnavailable("Отсутствует идентификатор отправителя D-Bus")
            return (false, SessionStatusSnapshot(sessionID: request.sessionID, phase: .failed, isRunning: false, errorCategory: "helper", errorMessage: err.displayMessage), err.displayMessage)
        }

        stateLock.lock()
        let preVanishCount = vanishedCounts[sender] ?? 0
        let preEpoch = vanishEpoch
        stateLock.unlock()

        if let probe = senderOwnershipProbe {
            let probeResult = probe(sender, callerUID)
            if probeResult != .alive {
                let msg = (probeResult == .absent)
                    ? "Клиент D-Bus отключился до начала запуска сеанса"
                    : "Не удалось подтвердить состояние клиента D-Bus перед запуском сеанса"
                let err = VPNError.helperUnavailable(msg)
                return (false, SessionStatusSnapshot(sessionID: request.sessionID, phase: .failed, isRunning: false, errorCategory: "helper", errorMessage: err.displayMessage), err.displayMessage)
            }
        }

        let generation = UUID()
        stateLock.lock()
        if vanishEpoch != preEpoch || (vanishedCounts[sender] ?? 0) != preVanishCount {
            stateLock.unlock()
            let err = VPNError.helperUnavailable("Клиент D-Bus отключился во время запуска сеанса")
            return (false, SessionStatusSnapshot(sessionID: request.sessionID, phase: .failed, isRunning: false, errorCategory: "helper", errorMessage: err.displayMessage), err.displayMessage)
        }
        if boundSession != nil {
            stateLock.unlock()
            let err = VPNError.unknown("Другой управляемый сеанс VPN уже запущен")
            return (false, SessionStatusSnapshot(sessionID: request.sessionID, phase: .failed, isRunning: false, errorCategory: "unknown", errorMessage: err.displayMessage), err.displayMessage)
        }
        boundSession = SessionBinding(
            sessionID: request.sessionID,
            generation: generation,
            uid: callerUID,
            sender: sender
        )
        stateLock.unlock()

        let result = runner.startSession(
            request: request,
            credentials: credentials,
            ownerUID: callerUID,
            sessionGeneration: generation
        )
        if !result.ok {
            // Clear ONLY this exact reservation; never clobber a newer generation.
            clearBinding(sessionID: request.sessionID, generation: generation)
        }
        return result
    }

    /// REV-LNX-01: Original sender can stop/cancel its session on ALL phases (`starting`,
    /// `authenticating`, `connected`, `stopping`).
    public func handleStop(
        sessionID: UUID,
        callerUID: uid_t,
        sender: String
    ) -> (ok: Bool, errorMessage: String?) {
        guard !sender.isEmpty else {
            return (false, "Отсутствует идентификатор отправителя D-Bus")
        }

        stateLock.lock()
        let binding = boundSession
        stateLock.unlock()

        if let binding, binding.sessionID == sessionID {
            guard binding.uid == callerUID else {
                return (false, "Доступ к чужому сеансу запрещён")
            }
            guard binding.sender == sender else {
                return (false, "Отправитель D-Bus не привязан к активному сеансу; выполните ClaimActiveSession для восстановления управления.")
            }
            let result = runner.stopSession(sessionID: sessionID, callerUID: callerUID)
            if result.ok {
                clearBinding(sessionID: sessionID, generation: binding.generation)
            }
            return result
        }

        if let binding, binding.sessionID != sessionID {
            guard binding.uid == callerUID else {
                return (false, "Доступ к чужому сеансу запрещён")
            }
            return (false, "Запрошенный сеанс не совпадает с активным")
        }

        // No reserved binding -> check runner directly (handles already-stopped idempotency or unowned active guard)
        let statusCheck = runner.queryStatus(sessionID: sessionID, callerUID: callerUID)
        if let err = statusCheck.errorMessage {
            return (false, err)
        }
        if statusCheck.snapshot?.isRunning == true {
            return (false, "Отправитель D-Bus не привязан к активному сеансу; выполните ClaimActiveSession для восстановления управления.")
        }
        return runner.stopSession(sessionID: sessionID, callerUID: callerUID)
    }

    public func handleQueryStatus(
        sessionID: UUID,
        callerUID: uid_t,
        sender: String
    ) -> (snapshot: SessionStatusSnapshot?, errorMessage: String?) {
        guard !sender.isEmpty else {
            return (nil, "Отсутствует идентификатор отправителя D-Bus")
        }

        stateLock.lock()
        let binding = boundSession
        stateLock.unlock()

        if let binding, binding.sessionID == sessionID {
            guard binding.uid == callerUID else {
                return (nil, "Доступ к чужому сеансу запрещён")
            }
            guard binding.sender == sender else {
                return (nil, "Отправитель D-Bus не привязан к активному сеансу; выполните ClaimActiveSession для восстановления управления.")
            }
            let res = runner.queryStatus(sessionID: sessionID, callerUID: callerUID)
            if let err = res.errorMessage {
                return (nil, err)
            }
            // If runner has not yet published activeSessionID (right before startSession reserves slot), report starting.
            if let snap = res.snapshot, !snap.isRunning {
                return (SessionStatusSnapshot(sessionID: sessionID, phase: .starting, isRunning: true), nil)
            }
            return res
        }

        let res = runner.queryStatus(sessionID: sessionID, callerUID: callerUID)
        if let err = res.errorMessage {
            return (nil, err)
        }
        if res.snapshot?.isRunning == true {
            return (nil, "Отправитель D-Bus не привязан к активному сеансу; выполните ClaimActiveSession для восстановления управления.")
        }
        return res
    }

    /// REV-LNX-02: Strictly READ-ONLY! Never transfers or clears sender ownership.
    public func handleQueryActive(
        callerUID: uid_t,
        sender: String
    ) -> (snapshot: SessionStatusSnapshot?, errorMessage: String?) {
        guard !sender.isEmpty else {
            return (nil, "Отсутствует идентификатор отправителя D-Bus")
        }
        let result = runner.queryActiveSession(callerUID: callerUID)
        if let err = result.errorMessage {
            return (nil, err)
        }
        if let snap = result.snapshot {
            return (snap, nil)
        }
        // Reflect reserved pre-connect binding for the same UID read-only without exposing other UIDs.
        stateLock.lock()
        let binding = boundSession
        stateLock.unlock()
        if let binding {
            guard binding.uid == callerUID else {
                return (nil, "Активный сеанс принадлежит другому пользователю")
            }
            return (SessionStatusSnapshot(sessionID: binding.sessionID, phase: .starting, isRunning: true), nil)
        }
        return (nil, nil)
    }

    /// REV-LNX-02 / AUD4-LNX-05: Explicit ownership recovery requiring separate polkit action
    /// (`com.fedoseenkoff.tunvireovpn.recover`). Refuses takeover while previous owner is alive
    /// or uncertain. D-Bus probes run outside `stateLock`. The final commit checks
    /// the vanish counter and binding under `stateLock`, then validates the runner
    /// generation while its lock is held. Runner termination callbacks run outside that lock.
    public func handleClaimActive(
        sessionID: UUID,
        callerUID: uid_t,
        sender: String
    ) -> (ok: Bool, snapshot: SessionStatusSnapshot?, errorMessage: String?) {
        guard !sender.isEmpty else {
            return (false, nil, "Отсутствует идентификатор отправителя D-Bus")
        }

        stateLock.lock()
        let initialVanishCount = vanishedCounts[sender] ?? 0
        let initialEpoch = vanishEpoch
        stateLock.unlock()

        if let probe = senderOwnershipProbe {
            let callerState = probe(sender, callerUID)
            if callerState != .alive {
                let msg = (callerState == .absent)
                    ? "Клиент D-Bus отключился во время восстановления управления"
                    : "Не удалось подтвердить наличие клиента D-Bus; передача управления отклонена."
                return (false, nil, msg)
            }
        }

        // Snapshot current binding outside the probe/runner lock window.
        stateLock.lock()
        let snapshotBinding = boundSession
        stateLock.unlock()

        if let binding = snapshotBinding, binding.sessionID == sessionID {
            guard binding.uid == callerUID else {
                return (false, nil, "Доступ к чужому сеансу запрещён")
            }
            if let currentOwner = binding.sender, currentOwner != sender {
                // Only proven `.absent` allows takeover; `.alive` or `.uncertain` MUST refuse!
                let prevState = senderOwnershipProbe?(currentOwner, binding.uid) ?? .alive
                if prevState != .absent {
                    let msg = (prevState == .alive)
                        ? "Активным сеансом уже управляет другой запущенный экземпляр клиента."
                        : "Не удалось подтвердить завершение прежнего владельца D-Bus; передача управления отклонена."
                    return (false, nil, msg)
                }
            }
        }

        let activeRes = runner.queryActiveSession(callerUID: callerUID)
        if let err = activeRes.errorMessage {
            return (false, nil, err)
        }

        // Re-verify caller sender still exists & matches UID right before committing transfer.
        if let probe = senderOwnershipProbe {
            let finalCallerState = probe(sender, callerUID)
            if finalCallerState != .alive {
                let msg = (finalCallerState == .absent)
                    ? "Клиент D-Bus отключился до завершения передачи управления"
                    : "Не удалось повторно подтвердить клиента D-Bus перед передачей управления."
                return (false, nil, msg)
            }
        }

        stateLock.lock()
        defer { stateLock.unlock() }

        if vanishEpoch != initialEpoch || (vanishedCounts[sender] ?? 0) != initialVanishCount {
            return (false, nil, "Клиент D-Bus отключился (NameOwnerChanged) во время восстановления управления")
        }

        guard let binding = boundSession, binding == snapshotBinding,
              binding.sessionID == sessionID, binding.uid == callerUID else {
            return (false, nil, "Привязка активного сеанса изменилась; повторите восстановление.")
        }
        guard let snapshot = runner.withActiveSession(
            sessionID: sessionID, generation: binding.generation, callerUID: callerUID,
            { snapshot in
                boundSession?.sender = sender
                return snapshot
            }
        ) else {
            return (false, nil, "Активный сеанс завершился или изменился.")
        }
        return (true, snapshot, nil)
    }

    /// Marks the bound owner vanished without stopping the active VPN tunnel so recovery can claim it later.
    public func handleClientVanished(sender: String) {
        guard !sender.isEmpty else { return }
        stateLock.lock()
        vanishedCounts[sender, default: 0] &+= 1
        if vanishedCounts.count > 1024 {
            vanishEpoch &+= 1
            vanishedCounts.removeAll()
        }
        if boundSession?.sender == sender {
            boundSession?.sender = nil
        }
        stateLock.unlock()
    }

    public func handleShutdownSignal() -> LibOpenConnectRunner.ServiceShutdownResult {
        let result = runner.shutdownActiveSessionForServiceExit(timeoutSeconds: 8.0)
        stateLock.lock()
        boundSession = nil
        stateLock.unlock()
        return result
    }

    public func handleSubmitAuthChallenge(
        response: AuthFormChallengeResponse,
        callerUID: uid_t,
        sender: String
    ) -> (ok: Bool, errorMessage: String?) {
        guard !sender.isEmpty else {
            return (false, "Отсутствует идентификатор отправителя D-Bus")
        }
        stateLock.lock()
        let binding = boundSession
        stateLock.unlock()
        guard let binding, binding.sessionID == response.sessionID else {
            return (false, "Активный сеанс не найден")
        }
        guard binding.uid == callerUID else {
            return (false, "Доступ к чужому сеансу запрещён")
        }
        guard binding.sender == sender else {
            return (false, "Отправитель D-Bus не привязан к активному сеансу")
        }
        return runner.submitAuthChallenge(response: response, callerUID: callerUID)
    }

    private func clearBinding(sessionID: UUID, generation: UUID?) {
        stateLock.lock()
        if let current = boundSession, current.sessionID == sessionID {
            if generation == nil || current.generation == generation {
                boundSession = nil
            }
        }
        stateLock.unlock()
    }
}
