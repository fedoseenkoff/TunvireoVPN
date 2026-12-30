#if os(Linux)
import Foundation
import Glibc
import CLinuxDBus
import OpenConnectCore
import OpenConnectHelperLib

private func logHelperStderr(_ message: String) {
    let line = message + "\n"
    line.withCString { ptr in
        _ = write(STDERR_FILENO, ptr, strlen(ptr))
    }
}

private final class LinuxHelperCore: @unchecked Sendable {
    let runner = LibOpenConnectRunner(
        coexistenceApplier: CoexistenceNetworkApplier(
            executor: LinuxCoexistenceSystemExecutor(),
            journal: HelperNetworkJournalStore(filePath: HelperNetworkJournalStore.defaultJournalPath, expectedOwnerUID: 0)
        ),
        dnsPrerequisite: { LinuxDNSConfigInspector().validateSystemResolverReady() }
    )
    let coordinator: LinuxHelperSessionCoordinator
    let connectQueue = DispatchQueue(label: "com.fedoseenkoff.TunvireoVPN.linuxhelper.connect", qos: .userInitiated)
    let controlQueue = DispatchQueue(label: "com.fedoseenkoff.TunvireoVPN.linuxhelper.control", qos: .userInitiated)

    init() {
        // AUD4-LNX-05: Wire live D-Bus sender/UID verification into the production helper coordinator.
        self.coordinator = LinuxHelperSessionCoordinator(
            runner: runner,
            senderOwnershipProbe: { sender, expectedUID in
                let rc = sender.withCString { ptr in
                    oc_dbus_server_verify_sender_uid(ptr, UInt32(expectedUID))
                }
                switch rc {
                case 1: return .alive
                case 0: return .absent
                default: return .uncertain
                }
            }
        )
    }

    func stopActiveSessionForShutdown() {
        let result = coordinator.handleShutdownSignal()
        if !result.warnings.isEmpty {
            logHelperStderr("TunvireoVPNLinuxHelper shutdown warning: \(result.warnings.joined(separator: " "))")
        }
        if let err = result.errorMessage {
            logHelperStderr("TunvireoVPNLinuxHelper shutdown error: \(err)")
        }
    }
}

private final class ReplyBox: @unchecked Sendable {
    let fn: oc_dbus_reply_fn
    let ctx: UnsafeMutableRawPointer?
    init(_ fn: oc_dbus_reply_fn, _ ctx: UnsafeMutableRawPointer?) {
        self.fn = fn
        self.ctx = ctx
    }
    func send(ok: Bool, payload: String = "", error: String = "") {
        payload.withCString { pPtr in
            error.withCString { ePtr in
                fn(ctx, ok ? 1 : 0, pPtr, ePtr)
            }
        }
    }
}

private final class CredsBufferBox: @unchecked Sendable {
    var bytes: [UInt8]
    init(_ bytes: [UInt8]) { self.bytes = bytes }
    func wipe() {
        guard !bytes.isEmpty else { return }
        bytes.withUnsafeMutableBytes { raw in
            if let base = raw.baseAddress {
                explicit_bzero(base, raw.count)
            }
        }
        bytes.removeAll(keepingCapacity: false)
    }
}

private let core = LinuxHelperCore()
_ = core.runner.runStaleCertCleanup()
_ = core.runner.recoverAbandonedNetworkJournal()

private var handlers = oc_dbus_server_handlers()
handlers.ctx = Unmanaged.passUnretained(core).toOpaque()

handlers.on_start = { rawCtx, callerUID, senderPtr, reqJSONPtr, credsJSONPtr, replyFn, replyCtx in
    guard let rawCtx, let replyFn, let reqJSONPtr, let credsJSONPtr else { return }
    let svc = Unmanaged<LinuxHelperCore>.fromOpaque(rawCtx).takeUnretainedValue()
    let sender = senderPtr.map { String(cString: $0) } ?? ""
    let reqLen = strnlen(reqJSONPtr, Int(OC_DBUS_MAX_REQUEST_JSON_BYTES) + 1)
    let credsLen = strnlen(credsJSONPtr, Int(OC_DBUS_MAX_CREDENTIALS_JSON_BYTES) + 1)
    let box = ReplyBox(replyFn, replyCtx)

    guard reqLen <= Int(OC_DBUS_MAX_REQUEST_JSON_BYTES),
          credsLen <= Int(OC_DBUS_MAX_CREDENTIALS_JSON_BYTES) else {
        box.send(ok: false, error: "Превышен допустимый размер запроса D-Bus")
        return
    }

    let reqBytes = Array(UnsafeBufferPointer(start: UnsafeRawPointer(reqJSONPtr).assumingMemoryBound(to: UInt8.self), count: reqLen))
    let credsBox = CredsBufferBox(Array(UnsafeBufferPointer(start: UnsafeRawPointer(credsJSONPtr).assumingMemoryBound(to: UInt8.self), count: credsLen)))

    svc.connectQueue.async {
        defer { credsBox.wipe() }
        let decoder = JSONDecoder()
        guard let req = try? decoder.decode(TypedConnectRequest.self, from: Data(reqBytes)),
              let creds = try? decoder.decode(TypedCredentials.self, from: Data(credsBox.bytes)) else {
            box.send(ok: false, error: "Некорректный формат запроса D-Bus")
            return
        }
        // REV-LNX-01: Reserves (sessionID, generation, uid, sender) BEFORE blocking startSession.
        let result = svc.coordinator.handleStart(
            request: req,
            credentials: creds,
            callerUID: uid_t(callerUID),
            sender: sender
        )
        let snapJSON = (try? JSONEncoder().encode(result.snapshot)).flatMap { String(data: $0, encoding: .utf8) } ?? ""
        box.send(ok: result.ok, payload: snapJSON, error: result.errorMessage ?? "")
    }
}

handlers.on_stop = { rawCtx, callerUID, senderPtr, sidPtr, replyFn, replyCtx in
    guard let rawCtx, let replyFn, let sidPtr else { return }
    let svc = Unmanaged<LinuxHelperCore>.fromOpaque(rawCtx).takeUnretainedValue()
    let sender = senderPtr.map { String(cString: $0) } ?? ""
    let sidStr = String(cString: sidPtr)
    let box = ReplyBox(replyFn, replyCtx)

    svc.controlQueue.async {
        guard let uuid = UUID(uuidString: sidStr) else {
            box.send(ok: false, error: "Некорректный идентификатор сеанса")
            return
        }
        let result = svc.coordinator.handleStop(sessionID: uuid, callerUID: uid_t(callerUID), sender: sender)
        box.send(ok: result.ok, error: result.errorMessage ?? "")
    }
}

handlers.on_query_status = { rawCtx, callerUID, senderPtr, sidPtr, replyFn, replyCtx in
    guard let rawCtx, let replyFn, let sidPtr else { return }
    let svc = Unmanaged<LinuxHelperCore>.fromOpaque(rawCtx).takeUnretainedValue()
    let sender = senderPtr.map { String(cString: $0) } ?? ""
    let sidStr = String(cString: sidPtr)
    let box = ReplyBox(replyFn, replyCtx)

    svc.controlQueue.async {
        guard let uuid = UUID(uuidString: sidStr) else {
            box.send(ok: false, error: "Некорректный идентификатор сеанса")
            return
        }
        let result = svc.coordinator.handleQueryStatus(sessionID: uuid, callerUID: uid_t(callerUID), sender: sender)
        if let err = result.errorMessage {
            box.send(ok: false, error: err)
            return
        }
        let json = result.snapshot.flatMap { try? JSONEncoder().encode($0) }.flatMap { String(data: $0, encoding: .utf8) } ?? ""
        box.send(ok: true, payload: json)
    }
}

handlers.on_query_active = { rawCtx, callerUID, senderPtr, replyFn, replyCtx in
    guard let rawCtx, let replyFn else { return }
    let svc = Unmanaged<LinuxHelperCore>.fromOpaque(rawCtx).takeUnretainedValue()
    let sender = senderPtr.map { String(cString: $0) } ?? ""
    let box = ReplyBox(replyFn, replyCtx)

    svc.controlQueue.async {
        // REV-LNX-02: Strictly read-only — never transfers sender ownership.
        let result = svc.coordinator.handleQueryActive(callerUID: uid_t(callerUID), sender: sender)
        if let err = result.errorMessage {
            box.send(ok: false, error: err)
            return
        }
        let json = result.snapshot.flatMap { try? JSONEncoder().encode($0) }.flatMap { String(data: $0, encoding: .utf8) } ?? ""
        box.send(ok: true, payload: json)
    }
}

handlers.on_claim_active = { rawCtx, callerUID, senderPtr, sidPtr, replyFn, replyCtx in
    guard let rawCtx, let replyFn, let sidPtr else { return }
    let svc = Unmanaged<LinuxHelperCore>.fromOpaque(rawCtx).takeUnretainedValue()
    let sender = senderPtr.map { String(cString: $0) } ?? ""
    let sidStr = String(cString: sidPtr)
    let box = ReplyBox(replyFn, replyCtx)

    svc.controlQueue.async {
        guard let uuid = UUID(uuidString: sidStr) else {
            box.send(ok: false, error: "Некорректный идентификатор сеанса")
            return
        }
        // REV-LNX-02: Explicit ownership recovery (protected by polkit recover action).
        let result = svc.coordinator.handleClaimActive(sessionID: uuid, callerUID: uid_t(callerUID), sender: sender)
        let json = result.snapshot.flatMap { try? JSONEncoder().encode($0) }.flatMap { String(data: $0, encoding: .utf8) } ?? ""
        box.send(ok: result.ok, payload: json, error: result.errorMessage ?? "")
    }
}

handlers.on_health = { rawCtx, _, _, replyFn, replyCtx in
    guard let rawCtx, let replyFn else { return }
    let svc = Unmanaged<LinuxHelperCore>.fromOpaque(rawCtx).takeUnretainedValue()
    let version = svc.runner.libraryVersion()
    let box = ReplyBox(replyFn, replyCtx)
    box.send(ok: true, payload: "TunvireoVPNLinuxHelper OK (libopenconnect \(version); \(VPNHelperConstants.baseHelperCapabilitiesToken))")
}

handlers.on_submit_auth_challenge = { rawCtx, callerUID, senderPtr, sidPtr, respJSONPtr, replyFn, replyCtx in
    guard let rawCtx, let replyFn, let sidPtr, let respJSONPtr else { return }
    let svc = Unmanaged<LinuxHelperCore>.fromOpaque(rawCtx).takeUnretainedValue()
    let sender = senderPtr.map { String(cString: $0) } ?? ""
    let sidStr = String(cString: sidPtr)
    let respLen = strnlen(respJSONPtr, Int(OC_DBUS_MAX_REQUEST_JSON_BYTES) + 1)
    let box = ReplyBox(replyFn, replyCtx)
    guard respLen <= Int(OC_DBUS_MAX_REQUEST_JSON_BYTES) else {
        box.send(ok: false, error: "Превышен допустимый размер ответа формы аутентификации")
        return
    }
    let respBox = CredsBufferBox(Array(UnsafeBufferPointer(start: UnsafeRawPointer(respJSONPtr).assumingMemoryBound(to: UInt8.self), count: respLen)))

    svc.controlQueue.async {
        defer { respBox.wipe() }
        guard let uuid = UUID(uuidString: sidStr),
              let response = try? JSONDecoder().decode(AuthFormChallengeResponse.self, from: Data(respBox.bytes)),
              response.sessionID == uuid else {
            box.send(ok: false, error: "Некорректный формат ответа формы аутентификации")
            return
        }
        let result = svc.coordinator.handleSubmitAuthChallenge(
            response: response,
            callerUID: uid_t(callerUID),
            sender: sender
        )
        box.send(ok: result.ok, error: result.errorMessage ?? "")
    }
}

handlers.on_shutdown_signal = { rawCtx in
    guard let rawCtx else { return }
    let svc = Unmanaged<LinuxHelperCore>.fromOpaque(rawCtx).takeUnretainedValue()
    svc.stopActiveSessionForShutdown()
}

handlers.on_client_vanished = { rawCtx, senderPtr in
    guard let rawCtx, let senderPtr else { return }
    let svc = Unmanaged<LinuxHelperCore>.fromOpaque(rawCtx).takeUnretainedValue()
    svc.coordinator.handleClientVanished(sender: String(cString: senderPtr))
}

let rc = oc_dbus_server_run(&handlers)
exit(rc)
#else
import Foundation
fputs("TunvireoVPNLinuxHelper is only supported on Linux.\n", stderr)
exit(1)
#endif
