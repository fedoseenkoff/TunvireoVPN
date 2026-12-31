import Foundation
import TunvireoVPNCore
import TunvireoVPNHelperLib

private final class SendableBox<T>: @unchecked Sendable {
    let value: T
    init(_ value: T) { self.value = value }
}

/// Shared service core with separated queues so long-running connect never blocks stop/status (NEW-03).
final class HelperServiceCore: @unchecked Sendable {
    let runner = LibOpenConnectRunner()
    let connectQueue = DispatchQueue(label: "com.fedoseenkoff.TunvireoVPN.helper.connect", qos: .userInitiated)
    let controlQueue = DispatchQueue(label: "com.fedoseenkoff.TunvireoVPN.helper.control", qos: .userInitiated)
    let signingQueue = DispatchQueue(label: "com.fedoseenkoff.TunvireoVPN.helper.signing", qos: .userInitiated, attributes: .concurrent)
}

/// Per-connection exported object bound to the verified XPC client's effective UID (NEW-06).
final class HelperConnectionSession: NSObject, VPNHelperXPCProtocol {
    private let core: HelperServiceCore
    private let identity: XPCClientIdentity

    init(core: HelperServiceCore, identity: XPCClientIdentity) {
        self.core = core
        self.identity = identity
    }

    func startSession(
        requestData: Data,
        credentialsData: Data,
        reply: @escaping (Bool, Data?, String?) -> Void
    ) {
        let replyBox = SendableBox(reply)
        let ownerUID = identity.uid
        core.connectQueue.async { [core] in
            let decoder = JSONDecoder()
            guard let request = try? decoder.decode(TypedConnectRequest.self, from: requestData),
                  let credentials = try? decoder.decode(TypedCredentials.self, from: credentialsData) else {
                replyBox.value(false, nil, "Некорректный формат запроса XPC")
                return
            }

            let result = core.runner.startSession(request: request, credentials: credentials, ownerUID: ownerUID)
            let snapData = try? JSONEncoder().encode(result.snapshot)
            replyBox.value(result.ok, snapData, result.errorMessage)
        }
    }

    func stopSession(sessionID: String, reply: @escaping (Bool, String?) -> Void) {
        let replyBox = SendableBox(reply)
        let callerUID = identity.uid
        core.controlQueue.async { [core] in
            guard let uuid = UUID(uuidString: sessionID) else {
                replyBox.value(false, "Некорректный идентификатор сеанса")
                return
            }
            let result = core.runner.stopSession(sessionID: uuid, callerUID: callerUID)
            replyBox.value(result.ok, result.errorMessage)
        }
    }

    func queryStatus(sessionID: String, reply: @escaping (Data?, String?) -> Void) {
        let replyBox = SendableBox(reply)
        let callerUID = identity.uid
        core.controlQueue.async { [core] in
            guard let uuid = UUID(uuidString: sessionID) else {
                replyBox.value(nil, "Некорректный идентификатор сеанса")
                return
            }
            let result = core.runner.queryStatus(sessionID: uuid, callerUID: callerUID)
            let data = result.snapshot.flatMap { try? JSONEncoder().encode($0) }
            replyBox.value(data, result.errorMessage)
        }
    }

    func queryActiveSession(reply: @escaping (Data?, String?) -> Void) {
        let replyBox = SendableBox(reply)
        let callerUID = identity.uid
        core.controlQueue.async { [core] in
            let result = core.runner.queryActiveSession(callerUID: callerUID)
            let data = result.snapshot.flatMap { try? JSONEncoder().encode($0) }
            replyBox.value(data, result.errorMessage)
        }
    }

    func healthCheck(reply: @escaping (Bool, String) -> Void) {
        let version = core.runner.libraryVersion()
        reply(true, "TunvireoVPNHelper OK (libopenconnect \(version); \(VPNHelperConstants.macOSHelperCapabilitiesToken))")
    }

    func submitAuthChallenge(responseData: Data, reply: @escaping (Bool, String?) -> Void) {
        let replyBox = SendableBox(reply)
        let callerUID = identity.uid
        core.controlQueue.async { [core] in
            guard let response = try? JSONDecoder().decode(AuthFormChallengeResponse.self, from: responseData) else {
                replyBox.value(false, "Некорректный формат ответа формы аутентификации")
                return
            }
            let result = core.runner.submitAuthChallenge(response: response, callerUID: callerUID)
            replyBox.value(result.ok, result.errorMessage)
        }
    }

    func awaitKeychainSignRequest(
        sessionID: String,
        attemptID: String,
        reply: @escaping (Data?, String?) -> Void
    ) {
        let replyBox = SendableBox(reply)
        let callerUID = identity.uid
        core.signingQueue.async { [core] in
            guard let sid = UUID(uuidString: sessionID),
                  let aid = UUID(uuidString: attemptID) else {
                replyBox.value(nil, "Некорректный идентификатор сеанса или попытки подписи")
                return
            }
            let result = core.runner.awaitKeychainSignRequest(
                sessionID: sid,
                attemptID: aid,
                callerUID: callerUID,
                waitTimeoutSeconds: 15.0
            )
            let data = result.request.flatMap { try? JSONEncoder().encode($0) }
            replyBox.value(data, result.errorMessage)
        }
    }

    func submitKeychainSignResponse(responseData: Data, reply: @escaping (Bool, String?) -> Void) {
        let replyBox = SendableBox(reply)
        let callerUID = identity.uid
        core.controlQueue.async { [core] in
            guard let response = try? JSONDecoder().decode(KeychainSignResponse.self, from: responseData) else {
                replyBox.value(false, "Некорректный формат ответа подписи Keychain")
                return
            }
            let result = core.runner.submitKeychainSignResponse(response: response, callerUID: callerUID)
            replyBox.value(result.ok, result.errorMessage)
        }
    }
}

final class HelperXPCDelegate: NSObject, NSXPCListenerDelegate {
    let core = HelperServiceCore()

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        // Strictly verify client identity, code signature, and Team ID via audit token (NEW-06)
        guard let identity = XPCClientValidator.validate(connection: newConnection) else {
            return false
        }

        newConnection.exportedInterface = NSXPCInterface(with: VPNHelperXPCProtocol.self)
        newConnection.exportedObject = HelperConnectionSession(core: core, identity: identity)
        newConnection.resume()
        return true
    }
}

let delegate = HelperXPCDelegate()
// AUD-05 / REV-09: Reclaim abandoned certificate temp files left by dead/reused helper PIDs
// and retain a safe warning + retry schedule if cleanup fails.
_ = delegate.core.runner.runStaleCertCleanup()
// VPN-14: Recover abandoned coexistence route/DNS journal entries left by a crashed helper instance.
_ = delegate.core.runner.recoverAbandonedNetworkJournal()

let listener = NSXPCListener(machServiceName: VPNHelperConstants.machServiceName)
listener.delegate = delegate
listener.resume()
RunLoop.current.run()
