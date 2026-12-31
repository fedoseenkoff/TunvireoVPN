#if os(Linux)
import Foundation
import CLinuxDBus
import TunvireoVPNCore

/// Step 5: System D-Bus client implementing `VPNSessionClient` with explicit timeouts
/// and typed `XPCStartOutcome` semantics matching macOS `XPCVPNSessionClient`.
public final class LinuxDBusSessionClient: VPNSessionClient, @unchecked Sendable {
    private let startTimeoutMs: Int32
    private let controlTimeoutMs: Int32
    private let queue = DispatchQueue(label: "com.fedoseenkoff.TunvireoVPN.dbus.client", attributes: .concurrent)

    public init(startTimeoutMs: Int32 = 180_000, controlTimeoutMs: Int32 = 10_000) {
        self.startTimeoutMs = startTimeoutMs
        self.controlTimeoutMs = controlTimeoutMs
    }

    public func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
        let encoder = JSONEncoder()
        guard let reqData = try? encoder.encode(request),
              let reqStr = String(data: reqData, encoding: .utf8),
              let credsData = try? encoder.encode(credentials),
              let credsStr = String(data: credsData, encoding: .utf8) else {
            return .preSendFailure(.validationFailed("Не удалось сериализовать запрос D-Bus"))
        }

        return await withCheckedContinuation { continuation in
            queue.async {
                var res = reqStr.withCString { rPtr in
                    credsStr.withCString { cPtr in
                        oc_dbus_client_call_start(rPtr, cPtr, self.startTimeoutMs)
                    }
                }
                defer { oc_dbus_client_result_free(&res) }

                let payload = res.payload_json.map { String(cString: $0) } ?? ""
                let errMsg = res.error_msg.map { String(cString: $0) } ?? ""

                if res.transport_error != 0 {
                    continuation.resume(returning: .uncertainAfterSend(reason: errMsg.isEmpty ? "Ошибка транспорта D-Bus" : errMsg))
                    return
                }
                if !payload.isEmpty, let data = payload.data(using: .utf8),
                   let snap = try? JSONDecoder().decode(SessionStatusSnapshot.self, from: data) {
                    if res.ok != 0 {
                        continuation.resume(returning: .started(snap))
                    } else {
                        continuation.resume(returning: .confirmedRejection(snap.mappedError() ?? .unknown(errMsg)))
                    }
                    return
                }
                if res.ok != 0 {
                    continuation.resume(returning: .uncertainAfterSend(reason: "Некорректный ответ службы D-Bus"))
                } else {
                    continuation.resume(returning: .confirmedRejection(.helperUnavailable(errMsg.isEmpty ? "Отказано службой VPN" : errMsg)))
                }
            }
        }
    }

    public func stopSession(sessionID: UUID) async -> Result<Void, VPNError> {
        await withCheckedContinuation { continuation in
            queue.async {
                var res = sessionID.uuidString.withCString { sPtr in
                    oc_dbus_client_call_stop(sPtr, self.controlTimeoutMs)
                }
                defer { oc_dbus_client_result_free(&res) }
                if res.transport_error != 0 {
                    let msg = res.error_msg.map { String(cString: $0) } ?? "Ошибка D-Bus"
                    continuation.resume(returning: .failure(.helperUnavailable(msg)))
                    return
                }
                if res.ok != 0 {
                    continuation.resume(returning: .success(()))
                } else {
                    let msg = res.error_msg.map { String(cString: $0) } ?? "Не удалось остановить сеанс"
                    continuation.resume(returning: .failure(.stopFailed(msg)))
                }
            }
        }
    }

    public func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
        await withCheckedContinuation { continuation in
            queue.async {
                var res = sessionID.uuidString.withCString { sPtr in
                    oc_dbus_client_call_query_status(sPtr, self.controlTimeoutMs)
                }
                defer { oc_dbus_client_result_free(&res) }
                if res.transport_error != 0 || res.ok == 0 {
                    let msg = res.error_msg.map { String(cString: $0) } ?? "Ошибка запроса статуса D-Bus"
                    continuation.resume(returning: .failure(.helperUnavailable(msg)))
                    return
                }
                let payload = res.payload_json.map { String(cString: $0) } ?? ""
                guard let data = payload.data(using: .utf8),
                      let snap = try? JSONDecoder().decode(SessionStatusSnapshot.self, from: data) else {
                    continuation.resume(returning: .failure(.unknown("Некорректный снимок статуса D-Bus")))
                    return
                }
                continuation.resume(returning: .success(snap))
            }
        }
    }

    public func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> {
        await withCheckedContinuation { continuation in
            queue.async {
                var res = oc_dbus_client_call_query_active(self.controlTimeoutMs)
                defer { oc_dbus_client_result_free(&res) }
                if res.transport_error != 0 || res.ok == 0 {
                    let msg = res.error_msg.map { String(cString: $0) } ?? "Ошибка проверки активного сеанса D-Bus"
                    continuation.resume(returning: .failure(.helperUnavailable(msg)))
                    return
                }
                let payload = res.payload_json.map { String(cString: $0) } ?? ""
                if payload.isEmpty {
                    continuation.resume(returning: .success(nil))
                    return
                }
                guard let data = payload.data(using: .utf8),
                      let snap = try? JSONDecoder().decode(SessionStatusSnapshot.self, from: data) else {
                    continuation.resume(returning: .failure(.unknown("Некорректный снимок активного сеанса D-Bus")))
                    return
                }
                continuation.resume(returning: .success(snap))
            }
        }
    }

    public func claimActiveSession(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
        await withCheckedContinuation { continuation in
            queue.async {
                var res = sessionID.uuidString.withCString { sPtr in
                    oc_dbus_client_call_claim_active(sPtr, self.startTimeoutMs)
                }
                defer { oc_dbus_client_result_free(&res) }
                if res.transport_error != 0 || res.ok == 0 {
                    let msg = res.error_msg.map { String(cString: $0) } ?? "Не удалось восстановить управление сеансом D-Bus"
                    continuation.resume(returning: .failure(.helperUnavailable(msg)))
                    return
                }
                let payload = res.payload_json.map { String(cString: $0) } ?? ""
                guard let data = payload.data(using: .utf8),
                      let snap = try? JSONDecoder().decode(SessionStatusSnapshot.self, from: data) else {
                    continuation.resume(returning: .failure(.unknown("Некорректный снимок восстановленного сеанса D-Bus")))
                    return
                }
                continuation.resume(returning: .success(snap))
            }
        }
    }

    public func healthCheck() async -> Result<String, VPNError> {
        await withCheckedContinuation { continuation in
            queue.async {
                var res = oc_dbus_client_call_health(self.controlTimeoutMs)
                defer { oc_dbus_client_result_free(&res) }
                if res.transport_error != 0 || res.ok == 0 {
                    let msg = res.error_msg.map { String(cString: $0) } ?? "Служба VPN недоступна"
                    continuation.resume(returning: .failure(.helperUnavailable(msg)))
                    return
                }
                let msg = res.payload_json.map { String(cString: $0) } ?? "OK"
                continuation.resume(returning: .success(msg))
            }
        }
    }

    public func submitAuthChallenge(_ response: AuthFormChallengeResponse) async -> Result<Void, VPNError> {
        guard let data = try? JSONEncoder().encode(response),
              let jsonStr = String(data: data, encoding: .utf8) else {
            return .failure(.validationFailed("Не удалось сериализовать ответ формы аутентификации"))
        }
        return await withCheckedContinuation { continuation in
            queue.async {
                var res = response.sessionID.uuidString.withCString { sidPtr in
                    jsonStr.withCString { jsonPtr in
                        oc_dbus_client_call_submit_auth_challenge(sidPtr, jsonPtr, self.controlTimeoutMs)
                    }
                }
                defer { oc_dbus_client_result_free(&res) }
                if res.transport_error != 0 {
                    let msg = res.error_msg.map { String(cString: $0) } ?? "Ошибка D-Bus"
                    continuation.resume(returning: .failure(.helperUnavailable(msg)))
                    return
                }
                if res.ok != 0 {
                    continuation.resume(returning: .success(()))
                } else {
                    let msg = res.error_msg.map { String(cString: $0) } ?? "Ответ формы аутентификации отклонён"
                    continuation.resume(returning: .failure(.validationFailed(msg)))
                }
            }
        }
    }
}
#endif
