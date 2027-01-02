import Foundation
import TunvireoVPNCore
import CWindowsPlatform

public enum WindowsIPCConstants {
    public static let serviceName = "TunvireoVPNService"
    public static let pipeName = #"\\.\pipe\TunvireoVPN.v1"#
    public static let wireVersion = 1
    public static let maxFrameBytes = 1_048_576 // 1 MiB
    public static let defaultTimeoutMs: UInt32 = 15_000
    public static let trustedInstallDirPrefix = #"C:\Program Files\TunvireoVPN\"#

    /// Validates a candidate Windows install directory read from admin-only HKLM registry.
    /// Rejects relative paths, UNC paths, bare drive roots, traversal segments, and control characters.
    public static func normalizeTrustedInstallDirPrefix(_ raw: String) -> String? {
        guard !raw.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }) else {
            return nil
        }
        let trimmed = raw.trimmingCharacters(in: .whitespaces)
            .trimmingCharacters(in: CharacterSet(charactersIn: "\""))
        guard !trimmed.isEmpty else { return nil }

        let normalizedSlashes = trimmed.replacingOccurrences(of: "/", with: "\\")
        let chars = Array(normalizedSlashes)
        guard chars.count >= 4,
              chars[0].isASCII, chars[0].isLetter,
              chars[1] == ":",
              chars[2] == "\\" else {
            return nil
        }

        let withoutTrailing = normalizedSlashes.hasSuffix("\\")
            ? String(normalizedSlashes.dropLast())
            : normalizedSlashes
        // Reject bare drive root (e.g. "C:\") or trailing-backslash-only strings.
        guard withoutTrailing.count >= 4 else { return nil }

        let remainder = withoutTrailing.dropFirst(3)
        let components = remainder.split(separator: "\\", omittingEmptySubsequences: false)
        guard !components.isEmpty else { return nil }
        for part in components {
            if part.isEmpty || part == "." || part == ".." {
                return nil
            }
        }
        return withoutTrailing + "\\"
    }

    public static func resolveTrustedInstallDirPrefix(
        registryReader: () -> String? = WindowsIPCConstants.readInstalledDirFromRegistry
    ) -> String {
        if let raw = registryReader(),
           let normalized = normalizeTrustedInstallDirPrefix(raw) {
            return normalized
        }
        return trustedInstallDirPrefix
    }

    public static func readInstalledDirFromRegistry() -> String? {
        var buf = [CChar](repeating: 0, count: 1024)
        let rc = oc_win_get_installed_dir(&buf, buf.count)
        guard rc == OC_WIN_OK else { return nil }
        let value = String(cString: buf)
        return value.isEmpty ? nil : value
    }
}

public enum WindowsIPCMethod: String, Codable, Sendable, Equatable {
    case healthCheck
    case startSession
    case stopSession
    case queryStatus
    case queryActiveSession
    case claimActiveSession
    case submitAuthChallenge
}

public struct WindowsIPCStartPayload: Codable, Sendable {
    public let request: TypedConnectRequest
    public let credentials: TypedCredentials

    public init(request: TypedConnectRequest, credentials: TypedCredentials) {
        self.request = request
        self.credentials = credentials
    }
}

public struct WindowsIPCRequest: Codable, Sendable {
    public let wireVersion: Int
    public let requestID: UUID
    public let method: WindowsIPCMethod
    public let sessionID: UUID?
    public let payload: Data?

    public init(
        wireVersion: Int = WindowsIPCConstants.wireVersion,
        requestID: UUID = UUID(),
        method: WindowsIPCMethod,
        sessionID: UUID? = nil,
        payload: Data? = nil
    ) {
        self.wireVersion = wireVersion
        self.requestID = requestID
        self.method = method
        self.sessionID = sessionID
        self.payload = payload
    }
}

public struct WindowsIPCResponse: Codable, Sendable {
    public let wireVersion: Int
    public let requestID: UUID
    public let ok: Bool
    public let healthMessage: String?
    public let status: SessionStatusSnapshot?
    public let errorCategory: String?
    public let errorMessage: String?
    public let warnings: [String]?

    public init(
        wireVersion: Int = WindowsIPCConstants.wireVersion,
        requestID: UUID,
        ok: Bool,
        healthMessage: String? = nil,
        status: SessionStatusSnapshot? = nil,
        errorCategory: String? = nil,
        errorMessage: String? = nil,
        warnings: [String]? = nil
    ) {
        self.wireVersion = wireVersion
        self.requestID = requestID
        self.ok = ok
        self.healthMessage = healthMessage
        self.status = status
        self.errorCategory = errorCategory
        self.errorMessage = errorMessage
        self.warnings = warnings
    }
}

public enum WindowsIPCFrameError: Error, Equatable, Sendable {
    case invalidLength(UInt32)
    case encodingFailed(String)
    case decodingFailed(String)
    case unsupportedWireVersion(Int)
    case truncatedFrame
}

/// Pure-Swift length-prefixed frame codec (UInt32 LE + UTF-8 JSON, max 1 MiB checked before allocation).
public enum WindowsIPCFrameCodec {
    public static func encode<T: Encodable>(_ value: T, maxBytes: Int = WindowsIPCConstants.maxFrameBytes) -> Result<Data, WindowsIPCFrameError> {
        let jsonData: Data
        do {
            jsonData = try JSONEncoder().encode(value)
        } catch {
            return .failure(.encodingFailed(error.localizedDescription))
        }
        guard jsonData.count > 0 && jsonData.count <= maxBytes else {
            return .failure(.invalidLength(UInt32(clamping: jsonData.count)))
        }
        var lenLE = UInt32(jsonData.count).littleEndian
        var frame = Data(capacity: 4 + jsonData.count)
        withUnsafeBytes(of: &lenLE) { frame.append(contentsOf: $0) }
        frame.append(jsonData)
        return .success(frame)
    }

    public static func decodeLengthHeader(_ header4: Data, maxBytes: Int = WindowsIPCConstants.maxFrameBytes) -> Result<Int, WindowsIPCFrameError> {
        guard header4.count == 4 else { return .failure(.truncatedFrame) }
        let len = header4.withUnsafeBytes { raw -> UInt32 in
            UInt32(littleEndian: raw.loadUnaligned(as: UInt32.self))
        }
        guard len >= 1 && Int(len) <= maxBytes else {
            return .failure(.invalidLength(len))
        }
        return .success(Int(len))
    }

    public static func decodePayload<T: Decodable>(_ payload: Data, as type: T.Type) -> Result<T, WindowsIPCFrameError> {
        do {
            return .success(try JSONDecoder().decode(T.self, from: payload))
        } catch {
            return .failure(.decodingFailed(error.localizedDescription))
        }
    }

    public static func decodeRequest(from payload: Data) -> Result<WindowsIPCRequest, WindowsIPCFrameError> {
        switch decodePayload(payload, as: WindowsIPCRequest.self) {
        case .failure(let err): return .failure(err)
        case .success(let req):
            guard req.wireVersion == WindowsIPCConstants.wireVersion else {
                return .failure(.unsupportedWireVersion(req.wireVersion))
            }
            return .success(req)
        }
    }

    public static func decodeResponse(from payload: Data) -> Result<WindowsIPCResponse, WindowsIPCFrameError> {
        switch decodePayload(payload, as: WindowsIPCResponse.self) {
        case .failure(let err): return .failure(err)
        case .success(let resp):
            guard resp.wireVersion == WindowsIPCConstants.wireVersion else {
                return .failure(.unsupportedWireVersion(resp.wireVersion))
            }
            return .success(resp)
        }
    }
}

/// Windows Named Pipe implementation of `VPNSessionClient`.
/// Verifies server PID against SCM and protected directory before sending any credentials.
public final class WindowsPipeSessionClient: VPNSessionClient, Sendable {
    private let pipeName: String
    private let serviceName: String
    private let expectedInstallDirPrefix: String
    private let requireValidSignature: Bool
    private let timeoutMs: UInt32

    public init(
        pipeName: String = WindowsIPCConstants.pipeName,
        serviceName: String = WindowsIPCConstants.serviceName,
        expectedInstallDirPrefix: String = WindowsIPCConstants.resolveTrustedInstallDirPrefix(),
        requireValidSignature: Bool = false,
        timeoutMs: UInt32 = WindowsIPCConstants.defaultTimeoutMs
    ) {
        self.pipeName = pipeName
        self.serviceName = serviceName
        self.expectedInstallDirPrefix = expectedInstallDirPrefix
        self.requireValidSignature = requireValidSignature
        self.timeoutMs = timeoutMs
    }

    private func sendAsync(
        _ request: WindowsIPCRequest,
        verifyServer: Bool,
        allowImpersonation: Bool = false,
        timeoutMs overrideTimeout: UInt32? = nil
    ) async -> Result<WindowsIPCResponse, VPNError> {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async { [self] in
                let result = self.send(request, verifyServer: verifyServer, allowImpersonation: allowImpersonation, timeoutMs: overrideTimeout)
                continuation.resume(returning: result)
            }
        }
    }

    private func send(
        _ request: WindowsIPCRequest,
        verifyServer: Bool,
        allowImpersonation: Bool = false,
        timeoutMs overrideTimeout: UInt32? = nil
    ) -> Result<WindowsIPCResponse, VPNError> {
        let effectiveTimeout = overrideTimeout ?? self.timeoutMs
        guard case .success(let frame) = WindowsIPCFrameCodec.encode(request) else {
            return .failure(.validationFailed("Запрос превышает допустимый размер IPC (1 МиБ)"))
        }

        var handle: oc_win_pipe_handle?
        let crc = oc_win_pipe_client_connect_ex(pipeName, effectiveTimeout, allowImpersonation ? 1 : 0, &handle)
        guard crc == OC_WIN_OK, let pipe = handle else {
            if crc == OC_WIN_ERR_NOT_FOUND {
                return .failure(.helperUnavailable("Служба Tunvireo VPN не запущена"))
            }
            if crc == OC_WIN_ERR_TIMEOUT {
                return .failure(.helperUnavailable("Превышено время ожидания службы Tunvireo VPN"))
            }
            return .failure(.helperUnavailable("Не удалось подключиться к службе Tunvireo VPN (код \(crc))"))
        }
        defer { oc_win_pipe_close(pipe) }

        if verifyServer {
            var errBuf = [CChar](repeating: 0, count: 256)
            let vrc = oc_win_pipe_client_verify_service_server(
                pipe,
                serviceName,
                expectedInstallDirPrefix,
                requireValidSignature ? 1 : 0,
                &errBuf,
                errBuf.count
            )
            if vrc != OC_WIN_OK {
                let reason = String(cString: errBuf)
                return .failure(.trustVerificationFailed(
                    reason.isEmpty ? "Проверка подлинности службы Tunvireo VPN не пройдена" : reason
                ))
            }
        }

        let wrc = frame.withUnsafeBytes { raw -> Int32 in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return OC_WIN_ERR_INVALID }
            return oc_win_pipe_write_exact(pipe, base, raw.count, effectiveTimeout)
        }
        guard wrc == OC_WIN_OK else {
            return .failure(.helperUnavailable("Ошибка отправки запроса службе (код \(wrc))"))
        }

        var header = [UInt8](repeating: 0, count: 4)
        let hrc = oc_win_pipe_read_exact(pipe, &header, 4, effectiveTimeout)
        guard hrc == OC_WIN_OK else {
            return .failure(.helperUnavailable("Ошибка чтения заголовка ответа службы (код \(hrc))"))
        }
        guard case .success(let payloadLen) = WindowsIPCFrameCodec.decodeLengthHeader(Data(header)) else {
            return .failure(.helperUnavailable("Некорректная длина кадра ответа службы"))
        }

        var payload = [UInt8](repeating: 0, count: payloadLen)
        let prc = oc_win_pipe_read_exact(pipe, &payload, payloadLen, effectiveTimeout)
        guard prc == OC_WIN_OK else {
            return .failure(.helperUnavailable("Оборванный ответ службы (код \(prc))"))
        }
        switch WindowsIPCFrameCodec.decodeResponse(from: Data(payload)) {
        case .success(let resp):
            guard resp.requestID == request.requestID else {
                return .failure(.helperUnavailable("Несовпадение requestID в ответе службы"))
            }
            return .success(resp)
        case .failure(let err):
            return .failure(.helperUnavailable("Неверный ответ IPC службы: \(err)"))
        }
    }

    public static func startOutcome(from resp: WindowsIPCResponse) -> XPCStartOutcome {
        if resp.ok, let snap = resp.status {
            return .started(snap)
        }
        if let snap = resp.status, snap.isRunning || snap.phase.isActive {
            return .uncertainAfterSend(reason: resp.errorMessage ?? "Служба не завершила остановку предыдущей попытки подключения")
        }
        if let snap = resp.status, let err = snap.mappedError() {
            return .confirmedRejection(err)
        }
        return .confirmedRejection(.unknown(resp.errorMessage ?? "Служба отклонила запуск сеанса"))
    }

    public func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
        let payloadData: Data
        do {
            payloadData = try JSONEncoder().encode(WindowsIPCStartPayload(request: request, credentials: credentials))
        } catch {
            return .preSendFailure(.validationFailed("Ошибка кодирования запроса запуска: \(error.localizedDescription)"))
        }
        let ipcReq = WindowsIPCRequest(method: .startSession, sessionID: request.sessionID, payload: payloadData)
        let needsUserImpersonation = (request.clientCertificateSource == .systemStoreAuto && !request.allowLocalMachineCertificateStore)
        switch await sendAsync(ipcReq, verifyServer: true, allowImpersonation: needsUserImpersonation, timeoutMs: 180_000) {
        case .failure(let err):
            if case .trustVerificationFailed = err { return .preSendFailure(err) }
            if case .validationFailed = err { return .preSendFailure(err) }
            return .uncertainAfterSend(reason: err.displayMessage)
        case .success(let resp):
            return Self.startOutcome(from: resp)
        }
    }

    public func stopSession(sessionID: UUID) async -> Result<Void, VPNError> {
        let req = WindowsIPCRequest(method: .stopSession, sessionID: sessionID)
        switch await sendAsync(req, verifyServer: true, timeoutMs: 90_000) {
        case .failure(let err): return .failure(err)
        case .success(let resp):
            return resp.ok ? .success(()) : .failure(.stopFailed(resp.errorMessage ?? "Не удалось остановить сессию"))
        }
    }

    public func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
        let req = WindowsIPCRequest(method: .queryStatus, sessionID: sessionID)
        switch await sendAsync(req, verifyServer: true) {
        case .failure(let err): return .failure(err)
        case .success(let resp):
            if let snap = resp.status { return .success(snap) }
            return .failure(.unknown(resp.errorMessage ?? "Статус сессии недоступен"))
        }
    }

    public func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> {
        let req = WindowsIPCRequest(method: .queryActiveSession)
        switch await sendAsync(req, verifyServer: true) {
        case .failure(let err): return .failure(err)
        case .success(let resp):
            return resp.ok ? .success(resp.status) : .failure(.unknown(resp.errorMessage ?? "Ошибка запроса активной сессии"))
        }
    }

    public func claimActiveSession(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
        let req = WindowsIPCRequest(method: .claimActiveSession, sessionID: sessionID)
        switch await sendAsync(req, verifyServer: true) {
        case .failure(let err): return .failure(err)
        case .success(let resp):
            if resp.ok, let snap = resp.status { return .success(snap) }
            return .failure(.trustVerificationFailed(resp.errorMessage ?? "Доступ к активной сессии отклонён"))
        }
    }

    public func healthCheck() async -> Result<String, VPNError> {
        let req = WindowsIPCRequest(method: .healthCheck)
        switch await sendAsync(req, verifyServer: true) {
        case .failure(let err): return .failure(err)
        case .success(let resp):
            if resp.ok, let msg = resp.healthMessage { return .success(msg) }
            return .failure(.helperUnavailable(resp.errorMessage ?? "Служба не ответила на healthCheck"))
        }
    }

    public func submitAuthChallenge(_ response: AuthFormChallengeResponse) async -> Result<Void, VPNError> {
        let payloadData: Data
        do {
            payloadData = try JSONEncoder().encode(response)
        } catch {
            return .failure(.validationFailed("Ошибка кодирования ответа формы аутентификации: \(error.localizedDescription)"))
        }
        let req = WindowsIPCRequest(method: .submitAuthChallenge, sessionID: response.sessionID, payload: payloadData)
        switch await sendAsync(req, verifyServer: true) {
        case .failure(let err): return .failure(err)
        case .success(let resp):
            return resp.ok ? .success(()) : .failure(.validationFailed(resp.errorMessage ?? "Ответ формы аутентификации отклонён"))
        }
    }
}
