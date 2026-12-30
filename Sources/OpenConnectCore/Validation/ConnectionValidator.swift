import Foundation

public struct ValidatedConnectParameters: Equatable, Sendable {
    public let server: String
    public let backupServer: String
    public let port: Int?
    public let protocolName: String
    public let username: String
    public let authGroup: String
    public let certificatePath: String
    public let clientCertificateSource: ClientCertificateSource
    public let allowLocalMachineCertificateStore: Bool
    public let mtu: Int?
    public let routingMode: RoutingMode
    public let customIncludeRoutes: [String]
    public let customExcludeRoutes: [String]
    public let customDNSDomains: [String]
    public let allowExtraDNSServerRoutes: Bool

    public init(
        server: String,
        backupServer: String = "",
        port: Int?,
        protocolName: String,
        username: String,
        authGroup: String,
        certificatePath: String,
        clientCertificateSource: ClientCertificateSource? = nil,
        allowLocalMachineCertificateStore: Bool = false,
        mtu: Int?,
        routingMode: RoutingMode = .serverDefault,
        customIncludeRoutes: [String] = [],
        customExcludeRoutes: [String] = [],
        customDNSDomains: [String] = [],
        allowExtraDNSServerRoutes: Bool = true
    ) {
        self.server = server
        self.backupServer = backupServer
        self.port = port
        self.protocolName = protocolName
        self.username = username
        self.authGroup = authGroup
        self.certificatePath = certificatePath
        if let clientCertificateSource {
            self.clientCertificateSource = clientCertificateSource
        } else {
            self.clientCertificateSource = certificatePath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? .none : .file
        }
        self.allowLocalMachineCertificateStore = allowLocalMachineCertificateStore
        self.mtu = mtu
        self.routingMode = routingMode
        self.customIncludeRoutes = customIncludeRoutes
        self.customExcludeRoutes = customExcludeRoutes
        self.customDNSDomains = customDNSDomains
        self.allowExtraDNSServerRoutes = allowExtraDNSServerRoutes
    }

    public func toRequest(
        sessionID: UUID,
        systemCertificateURI: String? = nil,
        keychainAttemptID: UUID? = nil,
        clientCertificateChainPEM: Data? = nil
    ) -> TypedConnectRequest {
        TypedConnectRequest(
            sessionID: sessionID,
            server: server,
            port: port,
            protocolName: protocolName,
            username: username,
            authGroup: authGroup,
            certificatePath: certificatePath,
            mtu: mtu,
            routingMode: routingMode,
            customIncludeRoutes: customIncludeRoutes,
            customExcludeRoutes: customExcludeRoutes,
            customDNSDomains: customDNSDomains,
            allowExtraDNSServerRoutes: allowExtraDNSServerRoutes,
            clientCertificateSource: clientCertificateSource,
            allowLocalMachineCertificateStore: allowLocalMachineCertificateStore,
            systemCertificateURI: systemCertificateURI,
            keychainAttemptID: keychainAttemptID,
            clientCertificateChainPEM: clientCertificateChainPEM
        )
    }
}

public enum ConnectionValidator {
    // AUD-11: Exact UTF-8 byte limits matching C buffers in openconnect_shim.c (excluding trailing NUL)
    public static let maxUsernameUTF8Bytes = 255
    public static let maxAuthGroupUTF8Bytes = 255
    public static let maxPasswordUTF8Bytes = 511
    public static let maxOTPUTF8Bytes = 127

    private static let forbiddenControlOrShellChars = CharacterSet(charactersIn: ";|&$`'\"\\<>()\r\n\t\0")
    private static let allowedServerChars = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:[]")

    /// AUD-11: Validates secret lengths and forbids embedded NUL bytes without ever echoing secret values.
    public static func validateSecrets(
        vpnPassword: String,
        certPassword: String,
        otp: String
    ) -> Result<Void, VPNError> {
        if vpnPassword.utf8.contains(0) {
            return .failure(.validationFailed("Пароль VPN содержит недопустимый нулевой байт"))
        }
        if vpnPassword.utf8.count > maxPasswordUTF8Bytes {
            return .failure(.validationFailed("Пароль VPN превышает допустимую длину (\(maxPasswordUTF8Bytes) байт UTF-8)"))
        }
        if certPassword.utf8.contains(0) {
            return .failure(.validationFailed("Пароль сертификата содержит недопустимый нулевой байт"))
        }
        if certPassword.utf8.count > maxPasswordUTF8Bytes {
            return .failure(.validationFailed("Пароль сертификата превышает допустимую длину (\(maxPasswordUTF8Bytes) байт UTF-8)"))
        }
        if otp.utf8.contains(0) {
            return .failure(.validationFailed("Код OTP содержит недопустимый нулевой байт"))
        }
        if otp.utf8.count > maxOTPUTF8Bytes {
            return .failure(.validationFailed("Код OTP превышает допустимую длину (\(maxOTPUTF8Bytes) байт UTF-8)"))
        }
        return .success(())
    }

    public static func validate(
        _ profile: VPNProfile,
        requireCertificateExistence: Bool = true
    ) -> Result<ValidatedConnectParameters, VPNError> {
        let server: String
        switch validateServerHost(profile.server, allowEmpty: false, fieldName: "Адрес сервера") {
        case .success(let s): server = s
        case .failure(let err): return .failure(err)
        }

        let backupServer: String
        switch validateServerHost(profile.backupServer, allowEmpty: true, fieldName: L10n.tr("settings.backupServer")) {
        case .success(let s): backupServer = s
        case .failure(let err): return .failure(err)
        }
        if !backupServer.isEmpty && backupServer.lowercased() == server.lowercased() {
            return .failure(.validationFailed(L10n.tr("error.additionalServerSameAsPrimary")))
        }

        var validatedPort: Int? = nil
        if let port = profile.port {
            guard (1...65535).contains(port) else {
                return .failure(.validationFailed("Порт должен быть в диапазоне 1–65535"))
            }
            validatedPort = port
        }

        let proto = profile.protocolName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard VPNProfile.allowedProtocolIDs.contains(proto) else {
            return .failure(.validationFailed("Неподдерживаемый протокол: \(proto)"))
        }

        let username = profile.username.trimmingCharacters(in: .whitespacesAndNewlines)
        if username.hasPrefix("-") {
            return .failure(.validationFailed("Логин не может начинаться с '-'"))
        }
        if containsControlChars(username) || username.utf8.contains(0) {
            return .failure(.validationFailed("Логин содержит управляющие символы"))
        }
        if username.utf8.count > maxUsernameUTF8Bytes {
            return .failure(.validationFailed("Логин превышает допустимую длину (\(maxUsernameUTF8Bytes) байт UTF-8)"))
        }

        let authGroup = profile.authGroup.trimmingCharacters(in: .whitespacesAndNewlines)
        if authGroup.hasPrefix("-") {
            return .failure(.validationFailed("Группа не может начинаться с '-'"))
        }
        if containsControlChars(authGroup) || authGroup.utf8.contains(0) {
            return .failure(.validationFailed("Группа содержит управляющие символы"))
        }
        if authGroup.utf8.count > maxAuthGroupUTF8Bytes {
            return .failure(.validationFailed("Группа превышает допустимую длину (\(maxAuthGroupUTF8Bytes) байт UTF-8)"))
        }

        var certPath = profile.certificatePath.trimmingCharacters(in: .whitespacesAndNewlines)
        let certSource = profile.clientCertificateSource
        switch certSource {
        case .none:
            certPath = ""
        case .systemStoreAuto:
            #if os(Windows)
            certPath = ""
            #elseif os(macOS)
            if profile.allowLocalMachineCertificateStore {
                return .failure(.validationFailed(L10n.tr("cert.error.localMachineUnsupportedOnMac")))
            }
            certPath = ""
            #else
            return .failure(.validationFailed(L10n.tr("cert.system.platformUnavailable")))
            #endif
        case .file:
            if certPath.isEmpty {
                return .failure(.validationFailed(L10n.tr("cert.error.fileRequired")))
            }
            if certPath.hasPrefix("-") || containsControlChars(certPath) || certPath.utf8.contains(0) {
                return .failure(.validationFailed("Недопустимый путь к сертификату"))
            }
            if requireCertificateExistence {
                let fm = FileManager.default
                var isDir: ObjCBool = false
                guard fm.fileExists(atPath: certPath, isDirectory: &isDir), !isDir.boolValue else {
                    return .failure(.certificateError("Файл сертификата не найден: \(certPath)"))
                }
                guard fm.isReadableFile(atPath: certPath) else {
                    return .failure(.certificateError("Нет прав на чтение файла сертификата"))
                }
            }
        }

        var validatedMTU: Int? = nil
        let mtuText = profile.mtu.trimmingCharacters(in: .whitespacesAndNewlines)
        if !mtuText.isEmpty {
            guard let mtuVal = Int(mtuText), (576...9000).contains(mtuVal) else {
                return .failure(.validationFailed("MTU должен быть числом от 576 до 9000"))
            }
            validatedMTU = mtuVal
        }

        var customInc: [String] = []
        var customExc: [String] = []
        var customDom: [String] = []
        if profile.routingMode == .customRoutes {
            let rawCfg = CustomRoutingConfig(
                includeRoutes: profile.customIncludeRoutes,
                excludeRoutes: profile.customExcludeRoutes,
                dnsDomains: profile.customDNSDomains
            )
            switch SessionPolicyCalculator.validateCustomConfig(rawCfg) {
            case .success(let validCustom):
                customInc = validCustom.includeRoutes
                customExc = validCustom.excludeRoutes
                customDom = validCustom.dnsDomains
            case .failure(let err):
                return .failure(err)
            }
        }

        // AUD2-10: In strict `.customRoutes` mode, extra /32 or /128 DNS host routes require explicit permission.
        let effectiveAllowExtraDNS = (profile.routingMode == .customRoutes) ? profile.allowExtraDNSServerRoutes : true

        return .success(ValidatedConnectParameters(
            server: server,
            backupServer: backupServer,
            port: validatedPort,
            protocolName: proto,
            username: username,
            authGroup: authGroup,
            certificatePath: certPath,
            clientCertificateSource: certSource,
            allowLocalMachineCertificateStore: certSource == .systemStoreAuto ? profile.allowLocalMachineCertificateStore : false,
            mtu: validatedMTU,
            routingMode: profile.routingMode,
            customIncludeRoutes: customInc,
            customExcludeRoutes: customExc,
            customDNSDomains: customDom,
            allowExtraDNSServerRoutes: effectiveAllowExtraDNS
        ))
    }

    /// NEW-12: Single parser for UI port field. Empty -> nil; only ASCII digits 1...65535 allowed.
    public static func parsePortInput(_ raw: String) -> Result<Int?, VPNError> {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .success(nil)
        }
        guard trimmed.unicodeScalars.allSatisfy({ $0.value >= 0x30 && $0.value <= 0x39 }),
              let port = Int(trimmed),
              (1...65535).contains(port) else {
            return .failure(.validationFailed("Порт должен быть целым числом от 1 до 65535"))
        }
        return .success(port)
    }

    public static func validate(_ request: TypedConnectRequest) -> Result<ValidatedConnectParameters, VPNError> {
        if request.clientCertificateSource == .systemStoreAuto {
            if !request.certificatePath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                return .failure(.validationFailed("Certificate file path must be empty for system certificate authentication"))
            }
        } else {
            if request.systemCertificateURI != nil || request.keychainAttemptID != nil || request.clientCertificateChainPEM != nil {
                return .failure(.validationFailed("Unexpected system certificate fields for selected source"))
            }
        }
        let synthetic = VPNProfile(
            id: request.sessionID,
            name: "",
            server: request.server,
            port: request.port,
            protocolName: request.protocolName,
            username: request.username,
            authGroup: request.authGroup,
            certificatePath: request.certificatePath,
            clientCertificateSource: request.clientCertificateSource,
            allowLocalMachineCertificateStore: request.allowLocalMachineCertificateStore,
            mtu: request.mtu.map(String.init) ?? "",
            rememberPasswords: false,
            routingMode: request.routingMode,
            customIncludeRoutes: request.customIncludeRoutes,
            customExcludeRoutes: request.customExcludeRoutes,
            customDNSDomains: request.customDNSDomains,
            allowExtraDNSServerRoutes: request.allowExtraDNSServerRoutes
        )
        return validate(synthetic, requireCertificateExistence: false)
    }

    private static func validateServerHost(_ raw: String, allowEmpty: Bool, fieldName: String) -> Result<String, VPNError> {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return allowEmpty ? .success("") : .failure(.validationFailed("Укажите адрес сервера"))
        }
        guard !trimmed.hasPrefix("-") else {
            return .failure(.validationFailed("\(fieldName) не может начинаться с '-'"))
        }
        guard trimmed.rangeOfCharacter(from: .whitespacesAndNewlines) == nil,
              trimmed.rangeOfCharacter(from: forbiddenControlOrShellChars) == nil,
              trimmed.unicodeScalars.allSatisfy({ allowedServerChars.contains($0) && $0.value >= 33 && $0.value <= 126 }) else {
            return .failure(.validationFailed("\(fieldName) содержит недопустимые символы"))
        }
        guard trimmed.count <= 253 else {
            return .failure(.validationFailed("\(fieldName) слишком длинный"))
        }
        return .success(trimmed)
    }

    private static func containsControlChars(_ value: String) -> Bool {
        value.unicodeScalars.contains { scalar in
            scalar.value < 0x20 || scalar.value == 0x7F
        }
    }
}
