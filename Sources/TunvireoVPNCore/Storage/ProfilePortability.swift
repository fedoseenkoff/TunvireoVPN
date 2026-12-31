import Foundation

/// Step 7: Cross-platform export/import representation that strictly strips secrets,
/// local certificate paths, Keychain/Secret Service identifiers, and backup consent flags.
public struct PortableProfileRecord: Codable, Equatable, Sendable {
    public let name: String
    public let server: String
    public let backupServer: String
    public var additionalServer: String { backupServer }
    public let port: Int?
    public let protocolName: String
    public let username: String
    public let authGroup: String
    public let mtu: String
    public let routingMode: RoutingMode
    public let customIncludeRoutes: [String]
    public let customExcludeRoutes: [String]
    public let customDNSDomains: [String]
    public let allowExtraDNSServerRoutes: Bool
    public let clientCertificateSource: ClientCertificateSource?
    public let allowLocalMachineCertificateStore: Bool?

    private enum CodingKeys: String, CodingKey {
        case name, server, backupServer, additionalServer, port, protocolName, username, authGroup, mtu
        case routingMode, customIncludeRoutes, customExcludeRoutes, customDNSDomains
        case allowExtraDNSServerRoutes, clientCertificateSource, allowLocalMachineCertificateStore
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.name = try c.decode(String.self, forKey: .name)
        self.server = try c.decode(String.self, forKey: .server)
        let add = try c.decodeIfPresent(String.self, forKey: .additionalServer)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let bak = try c.decodeIfPresent(String.self, forKey: .backupServer)
        self.backupServer = (add?.isEmpty == false ? add! : (bak ?? ""))
        self.port = try c.decodeIfPresent(Int.self, forKey: .port)
        self.protocolName = try c.decode(String.self, forKey: .protocolName)
        self.username = try c.decode(String.self, forKey: .username)
        self.authGroup = try c.decodeIfPresent(String.self, forKey: .authGroup) ?? ""
        self.mtu = try c.decodeIfPresent(String.self, forKey: .mtu) ?? ""
        self.routingMode = try c.decodeIfPresent(RoutingMode.self, forKey: .routingMode) ?? .serverDefault
        self.customIncludeRoutes = try c.decodeIfPresent([String].self, forKey: .customIncludeRoutes) ?? []
        self.customExcludeRoutes = try c.decodeIfPresent([String].self, forKey: .customExcludeRoutes) ?? []
        self.customDNSDomains = try c.decodeIfPresent([String].self, forKey: .customDNSDomains) ?? []
        self.allowExtraDNSServerRoutes = try c.decodeIfPresent(Bool.self, forKey: .allowExtraDNSServerRoutes) ?? false
        self.clientCertificateSource = try c.decodeIfPresent(ClientCertificateSource.self, forKey: .clientCertificateSource)
        self.allowLocalMachineCertificateStore = try c.decodeIfPresent(Bool.self, forKey: .allowLocalMachineCertificateStore)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(name, forKey: .name)
        try c.encode(server, forKey: .server)
        try c.encode(backupServer, forKey: .backupServer)
        try c.encode(backupServer, forKey: .additionalServer)
        try c.encodeIfPresent(port, forKey: .port)
        try c.encode(protocolName, forKey: .protocolName)
        try c.encode(username, forKey: .username)
        try c.encode(authGroup, forKey: .authGroup)
        try c.encode(mtu, forKey: .mtu)
        try c.encode(routingMode, forKey: .routingMode)
        try c.encode(customIncludeRoutes, forKey: .customIncludeRoutes)
        try c.encode(customExcludeRoutes, forKey: .customExcludeRoutes)
        try c.encode(customDNSDomains, forKey: .customDNSDomains)
        try c.encode(allowExtraDNSServerRoutes, forKey: .allowExtraDNSServerRoutes)
        try c.encodeIfPresent(clientCertificateSource, forKey: .clientCertificateSource)
        try c.encodeIfPresent(allowLocalMachineCertificateStore, forKey: .allowLocalMachineCertificateStore)
    }

    public init(from profile: VPNProfile) {
        self.name = profile.name
        self.server = profile.server
        self.backupServer = profile.backupServer
        self.port = profile.port
        self.protocolName = profile.protocolName
        self.username = profile.username
        self.authGroup = profile.authGroup
        self.mtu = profile.mtu
        self.routingMode = profile.routingMode
        self.customIncludeRoutes = profile.customIncludeRoutes
        self.customExcludeRoutes = profile.customExcludeRoutes
        self.customDNSDomains = profile.customDNSDomains
        self.allowExtraDNSServerRoutes = profile.allowExtraDNSServerRoutes
        self.clientCertificateSource = profile.clientCertificateSource
        self.allowLocalMachineCertificateStore = profile.clientCertificateSource == .systemStoreAuto ? profile.allowLocalMachineCertificateStore : false
    }

    public func toNewProfile(resolvedSource: ClientCertificateSource? = nil) -> VPNProfile {
        let desiredSource: ClientCertificateSource
        if let resolvedSource {
            desiredSource = resolvedSource
        } else if clientCertificateSource == .systemStoreAuto {
            desiredSource = .systemStoreAuto
        } else {
            desiredSource = .none
        }
        return VPNProfile(
            id: UUID(),
            name: name,
            server: server,
            backupServer: backupServer,
            port: port,
            protocolName: protocolName,
            username: username,
            authGroup: authGroup,
            certificatePath: "",
            clientCertificateSource: desiredSource,
            allowLocalMachineCertificateStore: desiredSource == .systemStoreAuto ? (allowLocalMachineCertificateStore ?? false) : false,
            mtu: mtu,
            rememberPasswords: true,
            routingMode: routingMode,
            customIncludeRoutes: customIncludeRoutes,
            customExcludeRoutes: customExcludeRoutes,
            customDNSDomains: customDNSDomains,
            allowExtraDNSServerRoutes: allowExtraDNSServerRoutes,
            savedCredentialContext: nil,
            backupCredentialsConfirmed: false,
            backupConsentContext: nil,
            secretVersion: nil
        )
    }
}

public struct ExportedProfileBundle: Codable, Equatable, Sendable {
    public static let currentSchemaVersion = 1
    public let schemaVersion: Int
    public let exportedAtISO8601: String
    public let profiles: [PortableProfileRecord]

    public init(profiles: [VPNProfile], exportedAt: Date = Date()) {
        self.schemaVersion = Self.currentSchemaVersion
        let fmt = ISO8601DateFormatter()
        self.exportedAtISO8601 = fmt.string(from: exportedAt)
        self.profiles = profiles.map(PortableProfileRecord.init(from:))
    }

    public func encodeJSON() -> Result<Data, VPNError> {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        do {
            return .success(try encoder.encode(self))
        } catch {
            return .failure(.unknown("Не удалось экспортировать профили: \(error.localizedDescription)"))
        }
    }
}

public struct ProfileImportResult: Equatable, Sendable {
    public let importedProfiles: [VPNProfile]
    public let warnings: [String]
}

public enum ProfilePortability {
    /// Exports non-secret profile settings with an explicit sensitivity warning about addresses/domains.
    public static func exportProfiles(_ profiles: [VPNProfile]) -> Result<(data: Data, warning: String), VPNError> {
        let bundle = ExportedProfileBundle(profiles: profiles)
        switch bundle.encodeJSON() {
        case .success(let data):
            let warning = L10n.tr("portability.exportWarning")
            return .success((data: data, warning: warning))
        case .failure(let err):
            return .failure(err)
        }
    }

    /// Re-validates every imported profile and strips any unapproved trust/consent state.
    /// Auto-connect and backup credential sharing remain OFF until explicitly confirmed on the target OS.
    public static func importProfiles(from data: Data) -> Result<ProfileImportResult, VPNError> {
        guard !data.isEmpty, data.count <= 1_048_576 else {
            return .failure(.validationFailed("Недопустимый размер файла импорта профилей"))
        }
        let bundle: ExportedProfileBundle
        do {
            bundle = try JSONDecoder().decode(ExportedProfileBundle.self, from: data)
        } catch {
            return .failure(.validationFailed("Некорректный формат файла импорта: \(error.localizedDescription)"))
        }
        guard bundle.schemaVersion == ExportedProfileBundle.currentSchemaVersion else {
            return .failure(.validationFailed("Неподдерживаемая версия схемы импорта: \(bundle.schemaVersion)"))
        }
        guard !bundle.profiles.isEmpty, bundle.profiles.count <= 100 else {
            return .failure(.validationFailed("Файл импорта должен содержать от 1 до 100 профилей"))
        }

        var validated: [VPNProfile] = []
        var warnings = [
            L10n.tr("portability.importWarning")
        ]
        var importedKeychainProfile = false
        for record in bundle.profiles {
            #if os(Linux)
            if record.clientCertificateSource == .systemStoreAuto {
                return .failure(.certificateError(L10n.tr("portability.importSystemCertUnsupported", record.name)))
            }
            #elseif !os(Windows) && !os(macOS)
            if record.clientCertificateSource == .systemStoreAuto {
                return .failure(.certificateError(L10n.tr("portability.importSystemCertUnsupported", record.name)))
            }
            #endif
            var candidate = record.toNewProfile()
            #if os(macOS)
            if candidate.clientCertificateSource == .systemStoreAuto {
                candidate.allowLocalMachineCertificateStore = false
                candidate.systemCertificatePreference = nil
                importedKeychainProfile = true
            }
            #endif
            if case .failure(let err) = ConnectionValidator.validate(candidate, requireCertificateExistence: false) {
                return .failure(err)
            }
            validated.append(candidate)
        }
        if importedKeychainProfile {
            warnings.append(L10n.tr("portability.importKeychainReselectWarning"))
        }

        return .success(ProfileImportResult(importedProfiles: validated, warnings: warnings))
    }
}
