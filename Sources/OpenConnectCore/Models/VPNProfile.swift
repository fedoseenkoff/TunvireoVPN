import Foundation

public enum ClientCertificateSource: String, Codable, CaseIterable, Equatable, Hashable, Sendable {
    case none
    case file
    case systemStoreAuto

    public static var selectableCases: [ClientCertificateSource] {
        #if os(Windows) || os(macOS)
        return [.none, .file, .systemStoreAuto]
        #else
        return [.none, .file]
        #endif
    }

    public var displayName: String {
        switch self {
        case .none: return L10n.tr("cert.source.none")
        case .file: return L10n.tr("cert.source.file")
        case .systemStoreAuto:
            #if os(macOS)
            return L10n.tr("cert.source.macosKeychain")
            #else
            return L10n.tr("cert.source.systemStoreAuto")
            #endif
        }
    }
}

public struct VPNProfile: Identifiable, Codable, Equatable, Hashable, Sendable {
    public var id: UUID
    public var name: String
    public var server: String
    public var backupServer: String
    public var additionalServer: String {
        get { backupServer }
        set { backupServer = newValue }
    }
    public var port: Int?
    public var protocolName: String
    public var username: String
    public var authGroup: String
    public var certificatePath: String
    public var clientCertificateSource: ClientCertificateSource
    public var allowLocalMachineCertificateStore: Bool
    /// Local pinned Keychain client identity preference for macOS (never exported).
    public var systemCertificatePreference: SystemCertificatePreference?
    public var mtu: String
    public var rememberPasswords: Bool
    /// VPN-01: Optional coexistence routing mode. Defaults to `.serverDefault` for legacy profiles.
    public var routingMode: RoutingMode
    /// VPN-19: Optional user-selected subset of allowed server routes, extra exclusions, and DNS domains.
    public var customIncludeRoutes: [String]
    public var customExcludeRoutes: [String]
    public var customDNSDomains: [String]
    /// AUD2-10: Explicit permission for extra /32 or /128 DNS host routes outside custom includes.
    public var allowExtraDNSServerRoutes: Bool
    /// AUD2-06 / AUD3-06: Credential context bound to the stored Keychain secrets and explicit consent bound to the full context.
    public var savedCredentialContext: String?
    public var backupCredentialsConfirmed: Bool
    public var backupConsentContext: String?
    /// Version tag for atomic two-secret Keychain updates (NEW-11). Nil denotes legacy unversioned keys.
    public var secretVersion: UUID?

    public static let supportedProtocols: [(id: String, label: String)] = [
        ("anyconnect", "Cisco AnyConnect"),
        ("gp", "GlobalProtect (Palo Alto)"),
        ("pulse", "Pulse Connect Secure"),
        ("fortinet", "FortiGate SSL VPN"),
        ("f5", "F5 BIG-IP"),
        ("nc", "Juniper Network Connect")
    ]

    public static let allowedProtocolIDs: Set<String> = Set(supportedProtocols.map(\.id))

    private enum CodingKeys: String, CodingKey {
        case id
        case name
        case server
        case backupServer
        case additionalServer
        case port
        case protocolName
        case username
        case authGroup
        case certificatePath
        case clientCertificateSource
        case allowLocalMachineCertificateStore
        case systemCertificatePreference
        case mtu
        case rememberPasswords
        case routingMode
        case customIncludeRoutes
        case customExcludeRoutes
        case customDNSDomains
        case allowExtraDNSServerRoutes
        case savedCredentialContext
        case backupCredentialsConfirmed
        case backupConsentContext
        case secretVersion
    }

    public init(
        id: UUID = UUID(),
        name: String = "Новый профиль",
        server: String = "",
        backupServer: String = "",
        port: Int? = nil,
        protocolName: String = "anyconnect",
        username: String = "",
        authGroup: String = "",
        certificatePath: String = "",
        clientCertificateSource: ClientCertificateSource? = nil,
        allowLocalMachineCertificateStore: Bool = false,
        systemCertificatePreference: SystemCertificatePreference? = nil,
        mtu: String = "",
        rememberPasswords: Bool = true,
        routingMode: RoutingMode = .serverDefault,
        customIncludeRoutes: [String] = [],
        customExcludeRoutes: [String] = [],
        customDNSDomains: [String] = [],
        allowExtraDNSServerRoutes: Bool = false,
        savedCredentialContext: String? = nil,
        backupCredentialsConfirmed: Bool = false,
        backupConsentContext: String? = nil,
        secretVersion: UUID? = nil
    ) {
        self.id = id
        self.name = name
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
        self.systemCertificatePreference = systemCertificatePreference
        self.mtu = mtu
        self.rememberPasswords = rememberPasswords
        self.routingMode = routingMode
        self.customIncludeRoutes = customIncludeRoutes
        self.customExcludeRoutes = customExcludeRoutes
        self.customDNSDomains = customDNSDomains
        self.allowExtraDNSServerRoutes = allowExtraDNSServerRoutes
        self.savedCredentialContext = savedCredentialContext
        self.backupCredentialsConfirmed = backupCredentialsConfirmed
        self.backupConsentContext = backupConsentContext
        self.secretVersion = secretVersion
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decode(UUID.self, forKey: .id)
        self.name = try container.decode(String.self, forKey: .name)
        self.server = try container.decode(String.self, forKey: .server)
        let decodedAdditional = try container.decodeIfPresent(String.self, forKey: .additionalServer)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let decodedBackup = try container.decodeIfPresent(String.self, forKey: .backupServer)
        if let decodedAdditional, !decodedAdditional.isEmpty {
            self.backupServer = decodedAdditional
        } else {
            self.backupServer = decodedBackup ?? ""
        }
        self.port = try container.decodeIfPresent(Int.self, forKey: .port)
        self.protocolName = try container.decode(String.self, forKey: .protocolName)
        self.username = try container.decode(String.self, forKey: .username)
        self.authGroup = try container.decodeIfPresent(String.self, forKey: .authGroup) ?? ""
        let decodedCertPath = try container.decodeIfPresent(String.self, forKey: .certificatePath) ?? ""
        self.certificatePath = decodedCertPath
        if let decodedSource = try container.decodeIfPresent(ClientCertificateSource.self, forKey: .clientCertificateSource) {
            self.clientCertificateSource = decodedSource
        } else {
            self.clientCertificateSource = decodedCertPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? .none : .file
        }
        self.allowLocalMachineCertificateStore = try container.decodeIfPresent(Bool.self, forKey: .allowLocalMachineCertificateStore) ?? false
        self.systemCertificatePreference = try container.decodeIfPresent(SystemCertificatePreference.self, forKey: .systemCertificatePreference)
        self.mtu = try container.decodeIfPresent(String.self, forKey: .mtu) ?? ""
        self.rememberPasswords = try container.decodeIfPresent(Bool.self, forKey: .rememberPasswords) ?? true
        self.routingMode = try container.decodeIfPresent(RoutingMode.self, forKey: .routingMode) ?? .serverDefault
        self.customIncludeRoutes = try container.decodeIfPresent([String].self, forKey: .customIncludeRoutes) ?? []
        self.customExcludeRoutes = try container.decodeIfPresent([String].self, forKey: .customExcludeRoutes) ?? []
        self.customDNSDomains = try container.decodeIfPresent([String].self, forKey: .customDNSDomains) ?? []
        self.allowExtraDNSServerRoutes = try container.decodeIfPresent(Bool.self, forKey: .allowExtraDNSServerRoutes) ?? false
        self.savedCredentialContext = try container.decodeIfPresent(String.self, forKey: .savedCredentialContext)
        self.backupCredentialsConfirmed = try container.decodeIfPresent(Bool.self, forKey: .backupCredentialsConfirmed) ?? false
        self.backupConsentContext = try container.decodeIfPresent(String.self, forKey: .backupConsentContext)
        self.secretVersion = try container.decodeIfPresent(UUID.self, forKey: .secretVersion)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(name, forKey: .name)
        try container.encode(server, forKey: .server)
        try container.encode(backupServer, forKey: .backupServer)
        try container.encode(backupServer, forKey: .additionalServer)
        try container.encodeIfPresent(port, forKey: .port)
        try container.encode(protocolName, forKey: .protocolName)
        try container.encode(username, forKey: .username)
        try container.encode(authGroup, forKey: .authGroup)
        try container.encode(certificatePath, forKey: .certificatePath)
        try container.encode(clientCertificateSource, forKey: .clientCertificateSource)
        try container.encode(allowLocalMachineCertificateStore, forKey: .allowLocalMachineCertificateStore)
        try container.encodeIfPresent(systemCertificatePreference, forKey: .systemCertificatePreference)
        try container.encode(mtu, forKey: .mtu)
        try container.encode(rememberPasswords, forKey: .rememberPasswords)
        try container.encode(routingMode, forKey: .routingMode)
        try container.encode(customIncludeRoutes, forKey: .customIncludeRoutes)
        try container.encode(customExcludeRoutes, forKey: .customExcludeRoutes)
        try container.encode(customDNSDomains, forKey: .customDNSDomains)
        try container.encode(allowExtraDNSServerRoutes, forKey: .allowExtraDNSServerRoutes)
        try container.encodeIfPresent(savedCredentialContext, forKey: .savedCredentialContext)
        try container.encode(backupCredentialsConfirmed, forKey: .backupCredentialsConfirmed)
        try container.encodeIfPresent(backupConsentContext, forKey: .backupConsentContext)
        try container.encodeIfPresent(secretVersion, forKey: .secretVersion)
    }

    /// Context key representing the destination identity (including backup server) for stored credentials (SEC-06).
    public var credentialContextKey: String {
        let normalizedServer = server.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let normalizedBackup = backupServer.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let portString = port.map(String.init) ?? "443"
        let normalizedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let base = "\(normalizedServer)|\(normalizedBackup)|\(portString)|\(normalizedUser)"
        if clientCertificateSource == .systemStoreAuto {
            return "\(base)|cert=systemStoreAuto|lm=\(allowLocalMachineCertificateStore ? 1 : 0)"
        }
        return base
    }

    /// Context key binding an explicitly pinned macOS Keychain client certificate to the full profile destination.
    public var systemCertificateBindingContextKey: String {
        let normalizedServer = server.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let normalizedBackup = backupServer.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let portString = port.map(String.init) ?? "443"
        let normalizedProto = protocolName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let normalizedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedGroup = authGroup.trimmingCharacters(in: .whitespacesAndNewlines)
        return "\(normalizedServer)|\(normalizedBackup)|\(portString)|\(normalizedProto)|\(normalizedUser)|\(normalizedGroup)|cert=\(clientCertificateSource.rawValue)|lm=\(allowLocalMachineCertificateStore ? 1 : 0)"
    }

    /// AUD3-06: True only when consent is enabled, backupServer is non-empty, AND consent matches the exact current context.
    public var isBackupCredentialsConsentValid: Bool {
        let trimmedBackup = backupServer.trimmingCharacters(in: .whitespacesAndNewlines)
        return !trimmedBackup.isEmpty
            && backupCredentialsConfirmed
            && backupConsentContext == credentialContextKey
    }

    /// AUD3-06: Explicitly binds backup credential sharing consent to the current normalized context.
    public mutating func confirmBackupCredentialsForCurrentContext() {
        let trimmedBackup = backupServer.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmedBackup.isEmpty {
            backupCredentialsConfirmed = false
            backupConsentContext = nil
        } else {
            backupCredentialsConfirmed = true
            backupConsentContext = credentialContextKey
        }
    }

    public static func emptyDefault() -> VPNProfile {
        VPNProfile(
            name: "Новый профиль",
            server: "",
            port: nil,
            protocolName: "anyconnect",
            username: "",
            authGroup: "",
            certificatePath: "",
            mtu: "",
            rememberPasswords: true
        )
    }
}
