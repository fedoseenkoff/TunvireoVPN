import Foundation
#if os(macOS)
import Security
#endif

public struct HelperCapabilities: Equatable, Sendable {
    public let protocolVersion: Int
    public let modes: Set<String>
    public let capabilities: Set<String>

    public init(protocolVersion: Int, modes: Set<String>, capabilities: Set<String> = []) {
        self.protocolVersion = protocolVersion
        self.modes = modes
        self.capabilities = capabilities
    }
}

public enum VPNHelperConstants {
    public static let machServiceName = "com.fedoseenkoff.TunvireoVPN.helper"
    public static let daemonPlistName = "com.fedoseenkoff.TunvireoVPN.helper.plist"
    public static let appBundleIdentifier = "com.fedoseenkoff.TunvireoVPN"
    public static let helperBundleIdentifier = "com.fedoseenkoff.TunvireoVPN.helper"
    public static let trustedBinDir = "/Library/TunvireoVPN/bin"
    public static let trustedOpenConnectPath = "/Library/TunvireoVPN/bin/openconnect"
    public static let trustedVpncScriptPath = "/Library/TunvireoVPN/bin/vpnc-script"
    public static let currentProtocolVersion = 3
    public static let strictDNSRoutesCapability = "strictDNSRoutes"
    public static let systemCertStoreCapability = "systemCertStore"
    public static let macOSKeychainCertCapability = "macosKeychainCert"
    public static let interactiveAuthCapability = "interactiveAuth"
    public static let baseHelperCapabilitiesToken = "proto=3;modes=serverDefault,serverRoutesOnly,customRoutes;caps=strictDNSRoutes,interactiveAuth"
    public static let macOSHelperCapabilitiesToken = "proto=3;modes=serverDefault,serverRoutesOnly,customRoutes;caps=strictDNSRoutes,macosKeychainCert,interactiveAuth"
    public static let helperCapabilitiesToken = "proto=3;modes=serverDefault,serverRoutesOnly,customRoutes;caps=strictDNSRoutes,systemCertStore,interactiveAuth"

    /// SEC-10 / VPN-03 / AUD3-04: Strictly parses structured `proto=<int>`, `modes=<list>`, and optional `caps=<list>` tokens from health response.
    /// Rejects substring matches like `proto=30`, duplicate/conflicting keys, missing version, or empty modes.
    public static func parseHealthCapabilities(_ healthMessage: String) -> HelperCapabilities? {
        let trimmed = healthMessage.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        // Split on `;`, `(`, `)`, and whitespace so tokens are isolated cleanly.
        let separators = CharacterSet(charactersIn: ";()").union(.whitespacesAndNewlines)
        let tokens = trimmed.components(separatedBy: separators).filter { !$0.isEmpty }

        var parsedVersion: Int?
        var parsedModes: Set<String>?
        var parsedCaps: Set<String>?

        func isValidAlphaNumToken(_ s: String) -> Bool {
            !s.isEmpty && s.unicodeScalars.allSatisfy {
                ($0.value >= 0x41 && $0.value <= 0x5A)
                    || ($0.value >= 0x61 && $0.value <= 0x7A)
                    || ($0.value >= 0x30 && $0.value <= 0x39)
            }
        }

        for token in tokens {
            if token.hasPrefix("proto=") {
                guard parsedVersion == nil else { return nil }
                let value = String(token.dropFirst("proto=".count))
                guard !value.isEmpty,
                      value.unicodeScalars.allSatisfy({ $0.value >= 0x30 && $0.value <= 0x39 }),
                      let ver = Int(value),
                      ver > 0 else {
                    return nil
                }
                parsedVersion = ver
            } else if token.hasPrefix("modes=") {
                guard parsedModes == nil else { return nil }
                let value = String(token.dropFirst("modes=".count))
                let modeTokens = value.split(separator: ",", omittingEmptySubsequences: false).map(String.init)
                guard !modeTokens.isEmpty, modeTokens.allSatisfy(isValidAlphaNumToken) else {
                    return nil
                }
                parsedModes = Set(modeTokens)
            } else if token.hasPrefix("caps=") {
                guard parsedCaps == nil else { return nil }
                let value = String(token.dropFirst("caps=".count))
                let capTokens = value.split(separator: ",", omittingEmptySubsequences: false).map(String.init)
                guard !capTokens.isEmpty, capTokens.allSatisfy(isValidAlphaNumToken) else {
                    return nil
                }
                parsedCaps = Set(capTokens)
            }
        }

        guard let version = parsedVersion, let modes = parsedModes, !modes.isEmpty else {
            return nil
        }
        return HelperCapabilities(protocolVersion: version, modes: modes, capabilities: parsedCaps ?? [])
    }

    /// VPN-03 / SEC-10: Verifies whether the running privileged helper explicitly advertises coexistence support.
    public static func supportsCoexistence(healthMessage: String) -> Bool {
        guard let caps = parseHealthCapabilities(healthMessage) else { return false }
        return caps.protocolVersion == currentProtocolVersion && caps.modes.contains("serverRoutesOnly")
    }

    public static func supportsCustomRoutes(healthMessage: String) -> Bool {
        guard let caps = parseHealthCapabilities(healthMessage) else { return false }
        return caps.protocolVersion == currentProtocolVersion
            && caps.modes.contains("serverRoutesOnly")
            && caps.modes.contains("customRoutes")
    }

    /// AUD3-04: Requires explicit `strictDNSRoutes` capability so older v3 helpers cannot silently ignore strict DNS opt-out.
    public static func supportsStrictDNSRoutes(healthMessage: String) -> Bool {
        guard let caps = parseHealthCapabilities(healthMessage) else { return false }
        return caps.protocolVersion == currentProtocolVersion
            && caps.modes.contains("serverRoutesOnly")
            && caps.modes.contains("customRoutes")
            && caps.capabilities.contains(strictDNSRoutesCapability)
    }

    public static func supportsSystemCertStore(healthMessage: String) -> Bool {
        guard let caps = parseHealthCapabilities(healthMessage) else { return false }
        return caps.protocolVersion == currentProtocolVersion
            && caps.capabilities.contains(systemCertStoreCapability)
    }

    public static func supportsMacOSKeychainCert(healthMessage: String) -> Bool {
        guard let caps = parseHealthCapabilities(healthMessage) else { return false }
        return caps.protocolVersion == currentProtocolVersion
            && caps.capabilities.contains(macOSKeychainCertCapability)
    }

    public static func supportsInteractiveAuth(healthMessage: String) -> Bool {
        guard let caps = parseHealthCapabilities(healthMessage) else { return false }
        return caps.protocolVersion == currentProtocolVersion
            && caps.capabilities.contains(interactiveAuthCapability)
    }
}

/// AUD-01: Unified lifecycle phase reported consistently by queryStatus and queryActiveSession.
public enum HelperSessionPhase: String, Codable, Sendable, Equatable {
    case starting
    case authenticating
    case connected
    case stopping
    case stopped
    case failed

    public var isActive: Bool {
        switch self {
        case .starting, .authenticating, .connected, .stopping:
            return true
        case .stopped, .failed:
            return false
        }
    }

    public var isInProgress: Bool {
        switch self {
        case .starting, .authenticating, .stopping:
            return true
        case .connected, .stopped, .failed:
            return false
        }
    }
}

/// NEW-06: Shared code-signing requirement builders ensuring mutual Team ID verification,
/// with sibling CDHash-pinned ad-hoc fallback when binaries are ad-hoc signed without a Team ID.
public enum XPCTrustRequirements {
    private static let allowedTeamIDChars = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
    private static let allowedCDHashChars = CharacterSet(charactersIn: "0123456789abcdefABCDEF")

    public static func isValidTeamID(_ teamID: String?) -> Bool {
        guard let teamID = teamID?.trimmingCharacters(in: .whitespacesAndNewlines),
              !teamID.isEmpty,
              teamID.count <= 32 else {
            return false
        }
        return teamID.unicodeScalars.allSatisfy { allowedTeamIDChars.contains($0) }
    }

    public static func isValidCDHash(_ cdHashHex: String?) -> Bool {
        guard let hex = cdHashHex?.trimmingCharacters(in: .whitespacesAndNewlines),
              hex.count == 40 else {
            return false
        }
        return hex.unicodeScalars.allSatisfy { allowedCDHashChars.contains($0) }
    }

    public static func clientRequirement(
        bundleID: String = VPNHelperConstants.appBundleIdentifier,
        teamID: String?
    ) -> String? {
        guard isValidTeamID(teamID), let teamID = teamID?.trimmingCharacters(in: .whitespacesAndNewlines) else {
            return nil
        }
        return "identifier \"\(bundleID)\" and anchor apple generic and certificate leaf[subject.OU] = \"\(teamID)\""
    }

    public static func helperRequirement(
        bundleID: String = VPNHelperConstants.helperBundleIdentifier,
        teamID: String?
    ) -> String? {
        guard isValidTeamID(teamID), let teamID = teamID?.trimmingCharacters(in: .whitespacesAndNewlines) else {
            return nil
        }
        return "identifier \"\(bundleID)\" and anchor apple generic and certificate leaf[subject.OU] = \"\(teamID)\""
    }

    public static func adHocClientRequirement(
        bundleID: String = VPNHelperConstants.appBundleIdentifier,
        cdHashHex: String?
    ) -> String? {
        guard isValidCDHash(cdHashHex),
              let hex = cdHashHex?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else {
            return nil
        }
        return "identifier \"\(bundleID)\" and cdhash H\"\(hex)\""
    }

    public static func adHocHelperRequirement(
        bundleID: String = VPNHelperConstants.helperBundleIdentifier,
        cdHashHex: String?
    ) -> String? {
        guard isValidCDHash(cdHashHex),
              let hex = cdHashHex?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else {
            return nil
        }
        return "identifier \"\(bundleID)\" and cdhash H\"\(hex)\""
    }

    #if os(macOS)
    public static func currentProcessSigningInfo() -> [String: Any]? {
        var selfCode: SecCode?
        guard SecCodeCopySelf([], &selfCode) == errSecSuccess, let selfCode else {
            return nil
        }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(selfCode, [], &staticCode) == errSecSuccess, let staticCode else {
            return nil
        }
        var infoCF: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF) == errSecSuccess,
              let info = infoCF as? [String: Any] else {
            return nil
        }
        return info
    }

    public static func currentProcessTeamID() -> String? {
        guard let info = currentProcessSigningInfo(),
              let teamID = info[kSecCodeInfoTeamIdentifier as String] as? String,
              isValidTeamID(teamID) else {
            return nil
        }
        return teamID
    }

    public static func isAdHocSigningInfo(_ info: [String: Any]) -> Bool {
        if let teamID = info[kSecCodeInfoTeamIdentifier as String] as? String,
           !teamID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return false
        }
        let flags = (info[kSecCodeInfoFlags as String] as? UInt32)
            ?? (info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value
            ?? 0
        return (flags & SecCodeSignatureFlags.adhoc.rawValue) != 0
    }

    public static func currentProcessIsAdHocSigned() -> Bool {
        guard let info = currentProcessSigningInfo() else { return false }
        return isAdHocSigningInfo(info)
    }

    public static func verifiedAdHocCDHash(at url: URL, expectedIdentifier: String) -> String? {
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode) == errSecSuccess,
              let staticCode else {
            return nil
        }
        guard SecStaticCodeCheckValidity(staticCode, [], nil) == errSecSuccess else {
            return nil
        }
        var infoCF: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF) == errSecSuccess,
              let info = infoCF as? [String: Any] else {
            return nil
        }
        guard isAdHocSigningInfo(info),
              let identifier = info[kSecCodeInfoIdentifier as String] as? String,
              identifier == expectedIdentifier,
              let cdHashData = info[kSecCodeInfoUnique as String] as? Data,
              !cdHashData.isEmpty else {
            return nil
        }
        let hex = cdHashData.map { String(format: "%02x", $0) }.joined()
        return isValidCDHash(hex) ? hex : nil
    }

    public static func siblingHelperURL(forAppExecutableURL executableURL: URL? = nil) -> URL? {
        let rawURL = executableURL ?? Bundle.main.executableURL ?? URL(fileURLWithPath: CommandLine.arguments[0])
        let execURL = rawURL.resolvingSymlinksInPath()
        return execURL.deletingLastPathComponent().appendingPathComponent("TunvireoVPNHelper")
    }

    public static func siblingAppURL(forHelperExecutableURL executableURL: URL? = nil) -> URL? {
        let rawURL = executableURL ?? Bundle.main.executableURL ?? URL(fileURLWithPath: CommandLine.arguments[0])
        let execURL = rawURL.resolvingSymlinksInPath()
        let macOSDir = execURL.deletingLastPathComponent()
        let contentsDir = macOSDir.deletingLastPathComponent()
        let bundleDir = contentsDir.deletingLastPathComponent()
        if macOSDir.lastPathComponent == "MacOS",
           contentsDir.lastPathComponent == "Contents",
           bundleDir.pathExtension == "app" {
            return bundleDir
        }
        return nil
    }
    #endif
}

public struct TypedConnectRequest: Codable, Sendable, Equatable {
    public let sessionID: UUID
    public let server: String
    public let port: Int?
    public let protocolName: String
    public let username: String
    public let authGroup: String
    public let certificatePath: String
    public let mtu: Int?
    public let routingMode: RoutingMode
    public let customIncludeRoutes: [String]
    public let customExcludeRoutes: [String]
    public let customDNSDomains: [String]
    /// AUD2-10: Explicit permission for extra /32 or /128 DNS host routes outside custom includes.
    public let allowExtraDNSServerRoutes: Bool
    public let clientCertificateSource: ClientCertificateSource
    public let allowLocalMachineCertificateStore: Bool
    /// Session-only system store URI selected at connect time (never stored in profile).
    public let systemCertificateURI: String?
    /// Per-attempt identifier binding external macOS Keychain signing requests to this connect attempt.
    public let keychainAttemptID: UUID?
    /// Public PEM certificate chain for macOS Keychain authentication (never contains private keys).
    public let clientCertificateChainPEM: Data?

    private enum CodingKeys: String, CodingKey {
        case sessionID, server, port, protocolName, username, authGroup, certificatePath, mtu, routingMode
        case customIncludeRoutes, customExcludeRoutes, customDNSDomains, allowExtraDNSServerRoutes
        case clientCertificateSource, allowLocalMachineCertificateStore, systemCertificateURI
        case keychainAttemptID, clientCertificateChainPEM
    }

    public init(
        sessionID: UUID,
        server: String,
        port: Int?,
        protocolName: String,
        username: String,
        authGroup: String,
        certificatePath: String,
        mtu: Int?,
        routingMode: RoutingMode = .serverDefault,
        customIncludeRoutes: [String] = [],
        customExcludeRoutes: [String] = [],
        customDNSDomains: [String] = [],
        allowExtraDNSServerRoutes: Bool? = nil,
        clientCertificateSource: ClientCertificateSource? = nil,
        allowLocalMachineCertificateStore: Bool = false,
        systemCertificateURI: String? = nil,
        keychainAttemptID: UUID? = nil,
        clientCertificateChainPEM: Data? = nil
    ) {
        self.sessionID = sessionID
        self.server = server
        self.port = port
        self.protocolName = protocolName
        self.username = username
        self.authGroup = authGroup
        self.certificatePath = certificatePath
        self.mtu = mtu
        self.routingMode = routingMode
        self.customIncludeRoutes = customIncludeRoutes
        self.customExcludeRoutes = customExcludeRoutes
        self.customDNSDomains = customDNSDomains
        self.allowExtraDNSServerRoutes = allowExtraDNSServerRoutes ?? (routingMode != .customRoutes)
        if let clientCertificateSource {
            self.clientCertificateSource = clientCertificateSource
        } else {
            self.clientCertificateSource = certificatePath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? .none : .file
        }
        self.allowLocalMachineCertificateStore = allowLocalMachineCertificateStore
        self.systemCertificateURI = systemCertificateURI
        self.keychainAttemptID = keychainAttemptID
        self.clientCertificateChainPEM = clientCertificateChainPEM
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.sessionID = try c.decode(UUID.self, forKey: .sessionID)
        self.server = try c.decode(String.self, forKey: .server)
        self.port = try c.decodeIfPresent(Int.self, forKey: .port)
        self.protocolName = try c.decode(String.self, forKey: .protocolName)
        self.username = try c.decode(String.self, forKey: .username)
        self.authGroup = try c.decode(String.self, forKey: .authGroup)
        let certPath = try c.decode(String.self, forKey: .certificatePath)
        self.certificatePath = certPath
        self.mtu = try c.decodeIfPresent(Int.self, forKey: .mtu)
        let mode = try c.decodeIfPresent(RoutingMode.self, forKey: .routingMode) ?? .serverDefault
        self.routingMode = mode
        self.customIncludeRoutes = try c.decodeIfPresent([String].self, forKey: .customIncludeRoutes) ?? []
        self.customExcludeRoutes = try c.decodeIfPresent([String].self, forKey: .customExcludeRoutes) ?? []
        self.customDNSDomains = try c.decodeIfPresent([String].self, forKey: .customDNSDomains) ?? []
        self.allowExtraDNSServerRoutes = try c.decodeIfPresent(Bool.self, forKey: .allowExtraDNSServerRoutes) ?? (mode != .customRoutes)
        if let decodedSource = try c.decodeIfPresent(ClientCertificateSource.self, forKey: .clientCertificateSource) {
            self.clientCertificateSource = decodedSource
        } else {
            self.clientCertificateSource = certPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? .none : .file
        }
        self.allowLocalMachineCertificateStore = try c.decodeIfPresent(Bool.self, forKey: .allowLocalMachineCertificateStore) ?? false
        self.systemCertificateURI = try c.decodeIfPresent(String.self, forKey: .systemCertificateURI)
        self.keychainAttemptID = try c.decodeIfPresent(UUID.self, forKey: .keychainAttemptID)
        self.clientCertificateChainPEM = try c.decodeIfPresent(Data.self, forKey: .clientCertificateChainPEM)
    }
}

public enum KeychainSignInputKind: Int, Codable, Sendable, Equatable {
    case data = 1
    case hash = 2
}

public enum KeychainSignAlgorithm: Int, Codable, Sendable, Equatable {
    case rsaPKCS1SHA1 = 1
    case rsaPKCS1SHA256 = 2
    case rsaPKCS1SHA384 = 3
    case rsaPKCS1SHA512 = 4
    case rsaPSSSHA256 = 5
    case rsaPSSSHA384 = 6
    case rsaPSSSHA512 = 7
    case ecdsaSHA1 = 8
    case ecdsaSHA256 = 9
    case ecdsaSHA384 = 10
    case ecdsaSHA512 = 11

    public var expectedDigestLength: Int {
        switch self {
        case .rsaPKCS1SHA1, .ecdsaSHA1: return 20
        case .rsaPKCS1SHA256, .rsaPSSSHA256, .ecdsaSHA256: return 32
        case .rsaPKCS1SHA384, .rsaPSSSHA384, .ecdsaSHA384: return 48
        case .rsaPKCS1SHA512, .rsaPSSSHA512, .ecdsaSHA512: return 64
        }
    }
}

public enum KeychainSignErrorCode: Int, Codable, Sendable, Equatable {
    case cancelled = -1
    case keychainLocked = -2
    case accessDenied = -3
    case unsupportedAlgorithm = -4
    case timedOut = -5
    case failed = -6
}

public struct KeychainSignRequest: Codable, Sendable, Equatable {
    public static let maxPayloadBytes = 16 * 1024
    public static let maxSignatureBytes = 1024

    public let sessionID: UUID
    public let attemptID: UUID
    public let requestID: UUID
    public let certificateURI: String
    public let algorithm: KeychainSignAlgorithm
    public let inputKind: KeychainSignInputKind
    public let payload: Data
    public let expiresAt: Date

    public init(
        sessionID: UUID,
        attemptID: UUID,
        requestID: UUID = UUID(),
        certificateURI: String,
        algorithm: KeychainSignAlgorithm,
        inputKind: KeychainSignInputKind,
        payload: Data,
        expiresAt: Date
    ) {
        self.sessionID = sessionID
        self.attemptID = attemptID
        self.requestID = requestID
        self.certificateURI = certificateURI
        self.algorithm = algorithm
        self.inputKind = inputKind
        self.payload = payload
        self.expiresAt = expiresAt
    }
}

public struct KeychainSignResponse: Codable, Sendable, Equatable {
    public let sessionID: UUID
    public let attemptID: UUID
    public let requestID: UUID
    public let signature: Data?
    public let errorCode: KeychainSignErrorCode?
    public let errorMessage: String?

    public init(
        sessionID: UUID,
        attemptID: UUID,
        requestID: UUID,
        signature: Data? = nil,
        errorCode: KeychainSignErrorCode? = nil,
        errorMessage: String? = nil
    ) {
        self.sessionID = sessionID
        self.attemptID = attemptID
        self.requestID = requestID
        self.signature = signature
        self.errorCode = errorCode
        self.errorMessage = errorMessage
    }
}

public struct TypedCredentials: Codable, Sendable {
    public let vpnPassword: String
    public let certPassword: String
    public let otp: String
    /// Client certificate bytes read in the user process (NEW-05).
    public let certificateData: Data?

    public init(
        vpnPassword: String,
        certPassword: String,
        otp: String,
        certificateData: Data? = nil
    ) {
        self.vpnPassword = vpnPassword
        self.certPassword = certPassword
        self.otp = otp
        self.certificateData = certificateData
    }
}

public struct SessionStatusSnapshot: Codable, Sendable, Equatable {
    public let protocolVersion: Int
    public let sessionID: UUID?
    public let phase: HelperSessionPhase
    public let isRunning: Bool
    public let interfaceName: String?
    public let ipAddress: String?
    public let ip6Address: String?
    public let routes: [String]
    public let excludeRoutes: [String]
    public let dnsServers: [String]
    public let splitDNS: [String]
    public let dnsDomain: String?
    public let exitCode: Int32?
    public let errorCategory: String?
    public let errorMessage: String?
    public let cleanupWarning: String?
    public let routingMode: RoutingMode
    public let appliedPolicy: ComputedSessionPolicy?
    public let serverOffer: ServerNetworkOffer?
    public let policyStatus: String?
    public let conflictDetails: [String]
    public let passwordChangedConfirmed: Bool
    public let pendingAuthChallenge: AuthFormChallenge?

    private enum CodingKeys: String, CodingKey {
        case protocolVersion
        case sessionID
        case phase
        case isRunning
        case interfaceName
        case ipAddress
        case ip6Address
        case routes
        case excludeRoutes
        case dnsServers
        case splitDNS
        case dnsDomain
        case exitCode
        case errorCategory
        case errorMessage
        case cleanupWarning
        case routingMode
        case appliedPolicy
        case serverOffer
        case policyStatus
        case conflictDetails
        case passwordChangedConfirmed
        case pendingAuthChallenge
    }

    public init(
        protocolVersion: Int = VPNHelperConstants.currentProtocolVersion,
        sessionID: UUID?,
        phase: HelperSessionPhase? = nil,
        isRunning: Bool,
        interfaceName: String? = nil,
        ipAddress: String? = nil,
        ip6Address: String? = nil,
        routes: [String] = [],
        excludeRoutes: [String] = [],
        dnsServers: [String] = [],
        splitDNS: [String] = [],
        dnsDomain: String? = nil,
        exitCode: Int32? = nil,
        errorCategory: String? = nil,
        errorMessage: String? = nil,
        cleanupWarning: String? = nil,
        routingMode: RoutingMode = .serverDefault,
        appliedPolicy: ComputedSessionPolicy? = nil,
        serverOffer: ServerNetworkOffer? = nil,
        policyStatus: String? = nil,
        conflictDetails: [String] = [],
        passwordChangedConfirmed: Bool = false,
        pendingAuthChallenge: AuthFormChallenge? = nil
    ) {
        let resolvedPhase: HelperSessionPhase
        if let phase {
            resolvedPhase = phase
        } else if isRunning {
            resolvedPhase = .connected
        } else if errorCategory != nil {
            resolvedPhase = .failed
        } else {
            resolvedPhase = .stopped
        }
        self.protocolVersion = protocolVersion
        self.sessionID = sessionID
        self.phase = resolvedPhase
        self.isRunning = resolvedPhase.isActive
        self.interfaceName = interfaceName
        self.ipAddress = ipAddress
        self.ip6Address = ip6Address
        self.routes = routes
        self.excludeRoutes = excludeRoutes
        self.dnsServers = dnsServers
        self.splitDNS = splitDNS
        self.dnsDomain = dnsDomain
        self.exitCode = exitCode
        self.errorCategory = errorCategory
        self.errorMessage = errorMessage
        self.cleanupWarning = cleanupWarning
        self.routingMode = routingMode
        self.appliedPolicy = appliedPolicy
        self.serverOffer = serverOffer
        self.policyStatus = policyStatus
        self.conflictDetails = conflictDetails
        self.passwordChangedConfirmed = passwordChangedConfirmed
        self.pendingAuthChallenge = pendingAuthChallenge
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let protoVer = try c.decode(Int.self, forKey: .protocolVersion)
        let sid = try c.decodeIfPresent(UUID.self, forKey: .sessionID)
        let decodedPhase = try c.decode(HelperSessionPhase.self, forKey: .phase)

        self.protocolVersion = protoVer
        self.sessionID = sid
        self.phase = decodedPhase
        self.isRunning = decodedPhase.isActive
        self.interfaceName = try c.decodeIfPresent(String.self, forKey: .interfaceName)
        self.ipAddress = try c.decodeIfPresent(String.self, forKey: .ipAddress)
        self.ip6Address = try c.decodeIfPresent(String.self, forKey: .ip6Address)
        self.routes = try c.decode([String].self, forKey: .routes)
        self.excludeRoutes = try c.decode([String].self, forKey: .excludeRoutes)
        self.dnsServers = try c.decode([String].self, forKey: .dnsServers)
        self.splitDNS = try c.decode([String].self, forKey: .splitDNS)
        self.dnsDomain = try c.decodeIfPresent(String.self, forKey: .dnsDomain)
        self.exitCode = try c.decodeIfPresent(Int32.self, forKey: .exitCode)
        self.errorCategory = try c.decodeIfPresent(String.self, forKey: .errorCategory)
        self.errorMessage = try c.decodeIfPresent(String.self, forKey: .errorMessage)
        self.cleanupWarning = try c.decodeIfPresent(String.self, forKey: .cleanupWarning)
        self.routingMode = try c.decode(RoutingMode.self, forKey: .routingMode)
        self.appliedPolicy = try c.decodeIfPresent(ComputedSessionPolicy.self, forKey: .appliedPolicy)
        self.serverOffer = try c.decodeIfPresent(ServerNetworkOffer.self, forKey: .serverOffer)
        self.policyStatus = try c.decodeIfPresent(String.self, forKey: .policyStatus)
        self.conflictDetails = try c.decode([String].self, forKey: .conflictDetails)
        self.passwordChangedConfirmed = try c.decodeIfPresent(Bool.self, forKey: .passwordChangedConfirmed) ?? false
        self.pendingAuthChallenge = try c.decodeIfPresent(AuthFormChallenge.self, forKey: .pendingAuthChallenge)
    }

    public func mappedError() -> VPNError? {
        guard let category = errorCategory else { return nil }
        let msg = errorMessage ?? "Неизвестная ошибка"
        switch category {
        case "validationFailed": return .validationFailed(msg)
        case "trustVerificationFailed": return .trustVerificationFailed(msg)
        case "helperUnavailable": return .helperUnavailable(msg)
        case "authenticationFailed": return .authenticationFailed(msg)
        case "otpRequired": return .otpRequired(msg)
        case "certificateError": return .certificateError(msg)
        case "networkError": return .networkError(msg)
        case "userCancelled": return .userCancelled
        case "stopFailed": return .stopFailed(msg)
        default: return .unknown(msg)
        }
    }
}

#if os(macOS)
@objc public protocol VPNHelperXPCProtocol {
    func startSession(
        requestData: Data,
        credentialsData: Data,
        reply: @escaping (Bool, Data?, String?) -> Void
    )

    func stopSession(
        sessionID: String,
        reply: @escaping (Bool, String?) -> Void
    )

    func queryStatus(
        sessionID: String,
        reply: @escaping (Data?, String?) -> Void
    )

    func queryActiveSession(
        reply: @escaping (Data?, String?) -> Void
    )

    func healthCheck(
        reply: @escaping (Bool, String) -> Void
    )

    func submitAuthChallenge(
        responseData: Data,
        reply: @escaping (Bool, String?) -> Void
    )

    func awaitKeychainSignRequest(
        sessionID: String,
        attemptID: String,
        reply: @escaping (Data?, String?) -> Void
    )

    func submitKeychainSignResponse(
        responseData: Data,
        reply: @escaping (Bool, String?) -> Void
    )
}
#endif
