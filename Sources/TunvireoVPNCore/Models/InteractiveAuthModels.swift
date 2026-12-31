import Foundation

public enum CredentialPromptReason: String, Codable, Sendable, Equatable {
    case missingPassword
    case invalidPassword
    case otpRequired
    case secretStoreUnavailable
    case passwordChange
}

public enum CredentialPromptMode: String, Codable, Sendable, Equatable {
    case password
    case otp
    case passwordChange
}

public struct CredentialPromptRequest: Equatable, Sendable {
    public let requestID: UUID
    public let profileID: UUID
    public let profileName: String
    public let server: String
    public let isAdditionalServer: Bool
    public let username: String
    public let authGroup: String
    public let mode: CredentialPromptMode
    public let reason: CredentialPromptReason
    public let message: String?
    public let isError: Bool
    public let requiresPassword: Bool
    public let requiresOTP: Bool
    public let allowSavePassword: Bool
    public let defaultSavePassword: Bool
    public let attemptNumber: Int
    public let maxAttempts: Int

    public init(
        requestID: UUID = UUID(),
        profileID: UUID,
        profileName: String,
        server: String,
        isAdditionalServer: Bool = false,
        username: String = "",
        authGroup: String = "",
        mode: CredentialPromptMode = .password,
        reason: CredentialPromptReason = .missingPassword,
        message: String? = nil,
        isError: Bool = false,
        requiresPassword: Bool = true,
        requiresOTP: Bool = false,
        allowSavePassword: Bool = true,
        defaultSavePassword: Bool = false,
        attemptNumber: Int = 1,
        maxAttempts: Int = 3
    ) {
        self.requestID = requestID
        self.profileID = profileID
        self.profileName = profileName
        self.server = server
        self.isAdditionalServer = isAdditionalServer
        self.username = username
        self.authGroup = authGroup
        self.mode = mode
        self.reason = reason
        self.message = message
        self.isError = isError
        self.requiresPassword = requiresPassword
        self.requiresOTP = requiresOTP
        self.allowSavePassword = allowSavePassword
        self.defaultSavePassword = defaultSavePassword
        self.attemptNumber = attemptNumber
        self.maxAttempts = maxAttempts
    }
}

public struct CredentialPromptResponse: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public let vpnPassword: String?
    public let newPassword: String?
    public let confirmNewPassword: String?
    public let otp: String?
    public let savePassword: Bool
    public let cancelled: Bool

    public init(
        vpnPassword: String? = nil,
        newPassword: String? = nil,
        confirmNewPassword: String? = nil,
        otp: String? = nil,
        savePassword: Bool = false,
        cancelled: Bool = false
    ) {
        self.vpnPassword = vpnPassword
        self.newPassword = newPassword
        self.confirmNewPassword = confirmNewPassword
        self.otp = otp
        self.savePassword = savePassword
        self.cancelled = cancelled
    }

    public static func cancelledResponse() -> CredentialPromptResponse {
        CredentialPromptResponse(cancelled: true)
    }

    public var description: String {
        "CredentialPromptResponse(cancelled: \(cancelled), savePassword: \(savePassword), hasPassword: \(vpnPassword != nil), hasNewPassword: \(newPassword != nil), hasOTP: \(otp != nil))"
    }

    public var debugDescription: String { description }
}

// MARK: - Interactive Auth-Form Challenge/Response Models (Stage 4)

public enum AuthChallengeFieldType: String, Codable, Sendable, Equatable {
    case text
    case password
    case select
    case token
}

public enum AuthChallengeFieldRole: String, Codable, Sendable, Equatable {
    case other
    case username
    case password
    case currentPassword
    case newPassword
    case confirmPassword
    case otp
    case authGroup
}

public struct AuthChallengeField: Codable, Sendable, Equatable {
    public let name: String
    public let label: String
    public let type: AuthChallengeFieldType
    public let role: AuthChallengeFieldRole
    public let choices: [String]

    public init(
        name: String,
        label: String,
        type: AuthChallengeFieldType,
        role: AuthChallengeFieldRole,
        choices: [String] = []
    ) {
        self.name = name
        self.label = label
        self.type = type
        self.role = role
        self.choices = choices
    }
}

public enum AuthChallengeKind: String, Codable, Sendable, Equatable {
    case credentials
    case otp
    case passwordChange
    case unsupported
}

public struct AuthFormChallenge: Codable, Sendable, Equatable {
    public let sessionID: UUID
    public let attemptID: UUID
    public let formID: String
    public let sequence: Int
    public let authID: String
    public let kind: AuthChallengeKind
    public let banner: String
    public let message: String
    public let error: String
    public let fields: [AuthChallengeField]
    public let expiresAt: Date

    public init(
        sessionID: UUID,
        attemptID: UUID,
        formID: String,
        sequence: Int,
        authID: String = "",
        kind: AuthChallengeKind,
        banner: String = "",
        message: String = "",
        error: String = "",
        fields: [AuthChallengeField] = [],
        expiresAt: Date
    ) {
        self.sessionID = sessionID
        self.attemptID = attemptID
        self.formID = formID
        self.sequence = sequence
        self.authID = authID
        self.kind = kind
        self.banner = banner
        self.message = message
        self.error = error
        self.fields = fields
        self.expiresAt = expiresAt
    }
}

public struct AuthFormChallengeResponse: Codable, Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    public let sessionID: UUID
    public let attemptID: UUID
    public let formID: String
    public let cancelled: Bool
    public let selectedAuthGroup: String?
    public let fieldValues: [String: String]

    public init(
        sessionID: UUID,
        attemptID: UUID,
        formID: String,
        cancelled: Bool = false,
        selectedAuthGroup: String? = nil,
        fieldValues: [String: String] = [:]
    ) {
        self.sessionID = sessionID
        self.attemptID = attemptID
        self.formID = formID
        self.cancelled = cancelled
        self.selectedAuthGroup = selectedAuthGroup
        self.fieldValues = fieldValues
    }

    public var description: String {
        "AuthFormChallengeResponse(sessionID: \(sessionID), attemptID: \(attemptID), formID: \(formID), cancelled: \(cancelled), fields: \(fieldValues.keys.sorted()))"
    }

    public var debugDescription: String { description }
}
