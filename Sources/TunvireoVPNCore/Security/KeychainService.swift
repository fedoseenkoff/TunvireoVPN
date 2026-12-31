import Foundation
#if os(macOS)
import Security
#endif

public enum SecretStoreError: Error, Equatable, Sendable {
    case itemNotFound
    case accessDenied
    case userCancelled
    case contextMismatch
    case systemError(Int32)

    public var displayMessage: String {
        switch self {
        case .itemNotFound:
            return L10n.tr("secret.itemNotFound")
        case .accessDenied:
            return L10n.tr("secret.accessDenied")
        case .userCancelled:
            return L10n.tr("secret.userCancelled")
        case .contextMismatch:
            return L10n.tr("secret.contextMismatch")
        case .systemError(let code):
            return L10n.tr("secret.systemError", code)
        }
    }
}

public protocol SecretStore: Sendable {
    func save(secret: String, account: String) throws
    func load(account: String) throws -> String
    func delete(account: String) throws
}

public enum KeychainAccounts {
    public static func vpnPasswordKey(profileId: UUID, version: UUID? = nil) -> String {
        if let version {
            return "vpn-pass-\(profileId.uuidString)-v-\(version.uuidString)"
        }
        return "vpn-pass-\(profileId.uuidString)"
    }

    public static func certPasswordKey(profileId: UUID, version: UUID? = nil) -> String {
        if let version {
            return "cert-pass-\(profileId.uuidString)-v-\(version.uuidString)"
        }
        return "cert-pass-\(profileId.uuidString)"
    }
}

#if os(macOS)
/// Keychain is the ONLY persistent password storage on macOS.
/// No automatic fallback to local files is performed.
public final class KeychainSecretStore: SecretStore, @unchecked Sendable {
    private let service: String

    public init(service: String = "com.fedoseenkoff.TunvireoVPN") {
        self.service = service
    }

    public func save(secret: String, account: String) throws {
        if secret.isEmpty {
            try delete(account: account)
            return
        }

        let data = Data(secret.utf8)
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]

        var addQuery = baseQuery
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock

        let status = SecItemAdd(addQuery as CFDictionary, nil)
        if status == errSecDuplicateItem {
            let updateAttrs: [String: Any] = [kSecValueData as String: data]
            let updateStatus = SecItemUpdate(baseQuery as CFDictionary, updateAttrs as CFDictionary)
            guard updateStatus == errSecSuccess else {
                throw Self.mapStatus(updateStatus)
            }
            return
        }
        guard status == errSecSuccess else {
            throw Self.mapStatus(status)
        }
    }

    public func load(account: String) throws -> String {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess else {
            throw Self.mapStatus(status)
        }
        guard let data = item as? Data,
              let secret = String(data: data, encoding: .utf8) else {
            throw SecretStoreError.systemError(errSecDecode)
        }
        return secret
    }

    public func delete(account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let status = SecItemDelete(query as CFDictionary)
        if status == errSecSuccess || status == errSecItemNotFound {
            return
        }
        throw Self.mapStatus(status)
    }

    public static func mapStatus(_ status: OSStatus) -> SecretStoreError {
        switch status {
        case errSecItemNotFound:
            return .itemNotFound
        case errSecAuthFailed, errSecInteractionNotAllowed:
            return .accessDenied
        case errSecUserCanceled:
            return .userCancelled
        default:
            return .systemError(status)
        }
    }
}
#endif
