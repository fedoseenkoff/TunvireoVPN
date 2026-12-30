#if os(Linux)
import Foundation
import CLinuxSecret
import OpenConnectCore

/// Step 7: Linux Secret Service (`libsecret-1`) implementation of `SecretStore`.
/// Never falls back to plaintext files on disk when the keyring is locked or unavailable.
public final class LinuxSecretServiceStore: SecretStore, @unchecked Sendable {
    private let service: String

    public init(service: String = "com.fedoseenkoff.TunvireoVPN") {
        self.service = service
    }

    public func save(secret: String, account: String) throws {
        if secret.isEmpty {
            try delete(account: account)
            return
        }
        var errCode: Int32 = 0
        let rc = service.withCString { svc in
            account.withCString { acc in
                secret.withCString { sec in
                    oc_secret_store(svc, acc, sec, &errCode)
                }
            }
        }
        guard rc == OC_SECRET_OK else {
            throw Self.mapError(rc: rc, code: errCode)
        }
    }

    public func load(account: String) throws -> String {
        var outPtr: UnsafeMutablePointer<CChar>?
        var errCode: Int32 = 0
        let rc = service.withCString { svc in
            account.withCString { acc in
                oc_secret_lookup(svc, acc, &outPtr, &errCode)
            }
        }
        defer {
            if let outPtr {
                oc_secret_free(outPtr)
            }
        }
        guard rc == OC_SECRET_OK, let outPtr else {
            throw Self.mapError(rc: rc, code: errCode)
        }
        return String(cString: outPtr)
    }

    public func delete(account: String) throws {
        var errCode: Int32 = 0
        let rc = service.withCString { svc in
            account.withCString { acc in
                oc_secret_clear(svc, acc, &errCode)
            }
        }
        if rc == OC_SECRET_OK || rc == OC_SECRET_NOT_FOUND {
            return
        }
        throw Self.mapError(rc: rc, code: errCode)
    }

    private static func mapError(rc: Int32, code: Int32) -> SecretStoreError {
        switch rc {
        case OC_SECRET_NOT_FOUND: return .itemNotFound
        case OC_SECRET_ACCESS_DENIED: return .accessDenied
        case OC_SECRET_CANCELLED: return .userCancelled
        default: return .systemError(code)
        }
    }
}
#endif
