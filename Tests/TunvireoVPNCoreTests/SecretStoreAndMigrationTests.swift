import XCTest
@testable import TunvireoVPNCore

final class InMemorySecretStore: SecretStore, @unchecked Sendable {
    private let lock = NSLock()
    var storage: [String: String] = [:]
    var failSaveWith: SecretStoreError?
    var failLoadWith: SecretStoreError?
    var failDeleteWith: SecretStoreError?
    var failSaveOnAccount: String?
    var failSaveOnCallNumber: Int?
    var failDeleteOnCallNumber: Int?
    private var saveCalls = 0
    private var deleteCalls = 0

    var deleteCallCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return deleteCalls
    }

    func resetCounters() {
        lock.lock()
        saveCalls = 0
        deleteCalls = 0
        lock.unlock()
    }

    func save(secret: String, account: String) throws {
        lock.lock()
        defer { lock.unlock() }
        saveCalls += 1
        if let n = failSaveOnCallNumber, saveCalls == n { throw SecretStoreError.accessDenied }
        if let err = failSaveWith { throw err }
        if failSaveOnAccount == account { throw SecretStoreError.accessDenied }
        if secret.isEmpty {
            storage.removeValue(forKey: account)
        } else {
            storage[account] = secret
        }
    }

    func load(account: String) throws -> String {
        lock.lock()
        defer { lock.unlock() }
        if let err = failLoadWith { throw err }
        guard let value = storage[account] else {
            throw SecretStoreError.itemNotFound
        }
        return value
    }

    func delete(account: String) throws {
        lock.lock()
        defer { lock.unlock() }
        deleteCalls += 1
        if let n = failDeleteOnCallNumber, deleteCalls == n { throw SecretStoreError.accessDenied }
        if let err = failDeleteWith { throw err }
        storage.removeValue(forKey: account)
    }
}

final class SecretStoreAndMigrationTests: XCTestCase {
    #if os(macOS)
    func testKeychainStatusMapping() {
        XCTAssertEqual(KeychainSecretStore.mapStatus(errSecItemNotFound), .itemNotFound)
        XCTAssertEqual(KeychainSecretStore.mapStatus(errSecAuthFailed), .accessDenied)
        XCTAssertEqual(KeychainSecretStore.mapStatus(errSecInteractionNotAllowed), .accessDenied)
        XCTAssertEqual(KeychainSecretStore.mapStatus(errSecUserCanceled), .userCancelled)
        XCTAssertEqual(KeychainSecretStore.mapStatus(errSecInternalComponent), .systemError(errSecInternalComponent))
    }
    #endif

    func testSecretSanitizerRedactsSecretsCookiesAndPrivateKeys() {
        let pemHeader = "-----BEGIN " + "PRIVATE KEY-----"
        let pemFooter = "-----END " + "PRIVATE KEY-----"
        let raw = """
        POST https://vpn.example.test/
        password=synthetic-pass-value
        key-password=synthetic-cert-pass
        Cookie: webvpn=abc123token; DSID=xyz987
        Authorization: Bearer tok_synthetic_12345
        \(pemHeader)
        FAKEKEYDATA
        \(pemFooter)
        Custom runtime secret: MyOtp998877
        """
        let sanitized = SecretSanitizer.sanitize(raw, redacting: ["MyOtp998877"])
        XCTAssertFalse(sanitized.contains("synthetic-pass-value"))
        XCTAssertFalse(sanitized.contains("synthetic-cert-pass"))
        XCTAssertFalse(sanitized.contains("abc123token"))
        XCTAssertFalse(sanitized.contains("xyz987"))
        XCTAssertFalse(sanitized.contains("tok_synthetic_12345"))
        XCTAssertFalse(sanitized.contains("FAKEKEYDATA"))
        XCTAssertFalse(sanitized.contains("MyOtp998877"))
        XCTAssertTrue(sanitized.contains("[REDACTED]"))
    }
}
