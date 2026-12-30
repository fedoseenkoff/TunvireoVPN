import XCTest
@testable import OpenConnectCore

@MainActor
final class ProfileStoreTests: XCTestCase {
    private func makeDefaults() -> (UserDefaults, String) {
        let suite = "com.fedoseenkoff.OpenConnectVPN.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        return (defaults, suite)
    }

    func testDefaultProfileContainsNoPersonalData() async {
        let (defaults, suite) = makeDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }

        let store = ProfileStore(defaults: defaults, secretStore: InMemorySecretStore())
        XCTAssertEqual(store.profiles.count, 1)
        XCTAssertEqual(store.profiles[0].server, "")
        XCTAssertEqual(store.profiles[0].username, "")
        XCTAssertEqual(store.profiles[0].certificatePath, "")
    }

    func testCorruptedProfilesArePreservedWithoutOverwrite() async {
        let (defaults, suite) = makeDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }

        let corrupted = Data("{invalid-json".utf8)
        defaults.set(corrupted, forKey: "vpn.profiles.v1")

        let store = ProfileStore(defaults: defaults, secretStore: InMemorySecretStore())
        XCTAssertNotNil(store.loadError)
        XCTAssertEqual(defaults.data(forKey: "vpn.profiles.v1"), corrupted)
        XCTAssertEqual(defaults.data(forKey: "vpn.profiles.corruptedBackup.v1"), corrupted)
    }

    func testSaveFailureOnKeychainDoesNotOverwriteProfiles() async {
        let (defaults, suite) = makeDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }

        let secrets = InMemorySecretStore()
        secrets.failSaveWith = .accessDenied

        let store = ProfileStore(defaults: defaults, secretStore: secrets)
        var modified = store.selectedProfile!
        modified.server = "vpn.example.test"
        modified.rememberPasswords = true

        let res = store.save(profile: modified, vpnPassword: "synthetic-password", certPassword: "")
        guard case .failure(.secretStore(.accessDenied)) = res else {
            return XCTFail("Expected accessDenied failure, got \(res)")
        }
        XCTAssertEqual(store.selectedProfile?.server, "")
    }

    /// AUD-04: When rememberPasswords == false, loadPasswords & hasStoredPasswords never read leftover Keychain records.
    func testRememberPasswordsFalseNeverReadsLeftoverSecrets() async throws {
        let (defaults, suite) = makeDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }

        let secrets = InMemorySecretStore()
        let store = ProfileStore(defaults: defaults, secretStore: secrets)
        var profile = store.selectedProfile!
        profile.server = "vpn.example.test"
        profile.rememberPasswords = false
        XCTAssertNoThrow(try store.save(profile: profile, vpnPassword: "", certPassword: "").get())

        // Simulate leftover unversioned secret in Keychain
        try secrets.save(secret: "stale-secret", account: KeychainAccounts.vpnPasswordKey(profileId: profile.id, version: nil))

        let loaded = try store.loadPasswords(for: profile.id).get()
        XCTAssertEqual(loaded.vpn, "")
        XCTAssertEqual(loaded.cert, "")
        let flags = try store.hasStoredPasswords(for: profile.id).get()
        XCTAssertFalse(flags.vpn)
        XCTAssertFalse(flags.cert)

        // Unknown profile ID also returns empty without touching Keychain
        let missing = try store.loadPasswords(for: UUID()).get()
        XCTAssertEqual(missing.vpn, "")
        XCTAssertEqual(missing.cert, "")
    }

    /// AUD-08: Recovery journal cleans up unreferenced staged/obsolete keys on startup and keeps active keys.
    func testRecoveryJournalCleansOnlyUnreferencedKeys() async throws {
        let (defaults, suite) = makeDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }

        let secrets = InMemorySecretStore()
        let store1 = ProfileStore(defaults: defaults, secretStore: secrets)
        var profile = store1.selectedProfile!
        profile.server = "vpn.example.test"
        profile.rememberPasswords = true
        XCTAssertNoThrow(try store1.save(profile: profile, vpnPassword: "keep-vpn", certPassword: "keep-cert").get())
        let activeVersion = store1.selectedProfile!.secretVersion!
        let activeVPNKey = KeychainAccounts.vpnPasswordKey(profileId: profile.id, version: activeVersion)

        // Simulate interrupted save leaving an orphan staged key and a bogus reference to the active key
        let orphanKey = KeychainAccounts.vpnPasswordKey(profileId: profile.id, version: UUID())
        try secrets.save(secret: "orphan", account: orphanKey)
        let journal = """
        {"stagedAccountsToDelete":["\(orphanKey)","\(activeVPNKey)"],"obsoleteAccountsToDelete":[]}
        """.data(using: .utf8)!
        let persistence = UserDefaultsProfilePersistence(defaults: defaults)
        XCTAssertNoThrow(try persistence.saveJournalData(journal).get())

        // Recreate store -> triggers recoverPendingOperations()
        let store2 = ProfileStore(defaults: defaults, secretStore: secrets)
        XCTAssertNil(store2.recoveryError)
        XCTAssertNil(secrets.storage[orphanKey], "Unreferenced staged key must be deleted")
        XCTAssertEqual(secrets.storage[activeVPNKey], "keep-vpn", "Active referenced key must be preserved")
        XCTAssertNil(persistence.loadJournalData())
    }

    /// AUD-09: Saving non-secret changes with .keepExisting preserves stored passwords.
    func testKeepExistingPreservesStoredPasswords() async throws {
        let (defaults, suite) = makeDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }

        let secrets = InMemorySecretStore()
        let store = ProfileStore(defaults: defaults, secretStore: secrets)
        var profile = store.selectedProfile!
        profile.server = "vpn.example.test"
        profile.rememberPasswords = true
        XCTAssertNoThrow(try store.save(profile: profile, vpnPassword: "v1", certPassword: "c1").get())

        var modified = store.selectedProfile!
        modified.mtu = "1280"
        XCTAssertNoThrow(try store.save(profile: modified, vpnPasswordUpdate: .keepExisting, certPasswordUpdate: .keepExisting).get())
        let loaded = try store.loadPasswords(for: profile.id).get()
        XCTAssertEqual(loaded.vpn, "v1")
        XCTAssertEqual(loaded.cert, "c1")
    }

    func testPartialFailureOnSecondSecretRollsBackNewVersionAndKeepsOld() async throws {
        let (defaults, suite) = makeDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }

        let secrets = InMemorySecretStore()
        let store = ProfileStore(defaults: defaults, secretStore: secrets)
        var profile = store.selectedProfile!
        profile.server = "vpn.example.test"
        profile.rememberPasswords = true

        XCTAssertNoThrow(try store.save(profile: profile, vpnPassword: "old-vpn", certPassword: "old-cert").get())
        let oldVersion = store.selectedProfile?.secretVersion
        XCTAssertNotNil(oldVersion)

        secrets.resetCounters()
        secrets.failSaveOnCallNumber = 2
        var updated = store.selectedProfile!
        updated.server = "vpn-new.example.test"
        let res = store.save(profile: updated, vpnPassword: "new-vpn", certPassword: "new-cert")
        guard case .failure(.secretStore(.accessDenied)) = res else {
            return XCTFail("Expected accessDenied on second write, got \(res)")
        }

        XCTAssertEqual(store.selectedProfile?.server, "vpn.example.test")
        XCTAssertEqual(store.selectedProfile?.secretVersion, oldVersion)
        let loaded = try store.loadPasswords(for: profile.id).get()
        XCTAssertEqual(loaded.vpn, "old-vpn")
        XCTAssertEqual(loaded.cert, "old-cert")
        XCTAssertEqual(secrets.storage.count, 2)
    }

    func testPartialFailureOnDisableRememberRollsBackFirstDelete() async throws {
        let (defaults, suite) = makeDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }

        let secrets = InMemorySecretStore()
        let store = ProfileStore(defaults: defaults, secretStore: secrets)
        var profile = store.selectedProfile!
        profile.server = "vpn.example.test"
        profile.rememberPasswords = true

        XCTAssertNoThrow(try store.save(profile: profile, vpnPassword: "vpn-1", certPassword: "cert-1").get())

        secrets.resetCounters()
        secrets.failDeleteOnCallNumber = 2
        var disabling = store.selectedProfile!
        disabling.rememberPasswords = false
        let res = store.save(profile: disabling, vpnPassword: "vpn-1", certPassword: "cert-1")
        guard case .failure(.secretStore(.accessDenied)) = res else {
            return XCTFail("Expected accessDenied on second delete, got \(res)")
        }

        XCTAssertTrue(store.selectedProfile?.rememberPasswords == true)
        let loaded = try store.loadPasswords(for: profile.id).get()
        XCTAssertEqual(loaded.vpn, "vpn-1")
        XCTAssertEqual(loaded.cert, "cert-1")
    }

    func testDisablingRememberPasswordsDeletesSecrets() async throws {
        let (defaults, suite) = makeDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }

        let secrets = InMemorySecretStore()
        let store = ProfileStore(defaults: defaults, secretStore: secrets)
        var profile = store.selectedProfile!
        profile.server = "vpn.example.test"
        profile.rememberPasswords = true

        XCTAssertNoThrow(try store.save(profile: profile, vpnPassword: "synthetic-password", certPassword: "synthetic-cert-password").get())
        let loaded = try store.loadPasswords(for: profile.id).get()
        XCTAssertEqual(loaded.vpn, "synthetic-password")
        XCTAssertEqual(loaded.cert, "synthetic-cert-password")

        profile.rememberPasswords = false
        XCTAssertNoThrow(try store.save(profile: profile, vpnPassword: "synthetic-password", certPassword: "synthetic-cert-password").get())
        let afterDisable = try store.loadPasswords(for: profile.id).get()
        XCTAssertEqual(afterDisable.vpn, "")
        XCTAssertEqual(afterDisable.cert, "")
    }

    func testCredentialContextKeyChangesOnServerPortOrUser() async {
        let p1 = VPNProfile(server: "vpn.example.test", port: 443, username: "alice")
        let p2 = VPNProfile(server: "vpn2.example.test", port: 443, username: "alice")
        let p3 = VPNProfile(server: "vpn.example.test", port: 8443, username: "alice")
        let p4 = VPNProfile(server: "vpn.example.test", port: 443, username: "bob")

        XCTAssertNotEqual(p1.credentialContextKey, p2.credentialContextKey)
        XCTAssertNotEqual(p1.credentialContextKey, p3.credentialContextKey)
        XCTAssertNotEqual(p1.credentialContextKey, p4.credentialContextKey)
    }

    /// REV-04: Corrupted metadata must block journal deletions until valid metadata is restored.
    func testRev04CorruptedMetadataBlocksJournalDeletionUntilRestored() async throws {
        let (defaults, suite) = makeDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }

        let activeProfileID = UUID()
        let activeVersion = UUID()
        let activeProfile = VPNProfile(
            id: activeProfileID,
            name: "Active",
            server: "vpn.example.test",
            rememberPasswords: true,
            secretVersion: activeVersion
        )
        let activeVPNKey = KeychainAccounts.vpnPasswordKey(profileId: activeProfileID, version: activeVersion)
        let obsoleteKey = KeychainAccounts.vpnPasswordKey(profileId: activeProfileID, version: UUID())

        let secrets = InMemorySecretStore()
        try secrets.save(secret: "keep-active", account: activeVPNKey)
        try secrets.save(secret: "drop-obsolete", account: obsoleteKey)

        let corrupted = Data("{broken".utf8)
        let journal = """
        {"stagedAccountsToDelete":["\(obsoleteKey)"],"obsoleteAccountsToDelete":["\(activeVPNKey)"]}
        """.data(using: .utf8)!
        defaults.set(corrupted, forKey: "vpn.profiles.v1")
        defaults.set(journal, forKey: "vpn.profiles.pendingOps.v1")

        let corruptedStore = ProfileStore(defaults: defaults, secretStore: secrets)
        XCTAssertEqual(corruptedStore.metadataState, .corrupted)
        XCTAssertNotNil(corruptedStore.loadError)
        XCTAssertNotNil(corruptedStore.recoveryError)
        XCTAssertEqual(secrets.deleteCallCount, 0, "No deletions allowed while metadata is corrupted")
        XCTAssertEqual(defaults.data(forKey: "vpn.profiles.pendingOps.v1"), journal)
        XCTAssertEqual(defaults.data(forKey: "vpn.profiles.corruptedBackup.v1"), corrupted)
        XCTAssertEqual(secrets.storage[activeVPNKey], "keep-active")
        XCTAssertEqual(secrets.storage[obsoleteKey], "drop-obsolete")

        // Repeated recovery call must also remain a safe no-op
        corruptedStore.recoverPendingOperations()
        XCTAssertEqual(secrets.deleteCallCount, 0)
        XCTAssertEqual(defaults.data(forKey: "vpn.profiles.pendingOps.v1"), journal)

        // Restore valid metadata -> active key stays, only obsolete key is deleted
        defaults.set(try JSONEncoder().encode([activeProfile]), forKey: "vpn.profiles.v1")
        let restoredStore = ProfileStore(defaults: defaults, secretStore: secrets)
        XCTAssertEqual(restoredStore.metadataState, .loaded)
        XCTAssertNil(restoredStore.loadError)
        XCTAssertNil(restoredStore.recoveryError)
        XCTAssertEqual(secrets.storage[activeVPNKey], "keep-active")
        XCTAssertNil(secrets.storage[obsoleteKey])
        XCTAssertNil(UserDefaultsProfilePersistence(defaults: defaults).loadJournalData())

        let deletesAfterRestore = secrets.deleteCallCount
        restoredStore.recoverPendingOperations()
        XCTAssertEqual(secrets.deleteCallCount, deletesAfterRestore)
    }

    /// REV-06: Disable-remember and delete-profile refuse delete on read error, rollback on 2nd delete failure,
    /// report rollback failure, and recover pending legacy cleanup after restart.
    func testRev06DisableRememberAndDeleteProfileFailureRollbackAndRestartRecovery() async throws {
        // Scenario 1: Disable rememberPasswords
        do {
            let (defaults, suite) = makeDefaults()
            defer { defaults.removePersistentDomain(forName: suite) }

            let secrets = InMemorySecretStore()
            let store = ProfileStore(defaults: defaults, secretStore: secrets)
            var p = store.selectedProfile!
            p.server = "vpn.example.test"
            p.rememberPasswords = true
            XCTAssertNoThrow(try store.save(profile: p, vpnPassword: "vpn-1", certPassword: "cert-1").get())

            // (a) Read error before first delete -> zero deletes, metadata unchanged
            secrets.resetCounters()
            secrets.failLoadWith = .accessDenied
            var disabling = store.selectedProfile!
            disabling.rememberPasswords = false
            let readFail = store.save(profile: disabling, vpnPasswordUpdate: .keepExisting, certPasswordUpdate: .keepExisting)
            guard case .failure(.secretStore(.accessDenied)) = readFail else {
                return XCTFail("Expected accessDenied on pre-delete read, got \(readFail)")
            }
            XCTAssertEqual(secrets.deleteCallCount, 0)
            XCTAssertTrue(store.selectedProfile?.rememberPasswords == true)
            secrets.failLoadWith = nil

            // (b) Second delete fails, rollback succeeds -> original pair intact
            secrets.resetCounters()
            secrets.failDeleteOnCallNumber = 2
            let secondFail = store.save(profile: disabling, vpnPasswordUpdate: .keepExisting, certPasswordUpdate: .keepExisting)
            guard case .failure(.secretStore(.accessDenied)) = secondFail else {
                return XCTFail("Expected accessDenied on second delete, got \(secondFail)")
            }
            secrets.failDeleteOnCallNumber = nil
            XCTAssertTrue(store.selectedProfile?.rememberPasswords == true)
            let pair = try store.loadPasswords(for: p.id).get()
            XCTAssertEqual(pair.vpn, "vpn-1")
            XCTAssertEqual(pair.cert, "cert-1")

            // (c) Second delete fails AND rollback save fails -> error returned, recoveryError visible
            secrets.resetCounters()
            secrets.failDeleteOnCallNumber = 2
            secrets.failSaveWith = .accessDenied
            let rollbackFail = store.save(profile: disabling, vpnPasswordUpdate: .keepExisting, certPasswordUpdate: .keepExisting)
            guard case .failure(.secretStore(.accessDenied)) = rollbackFail else {
                return XCTFail("Expected accessDenied when rollback fails, got \(rollbackFail)")
            }
            XCTAssertTrue(store.selectedProfile?.rememberPasswords == true)
            XCTAssertNotNil(store.recoveryError)
            secrets.failDeleteOnCallNumber = nil
            secrets.failSaveWith = nil

            // (d) Simulate restart between metadata commit and legacy cleanup
            let legacyKey = KeychainAccounts.vpnPasswordKey(profileId: p.id, version: nil)
            try secrets.save(secret: "legacy-stale", account: legacyKey)
            var committed = store.selectedProfile!
            committed.rememberPasswords = false
            committed.secretVersion = nil
            defaults.set(try JSONEncoder().encode([committed]), forKey: "vpn.profiles.v1")
            let journal = """
            {"stagedAccountsToDelete":[],"obsoleteAccountsToDelete":["\(legacyKey)"]}
            """.data(using: .utf8)!
            defaults.set(journal, forKey: "vpn.profiles.pendingOps.v1")

            let restarted = ProfileStore(defaults: defaults, secretStore: secrets)
            XCTAssertNil(restarted.recoveryError)
            XCTAssertNil(secrets.storage[legacyKey])
            let afterRestart = try restarted.loadPasswords(for: p.id).get()
            XCTAssertEqual(afterRestart.vpn, "")
            XCTAssertEqual(afterRestart.cert, "")
        }

        // Scenario 2: Delete selected profile
        do {
            let (defaults, suite) = makeDefaults()
            defer { defaults.removePersistentDomain(forName: suite) }

            let secrets = InMemorySecretStore()
            let store = ProfileStore(defaults: defaults, secretStore: secrets)
            var p = store.selectedProfile!
            p.server = "delete-me.example.test"
            p.rememberPasswords = true
            XCTAssertNoThrow(try store.save(profile: p, vpnPassword: "dp-vpn", certPassword: "dp-cert").get())

            // (a) Read error before first delete -> zero deletes, profile still present
            secrets.resetCounters()
            secrets.failLoadWith = .accessDenied
            let readFail = store.deleteSelectedProfile()
            guard case .failure(.secretStore(.accessDenied)) = readFail else {
                return XCTFail("Expected accessDenied on delete read, got \(readFail)")
            }
            XCTAssertEqual(secrets.deleteCallCount, 0)
            XCTAssertEqual(store.selectedProfile?.id, p.id)
            secrets.failLoadWith = nil

            // (b) Second delete fails, rollback succeeds -> profile and pair intact
            secrets.resetCounters()
            secrets.failDeleteOnCallNumber = 2
            let secondFail = store.deleteSelectedProfile()
            guard case .failure(.secretStore(.accessDenied)) = secondFail else {
                return XCTFail("Expected accessDenied on profile 2nd delete, got \(secondFail)")
            }
            secrets.failDeleteOnCallNumber = nil
            XCTAssertEqual(store.selectedProfile?.id, p.id)
            let pair = try store.loadPasswords(for: p.id).get()
            XCTAssertEqual(pair.vpn, "dp-vpn")
            XCTAssertEqual(pair.cert, "dp-cert")

            // (c) Second delete fails AND rollback save fails -> error returned, recoveryError visible
            secrets.resetCounters()
            secrets.failDeleteOnCallNumber = 2
            secrets.failSaveWith = .accessDenied
            let rollbackFail = store.deleteSelectedProfile()
            guard case .failure(.secretStore(.accessDenied)) = rollbackFail else {
                return XCTFail("Expected accessDenied on profile rollback failure, got \(rollbackFail)")
            }
            XCTAssertEqual(store.selectedProfile?.id, p.id)
            XCTAssertNotNil(store.recoveryError)
            secrets.failDeleteOnCallNumber = nil
            secrets.failSaveWith = nil

            // (d) Clean delete removes profile and secrets
            XCTAssertNoThrow(try store.deleteSelectedProfile().get())
            XCTAssertNotEqual(store.selectedProfile?.id, p.id)
            XCTAssertTrue(secrets.storage.isEmpty)
        }
    }

    /// REV-05: Programmatic clear never marks saved passwords as dirty or cleared;
    /// manual edit affects only the edited field; explicit clear deletes only the chosen field.
    func testRev05PasswordEditorSeparatesProgrammaticClearFromUserInput() async throws {
        let (defaults, suite) = makeDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }

        let secrets = InMemorySecretStore()
        let store = ProfileStore(defaults: defaults, secretStore: secrets)
        var profile = store.selectedProfile!
        profile.server = "vpn.example.test"
        profile.rememberPasswords = true

        var editor = ProfilePasswordEditorState()
        editor.userEditedVPNPassword("vpn-secret")
        editor.userEditedCertPassword("cert-secret")
        XCTAssertTrue(editor.hasUnsavedPasswordChanges)

        let firstUpdates = editor.resolveUpdates()
        XCTAssertNoThrow(try store.save(profile: profile, vpnPasswordUpdate: firstUpdates.vpn, certPasswordUpdate: firstUpdates.cert).get())
        editor.completeSave(hasSavedVPN: true, hasSavedCert: true)

        // Programmatic clear (e.g. after connect / state change) must NOT trigger dirty flags
        editor.clearTransientSecrets()
        XCTAssertFalse(editor.hasUnsavedPasswordChanges)
        XCTAssertEqual(editor.resolveUpdates().vpn, .keepExisting)
        XCTAssertEqual(editor.resolveUpdates().cert, .keepExisting)

        // Rename profile and save -> both saved secrets remain intact
        var renamed = store.selectedProfile!
        renamed.name = "Renamed Profile"
        let renameUpdates = editor.resolveUpdates()
        XCTAssertNoThrow(try store.save(profile: renamed, vpnPasswordUpdate: renameUpdates.vpn, certPasswordUpdate: renameUpdates.cert).get())
        let afterRename = try store.loadPasswords(for: profile.id).get()
        XCTAssertEqual(afterRename.vpn, "vpn-secret")
        XCTAssertEqual(afterRename.cert, "cert-secret")

        // Manual edit of ONLY VPN password marks only VPN dirty
        editor.userEditedVPNPassword("vpn-secret-2")
        XCTAssertTrue(editor.hasUnsavedPasswordChanges)
        XCTAssertEqual(editor.resolveUpdates().vpn, .replace("vpn-secret-2"))
        XCTAssertEqual(editor.resolveUpdates().cert, .keepExisting)

        XCTAssertNoThrow(try store.save(
            profile: renamed,
            vpnPasswordUpdate: editor.resolveUpdates().vpn,
            certPasswordUpdate: editor.resolveUpdates().cert
        ).get())
        editor.completeSave(hasSavedVPN: true, hasSavedCert: true)

        // Explicit clear affects ONLY the selected field (certificate password)
        editor.userClearedSavedCertPassword()
        XCTAssertTrue(editor.hasUnsavedPasswordChanges)
        XCTAssertEqual(editor.resolveUpdates().vpn, .keepExisting)
        XCTAssertEqual(editor.resolveUpdates().cert, .clear)

        XCTAssertNoThrow(try store.save(
            profile: renamed,
            vpnPasswordUpdate: editor.resolveUpdates().vpn,
            certPasswordUpdate: editor.resolveUpdates().cert
        ).get())
        let afterClearCert = try store.loadPasswords(for: profile.id).get()
        XCTAssertEqual(afterClearCert.vpn, "vpn-secret-2")
        XCTAssertEqual(afterClearCert.cert, "")
    }

    func testAdditionalServerBackwardCompatibleDecodingPrecedenceAndPortability() throws {
        let id = UUID()
        // 1. Legacy JSON with only backupServer
        let legacyJSON = """
        {"id":"\(id.uuidString)","name":"Legacy","server":"primary.example.test","backupServer":"legacy-add.example.test","protocolName":"anyconnect","username":"alice"}
        """
        let pLegacy = try JSONDecoder().decode(VPNProfile.self, from: Data(legacyJSON.utf8))
        XCTAssertEqual(pLegacy.additionalServer, "legacy-add.example.test")
        XCTAssertEqual(pLegacy.backupServer, "legacy-add.example.test")

        // 2. New JSON with only additionalServer
        let newJSON = """
        {"id":"\(id.uuidString)","name":"New","server":"primary.example.test","additionalServer":"new-add.example.test","protocolName":"anyconnect","username":"alice"}
        """
        let pNew = try JSONDecoder().decode(VPNProfile.self, from: Data(newJSON.utf8))
        XCTAssertEqual(pNew.additionalServer, "new-add.example.test")
        XCTAssertEqual(pNew.backupServer, "new-add.example.test")

        // 3. Both keys present -> additionalServer takes precedence when non-empty
        let bothJSON = """
        {"id":"\(id.uuidString)","name":"Both","server":"primary.example.test","backupServer":"old.example.test","additionalServer":"preferred.example.test","protocolName":"anyconnect","username":"alice"}
        """
        let pBoth = try JSONDecoder().decode(VPNProfile.self, from: Data(bothJSON.utf8))
        XCTAssertEqual(pBoth.additionalServer, "preferred.example.test")
        XCTAssertEqual(pBoth.credentialContextKey, "primary.example.test|preferred.example.test|443|alice")

        // 4. Empty additionalServer falls back to backupServer
        let emptyNewJSON = """
        {"id":"\(id.uuidString)","name":"EmptyNew","server":"primary.example.test","backupServer":"fallback.example.test","additionalServer":"","protocolName":"anyconnect","username":"alice"}
        """
        let pFallback = try JSONDecoder().decode(VPNProfile.self, from: Data(emptyNewJSON.utf8))
        XCTAssertEqual(pFallback.additionalServer, "fallback.example.test")

        // 5. Portability import of legacy backupServer JSON maps cleanly into additionalServer
        let legacyBundle = """
        {"schemaVersion":1,"exportedAtISO8601":"2026-01-01T00:00:00Z","profiles":[{"name":"PortableLegacy","server":"primary.example.test","backupServer":"portable-add.example.test","protocolName":"anyconnect","username":"alice","authGroup":"","mtu":"","routingMode":"serverDefault","customIncludeRoutes":[],"customExcludeRoutes":[],"customDNSDomains":[],"allowExtraDNSServerRoutes":false}]}
        """
        let imported = try ProfilePortability.importProfiles(from: Data(legacyBundle.utf8)).get()
        XCTAssertEqual(imported.importedProfiles.first?.additionalServer, "portable-add.example.test")
        XCTAssertEqual(imported.importedProfiles.first?.backupServer, "portable-add.example.test")
    }

    func testSystemCertificatePreferencePersistenceWithoutPasswordsAndTwoProfiles() throws {
        let suiteName = "com.fedoseenkoff.test.kc-pref.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let store = ProfileStore(defaults: defaults, secretStore: InMemorySecretStore())
        var p1 = store.selectedProfile!
        p1.name = "Corp A"
        p1.server = "vpn-a.example.test"
        p1.username = "alice"
        p1.rememberPasswords = false
        p1.clientCertificateSource = .systemStoreAuto
        let pref1 = SystemCertificatePreference(
            uri: "system:mac:sha256=\(String(repeating: "1", count: 64))",
            subjectName: "alice@example.test",
            issuerName: "CA A",
            storeScope: .userKeychain,
            credentialContextKey: p1.systemCertificateBindingContextKey
        )
        p1.systemCertificatePreference = pref1
        XCTAssertNoThrow(try store.save(profile: p1, vpnPasswordUpdate: .keepExisting, certPasswordUpdate: .keepExisting).get())

        store.addProfile()
        var p2 = store.selectedProfile!
        p2.name = "Corp B"
        p2.server = "vpn-b.example.test"
        p2.username = "bob"
        p2.rememberPasswords = false
        p2.clientCertificateSource = .systemStoreAuto
        let pref2 = SystemCertificatePreference(
            uri: "system:mac:sha256=\(String(repeating: "2", count: 64))",
            subjectName: "bob@example.test",
            issuerName: "CA B",
            storeScope: .userKeychain,
            credentialContextKey: p2.systemCertificateBindingContextKey
        )
        p2.systemCertificatePreference = pref2
        XCTAssertNoThrow(try store.save(profile: p2, vpnPasswordUpdate: .keepExisting, certPasswordUpdate: .keepExisting).get())

        // Reload store to verify durable persistence independent of rememberPasswords
        let reloaded = ProfileStore(defaults: defaults, secretStore: InMemorySecretStore())
        XCTAssertEqual(reloaded.profiles.first(where: { $0.id == p1.id })?.systemCertificatePreference, pref1)
        XCTAssertEqual(reloaded.profiles.first(where: { $0.id == p2.id })?.systemCertificatePreference, pref2)

        // Switching p1 away from Keychain and saving clears only p1's preference
        var p1NoCert = reloaded.profiles.first(where: { $0.id == p1.id })!
        p1NoCert.clientCertificateSource = .none
        p1NoCert.systemCertificatePreference = nil
        XCTAssertNoThrow(try reloaded.save(profile: p1NoCert, vpnPasswordUpdate: .keepExisting, certPasswordUpdate: .keepExisting).get())
        let reloaded2 = ProfileStore(defaults: defaults, secretStore: InMemorySecretStore())
        XCTAssertNil(reloaded2.profiles.first(where: { $0.id == p1.id })?.systemCertificatePreference)
        XCTAssertEqual(reloaded2.profiles.first(where: { $0.id == p2.id })?.systemCertificatePreference, pref2)
    }

    func testLegacyProfileWithoutSystemCertPreferenceDecodesCleanly() throws {
        let id = UUID()
        let json = """
        {"id":"\(id.uuidString)","name":"OldMac","server":"vpn.example.test","protocolName":"anyconnect","username":"alice"}
        """
        let decoded = try JSONDecoder().decode(VPNProfile.self, from: Data(json.utf8))
        XCTAssertNil(decoded.systemCertificatePreference)
        XCTAssertEqual(decoded.clientCertificateSource, .none)
    }
}
