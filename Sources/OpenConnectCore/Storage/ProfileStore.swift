import Foundation
#if canImport(Combine)
import Combine
#endif
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public enum SecretUpdate: Equatable, Sendable {
    case keepExisting
    case replace(String)
    case clear
}

public enum ProfileStoreError: Error, Equatable {
    case persistenceFailed(String)
    case secretStore(SecretStoreError)

    public var displayMessage: String {
        switch self {
        case .persistenceFailed(let msg): return msg
        case .secretStore(let err): return err.displayMessage
        }
    }
}

public enum ProfileMetadataState: Equatable, Sendable {
    case empty
    case loaded
    case corrupted
}

/// AUD-LNX-09 / REV-LNX-07: Lease protecting in-flight staged secret keys from concurrent `recoverPendingOperations()`.
/// Uses an inter-process `flock` file lock plus boot ID and process start-time token (no wall-clock TTL expiry).
struct ActiveTransactionLease: Codable, Equatable, Sendable {
    var transactionID: UUID
    var ownerPID: Int32
    var startedAtUnix: Double
    var stagedAccounts: [String]
    var bootID: String? = nil
    var processStartToken: String? = nil
    var lockFileName: String? = nil

    enum CodingKeys: String, CodingKey {
        case transactionID
        case ownerPID
        case startedAtUnix
        case stagedAccounts
        case bootID
        case processStartToken
        case lockFileName
    }

    init(
        transactionID: UUID,
        ownerPID: Int32,
        startedAtUnix: Double,
        stagedAccounts: [String],
        bootID: String? = ProcessInstanceIdentity.currentBootID(),
        processStartToken: String? = nil,
        lockFileName: String? = nil
    ) {
        self.transactionID = transactionID
        self.ownerPID = ownerPID
        self.startedAtUnix = startedAtUnix
        self.stagedAccounts = stagedAccounts
        self.bootID = bootID
        self.processStartToken = processStartToken ?? ProcessInstanceIdentity.processStartToken(forPID: ownerPID)
        self.lockFileName = lockFileName
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.transactionID = try c.decode(UUID.self, forKey: .transactionID)
        self.ownerPID = try c.decode(Int32.self, forKey: .ownerPID)
        self.startedAtUnix = try c.decode(Double.self, forKey: .startedAtUnix)
        self.stagedAccounts = try c.decode([String].self, forKey: .stagedAccounts)
        self.bootID = try c.decodeIfPresent(String.self, forKey: .bootID)
        self.processStartToken = try c.decodeIfPresent(String.self, forKey: .processStartToken)
        self.lockFileName = try c.decodeIfPresent(String.self, forKey: .lockFileName)
    }
}

/// REV-LNX-08: Distinguishes empty journal from valid data and corrupted inner JSON.
private enum JournalLoadState {
    case empty
    case loaded(PendingSecretJournal)
    case corrupted(rawData: Data, reason: String)
}

/// Non-secret recovery journal recording ONLY Keychain/Secret Service account identifiers (zero passwords).
private struct PendingSecretJournal: Codable, Equatable {
    var stagedAccountsToDelete: [String] = []
    var obsoleteAccountsToDelete: [String] = []
    var activeTransactions: [ActiveTransactionLease]? = nil

    var isEmpty: Bool {
        stagedAccountsToDelete.isEmpty
            && obsoleteAccountsToDelete.isEmpty
            && (activeTransactions ?? []).isEmpty
    }

    static func decodeStrict(_ data: Data?) -> JournalLoadState {
        guard let data else { return .empty }
        guard !data.isEmpty else {
            return .corrupted(rawData: data, reason: "пустой JSON журнала")
        }
        do {
            let decoded = try JSONDecoder().decode(PendingSecretJournal.self, from: data)
            return .loaded(decoded)
        } catch {
            return .corrupted(rawData: data, reason: error.localizedDescription)
        }
    }

    /// REV-LNX-07: Never expires a live process's lease by wall-clock age!
    /// Uses `flock` lease lock first, then boot ID, then PID existence & start-time token (PID reuse protection).
    static func isLeasePotentiallyLive(
        _ lease: ActiveTransactionLease,
        persistence: ProfilePersistenceBackend
    ) -> Bool {
        if let lockName = lease.lockFileName,
           persistence.isTransactionLeaseLockHeld(lockFileName: lockName) {
            return true
        }
        if let savedBoot = lease.bootID,
           !savedBoot.isEmpty,
           let liveBoot = ProcessInstanceIdentity.currentBootID(),
           savedBoot != liveBoot {
            return false
        }
        #if canImport(Darwin) || canImport(Glibc)
        guard lease.ownerPID > 0 else { return false }
        if lease.ownerPID == getpid() {
            if let savedTok = lease.processStartToken,
               let liveTok = ProcessInstanceIdentity.processStartToken(forPID: lease.ownerPID),
               savedTok != liveTok {
                return false
            }
            return true
        }
        if kill(lease.ownerPID, 0) != 0 {
            if errno == ESRCH {
                return false
            }
            // EPERM or uncertain -> defer deletion safely.
            return true
        }
        #else
        guard lease.ownerPID > 0 else { return false }
        if lease.ownerPID == ProcessInfo.processInfo.processIdentifier {
            if let savedTok = lease.processStartToken,
               let liveTok = ProcessInstanceIdentity.processStartToken(forPID: lease.ownerPID),
               savedTok != liveTok {
                return false
            }
            return true
        }
        #endif
        // Process PID exists: check start-time token to detect PID reuse.
        if let savedTok = lease.processStartToken,
           let liveTok = ProcessInstanceIdentity.processStartToken(forPID: lease.ownerPID),
           savedTok != liveTok {
            return false
        }
        return true
    }
}

@MainActor
public final class ProfileStore: ObservableObjectCompatible {
    #if canImport(Combine)
    @Published public private(set) var profiles: [VPNProfile] = []
    @Published public var selectedProfileID: UUID? {
        didSet {
            if !suppressSelectedIDPersist && metadataState != .corrupted && loadError == nil {
                _ = persistence.saveSelectedProfileID(selectedProfileID?.uuidString)
            }
            onChange?()
        }
    }
    @Published public private(set) var metadataState: ProfileMetadataState = .empty
    @Published public private(set) var loadError: String?
    @Published public private(set) var recoveryError: String?
    #else
    public private(set) var profiles: [VPNProfile] = [] { didSet { onChange?() } }
    public var selectedProfileID: UUID? {
        didSet {
            if !suppressSelectedIDPersist && metadataState != .corrupted && loadError == nil {
                _ = persistence.saveSelectedProfileID(selectedProfileID?.uuidString)
            }
            onChange?()
        }
    }
    public private(set) var metadataState: ProfileMetadataState = .empty { didSet { onChange?() } }
    public private(set) var loadError: String? { didSet { onChange?() } }
    public private(set) var recoveryError: String? { didSet { onChange?() } }
    #endif
    public var onChange: (@MainActor () -> Void)?

    private var suppressSelectedIDPersist = false
    private var loadedRevision: UInt64 = 0
    private let persistence: ProfilePersistenceBackend
    private let secretStore: SecretStore

    public init(
        persistence: ProfilePersistenceBackend,
        secretStore: SecretStore
    ) {
        self.persistence = persistence
        self.secretStore = secretStore
        load()
        recoverPendingOperations()
    }

    #if os(macOS)
    /// REV-LNX-09: Default macOS app store uses durable atomic file persistence with idempotent
    /// migration from legacy UserDefaults (`v1`/`v2`).
    public convenience init(secretStore: SecretStore = KeychainSecretStore()) {
        self.init(
            persistence: AtomicMacProfilePersistence(),
            secretStore: secretStore
        )
    }

    public convenience init(
        defaults: UserDefaults,
        secretStore: SecretStore = KeychainSecretStore()
    ) {
        self.init(
            persistence: UserDefaultsProfilePersistence(defaults: defaults),
            secretStore: secretStore
        )
    }
    #else
    public convenience init(
        defaults: UserDefaults = .standard,
        secretStore: SecretStore
    ) {
        self.init(
            persistence: UserDefaultsProfilePersistence(defaults: defaults),
            secretStore: secretStore
        )
    }
    #endif

    public var selectedProfile: VPNProfile? {
        guard let id = selectedProfileID else { return profiles.first }
        return profiles.first(where: { $0.id == id }) ?? profiles.first
    }

    private func setSelectedProfileIDInMemory(_ id: UUID?) {
        suppressSelectedIDPersist = true
        selectedProfileID = id
        suppressSelectedIDPersist = false
    }

    private func load() {
        loadError = nil
        switch persistence.loadAll() {
        case .missing:
            loadedRevision = 0
            metadataState = .empty
            let initial = VPNProfile.emptyDefault()
            profiles = [initial]
            setSelectedProfileIDInMemory(initial.id)
            _ = persistProfiles(profiles, selectedID: initial.id)
        case .corrupted(let rawData, let reason):
            metadataState = .corrupted
            _ = persistence.saveCorruptedBackup(rawData)
            loadError = "Не удалось прочитать сохранённые профили (\(reason)). Исходные данные сохранены в резервной копии."
            let fallback = VPNProfile.emptyDefault()
            profiles = [fallback]
            setSelectedProfileIDInMemory(fallback.id)
        case .unsupportedSchema(let version, let rawData):
            metadataState = .corrupted
            _ = persistence.saveCorruptedBackup(rawData)
            loadError = "Неподдерживаемая версия схемы профилей (\(version)). Исходные данные сохранены без изменений."
            let fallback = VPNProfile.emptyDefault()
            profiles = [fallback]
            setSelectedProfileIDInMemory(fallback.id)
        case .ioError(let message):
            metadataState = .corrupted
            loadError = "Ошибка чтения сохранённых профилей: \(message)"
            let fallback = VPNProfile.emptyDefault()
            profiles = [fallback]
            setSelectedProfileIDInMemory(fallback.id)
        case .loaded(let profilesData, let savedSelectedID, _, let revision):
            loadedRevision = revision
            guard let data = profilesData else {
                metadataState = .empty
                let initial = VPNProfile.emptyDefault()
                profiles = [initial]
                setSelectedProfileIDInMemory(initial.id)
                _ = persistProfiles(profiles, selectedID: initial.id)
                return
            }
            do {
                let decoded = try JSONDecoder().decode([VPNProfile].self, from: data)
                if decoded.isEmpty {
                    metadataState = .empty
                    let initial = VPNProfile.emptyDefault()
                    profiles = [initial]
                    setSelectedProfileIDInMemory(initial.id)
                    _ = persistProfiles(profiles, selectedID: initial.id)
                    return
                }
                metadataState = .loaded
                profiles = decoded
                if let idString = savedSelectedID,
                   let id = UUID(uuidString: idString),
                   decoded.contains(where: { $0.id == id }) {
                    setSelectedProfileIDInMemory(id)
                } else {
                    setSelectedProfileIDInMemory(decoded.first?.id)
                }
            } catch {
                metadataState = .corrupted
                _ = persistence.saveCorruptedBackup(data)
                loadError = "Не удалось прочитать сохранённые профили. Исходные данные сохранены в резервной копии."
                let fallback = VPNProfile.emptyDefault()
                profiles = [fallback]
                setSelectedProfileIDInMemory(fallback.id)
            }
        }
    }

    @discardableResult
    private func persistProfiles(_ nextProfiles: [VPNProfile], selectedID: UUID?) -> ProfileCommitOutcome {
        guard metadataState != .corrupted && loadError == nil else {
            return .notCommitted(.unknown("Сохранение заблокировано из-за ошибки чтения метаданных профилей"))
        }
        guard let encoded = try? JSONEncoder().encode(nextProfiles) else {
            return .notCommitted(.unknown("Не удалось сериализовать профили"))
        }
        let outcome = persistence.commitTransaction(
            profilesData: encoded,
            selectedProfileID: selectedID?.uuidString,
            journalData: nil,
            updateProfiles: true,
            updateSelectedID: true,
            updateJournal: false,
            expectedRevision: loadedRevision
        )
        if case .committed(let nextRev) = outcome {
            loadedRevision = nextRev
        }
        return outcome
    }

    /// AUD-LNX-03 / AUD-LNX-09: Reloads authoritative profile metadata and revision after
    /// an uncertain post-rename commit or revision conflict without clobbering on-disk state.
    public func reloadFromPersistence() {
        load()
    }

    private func loadJournalState() -> JournalLoadState {
        PendingSecretJournal.decodeStrict(persistence.loadJournalData())
    }

    private func encodeJournal(_ journal: PendingSecretJournal) -> Data? {
        journal.isEmpty ? nil : (try? JSONEncoder().encode(journal))
    }

    private func activeReferencedAccounts() -> Set<String> {
        var active = Set<String>()
        for p in profiles where p.rememberPasswords {
            active.insert(KeychainAccounts.vpnPasswordKey(profileId: p.id, version: p.secretVersion))
            active.insert(KeychainAccounts.certPasswordKey(profileId: p.id, version: p.secretVersion))
        }
        return active
    }

    /// AUD-08 / REV-04 / REV-LNX-07 / REV-LNX-08: Recovers interrupted save/delete operations strictly deleting only
    /// unreferenced accounts AND never deleting keys protected by a live process/flock lease (no wall-clock TTL!).
    /// Refuses to overwrite or delete anything while profile metadata OR inner journal JSON is corrupted.
    public func recoverPendingOperations() {
        guard metadataState != .corrupted && loadError == nil else {
            switch loadJournalState() {
            case .empty:
                break
            case .loaded(let j) where !j.isEmpty:
                recoveryError = "Очистка устаревших записей хранилища приостановлена из-за повреждения метаданных профилей."
            case .loaded:
                break
            case .corrupted(_, let reason):
                recoveryError = "Журнал операций повреждён (\(reason)); автоматическая очистка остановлена."
            }
            return
        }
        let latestProfiles: [VPNProfile]
        let journal: PendingSecretJournal
        switch persistence.loadAll() {
        case .loaded(let pData, _, let jData, _):
            if let pData, let decoded = try? JSONDecoder().decode([VPNProfile].self, from: pData) {
                latestProfiles = decoded
            } else {
                latestProfiles = profiles
            }
            switch PendingSecretJournal.decodeStrict(jData) {
            case .empty:
                recoveryError = nil
                return
            case .corrupted(_, let reason):
                recoveryError = "Внутренний JSON журнала операций повреждён (\(reason)). Исходные данные сохранены; очистка секретов остановлена."
                return
            case .loaded(let decodedJ):
                journal = decodedJ
            }
        case .missing:
            recoveryError = nil
            return
        case .corrupted, .unsupportedSchema, .ioError:
            recoveryError = "Очистка устаревших записей хранилища приостановлена из-за ошибки чтения метаданных."
            return
        }
        guard !journal.isEmpty else {
            recoveryError = nil
            return
        }

        var referenced = activeReferencedAccounts()
        for p in latestProfiles where p.rememberPasswords {
            referenced.insert(KeychainAccounts.vpnPasswordKey(profileId: p.id, version: p.secretVersion))
            referenced.insert(KeychainAccounts.certPasswordKey(profileId: p.id, version: p.secretVersion))
        }

        let currentPersistence = self.persistence
        var liveProtected = Set<String>()
        var expiredAccounts: [String] = []
        for lease in journal.activeTransactions ?? [] {
            if PendingSecretJournal.isLeasePotentiallyLive(lease, persistence: currentPersistence) {
                liveProtected.formUnion(lease.stagedAccounts)
            } else {
                expiredAccounts.append(contentsOf: lease.stagedAccounts)
            }
        }

        let candidates = Set(journal.stagedAccountsToDelete)
            .union(journal.obsoleteAccountsToDelete)
            .union(expiredAccounts)
        var remaining: [String] = []
        var firstErr: String?

        for account in candidates.sorted() {
            if referenced.contains(account) || liveProtected.contains(account) {
                continue
            }
            do {
                try secretStore.delete(account: account)
            } catch {
                remaining.append(account)
                if firstErr == nil {
                    firstErr = (error as? SecretStoreError)?.displayMessage ?? error.localizedDescription
                }
            }
        }

        let remainingSnapshot = remaining
        let referencedSnapshot = referenced
        let liveProtectedSnapshot = liveProtected
        let updateRes = persistence.updateJournalAtomicChecked { raw in
            switch PendingSecretJournal.decodeStrict(raw) {
            case .corrupted(_, let reason):
                return .failure(.unknown("Журнал операций повреждён (\(reason)); перезапись отменена."))
            case .empty, .loaded:
                var latestJ: PendingSecretJournal
                if case .loaded(let parsed) = PendingSecretJournal.decodeStrict(raw) {
                    latestJ = parsed
                } else {
                    latestJ = PendingSecretJournal()
                }
                let deletedSet = candidates
                    .subtracting(remainingSnapshot)
                    .subtracting(referencedSnapshot)
                    .subtracting(liveProtectedSnapshot)
                latestJ.stagedAccountsToDelete.removeAll { deletedSet.contains($0) || referencedSnapshot.contains($0) }
                latestJ.obsoleteAccountsToDelete.removeAll { deletedSet.contains($0) || referencedSnapshot.contains($0) }
                if !remainingSnapshot.isEmpty {
                    let existingObs = Set(latestJ.obsoleteAccountsToDelete)
                    for acc in remainingSnapshot where !existingObs.contains(acc) {
                        latestJ.obsoleteAccountsToDelete.append(acc)
                    }
                }
                if let existingLeases = latestJ.activeTransactions {
                    let kept = existingLeases.filter { PendingSecretJournal.isLeasePotentiallyLive($0, persistence: currentPersistence) }
                    latestJ.activeTransactions = kept.isEmpty ? nil : kept
                }
                return .success(latestJ.isEmpty ? nil : (try? JSONEncoder().encode(latestJ)))
            }
        }

        if remaining.isEmpty {
            if case .failure(let jErr) = updateRes {
                recoveryError = "Не удалось очистить журнал операций: \(jErr.displayMessage)"
            } else {
                recoveryError = nil
            }
        } else {
            if case .failure(let jErr) = updateRes {
                recoveryError = "Не завершена очистка устаревших записей и не обновлён журнал: \(jErr.displayMessage)"
            } else {
                recoveryError = "Не завершена очистка устаревших записей хранилища: \(firstErr ?? "ошибка")"
            }
        }
    }

    /// Convenience wrapper saving explicit replacement values.
    public func save(
        profile: VPNProfile,
        vpnPassword: String,
        certPassword: String
    ) -> Result<Void, ProfileStoreError> {
        save(
            profile: profile,
            vpnPasswordUpdate: .replace(vpnPassword),
            certPasswordUpdate: .replace(certPassword)
        )
    }

    /// LNX-03 / AUD-08 / AUD-09: Strictly transactional save:
    ///   - Never mutates in-memory `profiles` or deletes old secrets until metadata + journal are durably committed.
    ///   - Returns `.failure(.persistenceFailed(...))` if writing profiles, selected ID, or journal fails.
    public func save(
        profile: VPNProfile,
        vpnPasswordUpdate: SecretUpdate,
        certPasswordUpdate: SecretUpdate
    ) -> Result<Void, ProfileStoreError> {
        guard metadataState != .corrupted && loadError == nil else {
            return .failure(.persistenceFailed("Сохранение недоступно: повреждены или недоступны метаданные профилей."))
        }
        let previousProfiles = profiles
        let previousSelectedID = selectedProfileID
        let previousProfile = profiles.first(where: { $0.id == profile.id })
        let oldVersion = previousProfile?.secretVersion
        let oldVPNKey = KeychainAccounts.vpnPasswordKey(profileId: profile.id, version: oldVersion)
        let oldCertKey = KeychainAccounts.certPasswordKey(profileId: profile.id, version: oldVersion)
        var targetProfile = profile

        if profile.rememberPasswords {
            let hasVerifiedBinding = (previousProfile?.rememberPasswords == true)
                && (previousProfile?.savedCredentialContext != nil)
                && (previousProfile?.savedCredentialContext == profile.credentialContextKey)
            let isUnboundLegacy = (previousProfile?.rememberPasswords == true) && (previousProfile?.savedCredentialContext == nil)
            let resolvedVPN: String
            let resolvedCert: String
            do {
                if isUnboundLegacy && (vpnPasswordUpdate == .keepExisting || certPasswordUpdate == .keepExisting) {
                    let oldVPN = try readOptional(oldVPNKey)
                    let oldCert = try readOptional(oldCertKey)
                    if vpnPasswordUpdate == .keepExisting && !oldVPN.isEmpty {
                        return .failure(.secretStore(.contextMismatch))
                    }
                    if certPasswordUpdate == .keepExisting && !oldCert.isEmpty {
                        return .failure(.secretStore(.contextMismatch))
                    }
                }
                switch vpnPasswordUpdate {
                case .keepExisting:
                    resolvedVPN = hasVerifiedBinding ? (try readOptional(oldVPNKey)) : ""
                case .replace(let val):
                    resolvedVPN = val
                case .clear:
                    resolvedVPN = ""
                }
                switch certPasswordUpdate {
                case .keepExisting:
                    resolvedCert = hasVerifiedBinding ? (try readOptional(oldCertKey)) : ""
                case .replace(let val):
                    resolvedCert = val
                case .clear:
                    resolvedCert = ""
                }
            } catch let err as SecretStoreError {
                return .failure(.secretStore(err))
            } catch {
                return .failure(.secretStore(.systemError(-1)))
            }

            let newVersion = UUID()
            let newVPNKey = KeychainAccounts.vpnPasswordKey(profileId: profile.id, version: newVersion)
            let newCertKey = KeychainAccounts.certPasswordKey(profileId: profile.id, version: newVersion)
            let leaseID = UUID()
            let leaseLock = persistence.acquireTransactionLeaseLock(transactionID: leaseID)
            defer { leaseLock?.release() }
            let ownerPID: Int32
            #if os(Windows)
            ownerPID = Int32(_getpid())
            #else
            ownerPID = Int32(getpid())
            #endif
            let lease = ActiveTransactionLease(
                transactionID: leaseID,
                ownerPID: ownerPID,
                startedAtUnix: Date().timeIntervalSince1970,
                stagedAccounts: [newVPNKey, newCertKey],
                lockFileName: leaseLock?.lockFileName
            )

            // 1. Persist live transaction lease + staged journal intent atomically BEFORE writing new secrets (LNX-03 / REV-LNX-07 / REV-LNX-08).
            if case .failure(let jErr) = persistence.updateJournalAtomicChecked({ raw in
                switch PendingSecretJournal.decodeStrict(raw) {
                case .corrupted(_, let reason):
                    return .failure(.unknown("Журнал операций повреждён (\(reason)); сохранение отменено."))
                case .empty:
                    var j = PendingSecretJournal()
                    j.stagedAccountsToDelete.append(contentsOf: [newVPNKey, newCertKey])
                    j.activeTransactions = [lease]
                    return .success(try? JSONEncoder().encode(j))
                case .loaded(var j):
                    j.stagedAccountsToDelete.append(contentsOf: [newVPNKey, newCertKey])
                    var leases = j.activeTransactions ?? []
                    leases.append(lease)
                    j.activeTransactions = leases
                    return .success(try? JSONEncoder().encode(j))
                }
            }) {
                return .failure(.persistenceFailed("Не удалось зафиксировать журнал перед записью секретов: \(jErr.displayMessage)"))
            }

            do {
                try secretStore.save(secret: resolvedVPN, account: newVPNKey)
            } catch let err as SecretStoreError {
                cleanupStagedOnAbort([newVPNKey, newCertKey], leaseID: leaseID)
                return .failure(.secretStore(err))
            } catch {
                cleanupStagedOnAbort([newVPNKey, newCertKey], leaseID: leaseID)
                return .failure(.secretStore(.systemError(-1)))
            }

            do {
                try secretStore.save(secret: resolvedCert, account: newCertKey)
            } catch let err as SecretStoreError {
                cleanupStagedOnAbort([newVPNKey, newCertKey], leaseID: leaseID)
                return .failure(.secretStore(err))
            } catch {
                cleanupStagedOnAbort([newVPNKey, newCertKey], leaseID: leaseID)
                return .failure(.secretStore(.systemError(-1)))
            }

            // 2. Read-back verify new secrets before committing metadata switch.
            do {
                let checkVPN = try readOptional(newVPNKey)
                let checkCert = try readOptional(newCertKey)
                guard checkVPN == resolvedVPN && checkCert == resolvedCert else {
                    cleanupStagedOnAbort([newVPNKey, newCertKey], leaseID: leaseID)
                    return .failure(.secretStore(.systemError(-1)))
                }
            } catch let err as SecretStoreError {
                cleanupStagedOnAbort([newVPNKey, newCertKey], leaseID: leaseID)
                return .failure(.secretStore(err))
            } catch {
                cleanupStagedOnAbort([newVPNKey, newCertKey], leaseID: leaseID)
                return .failure(.secretStore(.systemError(-1)))
            }

            targetProfile.secretVersion = newVersion
            targetProfile.savedCredentialContext = targetProfile.credentialContextKey
            if !targetProfile.isBackupCredentialsConsentValid {
                targetProfile.backupCredentialsConfirmed = false
                targetProfile.backupConsentContext = nil
            }
            let updated = upsert(targetProfile)
            guard let encoded = try? JSONEncoder().encode(updated) else {
                cleanupStagedOnAbort([newVPNKey, newCertKey], leaseID: leaseID)
                return .failure(.persistenceFailed("Не удалось сериализовать профиль"))
            }

            // REV-LNX-07: Re-verify staged keys are still present & intact right before committing metadata switch.
            do {
                let recheckVPN = try readOptional(newVPNKey)
                let recheckCert = try readOptional(newCertKey)
                guard recheckVPN == resolvedVPN && recheckCert == resolvedCert else {
                    cleanupStagedOnAbort([newVPNKey, newCertKey], leaseID: leaseID)
                    return .failure(.secretStore(.systemError(-1)))
                }
            } catch let err as SecretStoreError {
                cleanupStagedOnAbort([newVPNKey, newCertKey], leaseID: leaseID)
                return .failure(.secretStore(err))
            } catch {
                cleanupStagedOnAbort([newVPNKey, newCertKey], leaseID: leaseID)
                return .failure(.secretStore(.systemError(-1)))
            }

            let legacyVPNKey = KeychainAccounts.vpnPasswordKey(profileId: profile.id, version: nil)
            let legacyCertKey = KeychainAccounts.certPasswordKey(profileId: profile.id, version: nil)
            let shouldDropOld = (oldVersion != newVersion)
            let shouldDropLegacy = (oldVersion == nil)

            // 3. REV-LNX-08: Atomically read latest journal under lock, apply ONLY this tx delta, and commit with revision guard!
            switch persistence.commitProfilesAndJournalAtomically(
                profilesData: encoded,
                selectedProfileID: targetProfile.id.uuidString,
                updateProfiles: true,
                updateSelectedID: true,
                expectedRevision: loadedRevision,
                mutateJournal: { raw in
                    var j: PendingSecretJournal
                    switch PendingSecretJournal.decodeStrict(raw) {
                    case .corrupted(_, let reason):
                        return .failure(.unknown("Журнал операций повреждён (\(reason)); фиксация отменена."))
                    case .empty:
                        j = PendingSecretJournal()
                    case .loaded(let parsed):
                        j = parsed
                    }
                    j.stagedAccountsToDelete.removeAll { $0 == newVPNKey || $0 == newCertKey }
                    if var leases = j.activeTransactions {
                        leases.removeAll { $0.transactionID == leaseID }
                        j.activeTransactions = leases.isEmpty ? nil : leases
                    }
                    if shouldDropOld {
                        let existing = Set(j.obsoleteAccountsToDelete)
                        for k in [oldVPNKey, oldCertKey] where !existing.contains(k) {
                            j.obsoleteAccountsToDelete.append(k)
                        }
                    }
                    if shouldDropLegacy {
                        let existing = Set(j.obsoleteAccountsToDelete)
                        for k in [legacyVPNKey, legacyCertKey] where !existing.contains(k) {
                            j.obsoleteAccountsToDelete.append(k)
                        }
                    }
                    return .success(j.isEmpty ? nil : (try? JSONEncoder().encode(j)))
                }
            ) {
            case .committed(let nextRev):
                loadedRevision = nextRev
            case .notCommitted(let persistErr):
                // Proven rename did NOT happen: keep old profile & old secrets untouched, clean up ONLY newly staged keys.
                cleanupStagedOnAbort([newVPNKey, newCertKey], leaseID: leaseID)
                return .failure(.persistenceFailed("Не удалось сохранить профиль: \(persistErr.displayMessage)"))
            case .uncertainAfterRename(let persistErr):
                // AUD-LNX-03: rename already succeeded before fsync(dir) failed.
                // NEVER delete either old OR newly staged keys; reload under lock and surface recoveryError.
                reloadFromPersistence()
                recoveryError = "Состояние сохранения не подтверждено после замены файла; обе версии секретов сохранены до проверки (\(persistErr.displayMessage))."
                return .failure(.persistenceFailed("Сохранение не подтверждено после замены файла: \(persistErr.displayMessage)"))
            case .revisionConflict(let expected, let actual):
                // AUD-LNX-09: Concurrent writer updated storage first; do not overwrite.
                cleanupStagedOnAbort([newVPNKey, newCertKey], leaseID: leaseID)
                reloadFromPersistence()
                return .failure(.persistenceFailed("Конфликт ревизии профилей (ожидалась \(expected), найдена \(actual)). Данные обновлены; повторите сохранение."))
            }

            // 4. Only after durable commit succeeds: publish in-memory state & clean up obsolete old keys.
            profiles = updated
            setSelectedProfileIDInMemory(targetProfile.id)
            metadataState = .loaded
            loadError = nil
            recoverPendingOperations()
            return .success(())
        } else {
            // Disabling password storage (LNX-03 / REV-06 / T63 / T64).
            targetProfile.secretVersion = nil
            targetProfile.savedCredentialContext = nil
            targetProfile.backupCredentialsConfirmed = false
            targetProfile.backupConsentContext = nil
            let updated = upsert(targetProfile)
            guard let encoded = try? JSONEncoder().encode(updated) else {
                return .failure(.persistenceFailed("Не удалось сериализовать профиль"))
            }

            let previousVPN: String?
            do {
                previousVPN = try readOptionalValue(oldVPNKey)
                _ = try readOptionalValue(oldCertKey)
            } catch let err as SecretStoreError {
                return .failure(.secretStore(err))
            } catch {
                return .failure(.secretStore(.systemError(-1)))
            }

            var accountsToDelete = [oldVPNKey, oldCertKey]
            if oldVersion != nil {
                accountsToDelete.append(contentsOf: [
                    KeychainAccounts.vpnPasswordKey(profileId: profile.id, version: nil),
                    KeychainAccounts.certPasswordKey(profileId: profile.id, version: nil)
                ])
            }
            // 1. Durably commit metadata + obsolete journal delta under a SINGLE lock BEFORE deleting any secret!
            guard let prevEncoded = try? JSONEncoder().encode(previousProfiles) else {
                return .failure(.persistenceFailed("Не удалось сериализовать прежнее состояние профилей"))
            }
            let disableAccounts = accountsToDelete
            switch persistence.commitProfilesAndJournalAtomically(
                profilesData: encoded,
                selectedProfileID: targetProfile.id.uuidString,
                updateProfiles: true,
                updateSelectedID: true,
                expectedRevision: loadedRevision,
                mutateJournal: { raw in
                    var j: PendingSecretJournal
                    switch PendingSecretJournal.decodeStrict(raw) {
                    case .corrupted(_, let reason):
                        return .failure(.unknown("Журнал операций повреждён (\(reason)); отключение отменено."))
                    case .empty:
                        j = PendingSecretJournal()
                    case .loaded(let parsed):
                        j = parsed
                    }
                    let existing = Set(j.obsoleteAccountsToDelete)
                    for k in disableAccounts where !existing.contains(k) {
                        j.obsoleteAccountsToDelete.append(k)
                    }
                    return .success(j.isEmpty ? nil : (try? JSONEncoder().encode(j)))
                }
            ) {
            case .committed(let nextRev):
                loadedRevision = nextRev
            case .notCommitted(let persistErr):
                return .failure(.persistenceFailed("Не удалось сохранить отключение хранения паролей: \(persistErr.displayMessage)"))
            case .uncertainAfterRename(let persistErr):
                // AUD-LNX-03: Do NOT delete secrets when post-rename fsync failed.
                reloadFromPersistence()
                recoveryError = "Отключение хранения паролей не подтверждено после замены файла; секреты сохранены до проверки (\(persistErr.displayMessage))."
                return .failure(.persistenceFailed("Отключение хранения паролей не подтверждено после замены файла: \(persistErr.displayMessage)"))
            case .revisionConflict(let expected, let actual):
                reloadFromPersistence()
                return .failure(.persistenceFailed("Конфликт ревизии профилей (ожидалась \(expected), найдена \(actual)). Данные обновлены; повторите операцию."))
            }

            func rollbackMetadata() {
                switch persistence.commitProfilesAndJournalAtomically(
                    profilesData: prevEncoded,
                    selectedProfileID: previousSelectedID?.uuidString,
                    updateProfiles: true,
                    updateSelectedID: true,
                    expectedRevision: loadedRevision,
                    mutateJournal: { raw in
                        var j: PendingSecretJournal
                        switch PendingSecretJournal.decodeStrict(raw) {
                        case .corrupted(_, let reason):
                            return .failure(.unknown("Журнал повреждён (\(reason))"))
                        case .empty:
                            j = PendingSecretJournal()
                        case .loaded(let parsed):
                            j = parsed
                        }
                        let dropSet = Set(disableAccounts)
                        j.obsoleteAccountsToDelete.removeAll { dropSet.contains($0) }
                        return .success(j.isEmpty ? nil : (try? JSONEncoder().encode(j)))
                    }
                ) {
                case .committed(let nextRev):
                    loadedRevision = nextRev
                case .notCommitted(let rbErr), .uncertainAfterRename(let rbErr):
                    recoveryError = "Сбой отката метаданных после ошибки удаления секретов: \(rbErr.displayMessage)"
                case .revisionConflict(let expected, let actual):
                    recoveryError = "Конфликт ревизии при откате метаданных (\(expected) != \(actual))"
                }
            }

            // 2. Delete old secrets; on failure roll back both deleted secret and committed metadata.
            do {
                try secretStore.delete(account: oldVPNKey)
            } catch let err as SecretStoreError {
                rollbackMetadata()
                return .failure(.secretStore(err))
            } catch {
                rollbackMetadata()
                return .failure(.secretStore(.systemError(-1)))
            }

            do {
                try secretStore.delete(account: oldCertKey)
            } catch let err as SecretStoreError {
                if let prev = previousVPN, !prev.isEmpty {
                    do {
                        try secretStore.save(secret: prev, account: oldVPNKey)
                        rollbackMetadata()
                    } catch {
                        recoveryError = "Сбой отката удаления пароля VPN; требуется повторное отключение или восстановление"
                    }
                } else {
                    rollbackMetadata()
                }
                return .failure(.secretStore(err))
            } catch {
                if let prev = previousVPN, !prev.isEmpty {
                    do {
                        try secretStore.save(secret: prev, account: oldVPNKey)
                        rollbackMetadata()
                    } catch {
                        recoveryError = "Сбой отката удаления пароля VPN; требуется повторное отключение или восстановление"
                    }
                } else {
                    rollbackMetadata()
                }
                return .failure(.secretStore(.systemError(-1)))
            }

            profiles = updated
            setSelectedProfileIDInMemory(targetProfile.id)
            metadataState = .loaded
            loadError = nil
            recoverPendingOperations()
            return .success(())
        }
    }

    private func cleanupStagedOnAbort(_ accounts: [String], leaseID: UUID? = nil) {
        var failed: [String] = []
        for acc in accounts {
            do {
                try secretStore.delete(account: acc)
            } catch {
                failed.append(acc)
            }
        }
        let failedSnapshot = failed
        let updateRes = persistence.updateJournalAtomicChecked { raw in
            var journal: PendingSecretJournal
            switch PendingSecretJournal.decodeStrict(raw) {
            case .corrupted(_, let reason):
                return .failure(.unknown("Журнал операций повреждён (\(reason)); обновление отменено."))
            case .empty:
                journal = PendingSecretJournal()
            case .loaded(let parsed):
                journal = parsed
            }
            journal.stagedAccountsToDelete.removeAll { accounts.contains($0) && !failedSnapshot.contains($0) }
            if let leaseID, var leases = journal.activeTransactions {
                leases.removeAll { $0.transactionID == leaseID }
                journal.activeTransactions = leases.isEmpty ? nil : leases
            }
            if !failedSnapshot.isEmpty {
                let existingObs = Set(journal.obsoleteAccountsToDelete)
                for acc in failedSnapshot where !existingObs.contains(acc) {
                    journal.obsoleteAccountsToDelete.append(acc)
                }
            }
            return .success(journal.isEmpty ? nil : (try? JSONEncoder().encode(journal)))
        }
        if !failed.isEmpty {
            recoveryError = "Не удалось очистить временные записи после ошибки сохранения"
        }
        if case .failure(let jErr) = updateRes {
            recoveryError = "Не удалось обновить журнал после сбоя сохранения: \(jErr.displayMessage)"
        }
    }

    /// AUD-04 / AUD2-06 / AUD3-05: Never reads secret store when profile is missing, rememberPasswords == false,
    /// savedCredentialContext is unbound (for existing secrets), or context no longer matches.
    public func loadPasswords(for profileId: UUID) -> Result<(vpn: String, cert: String), SecretStoreError> {
        guard let profile = profiles.first(where: { $0.id == profileId }),
              profile.rememberPasswords else {
            return .success(("", ""))
        }
        let version = profile.secretVersion
        guard let savedCtx = profile.savedCredentialContext else {
            if version != nil {
                return .failure(.contextMismatch)
            }
            do {
                let vpn = try readOptional(KeychainAccounts.vpnPasswordKey(profileId: profileId, version: nil))
                let cert = try readOptional(KeychainAccounts.certPasswordKey(profileId: profileId, version: nil))
                if !vpn.isEmpty || !cert.isEmpty {
                    return .failure(.contextMismatch)
                }
                return .success(("", ""))
            } catch let err as SecretStoreError {
                return .failure(err)
            } catch {
                return .failure(.systemError(-1))
            }
        }
        if savedCtx != profile.credentialContextKey {
            return .failure(.contextMismatch)
        }
        do {
            let vpn = try readOptional(KeychainAccounts.vpnPasswordKey(profileId: profileId, version: version))
            let cert = try readOptional(KeychainAccounts.certPasswordKey(profileId: profileId, version: version))
            return .success((vpn, cert))
        } catch let err as SecretStoreError {
            return .failure(err)
        } catch {
            return .failure(.systemError(-1))
        }
    }

    public func hasStoredPasswords(for profileId: UUID) -> Result<(vpn: Bool, cert: Bool), SecretStoreError> {
        switch loadPasswords(for: profileId) {
        case .success(let pair):
            return .success((!pair.vpn.isEmpty, !pair.cert.isEmpty))
        case .failure(let err):
            return .failure(err)
        }
    }

    @discardableResult
    public func addProfile() -> VPNProfile {
        let newProfile = VPNProfile(name: "Профиль \(profiles.count + 1)")
        let nextProfiles = profiles + [newProfile]
        switch persistProfiles(nextProfiles, selectedID: newProfile.id) {
        case .committed:
            profiles = nextProfiles
            setSelectedProfileIDInMemory(newProfile.id)
            metadataState = .loaded
            loadError = nil
            return newProfile
        case .revisionConflict, .uncertainAfterRename:
            reloadFromPersistence()
            return selectedProfile ?? newProfile
        case .notCommitted:
            return selectedProfile ?? newProfile
        }
    }

    /// LNX-18 / AUD-LNX-09: Imports validated, secret-free profiles with fresh UUIDs transactionally.
    public func importProfiles(_ imported: [VPNProfile]) -> Result<[VPNProfile], ProfileStoreError> {
        guard metadataState != .corrupted && loadError == nil else {
            return .failure(.persistenceFailed("Импорт недоступен: повреждены метаданные профилей."))
        }
        guard !imported.isEmpty else {
            return .success([])
        }
        let nextProfiles = profiles + imported
        let nextSelected = imported[0].id
        switch persistProfiles(nextProfiles, selectedID: nextSelected) {
        case .committed:
            profiles = nextProfiles
            setSelectedProfileIDInMemory(nextSelected)
            metadataState = .loaded
            loadError = nil
            return .success(imported)
        case .notCommitted(let err):
            return .failure(.persistenceFailed("Не удалось сохранить импортированные профили: \(err.displayMessage)"))
        case .uncertainAfterRename(let err):
            reloadFromPersistence()
            return .failure(.persistenceFailed("Импорт не подтверждён после замены файла: \(err.displayMessage)"))
        case .revisionConflict(let expected, let actual):
            reloadFromPersistence()
            return .failure(.persistenceFailed("Конфликт ревизии при импорте (\(expected) != \(actual)). Данные обновлены; повторите импорт."))
        }
    }

    public func deleteSelectedProfile() -> Result<Void, ProfileStoreError> {
        guard metadataState != .corrupted && loadError == nil else {
            return .failure(.persistenceFailed("Удаление недоступно: повреждены метаданные профилей."))
        }
        guard let id = selectedProfileID,
              let index = profiles.firstIndex(where: { $0.id == id }) else {
            return .success(())
        }
        let previousProfiles = profiles
        let previousSelectedID = selectedProfileID
        let version = profiles[index].secretVersion

        var nextProfiles = profiles
        nextProfiles.remove(at: index)
        let nextSelectedID: UUID?
        let nextMetadataState: ProfileMetadataState
        if nextProfiles.isEmpty {
            let fallback = VPNProfile.emptyDefault()
            nextProfiles = [fallback]
            nextSelectedID = fallback.id
            nextMetadataState = .empty
        } else {
            let nextIndex = min(index, nextProfiles.count - 1)
            nextSelectedID = nextProfiles[nextIndex].id
            nextMetadataState = .loaded
        }
        guard let encoded = try? JSONEncoder().encode(nextProfiles),
              let prevEncoded = try? JSONEncoder().encode(previousProfiles) else {
            return .failure(.persistenceFailed("Не удалось сериализовать список профилей"))
        }

        var toDelete = [
            KeychainAccounts.vpnPasswordKey(profileId: id, version: version),
            KeychainAccounts.certPasswordKey(profileId: id, version: version)
        ]
        if version != nil {
            toDelete.append(contentsOf: [
                KeychainAccounts.vpnPasswordKey(profileId: id, version: nil),
                KeychainAccounts.certPasswordKey(profileId: id, version: nil)
            ])
        }

        let previousVPN: String?
        do {
            previousVPN = try readOptionalValue(toDelete[0])
            _ = try readOptionalValue(toDelete[1])
        } catch let err as SecretStoreError {
            return .failure(.secretStore(err))
        } catch {
            return .failure(.secretStore(.systemError(-1)))
        }

        let deleteAccounts = toDelete
        // 1. REV-LNX-08: Atomically read latest journal under lock, append deleteAccounts, and commit with revision guard.
        switch persistence.commitProfilesAndJournalAtomically(
            profilesData: encoded,
            selectedProfileID: nextSelectedID?.uuidString,
            updateProfiles: true,
            updateSelectedID: true,
            expectedRevision: loadedRevision,
            mutateJournal: { raw in
                var j: PendingSecretJournal
                switch PendingSecretJournal.decodeStrict(raw) {
                case .corrupted(_, let reason):
                    return .failure(.unknown("Журнал операций повреждён (\(reason)); удаление профиля отменено."))
                case .empty:
                    j = PendingSecretJournal()
                case .loaded(let parsed):
                    j = parsed
                }
                let existing = Set(j.obsoleteAccountsToDelete)
                for k in deleteAccounts where !existing.contains(k) {
                    j.obsoleteAccountsToDelete.append(k)
                }
                return .success(j.isEmpty ? nil : (try? JSONEncoder().encode(j)))
            }
        ) {
        case .committed(let nextRev):
            loadedRevision = nextRev
        case .notCommitted(let persistErr):
            return .failure(.persistenceFailed("Не удалось удалить профиль: \(persistErr.displayMessage)"))
        case .uncertainAfterRename(let persistErr):
            reloadFromPersistence()
            recoveryError = "Удаление профиля не подтверждено после замены файла; секреты сохранены до проверки (\(persistErr.displayMessage))."
            return .failure(.persistenceFailed("Удаление профиля не подтверждено после замены файла: \(persistErr.displayMessage)"))
        case .revisionConflict(let expected, let actual):
            reloadFromPersistence()
            return .failure(.persistenceFailed("Конфликт ревизии при удалении профиля (ожидалась \(expected), найдена \(actual)). Данные обновлены; повторите операцию."))
        }

        func rollbackMetadata() {
            switch persistence.commitProfilesAndJournalAtomically(
                profilesData: prevEncoded,
                selectedProfileID: previousSelectedID?.uuidString,
                updateProfiles: true,
                updateSelectedID: true,
                expectedRevision: loadedRevision,
                mutateJournal: { raw in
                    var j: PendingSecretJournal
                    switch PendingSecretJournal.decodeStrict(raw) {
                    case .corrupted(_, let reason):
                        return .failure(.unknown("Журнал повреждён (\(reason))"))
                    case .empty:
                        j = PendingSecretJournal()
                    case .loaded(let parsed):
                        j = parsed
                    }
                    let dropSet = Set(deleteAccounts)
                    j.obsoleteAccountsToDelete.removeAll { dropSet.contains($0) }
                    return .success(j.isEmpty ? nil : (try? JSONEncoder().encode(j)))
                }
            ) {
            case .committed(let nextRev):
                loadedRevision = nextRev
            case .notCommitted(let rbErr), .uncertainAfterRename(let rbErr):
                recoveryError = "Сбой отката метаданных после ошибки удаления профиля: \(rbErr.displayMessage)"
            case .revisionConflict(let expected, let actual):
                recoveryError = "Конфликт ревизии при откате удаления профиля (\(expected) != \(actual))"
            }
        }

        do {
            try secretStore.delete(account: toDelete[0])
        } catch let err as SecretStoreError {
            rollbackMetadata()
            return .failure(.secretStore(err))
        } catch {
            rollbackMetadata()
            return .failure(.secretStore(.systemError(-1)))
        }

        do {
            try secretStore.delete(account: toDelete[1])
        } catch let err as SecretStoreError {
            if let prev = previousVPN, !prev.isEmpty {
                do {
                    try secretStore.save(secret: prev, account: toDelete[0])
                    rollbackMetadata()
                } catch {
                    recoveryError = "Сбой отката удаления пароля VPN при удалении профиля"
                }
            } else {
                rollbackMetadata()
            }
            return .failure(.secretStore(err))
        } catch {
            if let prev = previousVPN, !prev.isEmpty {
                do {
                    try secretStore.save(secret: prev, account: toDelete[0])
                    rollbackMetadata()
                } catch {
                    recoveryError = "Сбой отката удаления пароля VPN при удалении профиля"
                }
            } else {
                rollbackMetadata()
            }
            return .failure(.secretStore(.systemError(-1)))
        }

        profiles = nextProfiles
        setSelectedProfileIDInMemory(nextSelectedID)
        metadataState = nextMetadataState
        loadError = nil
        recoverPendingOperations()
        return .success(())
    }

    private func upsert(_ profile: VPNProfile) -> [VPNProfile] {
        if let index = profiles.firstIndex(where: { $0.id == profile.id }) {
            var copy = profiles
            copy[index] = profile
            return copy
        }
        return profiles + [profile]
    }

    private func readOptionalValue(_ account: String) throws -> String? {
        do {
            return try secretStore.load(account: account)
        } catch SecretStoreError.itemNotFound {
            return nil
        }
    }

    private func readOptional(_ account: String) throws -> String {
        try readOptionalValue(account) ?? ""
    }
}
