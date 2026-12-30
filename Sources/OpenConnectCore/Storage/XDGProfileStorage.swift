import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// LNX-15 / AUD-LNX-09: Distinguishes missing files from corruption, unsupported schema versions, and I/O errors.
public enum ProfilePersistenceLoadResult: Sendable {
    case missing
    case loaded(profilesData: Data?, selectedProfileID: String?, journalData: Data?, revision: UInt64)
    case corrupted(rawData: Data, reason: String)
    case unsupportedSchema(version: Int, rawData: Data)
    case ioError(String)
}

/// AUD-LNX-03 / AUD-LNX-09: Distinguishes durable commit, proven non-commit,
/// uncertain post-rename state (e.g. fsync(dir) failed after rename), and revision conflict.
public enum ProfileCommitOutcome: Equatable, Sendable {
    case committed(revision: UInt64)
    case notCommitted(VPNError)
    case uncertainAfterRename(VPNError)
    case revisionConflict(expected: UInt64, actual: UInt64)
}

/// REV-LNX-07: Holds an active inter-process `flock` file descriptor for the duration
/// of a secret-staging transaction so concurrent recovery never deletes in-flight keys.
public final class TransactionLeaseLockHandle: @unchecked Sendable {
    private let lock = NSLock()
    private var fd: Int32
    public let lockFileName: String
    private let filePath: String?

    public init(fd: Int32, lockFileName: String, filePath: String?) {
        self.fd = fd
        self.lockFileName = lockFileName
        self.filePath = filePath
        self.customRelease = nil
    }

    public init(lockFileName: String, onRelease: @escaping @Sendable () -> Void) {
        self.fd = -1
        self.lockFileName = lockFileName
        self.filePath = nil
        self.customRelease = onRelease
    }

    private let customRelease: (@Sendable () -> Void)?

    public func release() {
        lock.lock()
        let currentFd = fd
        let releaseFn = customRelease
        let shouldRunCustom = (customRelease != nil && !customReleased)
        if shouldRunCustom { customReleased = true }
        fd = -1
        lock.unlock()
        if shouldRunCustom, let releaseFn {
            releaseFn()
        }
        #if canImport(Darwin) || canImport(Glibc)
        if currentFd >= 0 {
            _ = flock(currentFd, LOCK_UN)
            _ = close(currentFd)
            if let filePath {
                _ = unlink(filePath)
            }
        }
        #else
        _ = currentFd
        #endif
    }

    private var customReleased = false

    deinit {
        release()
    }
}

/// REV-LNX-07: Host boot ID and per-process start-time token guarding against PID reuse.
public enum ProcessInstanceIdentity {
    public static func currentBootID() -> String? {
        #if os(Linux)
        guard let raw = try? String(contentsOfFile: "/proc/sys/kernel/random/boot_id", encoding: .utf8) else {
            return nil
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
        #elseif os(macOS)
        var size = 0
        guard sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 0 else {
            return nil
        }
        var buf = [CChar](repeating: 0, count: size)
        guard sysctlbyname("kern.bootsessionuuid", &buf, &size, nil, 0) == 0 else {
            return nil
        }
        let val = String(cString: buf).trimmingCharacters(in: .whitespacesAndNewlines)
        return val.isEmpty ? nil : val
        #else
        return nil
        #endif
    }

    public static func processStartToken(forPID pid: Int32) -> String? {
        guard pid > 0 else { return nil }
        #if os(Linux)
        guard let statText = try? String(contentsOfFile: "/proc/\(pid)/stat", encoding: .utf8),
              let closeParen = statText.lastIndex(of: ")") else {
            return nil
        }
        let after = statText[statText.index(after: closeParen)...]
            .trimmingCharacters(in: .whitespaces)
            .split(whereSeparator: { $0 == " " || $0 == "\t" })
        // Field 22 is index 19 after `(comm)` (field 3 = state is index 0).
        guard after.count > 19 else { return nil }
        return String(after[19])
        #elseif os(macOS)
        var info = proc_bsdinfo()
        let expected = Int32(MemoryLayout<proc_bsdinfo>.stride)
        let n = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, expected)
        guard n == expected else { return nil }
        return "\(info.pbi_start_tvsec).\(info.pbi_start_tvusec)"
        #else
        return nil
        #endif
    }
}

/// Cross-platform persistence backend separating profile/journal storage from `UserDefaults` (LNX-03, LNX-15, AUD-LNX-03, AUD-LNX-09, AUD-LNX-10, REV-LNX-07, REV-LNX-08, REV-LNX-09).
public protocol ProfilePersistenceBackend: Sendable {
    func loadAll() -> ProfilePersistenceLoadResult
    func saveTransaction(
        profilesData: Data?,
        selectedProfileID: String?,
        journalData: Data?,
        updateProfiles: Bool,
        updateSelectedID: Bool,
        updateJournal: Bool
    ) -> Result<Void, VPNError>
    func commitTransaction(
        profilesData: Data?,
        selectedProfileID: String?,
        journalData: Data?,
        updateProfiles: Bool,
        updateSelectedID: Bool,
        updateJournal: Bool,
        expectedRevision: UInt64?
    ) -> ProfileCommitOutcome
    /// REV-LNX-08: Atomically reads latest journal under lock, transforms it, and commits alongside profile metadata.
    /// Returning `.failure` aborts the entire commit without modifying disk state.
    func commitProfilesAndJournalAtomically(
        profilesData: Data?,
        selectedProfileID: String?,
        updateProfiles: Bool,
        updateSelectedID: Bool,
        expectedRevision: UInt64?,
        mutateJournal: @Sendable (Data?) -> Result<Data?, VPNError>
    ) -> ProfileCommitOutcome
    func updateJournalAtomic(_ transform: @Sendable (Data?) -> Data?) -> Result<Void, VPNError>
    func updateJournalAtomicChecked(_ transform: @Sendable (Data?) -> Result<Data?, VPNError>) -> Result<Void, VPNError>
    /// REV-LNX-07: Optional inter-process lease lock for long-running secret-staging transactions.
    func acquireTransactionLeaseLock(transactionID: UUID) -> TransactionLeaseLockHandle?
    func isTransactionLeaseLockHeld(lockFileName: String) -> Bool
    func saveCorruptedBackup(_ data: Data) -> Result<Void, VPNError>

    // Legacy single-field accessors kept for convenience and existing tests
    func loadProfilesData() -> Data?
    func saveProfilesData(_ data: Data) -> Result<Void, VPNError>
    func loadSelectedProfileID() -> String?
    func saveSelectedProfileID(_ id: String?) -> Result<Void, VPNError>
    func loadJournalData() -> Data?
    func saveJournalData(_ data: Data?) -> Result<Void, VPNError>
}

public extension ProfilePersistenceBackend {
    func loadAll() -> ProfilePersistenceLoadResult {
        let p = loadProfilesData()
        let s = loadSelectedProfileID()
        let j = loadJournalData()
        if p == nil && s == nil && j == nil {
            return .missing
        }
        return .loaded(profilesData: p, selectedProfileID: s, journalData: j, revision: 0)
    }

    func saveTransaction(
        profilesData: Data?,
        selectedProfileID: String?,
        journalData: Data?,
        updateProfiles: Bool,
        updateSelectedID: Bool,
        updateJournal: Bool
    ) -> Result<Void, VPNError> {
        if updateProfiles, let profilesData {
            if case .failure(let err) = saveProfilesData(profilesData) {
                return .failure(err)
            }
        }
        if updateSelectedID {
            if case .failure(let err) = saveSelectedProfileID(selectedProfileID) {
                return .failure(err)
            }
        }
        if updateJournal {
            if case .failure(let err) = saveJournalData(journalData) {
                return .failure(err)
            }
        }
        return .success(())
    }

    func commitTransaction(
        profilesData: Data?,
        selectedProfileID: String?,
        journalData: Data?,
        updateProfiles: Bool,
        updateSelectedID: Bool,
        updateJournal: Bool,
        expectedRevision: UInt64?
    ) -> ProfileCommitOutcome {
        let currentRev: UInt64
        switch loadAll() {
        case .missing:
            currentRev = 0
        case .loaded(_, _, _, let rev):
            currentRev = rev
        case .corrupted(_, let reason):
            return .notCommitted(.unknown("Запись отменена: повреждён файл конфигурации (\(reason))."))
        case .unsupportedSchema(let version, _):
            return .notCommitted(.unknown("Запись отменена: неподдерживаемая версия схемы конфигурации (\(version))."))
        case .ioError(let msg):
            return .notCommitted(.unknown("Запись отменена: \(msg)"))
        }
        if let expectedRevision, expectedRevision != currentRev {
            return .revisionConflict(expected: expectedRevision, actual: currentRev)
        }
        switch saveTransaction(
            profilesData: profilesData,
            selectedProfileID: selectedProfileID,
            journalData: journalData,
            updateProfiles: updateProfiles,
            updateSelectedID: updateSelectedID,
            updateJournal: updateJournal
        ) {
        case .success:
            return .committed(revision: currentRev &+ 1)
        case .failure(let err):
            return .notCommitted(err)
        }
    }

    func commitProfilesAndJournalAtomically(
        profilesData: Data?,
        selectedProfileID: String?,
        updateProfiles: Bool,
        updateSelectedID: Bool,
        expectedRevision: UInt64?,
        mutateJournal: @Sendable (Data?) -> Result<Data?, VPNError>
    ) -> ProfileCommitOutcome {
        let currentJournal: Data?
        switch loadAll() {
        case .missing:
            currentJournal = nil
        case .loaded(_, _, let jData, _):
            currentJournal = jData
        case .corrupted(_, let reason):
            return .notCommitted(.unknown("Запись отменена: повреждён файл конфигурации (\(reason))."))
        case .unsupportedSchema(let version, _):
            return .notCommitted(.unknown("Запись отменена: неподдерживаемая версия схемы (\(version))."))
        case .ioError(let msg):
            return .notCommitted(.unknown("Запись отменена: \(msg)"))
        }
        let nextJournal: Data?
        switch mutateJournal(currentJournal) {
        case .success(let d):
            nextJournal = d
        case .failure(let err):
            return .notCommitted(err)
        }
        return commitTransaction(
            profilesData: profilesData,
            selectedProfileID: selectedProfileID,
            journalData: nextJournal,
            updateProfiles: updateProfiles,
            updateSelectedID: updateSelectedID,
            updateJournal: true,
            expectedRevision: expectedRevision
        )
    }

    func updateJournalAtomic(_ transform: @Sendable (Data?) -> Data?) -> Result<Void, VPNError> {
        let next = transform(loadJournalData())
        return saveJournalData(next)
    }

    func updateJournalAtomicChecked(_ transform: @Sendable (Data?) -> Result<Data?, VPNError>) -> Result<Void, VPNError> {
        switch transform(loadJournalData()) {
        case .success(let next):
            return saveJournalData(next)
        case .failure(let err):
            return .failure(err)
        }
    }

    func acquireTransactionLeaseLock(transactionID: UUID) -> TransactionLeaseLockHandle? {
        nil
    }

    func isTransactionLeaseLockHeld(lockFileName: String) -> Bool {
        false
    }
}

/// AUD-LNX-10 / REV-LNX-08: Single atomic versioned envelope for macOS `UserDefaults` storage (never contains secrets).
public struct UserDefaultsStoreEnvelope: Codable, Equatable, Sendable {
    public static let currentSchemaVersion = 2
    public var schemaVersion: Int
    public var revision: UInt64
    public var journalRevision: UInt64
    public var selectedProfileID: String?
    public var profilesDataBase64: String?
    public var journalDataBase64: String?

    enum CodingKeys: String, CodingKey {
        case schemaVersion
        case revision
        case journalRevision
        case selectedProfileID
        case profilesDataBase64
        case journalDataBase64
    }

    public init(
        schemaVersion: Int = UserDefaultsStoreEnvelope.currentSchemaVersion,
        revision: UInt64 = 0,
        journalRevision: UInt64 = 0,
        selectedProfileID: String? = nil,
        profilesDataBase64: String? = nil,
        journalDataBase64: String? = nil
    ) {
        self.schemaVersion = schemaVersion
        self.revision = revision
        self.journalRevision = journalRevision
        self.selectedProfileID = selectedProfileID
        self.profilesDataBase64 = profilesDataBase64
        self.journalDataBase64 = journalDataBase64
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.schemaVersion = try c.decode(Int.self, forKey: .schemaVersion)
        self.revision = try c.decodeIfPresent(UInt64.self, forKey: .revision) ?? 0
        self.journalRevision = try c.decodeIfPresent(UInt64.self, forKey: .journalRevision) ?? 0
        self.selectedProfileID = try c.decodeIfPresent(String.self, forKey: .selectedProfileID)
        self.profilesDataBase64 = try c.decodeIfPresent(String.self, forKey: .profilesDataBase64)
        self.journalDataBase64 = try c.decodeIfPresent(String.self, forKey: .journalDataBase64)
    }
}

/// Preserves existing macOS `UserDefaults` storage using a single atomic versioned envelope (`v2`)
/// with idempotent migration from legacy `v1` keys. Legacy keys remain intact until `v2` write is confirmed.
public final class UserDefaultsProfilePersistence: ProfilePersistenceBackend, @unchecked Sendable {
    private let defaults: UserDefaults
    private let envelopeKey: String
    private let profilesKey: String
    private let corruptedBackupKey: String
    private let selectedProfileKey: String
    private let pendingJournalKey: String
    private let lock = NSLock()

    public init(
        defaults: UserDefaults = .standard,
        envelopeKey: String = "vpn.storeEnvelope.v2",
        profilesKey: String = "vpn.profiles.v1",
        corruptedBackupKey: String = "vpn.profiles.corruptedBackup.v1",
        selectedProfileKey: String = "vpn.selectedProfileID.v1",
        pendingJournalKey: String = "vpn.profiles.pendingOps.v1"
    ) {
        self.defaults = defaults
        self.envelopeKey = envelopeKey
        self.profilesKey = profilesKey
        self.corruptedBackupKey = corruptedBackupKey
        self.selectedProfileKey = selectedProfileKey
        self.pendingJournalKey = pendingJournalKey
    }

    private func loadAllUnlocked() -> ProfilePersistenceLoadResult {
        if let raw = defaults.data(forKey: envelopeKey) {
            if raw.isEmpty {
                return .corrupted(rawData: raw, reason: "пустой контейнер настроек v2")
            }
            let envelope: UserDefaultsStoreEnvelope
            do {
                envelope = try JSONDecoder().decode(UserDefaultsStoreEnvelope.self, from: raw)
            } catch {
                return .corrupted(rawData: raw, reason: error.localizedDescription)
            }
            guard envelope.schemaVersion == UserDefaultsStoreEnvelope.currentSchemaVersion else {
                return .unsupportedSchema(version: envelope.schemaVersion, rawData: raw)
            }
            var profilesData: Data?
            if let b64 = envelope.profilesDataBase64 {
                guard let decoded = Data(base64Encoded: b64) else {
                    return .corrupted(rawData: raw, reason: "повреждённое поле profilesDataBase64")
                }
                profilesData = decoded
            }
            var journalData: Data?
            if let b64 = envelope.journalDataBase64 {
                guard let decoded = Data(base64Encoded: b64) else {
                    return .corrupted(rawData: raw, reason: "повреждённое поле journalDataBase64")
                }
                journalData = decoded
            }
            return .loaded(
                profilesData: profilesData,
                selectedProfileID: envelope.selectedProfileID,
                journalData: journalData,
                revision: envelope.revision
            )
        }
        // Idempotent fallback read of legacy v1 keys (kept intact until v2 write succeeds).
        let p = defaults.data(forKey: profilesKey)
        let s = defaults.string(forKey: selectedProfileKey)
        let j = defaults.data(forKey: pendingJournalKey)
        if p == nil && s == nil && j == nil {
            return .missing
        }
        return .loaded(profilesData: p, selectedProfileID: s, journalData: j, revision: 0)
    }

    public func loadAll() -> ProfilePersistenceLoadResult {
        lock.lock()
        defer { lock.unlock() }
        return loadAllUnlocked()
    }

    public func commitTransaction(
        profilesData: Data?,
        selectedProfileID: String?,
        journalData: Data?,
        updateProfiles: Bool,
        updateSelectedID: Bool,
        updateJournal: Bool,
        expectedRevision: UInt64?
    ) -> ProfileCommitOutcome {
        lock.lock()
        defer { lock.unlock() }
        return commitTransactionUnlocked(
            profilesData: profilesData,
            selectedProfileID: selectedProfileID,
            journalData: journalData,
            updateProfiles: updateProfiles,
            updateSelectedID: updateSelectedID,
            updateJournal: updateJournal,
            expectedRevision: expectedRevision
        )
    }

    private func commitTransactionUnlocked(
        profilesData: Data?,
        selectedProfileID: String?,
        journalData: Data?,
        updateProfiles: Bool,
        updateSelectedID: Bool,
        updateJournal: Bool,
        expectedRevision: UInt64?
    ) -> ProfileCommitOutcome {
        let currentState = loadAllUnlocked()
        var env: UserDefaultsStoreEnvelope
        let currentRev: UInt64
        switch currentState {
        case .missing:
            currentRev = 0
            env = UserDefaultsStoreEnvelope(revision: 0)
        case .loaded(let pData, let sID, let jData, let rev):
            currentRev = rev
            env = UserDefaultsStoreEnvelope(
                schemaVersion: UserDefaultsStoreEnvelope.currentSchemaVersion,
                revision: rev,
                selectedProfileID: sID,
                profilesDataBase64: pData?.base64EncodedString(),
                journalDataBase64: jData?.base64EncodedString()
            )
        case .corrupted(_, let reason):
            return .notCommitted(.unknown("Запись отменена: повреждён контейнер конфигурации (\(reason))."))
        case .unsupportedSchema(let version, _):
            return .notCommitted(.unknown("Запись отменена: неподдерживаемая версия схемы конфигурации (\(version))."))
        case .ioError(let msg):
            return .notCommitted(.unknown("Запись отменена: \(msg)"))
        }

        if let expectedRevision, expectedRevision != currentRev {
            return .revisionConflict(expected: expectedRevision, actual: currentRev)
        }

        let nextRev = updateProfiles ? (currentRev &+ 1) : currentRev
        env.schemaVersion = UserDefaultsStoreEnvelope.currentSchemaVersion
        env.revision = nextRev
        if updateJournal {
            env.journalRevision = env.journalRevision &+ 1
        }
        if updateProfiles {
            env.profilesDataBase64 = profilesData?.base64EncodedString()
        }
        if updateSelectedID {
            env.selectedProfileID = selectedProfileID
        }
        if updateJournal {
            env.journalDataBase64 = journalData?.base64EncodedString()
        }

        let encoded: Data
        do {
            encoded = try JSONEncoder().encode(env)
        } catch {
            return .notCommitted(.unknown("Не удалось сериализовать контейнер конфигурации: \(error.localizedDescription)"))
        }
        // Single atomic plist key write containing profiles, selectedProfileID, journal, and revision.
        defaults.set(encoded, forKey: envelopeKey)
        defaults.synchronize()
        return .committed(revision: nextRev)
    }

    public func commitProfilesAndJournalAtomically(
        profilesData: Data?,
        selectedProfileID: String?,
        updateProfiles: Bool,
        updateSelectedID: Bool,
        expectedRevision: UInt64?,
        mutateJournal: @Sendable (Data?) -> Result<Data?, VPNError>
    ) -> ProfileCommitOutcome {
        lock.lock()
        defer { lock.unlock() }
        let currentJournal: Data?
        switch loadAllUnlocked() {
        case .missing:
            currentJournal = nil
        case .loaded(_, _, let jData, _):
            currentJournal = jData
        case .corrupted(_, let reason):
            return .notCommitted(.unknown("Запись отменена: повреждён контейнер конфигурации (\(reason))."))
        case .unsupportedSchema(let version, _):
            return .notCommitted(.unknown("Запись отменена: неподдерживаемая версия схемы (\(version))."))
        case .ioError(let msg):
            return .notCommitted(.unknown("Запись отменена: \(msg)"))
        }
        let nextJournal: Data?
        switch mutateJournal(currentJournal) {
        case .success(let d):
            nextJournal = d
        case .failure(let err):
            return .notCommitted(err)
        }
        return commitTransactionUnlocked(
            profilesData: profilesData,
            selectedProfileID: selectedProfileID,
            journalData: nextJournal,
            updateProfiles: updateProfiles,
            updateSelectedID: updateSelectedID,
            updateJournal: true,
            expectedRevision: expectedRevision
        )
    }

    public func updateJournalAtomicChecked(_ transform: @Sendable (Data?) -> Result<Data?, VPNError>) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        let currentJournal: Data?
        switch loadAllUnlocked() {
        case .missing:
            currentJournal = nil
        case .loaded(_, _, let jData, _):
            currentJournal = jData
        case .corrupted(_, let reason):
            return .failure(.unknown("Обновление журнала отменено: повреждён контейнер (\(reason))."))
        case .unsupportedSchema(let version, _):
            return .failure(.unknown("Обновление журнала отменено: неподдерживаемая схема (\(version))."))
        case .ioError(let msg):
            return .failure(.unknown("Обновление журнала отменено: \(msg)"))
        }
        let nextJournal: Data?
        switch transform(currentJournal) {
        case .success(let d):
            nextJournal = d
        case .failure(let err):
            return .failure(err)
        }
        switch commitTransactionUnlocked(
            profilesData: nil,
            selectedProfileID: nil,
            journalData: nextJournal,
            updateProfiles: false,
            updateSelectedID: false,
            updateJournal: true,
            expectedRevision: nil
        ) {
        case .committed:
            return .success(())
        case .notCommitted(let err), .uncertainAfterRename(let err):
            return .failure(err)
        case .revisionConflict(let expected, let actual):
            return .failure(.unknown("Конфликт ревизии журнала (\(expected) != \(actual))."))
        }
    }

    public func saveTransaction(
        profilesData: Data?,
        selectedProfileID: String?,
        journalData: Data?,
        updateProfiles: Bool,
        updateSelectedID: Bool,
        updateJournal: Bool
    ) -> Result<Void, VPNError> {
        switch commitTransaction(
            profilesData: profilesData,
            selectedProfileID: selectedProfileID,
            journalData: journalData,
            updateProfiles: updateProfiles,
            updateSelectedID: updateSelectedID,
            updateJournal: updateJournal,
            expectedRevision: nil
        ) {
        case .committed:
            return .success(())
        case .notCommitted(let err), .uncertainAfterRename(let err):
            return .failure(err)
        case .revisionConflict(let expected, let actual):
            return .failure(.unknown("Конфликт ревизии конфигурации (ожидалась \(expected), найдена \(actual))."))
        }
    }

    public func updateJournalAtomic(_ transform: @Sendable (Data?) -> Data?) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        let currentJournal: Data?
        switch loadAllUnlocked() {
        case .missing:
            currentJournal = nil
        case .loaded(_, _, let jData, _):
            currentJournal = jData
        case .corrupted(_, let reason):
            return .failure(.unknown("Обновление журнала отменено: повреждён контейнер (\(reason))."))
        case .unsupportedSchema(let version, _):
            return .failure(.unknown("Обновление журнала отменено: неподдерживаемая схема (\(version))."))
        case .ioError(let msg):
            return .failure(.unknown("Обновление журнала отменено: \(msg)"))
        }
        let nextJournal = transform(currentJournal)
        switch commitTransactionUnlocked(
            profilesData: nil,
            selectedProfileID: nil,
            journalData: nextJournal,
            updateProfiles: false,
            updateSelectedID: false,
            updateJournal: true,
            expectedRevision: nil
        ) {
        case .committed:
            return .success(())
        case .notCommitted(let err), .uncertainAfterRename(let err):
            return .failure(err)
        case .revisionConflict(let expected, let actual):
            return .failure(.unknown("Конфликт ревизии журнала (\(expected) != \(actual))."))
        }
    }

    public func loadProfilesData() -> Data? {
        switch loadAll() {
        case .loaded(let pData, _, _, _):
            return pData
        case .corrupted(let raw, _):
            return raw
        case .unsupportedSchema(_, let raw):
            return raw
        case .missing, .ioError:
            return nil
        }
    }

    public func saveProfilesData(_ data: Data) -> Result<Void, VPNError> {
        saveTransaction(
            profilesData: data,
            selectedProfileID: nil,
            journalData: nil,
            updateProfiles: true,
            updateSelectedID: false,
            updateJournal: false
        )
    }

    public func saveCorruptedBackup(_ data: Data) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        defaults.set(data, forKey: corruptedBackupKey)
        return .success(())
    }

    public func loadSelectedProfileID() -> String? {
        if case .loaded(_, let sID, _, _) = loadAll() { return sID }
        return nil
    }

    public func saveSelectedProfileID(_ id: String?) -> Result<Void, VPNError> {
        saveTransaction(
            profilesData: nil,
            selectedProfileID: id,
            journalData: nil,
            updateProfiles: false,
            updateSelectedID: true,
            updateJournal: false
        )
    }

    public func loadJournalData() -> Data? {
        if case .loaded(_, _, let jData, _) = loadAll() { return jData }
        return nil
    }

    public func saveJournalData(_ data: Data?) -> Result<Void, VPNError> {
        saveTransaction(
            profilesData: nil,
            selectedProfileID: nil,
            journalData: data,
            updateProfiles: false,
            updateSelectedID: false,
            updateJournal: true
        )
    }
}

/// Versioned envelope written by `XDGFileProfilePersistence` (never contains secrets).
public struct XDGProfilesEnvelope: Codable, Equatable, Sendable {
    public static let currentSchemaVersion = 1
    public var schemaVersion: Int
    public var revision: UInt64
    public var journalRevision: UInt64
    public var selectedProfileID: String?
    public var profilesDataBase64: String?
    public var journalDataBase64: String?

    enum CodingKeys: String, CodingKey {
        case schemaVersion
        case revision
        case journalRevision
        case selectedProfileID
        case profilesDataBase64
        case journalDataBase64
    }

    public init(
        schemaVersion: Int = XDGProfilesEnvelope.currentSchemaVersion,
        revision: UInt64 = 0,
        journalRevision: UInt64 = 0,
        selectedProfileID: String? = nil,
        profilesDataBase64: String? = nil,
        journalDataBase64: String? = nil
    ) {
        self.schemaVersion = schemaVersion
        self.revision = revision
        self.journalRevision = journalRevision
        self.selectedProfileID = selectedProfileID
        self.profilesDataBase64 = profilesDataBase64
        self.journalDataBase64 = journalDataBase64
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.schemaVersion = try container.decode(Int.self, forKey: .schemaVersion)
        self.revision = try container.decodeIfPresent(UInt64.self, forKey: .revision) ?? 0
        self.journalRevision = try container.decodeIfPresent(UInt64.self, forKey: .journalRevision) ?? 0
        self.selectedProfileID = try container.decodeIfPresent(String.self, forKey: .selectedProfileID)
        self.profilesDataBase64 = try container.decodeIfPresent(String.self, forKey: .profilesDataBase64)
        self.journalDataBase64 = try container.decodeIfPresent(String.self, forKey: .journalDataBase64)
    }
}

/// Injectable low-level file operations for fault-injection testing (`T79`).
public protocol XDGFileOperations: Sendable {
    func acquireLock(lockFd: Int32, exclusive: Bool) -> Int32
    func writeAll(fd: Int32, data: Data) -> Int32
    func syncFile(fd: Int32) -> Int32
    func syncDirectory(path: String) -> Int32
    func atomicRename(from: String, to: String) -> Int32
}

#if canImport(Darwin) || canImport(Glibc)
public struct POSIXXDGFileOperations: XDGFileOperations {
    public init() {}

    public func acquireLock(lockFd: Int32, exclusive: Bool) -> Int32 {
        while true {
            let rc = flock(lockFd, exclusive ? LOCK_EX : LOCK_SH)
            if rc == 0 { return 0 }
            if errno == EINTR { continue }
            return errno
        }
    }

    public func writeAll(fd: Int32, data: Data) -> Int32 {
        let rc: Int32 = data.withUnsafeBytes { (rawBuf: UnsafeRawBufferPointer) in
            guard let base = rawBuf.baseAddress else { return 0 }
            var written = 0
            while written < rawBuf.count {
                #if canImport(Darwin)
                let n = Darwin.write(fd, base.advanced(by: written), rawBuf.count - written)
                #else
                let n = Glibc.write(fd, base.advanced(by: written), rawBuf.count - written)
                #endif
                if n < 0 {
                    if errno == EINTR { continue }
                    return errno
                }
                if n == 0 {
                    return EIO
                }
                written += n
            }
            return 0
        }
        return rc
    }

    public func syncFile(fd: Int32) -> Int32 {
        fsync(fd) == 0 ? 0 : errno
    }

    public func syncDirectory(path: String) -> Int32 {
        let dirFd = open(path, O_RDONLY | O_DIRECTORY)
        guard dirFd >= 0 else { return errno }
        defer { close(dirFd) }
        return fsync(dirFd) == 0 ? 0 : errno
    }

    public func atomicRename(from: String, to: String) -> Int32 {
        rename(from, to) == 0 ? 0 : errno
    }
}

/// Step 7 / LNX-15: Atomic, XDG-compliant JSON profile storage (`0700` dir, `0600` file,
/// inter-process `flock` across entire read-modify-write cycle, `fsync` file + dir + `rename`).
/// Never writes passwords, OTP, cookies, or private keys to disk.
public final class XDGFileProfilePersistence: ProfilePersistenceBackend, @unchecked Sendable {
    public let directoryURL: URL
    public let fileURL: URL
    public let corruptedBackupURL: URL
    private let fileOps: XDGFileOperations
    private let lock = NSLock()

    public static func defaultConfigDirectory(
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> URL {
        if let xdg = environment["XDG_CONFIG_HOME"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !xdg.isEmpty,
           xdg.hasPrefix("/") {
            return URL(fileURLWithPath: xdg, isDirectory: true)
                .appendingPathComponent("tunvireo-vpn", isDirectory: true)
        }
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".config", isDirectory: true)
            .appendingPathComponent("tunvireo-vpn", isDirectory: true)
    }

    public init(
        directoryURL: URL = XDGFileProfilePersistence.defaultConfigDirectory(),
        fileOps: XDGFileOperations = POSIXXDGFileOperations()
    ) {
        self.directoryURL = directoryURL
        self.fileURL = directoryURL.appendingPathComponent("profiles.json", isDirectory: false)
        self.corruptedBackupURL = directoryURL.appendingPathComponent("profiles.corrupted.json", isDirectory: false)
        self.fileOps = fileOps
    }

    public func loadAll() -> ProfilePersistenceLoadResult {
        lock.lock()
        defer { lock.unlock() }
        return withFileLockUnlocked(exclusive: false, createDirectory: false) { () -> ProfilePersistenceLoadResult in
            readEnvelopeStateUnlocked()
        } ?? .ioError("Не удалось получить межпроцессную блокировку для чтения конфигурации")
    }

    public func commitTransaction(
        profilesData: Data?,
        selectedProfileID: String?,
        journalData: Data?,
        updateProfiles: Bool,
        updateSelectedID: Bool,
        updateJournal: Bool,
        expectedRevision: UInt64?
    ) -> ProfileCommitOutcome {
        lock.lock()
        defer { lock.unlock() }
        if let err = ensureSecureDirectoryUnlocked() {
            return .notCommitted(err)
        }
        let outcome: ProfileCommitOutcome? = withFileLockUnlocked(exclusive: true, createDirectory: true) {
            let existingState = readEnvelopeStateUnlocked()
            var env: XDGProfilesEnvelope
            let currentRevision: UInt64
            switch existingState {
            case .missing:
                currentRevision = 0
                env = XDGProfilesEnvelope(revision: 0)
            case .loaded(let pData, let sID, let jData, let rev):
                currentRevision = rev
                env = XDGProfilesEnvelope(
                    schemaVersion: XDGProfilesEnvelope.currentSchemaVersion,
                    revision: rev,
                    selectedProfileID: sID,
                    profilesDataBase64: pData?.base64EncodedString(),
                    journalDataBase64: jData?.base64EncodedString()
                )
            case .corrupted(_, let reason):
                return .notCommitted(.unknown("Запись отменена: повреждён файл конфигурации (\(reason))."))
            case .unsupportedSchema(let version, _):
                return .notCommitted(.unknown("Запись отменена: неподдерживаемая версия схемы конфигурации (\(version))."))
            case .ioError(let msg):
                return .notCommitted(.unknown("Запись отменена: \(msg)"))
            }

            if let expectedRevision, expectedRevision != currentRevision {
                return .revisionConflict(expected: expectedRevision, actual: currentRevision)
            }

            let nextRevision = updateProfiles ? (currentRevision &+ 1) : currentRevision
            env.schemaVersion = XDGProfilesEnvelope.currentSchemaVersion
            env.revision = nextRevision
            if updateJournal {
                env.journalRevision = env.journalRevision &+ 1
            }
            if updateProfiles {
                env.profilesDataBase64 = profilesData?.base64EncodedString()
            }
            if updateSelectedID {
                env.selectedProfileID = selectedProfileID
            }
            if updateJournal {
                env.journalDataBase64 = journalData?.base64EncodedString()
            }
            switch writeEnvelopeAtomicLocked(env) {
            case .committed:
                return .committed(revision: nextRevision)
            case .notCommitted(let err):
                return .notCommitted(err)
            case .uncertainAfterRename(let err):
                return .uncertainAfterRename(err)
            }
        }
        return outcome ?? .notCommitted(.unknown("Не удалось получить межпроцессную блокировку (flock) для сохранения конфигурации"))
    }

    public func commitProfilesAndJournalAtomically(
        profilesData: Data?,
        selectedProfileID: String?,
        updateProfiles: Bool,
        updateSelectedID: Bool,
        expectedRevision: UInt64?,
        mutateJournal: @Sendable (Data?) -> Result<Data?, VPNError>
    ) -> ProfileCommitOutcome {
        lock.lock()
        defer { lock.unlock() }
        if let err = ensureSecureDirectoryUnlocked() {
            return .notCommitted(err)
        }
        let outcome: ProfileCommitOutcome? = withFileLockUnlocked(exclusive: true, createDirectory: true) {
            let existingState = readEnvelopeStateUnlocked()
            var env: XDGProfilesEnvelope
            let currentRevision: UInt64
            let currentJournal: Data?
            let currentJournalRev: UInt64
            switch existingState {
            case .missing:
                currentRevision = 0
                currentJournalRev = 0
                currentJournal = nil
                env = XDGProfilesEnvelope(revision: 0, journalRevision: 0)
            case .loaded(let pData, let sID, let jData, let rev):
                currentRevision = rev
                currentJournal = jData
                let rawJRev = (try? Data(contentsOf: fileURL))
                    .flatMap { try? JSONDecoder().decode(XDGProfilesEnvelope.self, from: $0) }?.journalRevision ?? 0
                currentJournalRev = rawJRev
                env = XDGProfilesEnvelope(
                    schemaVersion: XDGProfilesEnvelope.currentSchemaVersion,
                    revision: rev,
                    journalRevision: rawJRev,
                    selectedProfileID: sID,
                    profilesDataBase64: pData?.base64EncodedString(),
                    journalDataBase64: jData?.base64EncodedString()
                )
            case .corrupted(_, let reason):
                return .notCommitted(.unknown("Запись отменена: повреждён файл конфигурации (\(reason))."))
            case .unsupportedSchema(let version, _):
                return .notCommitted(.unknown("Запись отменена: неподдерживаемая версия схемы конфигурации (\(version))."))
            case .ioError(let msg):
                return .notCommitted(.unknown("Запись отменена: \(msg)"))
            }

            if let expectedRevision, expectedRevision != currentRevision {
                return .revisionConflict(expected: expectedRevision, actual: currentRevision)
            }

            let nextJournal: Data?
            switch mutateJournal(currentJournal) {
            case .success(let d):
                nextJournal = d
            case .failure(let err):
                return .notCommitted(err)
            }

            let nextRevision = updateProfiles ? (currentRevision &+ 1) : currentRevision
            env.schemaVersion = XDGProfilesEnvelope.currentSchemaVersion
            env.revision = nextRevision
            env.journalRevision = currentJournalRev &+ 1
            if updateProfiles {
                env.profilesDataBase64 = profilesData?.base64EncodedString()
            }
            if updateSelectedID {
                env.selectedProfileID = selectedProfileID
            }
            env.journalDataBase64 = nextJournal?.base64EncodedString()
            switch writeEnvelopeAtomicLocked(env) {
            case .committed:
                return .committed(revision: nextRevision)
            case .notCommitted(let err):
                return .notCommitted(err)
            case .uncertainAfterRename(let err):
                return .uncertainAfterRename(err)
            }
        }
        return outcome ?? .notCommitted(.unknown("Не удалось получить межпроцессную блокировку (flock) для сохранения конфигурации и журнала"))
    }

    public func updateJournalAtomicChecked(_ transform: @Sendable (Data?) -> Result<Data?, VPNError>) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        if let err = ensureSecureDirectoryUnlocked() {
            return .failure(err)
        }
        let outcome: Result<Void, VPNError>? = withFileLockUnlocked(exclusive: true, createDirectory: true) {
            let existingState = readEnvelopeStateUnlocked()
            var env: XDGProfilesEnvelope
            let currentJournal: Data?
            let currentRevision: UInt64
            let currentJournalRev: UInt64
            switch existingState {
            case .missing:
                currentRevision = 0
                currentJournalRev = 0
                currentJournal = nil
                env = XDGProfilesEnvelope(revision: 0, journalRevision: 0)
            case .loaded(let pData, let sID, let jData, let rev):
                currentRevision = rev
                currentJournal = jData
                currentJournalRev = (try? Data(contentsOf: fileURL))
                    .flatMap { try? JSONDecoder().decode(XDGProfilesEnvelope.self, from: $0) }?.journalRevision ?? 0
                env = XDGProfilesEnvelope(
                    schemaVersion: XDGProfilesEnvelope.currentSchemaVersion,
                    revision: rev,
                    journalRevision: currentJournalRev,
                    selectedProfileID: sID,
                    profilesDataBase64: pData?.base64EncodedString(),
                    journalDataBase64: jData?.base64EncodedString()
                )
            case .corrupted(_, let reason):
                return .failure(.unknown("Обновление журнала отменено: повреждён файл конфигурации (\(reason))."))
            case .unsupportedSchema(let version, _):
                return .failure(.unknown("Обновление журнала отменено: неподдерживаемая схема (\(version))."))
            case .ioError(let msg):
                return .failure(.unknown("Обновление журнала отменено: \(msg)"))
            }
            let nextJournal: Data?
            switch transform(currentJournal) {
            case .success(let d):
                nextJournal = d
            case .failure(let err):
                return .failure(err)
            }
            env.schemaVersion = XDGProfilesEnvelope.currentSchemaVersion
            env.revision = currentRevision
            env.journalRevision = currentJournalRev &+ 1
            env.journalDataBase64 = nextJournal?.base64EncodedString()
            switch writeEnvelopeAtomicLocked(env) {
            case .committed:
                return .success(())
            case .notCommitted(let err), .uncertainAfterRename(let err):
                return .failure(err)
            }
        }
        return outcome ?? .failure(.unknown("Не удалось получить межпроцессную блокировку (flock) для обновления журнала"))
    }

    public func updateJournalAtomic(_ transform: @Sendable (Data?) -> Data?) -> Result<Void, VPNError> {
        updateJournalAtomicChecked { .success(transform($0)) }
    }

    public func acquireTransactionLeaseLock(transactionID: UUID) -> TransactionLeaseLockHandle? {
        lock.lock()
        defer { lock.unlock() }
        if ensureSecureDirectoryUnlocked() != nil {
            return nil
        }
        let name = ".tx-\(transactionID.uuidString).lock"
        let path = directoryURL.appendingPathComponent(name).path
        let fd = open(path, O_CREAT | O_RDWR | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { return nil }
        let rc = flock(fd, LOCK_EX | LOCK_NB)
        if rc != 0 {
            close(fd)
            return nil
        }
        return TransactionLeaseLockHandle(fd: fd, lockFileName: name, filePath: path)
    }

    public func isTransactionLeaseLockHeld(lockFileName: String) -> Bool {
        guard !lockFileName.isEmpty,
              !lockFileName.contains("/"),
              lockFileName.hasPrefix(".tx-"),
              lockFileName.hasSuffix(".lock") else {
            return false
        }
        let path = directoryURL.appendingPathComponent(lockFileName).path
        let fd = open(path, O_RDWR | O_NOFOLLOW)
        guard fd >= 0 else {
            return false
        }
        defer { close(fd) }
        let rc = flock(fd, LOCK_EX | LOCK_NB)
        if rc == 0 {
            _ = flock(fd, LOCK_UN)
            return false
        }
        return errno == EWOULDBLOCK || errno == EAGAIN
    }

    public func saveTransaction(
        profilesData: Data?,
        selectedProfileID: String?,
        journalData: Data?,
        updateProfiles: Bool,
        updateSelectedID: Bool,
        updateJournal: Bool
    ) -> Result<Void, VPNError> {
        switch commitTransaction(
            profilesData: profilesData,
            selectedProfileID: selectedProfileID,
            journalData: journalData,
            updateProfiles: updateProfiles,
            updateSelectedID: updateSelectedID,
            updateJournal: updateJournal,
            expectedRevision: nil
        ) {
        case .committed:
            return .success(())
        case .notCommitted(let err), .uncertainAfterRename(let err):
            return .failure(err)
        case .revisionConflict(let expected, let actual):
            return .failure(.unknown("Конфликт ревизии конфигурации (ожидалась \(expected), найдена \(actual))."))
        }
    }

    public func loadProfilesData() -> Data? {
        switch loadAll() {
        case .loaded(let pData, _, _, _):
            return pData
        case .corrupted(let raw, _):
            return raw
        case .unsupportedSchema(_, let raw):
            return raw
        case .missing, .ioError:
            return nil
        }
    }

    public func saveProfilesData(_ data: Data) -> Result<Void, VPNError> {
        saveTransaction(
            profilesData: data,
            selectedProfileID: nil,
            journalData: nil,
            updateProfiles: true,
            updateSelectedID: false,
            updateJournal: false
        )
    }

    /// AUD4-LNX-01: Atomically loads the durable file or, strictly when missing, seeds it from
    /// `seedProvider` under the same inter-process exclusive `flock`, preserving the legacy revision
    /// (e.g. 0 for v1, 3 for v2) so the very first save through `ProfileStore` never sees a false conflict.
    public func loadAllOrSeedFromLegacy(
        _ seedProvider: @Sendable () -> ProfilePersistenceLoadResult
    ) -> ProfilePersistenceLoadResult {
        lock.lock()
        defer { lock.unlock() }
        var dirStat = stat()
        if lstat(directoryURL.path, &dirStat) != 0 {
            if errno != ENOENT {
                return .ioError("Не удалось проверить каталог конфигурации: errno=\(errno)")
            }
            if let err = ensureSecureDirectoryUnlocked() {
                return .ioError(err.displayMessage)
            }
        }
        let outcome: ProfilePersistenceLoadResult? = withFileLockUnlocked(exclusive: true, createDirectory: true) {
            let current = readEnvelopeStateUnlocked()
            switch current {
            case .loaded, .corrupted, .unsupportedSchema, .ioError:
                return current
            case .missing:
                break
            }
            let legacyState = seedProvider()
            switch legacyState {
            case .missing:
                return .missing
            case .corrupted(let raw, let reason):
                return .corrupted(rawData: raw, reason: "Миграция из UserDefaults остановлена: \(reason)")
            case .unsupportedSchema(let ver, let raw):
                return .unsupportedSchema(version: ver, rawData: raw)
            case .ioError(let msg):
                return .ioError("Миграция из UserDefaults остановлена: \(msg)")
            case .loaded(let pData, let sID, let jData, let legacyRev):
                if let err = ensureSecureDirectoryUnlocked() {
                    return .ioError(err.displayMessage)
                }
                let env = XDGProfilesEnvelope(
                    schemaVersion: XDGProfilesEnvelope.currentSchemaVersion,
                    revision: legacyRev,
                    journalRevision: 0,
                    selectedProfileID: sID,
                    profilesDataBase64: pData?.base64EncodedString(),
                    journalDataBase64: jData?.base64EncodedString()
                )
                switch writeEnvelopeAtomicLocked(env) {
                case .committed:
                    return .loaded(
                        profilesData: pData,
                        selectedProfileID: sID,
                        journalData: jData,
                        revision: legacyRev
                    )
                case .notCommitted(let err), .uncertainAfterRename(let err):
                    return .ioError(err.displayMessage)
                }
            }
        }
        return outcome ?? .ioError("Не удалось получить межпроцессную блокировку (flock) для миграции конфигурации")
    }

    public func saveCorruptedBackup(_ data: Data) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        if let err = ensureSecureDirectoryUnlocked() {
            return .failure(err)
        }
        let outcome: Result<Void, VPNError>? = withFileLockUnlocked(exclusive: true, createDirectory: true) {
            switch writeFileAtomicLocked(data, to: corruptedBackupURL) {
            case .committed:
                return .success(())
            case .notCommitted(let err), .uncertainAfterRename(let err):
                return .failure(err)
            }
        }
        return outcome ?? .failure(.unknown("Не удалось получить блокировку для создания резервной копии"))
    }

    public func loadSelectedProfileID() -> String? {
        if case .loaded(_, let sID, _, _) = loadAll() { return sID }
        return nil
    }

    public func saveSelectedProfileID(_ id: String?) -> Result<Void, VPNError> {
        saveTransaction(
            profilesData: nil,
            selectedProfileID: id,
            journalData: nil,
            updateProfiles: false,
            updateSelectedID: true,
            updateJournal: false
        )
    }

    public func loadJournalData() -> Data? {
        if case .loaded(_, _, let jData, _) = loadAll() { return jData }
        return nil
    }

    public func saveJournalData(_ data: Data?) -> Result<Void, VPNError> {
        saveTransaction(
            profilesData: nil,
            selectedProfileID: nil,
            journalData: data,
            updateProfiles: false,
            updateSelectedID: false,
            updateJournal: true
        )
    }

    // MARK: - Internal helpers (caller holds `self.lock`)

    private func withFileLockUnlocked<T>(
        exclusive: Bool,
        createDirectory: Bool,
        body: () -> T
    ) -> T? {
        let dirPath = directoryURL.path
        var dirStat = stat()
        if lstat(dirPath, &dirStat) != 0 {
            if errno == ENOENT && !createDirectory {
                return body()
            }
            return nil
        }
        let lockPath = directoryURL.appendingPathComponent(".profiles.lock").path
        let lockFd = open(lockPath, O_CREAT | O_RDWR | O_NOFOLLOW, 0o600)
        guard lockFd >= 0 else {
            return nil
        }
        defer { close(lockFd) }
        guard fileOps.acquireLock(lockFd: lockFd, exclusive: exclusive) == 0 else {
            return nil
        }
        defer { _ = flock(lockFd, LOCK_UN) }
        return body()
    }

    private func readEnvelopeStateUnlocked() -> ProfilePersistenceLoadResult {
        var st = stat()
        if lstat(fileURL.path, &st) != 0 {
            if errno == ENOENT {
                return .missing
            }
            return .ioError("Не удалось проверить файл конфигурации: errno=\(errno)")
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            return .ioError("Файл конфигурации не является обычным файлом")
        }
        let raw: Data
        do {
            raw = try Data(contentsOf: fileURL)
        } catch {
            return .ioError("Ошибка чтения файла конфигурации: \(error.localizedDescription)")
        }
        if raw.isEmpty {
            return .corrupted(rawData: raw, reason: "пустой файл")
        }
        let envelope: XDGProfilesEnvelope
        do {
            envelope = try JSONDecoder().decode(XDGProfilesEnvelope.self, from: raw)
        } catch {
            return .corrupted(rawData: raw, reason: error.localizedDescription)
        }
        guard envelope.schemaVersion == XDGProfilesEnvelope.currentSchemaVersion else {
            return .unsupportedSchema(version: envelope.schemaVersion, rawData: raw)
        }
        var profilesData: Data?
        if let b64 = envelope.profilesDataBase64 {
            guard let decoded = Data(base64Encoded: b64) else {
                return .corrupted(rawData: raw, reason: "повреждённое поле profilesDataBase64")
            }
            profilesData = decoded
        }
        var journalData: Data?
        if let b64 = envelope.journalDataBase64 {
            guard let decoded = Data(base64Encoded: b64) else {
                return .corrupted(rawData: raw, reason: "повреждённое поле journalDataBase64")
            }
            journalData = decoded
        }
        return .loaded(
            profilesData: profilesData,
            selectedProfileID: envelope.selectedProfileID,
            journalData: journalData,
            revision: envelope.revision
        )
    }

    private func ensureSecureDirectoryUnlocked() -> VPNError? {
        let fm = FileManager.default
        let path = directoryURL.path
        var st = stat()
        if lstat(path, &st) != 0 {
            if errno != ENOENT {
                return .unknown("Не удалось проверить каталог конфигурации: errno=\(errno)")
            }
            do {
                try fm.createDirectory(at: directoryURL, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            } catch {
                return .unknown("Не удалось создать каталог конфигурации: \(error.localizedDescription)")
            }
            if lstat(path, &st) != 0 {
                return .unknown("Не удалось проверить созданный каталог конфигурации: errno=\(errno)")
            }
        }
        guard (st.st_mode & S_IFMT) == S_IFDIR else {
            return .trustVerificationFailed("Каталог конфигурации не является обычным каталогом: \(path)")
        }
        if chmod(path, 0o700) != 0 {
            return .unknown("Не удалось установить права 0700 на каталог конфигурации: errno=\(errno)")
        }
        return nil
    }

    private enum WriteFileOutcome {
        case committed
        case notCommitted(VPNError)
        case uncertainAfterRename(VPNError)
    }

    private func writeEnvelopeAtomicLocked(_ env: XDGProfilesEnvelope) -> WriteFileOutcome {
        let encoded: Data
        do {
            encoded = try JSONEncoder().encode(env)
        } catch {
            return .notCommitted(.unknown("Не удалось сериализовать конфигурацию: \(error.localizedDescription)"))
        }
        return writeFileAtomicLocked(encoded, to: fileURL)
    }

    private func writeFileAtomicLocked(_ data: Data, to targetURL: URL) -> WriteFileOutcome {
        let tmpPath = directoryURL.appendingPathComponent(".profiles-\(UUID().uuidString).tmp").path
        let fd = open(tmpPath, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            return .notCommitted(.unknown("Не удалось создать временный файл конфигурации: errno=\(errno)"))
        }
        var closed = false
        defer {
            if !closed { close(fd) }
        }
        guard fchmod(fd, 0o600) == 0 else {
            let err = errno
            close(fd); closed = true
            _ = unlink(tmpPath)
            return .notCommitted(.unknown("Не удалось установить права 0600 на файл конфигурации: errno=\(err)"))
        }
        let writeErr = fileOps.writeAll(fd: fd, data: data)
        guard writeErr == 0 else {
            close(fd); closed = true
            _ = unlink(tmpPath)
            return .notCommitted(.unknown("Ошибка записи файла конфигурации: errno=\(writeErr)"))
        }
        let syncErr = fileOps.syncFile(fd: fd)
        guard syncErr == 0 else {
            close(fd); closed = true
            _ = unlink(tmpPath)
            return .notCommitted(.unknown("Ошибка синхронизации (fsync) файла конфигурации: errno=\(syncErr)"))
        }
        guard close(fd) == 0 else {
            let err = errno
            closed = true
            _ = unlink(tmpPath)
            return .notCommitted(.unknown("Ошибка закрытия файла конфигурации: errno=\(err)"))
        }
        closed = true
        let renameErr = fileOps.atomicRename(from: tmpPath, to: targetURL.path)
        guard renameErr == 0 else {
            _ = unlink(tmpPath)
            return .notCommitted(.unknown("Не удалось атомарно обновить файл конфигурации: errno=\(renameErr)"))
        }
        let dirSyncErr = fileOps.syncDirectory(path: directoryURL.path)
        guard dirSyncErr == 0 else {
            // AUD-LNX-03: rename already succeeded; callers MUST NOT delete staged or old keys.
            return .uncertainAfterRename(.unknown("Ошибка синхронизации каталога конфигурации после rename: errno=\(dirSyncErr)"))
        }
        return .committed
    }
}

/// REV-LNX-09: Durable atomic file-backed persistence for macOS (`~/Library/Application Support/TunvireoVPN/profiles.json`)
/// with inter-process `flock`, `fsync(file)`, `rename`, `fsync(dir)`, optimistic revision checks, and idempotent
/// migration from legacy `UserDefaults` (`v2` envelope or `v1` keys). Legacy keys remain untouched until durable commit succeeds.
public final class AtomicMacProfilePersistence: ProfilePersistenceBackend, @unchecked Sendable {
    public let filePersistence: XDGFileProfilePersistence
    private let legacyUserDefaults: UserDefaultsProfilePersistence
    private let lock = NSLock()

    public static func defaultSupportDirectory() -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Library", isDirectory: true)
                .appendingPathComponent("Application Support", isDirectory: true)
        return base.appendingPathComponent("TunvireoVPN", isDirectory: true)
    }

    public init(
        directoryURL: URL = AtomicMacProfilePersistence.defaultSupportDirectory(),
        legacyDefaults: UserDefaults = .standard,
        fileOps: XDGFileOperations = POSIXXDGFileOperations()
    ) {
        self.filePersistence = XDGFileProfilePersistence(directoryURL: directoryURL, fileOps: fileOps)
        self.legacyUserDefaults = UserDefaultsProfilePersistence(defaults: legacyDefaults)
    }

    public func loadAll() -> ProfilePersistenceLoadResult {
        lock.lock()
        defer { lock.unlock() }
        return filePersistence.loadAllOrSeedFromLegacy { self.legacyUserDefaults.loadAll() }
    }

    private func ensureSeededFromLegacy() -> VPNError? {
        let state = filePersistence.loadAllOrSeedFromLegacy { self.legacyUserDefaults.loadAll() }
        switch state {
        case .missing, .loaded:
            return nil
        case .corrupted(_, let reason):
            return .unknown("Миграция из UserDefaults остановлена: повреждены данные (\(reason)).")
        case .unsupportedSchema(let ver, _):
            return .unknown("Миграция из UserDefaults остановлена: неподдерживаемая схема (\(ver)).")
        case .ioError(let msg):
            return .unknown("Миграция из UserDefaults остановлена: \(msg)")
        }
    }

    public func saveTransaction(
        profilesData: Data?,
        selectedProfileID: String?,
        journalData: Data?,
        updateProfiles: Bool,
        updateSelectedID: Bool,
        updateJournal: Bool
    ) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        if let seedErr = ensureSeededFromLegacy() {
            return .failure(seedErr)
        }
        return filePersistence.saveTransaction(
            profilesData: profilesData,
            selectedProfileID: selectedProfileID,
            journalData: journalData,
            updateProfiles: updateProfiles,
            updateSelectedID: updateSelectedID,
            updateJournal: updateJournal
        )
    }

    public func commitTransaction(
        profilesData: Data?,
        selectedProfileID: String?,
        journalData: Data?,
        updateProfiles: Bool,
        updateSelectedID: Bool,
        updateJournal: Bool,
        expectedRevision: UInt64?
    ) -> ProfileCommitOutcome {
        lock.lock()
        defer { lock.unlock() }
        if let seedErr = ensureSeededFromLegacy() {
            return .notCommitted(seedErr)
        }
        return filePersistence.commitTransaction(
            profilesData: profilesData,
            selectedProfileID: selectedProfileID,
            journalData: journalData,
            updateProfiles: updateProfiles,
            updateSelectedID: updateSelectedID,
            updateJournal: updateJournal,
            expectedRevision: expectedRevision
        )
    }

    public func commitProfilesAndJournalAtomically(
        profilesData: Data?,
        selectedProfileID: String?,
        updateProfiles: Bool,
        updateSelectedID: Bool,
        expectedRevision: UInt64?,
        mutateJournal: @Sendable (Data?) -> Result<Data?, VPNError>
    ) -> ProfileCommitOutcome {
        lock.lock()
        defer { lock.unlock() }
        if let seedErr = ensureSeededFromLegacy() {
            return .notCommitted(seedErr)
        }
        return filePersistence.commitProfilesAndJournalAtomically(
            profilesData: profilesData,
            selectedProfileID: selectedProfileID,
            updateProfiles: updateProfiles,
            updateSelectedID: updateSelectedID,
            expectedRevision: expectedRevision,
            mutateJournal: mutateJournal
        )
    }

    public func updateJournalAtomic(_ transform: @Sendable (Data?) -> Data?) -> Result<Void, VPNError> {
        updateJournalAtomicChecked { .success(transform($0)) }
    }

    public func updateJournalAtomicChecked(_ transform: @Sendable (Data?) -> Result<Data?, VPNError>) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        if let seedErr = ensureSeededFromLegacy() {
            return .failure(seedErr)
        }
        return filePersistence.updateJournalAtomicChecked(transform)
    }

    public func acquireTransactionLeaseLock(transactionID: UUID) -> TransactionLeaseLockHandle? {
        filePersistence.acquireTransactionLeaseLock(transactionID: transactionID)
    }

    public func isTransactionLeaseLockHeld(lockFileName: String) -> Bool {
        filePersistence.isTransactionLeaseLockHeld(lockFileName: lockFileName)
    }

    public func saveCorruptedBackup(_ data: Data) -> Result<Void, VPNError> {
        filePersistence.saveCorruptedBackup(data)
    }

    public func loadProfilesData() -> Data? {
        if case .loaded(let p, _, _, _) = loadAll() { return p }
        return nil
    }

    public func saveProfilesData(_ data: Data) -> Result<Void, VPNError> {
        saveTransaction(profilesData: data, selectedProfileID: nil, journalData: nil, updateProfiles: true, updateSelectedID: false, updateJournal: false)
    }

    public func loadSelectedProfileID() -> String? {
        if case .loaded(_, let s, _, _) = loadAll() { return s }
        return nil
    }

    public func saveSelectedProfileID(_ id: String?) -> Result<Void, VPNError> {
        saveTransaction(profilesData: nil, selectedProfileID: id, journalData: nil, updateProfiles: false, updateSelectedID: true, updateJournal: false)
    }

    public func loadJournalData() -> Data? {
        if case .loaded(_, _, let j, _) = loadAll() { return j }
        return nil
    }

    public func saveJournalData(_ data: Data?) -> Result<Void, VPNError> {
        saveTransaction(profilesData: nil, selectedProfileID: nil, journalData: data, updateProfiles: false, updateSelectedID: false, updateJournal: true)
    }
}
#endif
