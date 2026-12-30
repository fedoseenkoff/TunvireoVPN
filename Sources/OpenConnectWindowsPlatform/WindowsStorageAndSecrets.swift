import Foundation
import OpenConnectCore
import CWindowsPlatform

// MARK: - Helpers

public enum WindowsPlatformPaths {
    public static func localAppDataDir() -> String? {
        var buf = [CChar](repeating: 0, count: 1024)
        let rc = oc_win_get_local_appdata_dir(&buf, buf.count)
        guard rc == OC_WIN_OK else { return nil }
        return String(cString: buf)
    }

    public static func programDataDir() -> String? {
        var buf = [CChar](repeating: 0, count: 1024)
        let rc = oc_win_get_program_data_dir(&buf, buf.count)
        guard rc == OC_WIN_OK else { return nil }
        return String(cString: buf)
    }

    public static func defaultProfilesPath() -> String {
        let base = localAppDataDir() ?? (ProcessInfo.processInfo.environment["LOCALAPPDATA"] ?? NSTemporaryDirectory())
        return (base as NSString).appendingPathComponent("TunvireoVPN/profiles.json")
    }

    public static func defaultNetworkJournalPath() -> String {
        let base = programDataDir() ?? (ProcessInfo.processInfo.environment["ProgramData"] ?? "C:\\ProgramData")
        return (base as NSString).appendingPathComponent("TunvireoVPN/network-journal.json")
    }

    public static func defaultTempCertDir() -> String {
        let base = programDataDir() ?? (ProcessInfo.processInfo.environment["ProgramData"] ?? "C:\\ProgramData")
        return (base as NSString).appendingPathComponent("TunvireoVPN/tmp")
    }

    public static func currentUserSIDAndLogon() -> (sid: String, logonLUID: UInt64)? {
        var buf = [CChar](repeating: 0, count: 128)
        var luid: UInt64 = 0
        guard oc_win_get_current_user_sid(&buf, buf.count, &luid) == OC_WIN_OK else { return nil }
        return (String(cString: buf), luid)
    }

    public static func hardenDLLSearchPath() -> Bool {
        oc_win_harden_dll_search_path() == OC_WIN_OK
    }

    public static func formatAtomicWriteError(_ label: String, rc: Int32, detail: oc_win_io_error_detail) -> String {
        let stage = withUnsafeBytes(of: detail.stage) { raw -> String in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: CChar.self) else { return "" }
            return String(cString: base)
        }
        if !stage.isEmpty || detail.win32_error != 0 {
            return "Ошибка атомарной записи \(label) (код \(rc), этап \(stage.isEmpty ? "unknown" : stage), win32=\(detail.win32_error))"
        }
        return "Ошибка атомарной записи \(label) (код \(rc))"
    }
}

// MARK: - Windows Profile Persistence (W04)

public struct WindowsProfilesEnvelope: Codable, Equatable, Sendable {
    public static let currentSchemaVersion = 1

    public let schemaVersion: Int
    public let revision: UInt64
    public let journalRevision: UInt64
    public let selectedProfileID: String?
    public let profilesDataBase64: String?
    public let journalDataBase64: String?

    enum CodingKeys: String, CodingKey {
        case schemaVersion
        case revision
        case journalRevision
        case selectedProfileID
        case profilesDataBase64
        case journalDataBase64
    }

    public init(
        schemaVersion: Int = Self.currentSchemaVersion,
        revision: UInt64,
        journalRevision: UInt64 = 0,
        selectedProfileID: String?,
        profilesDataBase64: String?,
        journalDataBase64: String?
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
        self.revision = try c.decode(UInt64.self, forKey: .revision)
        self.journalRevision = try c.decodeIfPresent(UInt64.self, forKey: .journalRevision) ?? 0
        self.selectedProfileID = try c.decodeIfPresent(String.self, forKey: .selectedProfileID)
        self.profilesDataBase64 = try c.decodeIfPresent(String.self, forKey: .profilesDataBase64)
        self.journalDataBase64 = try c.decodeIfPresent(String.self, forKey: .journalDataBase64)
    }
}

/// Windows `ProfilePersistenceBackend` using `%LOCALAPPDATA%\TunvireoVPN\profiles.json`,
/// restricted DACL, `LockFileEx`, `FlushFileBuffers`, and `ReplaceFileW`.
public final class WindowsProfilePersistence: ProfilePersistenceBackend, @unchecked Sendable {
    public let filePath: String
    public let lockPath: String
    public let directoryPath: String
    private let systemOnly: Bool
    private static let maxStoreBytes = 8 * 1024 * 1024

    public init(filePath: String = WindowsPlatformPaths.defaultProfilesPath(), systemOnly: Bool = false) {
        self.filePath = filePath
        self.directoryPath = (filePath as NSString).deletingLastPathComponent
        self.lockPath = filePath + ".lock"
        self.systemOnly = systemOnly
    }

    public func loadAll() -> ProfilePersistenceLoadResult {
        guard ensureDir() else {
            return .ioError("Не удалось создать или защитить каталог профилей: \(directoryPath)")
        }
        var handle: oc_win_lock_handle?
        guard oc_win_lock_open_and_acquire(lockPath, 0, 0, &handle) == OC_WIN_OK else {
            return .ioError("Не удалось получить блокировку LockFileEx для чтения профилей")
        }
        defer { oc_win_lock_release_and_close(handle) }
        return loadLocked()
    }

    private func loadEnvelopeAndStateLocked() -> (state: ProfilePersistenceLoadResult, journalRevision: UInt64) {
        var rawPtr: UnsafeMutablePointer<UInt8>?
        var rawLen: Int = 0
        let rc = oc_win_read_file_bounded(filePath, Self.maxStoreBytes, &rawPtr, &rawLen)
        if rc == OC_WIN_ERR_NOT_FOUND { return (.missing, 0) }
        if rc == OC_WIN_ERR_REPARSE { return (.ioError("Файл профилей является reparse point/симлинком"), 0) }
        if rc == OC_WIN_ERR_NOT_REGULAR { return (.ioError("Файл профилей не является обычным файлом"), 0) }
        if rc == OC_WIN_ERR_TOO_LARGE { return (.ioError("Файл профилей превышает допустимый размер"), 0) }
        if rc != OC_WIN_OK { return (.ioError("Ошибка чтения файла профилей (код \(rc))"), 0) }
        defer { oc_win_free(rawPtr) }
        let data = rawPtr.map { Data(bytes: $0, count: rawLen) } ?? Data()
        do {
            let env = try JSONDecoder().decode(WindowsProfilesEnvelope.self, from: data)
            guard env.schemaVersion == WindowsProfilesEnvelope.currentSchemaVersion else {
                return (.unsupportedSchema(version: env.schemaVersion, rawData: data), 0)
            }
            let pData = env.profilesDataBase64.flatMap { Data(base64Encoded: $0) }
            if env.profilesDataBase64 != nil && pData == nil {
                return (.corrupted(rawData: data, reason: "Повреждены Base64-данные профилей"), 0)
            }
            let jData = env.journalDataBase64.flatMap { Data(base64Encoded: $0) }
            if env.journalDataBase64 != nil && jData == nil {
                return (.corrupted(rawData: data, reason: "Повреждены Base64-данные журнала"), 0)
            }
            return (
                .loaded(
                    profilesData: pData,
                    selectedProfileID: env.selectedProfileID,
                    journalData: jData,
                    revision: env.revision
                ),
                env.journalRevision
            )
        } catch {
            return (.corrupted(rawData: data, reason: "Повреждённый JSON хранилища профилей: \(error.localizedDescription)"), 0)
        }
    }

    private func loadLocked() -> ProfilePersistenceLoadResult {
        loadEnvelopeAndStateLocked().state
    }

    public func saveTransaction(
        profilesData: Data?,
        selectedProfileID: String?,
        journalData: Data?,
        updateProfiles: Bool,
        updateSelectedID: Bool,
        updateJournal: Bool
    ) -> Result<Void, VPNError> {
        let outcome = commitTransaction(
            profilesData: profilesData,
            selectedProfileID: selectedProfileID,
            journalData: journalData,
            updateProfiles: updateProfiles,
            updateSelectedID: updateSelectedID,
            updateJournal: updateJournal,
            expectedRevision: nil
        )
        switch outcome {
        case .committed: return .success(())
        case .notCommitted(let err), .uncertainAfterRename(let err): return .failure(err)
        case .revisionConflict(let expected, let actual):
            return .failure(.unknown("Конфликт ревизии хранилища (ожидалась \(expected), фактическая \(actual))"))
        }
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
        guard ensureDir() else {
            return .notCommitted(.unknown("Не удалось подготовить каталог хранилища профилей"))
        }
        var handle: oc_win_lock_handle?
        guard oc_win_lock_open_and_acquire(lockPath, 1, 0, &handle) == OC_WIN_OK else {
            return .notCommitted(.unknown("Не удалось получить эксклюзивную блокировку LockFileEx"))
        }
        defer { oc_win_lock_release_and_close(handle) }

        let (current, currentJournalRev) = loadEnvelopeAndStateLocked()
        let currentRev: UInt64
        var nextProfiles: Data?
        var nextSelected: String?
        var nextJournal: Data?

        switch current {
        case .missing:
            currentRev = 0
            nextProfiles = nil; nextSelected = nil; nextJournal = nil
        case .loaded(let p, let s, let j, let rev):
            currentRev = rev
            nextProfiles = p; nextSelected = s; nextJournal = j
        case .corrupted(_, let reason):
            return .notCommitted(.unknown("Хранилище профилей повреждено: \(reason)"))
        case .unsupportedSchema(let version, _):
            return .notCommitted(.unknown("Неподдерживаемая версия схемы профилей: \(version)"))
        case .ioError(let msg):
            return .notCommitted(.unknown(msg))
        }

        if let expectedRevision, expectedRevision != currentRev {
            return .revisionConflict(expected: expectedRevision, actual: currentRev)
        }
        if updateProfiles { nextProfiles = profilesData }
        if updateSelectedID { nextSelected = selectedProfileID }
        if updateJournal { nextJournal = journalData }

        return writeEnvelopeLocked(
            currentRev: currentRev,
            currentJournalRev: currentJournalRev,
            bumpProfileRev: updateProfiles,
            bumpJournalRev: updateJournal,
            profiles: nextProfiles,
            selected: nextSelected,
            journal: nextJournal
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
        guard ensureDir() else {
            return .notCommitted(.unknown("Не удалось подготовить каталог хранилища профилей"))
        }
        var handle: oc_win_lock_handle?
        guard oc_win_lock_open_and_acquire(lockPath, 1, 0, &handle) == OC_WIN_OK else {
            return .notCommitted(.unknown("Не удалось получить эксклюзивную блокировку LockFileEx"))
        }
        defer { oc_win_lock_release_and_close(handle) }

        let (current, currentJournalRev) = loadEnvelopeAndStateLocked()
        let currentRev: UInt64
        var nextProfiles: Data?
        var nextSelected: String?
        let currentJournal: Data?

        switch current {
        case .missing:
            currentRev = 0
            nextProfiles = nil; nextSelected = nil; currentJournal = nil
        case .loaded(let p, let s, let j, let rev):
            currentRev = rev
            nextProfiles = p; nextSelected = s; currentJournal = j
        case .corrupted(_, let reason):
            return .notCommitted(.unknown("Хранилище профилей повреждено: \(reason)"))
        case .unsupportedSchema(let version, _):
            return .notCommitted(.unknown("Неподдерживаемая версия схемы профилей: \(version)"))
        case .ioError(let msg):
            return .notCommitted(.unknown(msg))
        }

        if let expectedRevision, expectedRevision != currentRev {
            return .revisionConflict(expected: expectedRevision, actual: currentRev)
        }
        let nextJournal: Data?
        switch mutateJournal(currentJournal) {
        case .success(let j): nextJournal = j
        case .failure(let err): return .notCommitted(err)
        }
        if updateProfiles { nextProfiles = profilesData }
        if updateSelectedID { nextSelected = selectedProfileID }
        return writeEnvelopeLocked(
            currentRev: currentRev,
            currentJournalRev: currentJournalRev,
            bumpProfileRev: updateProfiles,
            bumpJournalRev: true,
            profiles: nextProfiles,
            selected: nextSelected,
            journal: nextJournal
        )
    }

    public func updateJournalAtomic(_ transform: @Sendable (Data?) -> Data?) -> Result<Void, VPNError> {
        updateJournalAtomicChecked { .success(transform($0)) }
    }

    public func updateJournalAtomicChecked(_ transform: @Sendable (Data?) -> Result<Data?, VPNError>) -> Result<Void, VPNError> {
        let outcome = commitProfilesAndJournalAtomically(
            profilesData: nil,
            selectedProfileID: nil,
            updateProfiles: false,
            updateSelectedID: false,
            expectedRevision: nil,
            mutateJournal: transform
        )
        switch outcome {
        case .committed: return .success(())
        case .notCommitted(let err), .uncertainAfterRename(let err): return .failure(err)
        case .revisionConflict(let e, let a): return .failure(.unknown("Конфликт ревизии (\(e) != \(a))"))
        }
    }

    public func acquireTransactionLeaseLock(transactionID: UUID) -> TransactionLeaseLockHandle? {
        guard ensureDir() else { return nil }
        let safeName = transactionID.uuidString
        let leasePath = (directoryPath as NSString).appendingPathComponent(".txlease-\(safeName).lock")
        var handle: oc_win_lock_handle?
        guard oc_win_lock_open_and_acquire(leasePath, 1, 1, &handle) == OC_WIN_OK, let h = handle else {
            return nil
        }
        let rawAddr = UInt(bitPattern: h)
        let cleanupPath = leasePath
        return TransactionLeaseLockHandle(lockFileName: safeName) {
            oc_win_lock_release_and_close(oc_win_lock_handle(bitPattern: rawAddr))
            try? FileManager.default.removeItem(atPath: cleanupPath)
        }
    }

    public func isTransactionLeaseLockHeld(lockFileName: String) -> Bool {
        let leasePath = (directoryPath as NSString).appendingPathComponent(".txlease-\(lockFileName).lock")
        var handle: oc_win_lock_handle?
        let rc = oc_win_lock_open_and_acquire(leasePath, 1, 1, &handle)
        if rc == OC_WIN_ERR_BUSY { return true }
        if rc == OC_WIN_OK, let h = handle {
            oc_win_lock_release_and_close(h)
        }
        return false
    }

    public func saveCorruptedBackup(_ data: Data) -> Result<Void, VPNError> {
        guard ensureDir() else {
            return .failure(.unknown("Не удалось подготовить каталог резервной копии"))
        }
        let backupPath = filePath + ".corrupted.\(Int(Date().timeIntervalSince1970)).bak"
        var detail = oc_win_io_error_detail()
        let rc = data.withUnsafeBytes { raw -> Int32 in
            oc_win_write_file_atomic_ex(backupPath, raw.baseAddress?.assumingMemoryBound(to: UInt8.self), raw.count, systemOnly ? 1 : 0, &detail)
        }
        return rc == OC_WIN_OK ? .success(()) : .failure(.unknown(WindowsPlatformPaths.formatAtomicWriteError("резервной копии", rc: rc, detail: detail)))
    }

    private func writeEnvelopeLocked(
        currentRev: UInt64,
        currentJournalRev: UInt64,
        bumpProfileRev: Bool,
        bumpJournalRev: Bool,
        profiles: Data?,
        selected: String?,
        journal: Data?
    ) -> ProfileCommitOutcome {
        let nextRev = bumpProfileRev ? (currentRev &+ 1) : currentRev
        let nextJournalRev = bumpJournalRev ? (currentJournalRev &+ 1) : currentJournalRev
        let env = WindowsProfilesEnvelope(
            revision: nextRev,
            journalRevision: nextJournalRev,
            selectedProfileID: selected,
            profilesDataBase64: profiles?.base64EncodedString(),
            journalDataBase64: journal?.base64EncodedString()
        )
        let encoded: Data
        do {
            let enc = JSONEncoder()
            enc.outputFormatting = [.sortedKeys]
            encoded = try enc.encode(env)
        } catch {
            return .notCommitted(.unknown("Ошибка кодирования профилей: \(error.localizedDescription)"))
        }

        var detail = oc_win_io_error_detail()
        let wrc = encoded.withUnsafeBytes { raw -> Int32 in
            let ptr = raw.baseAddress?.assumingMemoryBound(to: UInt8.self)
            return oc_win_write_file_atomic_ex(filePath, ptr, raw.count, systemOnly ? 1 : 0, &detail)
        }
        if wrc != OC_WIN_OK {
            // Re-read to check whether the commit actually landed (uncertain outcome).
            let (afterState, afterJRev) = loadEnvelopeAndStateLocked()
            if case .loaded(_, _, _, let afterRev) = afterState,
               afterRev == nextRev,
               (!bumpJournalRev || afterJRev == nextJournalRev) {
                return .committed(revision: nextRev)
            }
            return .uncertainAfterRename(.unknown(WindowsPlatformPaths.formatAtomicWriteError("profiles.json", rc: wrc, detail: detail)))
        }
        return .committed(revision: nextRev)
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

    private func ensureDir() -> Bool {
        oc_win_ensure_restricted_dir(directoryPath, systemOnly ? 1 : 0) == OC_WIN_OK
    }
}

// MARK: - Windows Credential Manager SecretStore (W04)

public final class WindowsCredentialStore: SecretStore, Sendable {
    public static let targetPrefix = "TunvireoVPN/"

    private let prefix: String

    public init(prefix: String = WindowsCredentialStore.targetPrefix) {
        self.prefix = prefix
    }

    private func targetName(for account: String) -> String {
        prefix + account
    }

    public func save(secret: String, account: String) throws {
        let data = Data(secret.utf8)
        let rc = data.withUnsafeBytes { raw -> Int32 in
            oc_win_cred_write(
                targetName(for: account),
                "TunvireoVPN",
                raw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                raw.count
            )
        }
        guard rc == OC_WIN_OK else {
            throw VPNError.unknown("Ошибка сохранения секрета в Диспетчере учётных данных Windows (код \(rc))")
        }
    }

    public func load(account: String) throws -> String {
        var ptr: UnsafeMutablePointer<UInt8>?
        var len: Int = 0
        let rc = oc_win_cred_read(targetName(for: account), &ptr, &len)
        if rc == OC_WIN_ERR_NOT_FOUND { return "" }
        guard rc == OC_WIN_OK else {
            throw VPNError.unknown("Ошибка чтения секрета из Диспетчера учётных данных Windows (код \(rc))")
        }
        defer { oc_win_free(ptr) }
        guard let ptr else { return "" }
        return String(data: Data(bytes: ptr, count: len), encoding: .utf8) ?? ""
    }

    public func delete(account: String) throws {
        let rc = oc_win_cred_delete(targetName(for: account))
        guard rc == OC_WIN_OK else {
            throw VPNError.unknown("Ошибка удаления секрета из Диспетчера учётных данных Windows (код \(rc))")
        }
    }

    public func exists(for account: String) -> Result<Bool, VPNError> {
        let rc = oc_win_cred_exists(targetName(for: account))
        if rc == 1 { return .success(true) }
        if rc == 0 { return .success(false) }
        return .failure(.unknown("Ошибка проверки секрета в Диспетчере учётных данных Windows (код \(rc))"))
    }

    public func listAccounts() -> Result<[String], VPNError> {
        var jsonPtr: UnsafeMutablePointer<CChar>?
        let rc = oc_win_cred_list_prefix(prefix, &jsonPtr)
        guard rc == OC_WIN_OK, let jsonPtr else {
            return .failure(.unknown("Ошибка перечисления секретов Windows (код \(rc))"))
        }
        defer { oc_win_free(jsonPtr) }
        let data = Data(String(cString: jsonPtr).utf8)
        do {
            let names = try JSONDecoder().decode([String].self, from: data)
            return .success(names.compactMap { $0.hasPrefix(prefix) ? String($0.dropFirst(prefix.count)) : nil })
        } catch {
            return .failure(.unknown("Ошибка разбора списка секретов Windows: \(error.localizedDescription)"))
        }
    }
}

// MARK: - Windows Safe Certificate Loader (W04)

public enum WindowsCertificateLoader {
    public static func registerAsDefault() {
        #if !canImport(Darwin) && !canImport(Glibc)
        CertificateLoader.setPlatformLoader { path, maxBytes in
            loadCertificate(at: path, maxBytes: maxBytes)
        }
        #endif
    }

    public static func loadCertificate(
        at path: String,
        maxBytes: Int = CertificateLoader.maxCertificateBytes
    ) -> Result<Data, VPNError> {
        let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .failure(.certificateError("Путь к файлу сертификата пуст"))
        }
        let lower = trimmed.lowercased()
        let allowed = lower.hasSuffix(".p12") || lower.hasSuffix(".pfx") || lower.hasSuffix(".pem") || lower.hasSuffix(".cer") || lower.hasSuffix(".crt")
        guard allowed else {
            return .failure(.certificateError("Поддерживаются только файлы сертификатов .p12, .pfx, .pem, .cer, .crt"))
        }
        var ptr: UnsafeMutablePointer<UInt8>?
        var len: Int = 0
        var errBuf = [CChar](repeating: 0, count: 256)
        let rc = oc_win_read_cert_file(trimmed, maxBytes, &ptr, &len, &errBuf, errBuf.count)
        if rc != OC_WIN_OK {
            let msg = String(cString: errBuf)
            return .failure(.certificateError(msg.isEmpty ? "Не удалось прочитать сертификат (код \(rc))" : msg))
        }
        defer { oc_win_free(ptr) }
        guard let ptr, len > 0 else {
            return .failure(.certificateError("Файл сертификата пуст"))
        }
        return .success(Data(bytes: ptr, count: len))
    }
}

// MARK: - Windows Login Item Service (W09)

public final class WindowsLoginItemService: LoginItemServiceProtocol, Sendable {
    public static let valueName = "TunvireoVPN"
    public static let startInTrayArgument = "--start-in-tray"
    private let executablePathProvider: @Sendable () -> String
    private let registryValueName: String

    public init(
        executablePathProvider: @escaping @Sendable () -> String = { CommandLine.arguments[0] },
        registryValueName: String = WindowsLoginItemService.valueName
    ) {
        self.executablePathProvider = executablePathProvider
        self.registryValueName = registryValueName
    }

    public static func autostartCommand(executablePath: String) -> String {
        let cleaned = executablePath
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "\"", with: "")
        return "\"\(cleaned)\" \(startInTrayArgument)"
    }

    public func readAutostartCommand() -> String? {
        var buf = [CChar](repeating: 0, count: 2048)
        let rc = oc_win_autostart_read_command(registryValueName, &buf, buf.count)
        guard rc == OC_WIN_OK else { return nil }
        return String(cString: buf)
    }

    @discardableResult
    public func upgradeAutostartCommandIfNeeded() -> Bool {
        guard mainAppStatus() == .enabled else { return false }
        guard let existing = readAutostartCommand() else { return false }
        if existing.contains(Self.startInTrayArgument) {
            return false
        }
        if case .success = setMainAppEnabled(true) {
            return true
        }
        return false
    }

    public func mainAppStatus() -> ServiceRegistrationStatus {
        oc_win_autostart_is_enabled(registryValueName) == 1 ? .enabled : .notRegistered
    }

    public func setMainAppEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> {
        let exe = executablePathProvider()
        let cmd = Self.autostartCommand(executablePath: exe)
        let rc = oc_win_autostart_set(registryValueName, cmd, enabled ? 1 : 0)
        guard rc == OC_WIN_OK else {
            return .failure(.unknown("Не удалось обновить автозапуск Windows (код \(rc))"))
        }
        return .success(enabled ? .enabled : .notRegistered)
    }

    public func helperDaemonStatus() -> ServiceRegistrationStatus {
        var state: UInt32 = 0
        var pid: UInt32 = 0
        let rc = oc_win_service_query_state(WindowsIPCConstants.serviceName, &state, &pid)
        if rc == OC_WIN_OK {
            return state == 4 /* SERVICE_RUNNING */ ? .enabled : .notRegistered
        }
        if rc == OC_WIN_ERR_NOT_FOUND { return .notFound }
        return .error("Не удалось запросить статус службы Windows (код \(rc))")
    }

    public func setHelperDaemonEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> {
        _ = enabled
        return .failure(.helperUnavailable("Управление службой Windows выполняется через установщик MSI (TunvireoVPN-1.0.0-x64.msi) или services.msc."))
    }
}
