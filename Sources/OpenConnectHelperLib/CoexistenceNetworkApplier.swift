import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#elseif os(Windows)
public typealias uid_t = UInt32
public typealias mode_t = UInt32
#endif
#if os(macOS)
import SystemConfiguration
#endif
import OpenConnectCore

// MARK: - System Executor Abstraction (VPN-04..VPN-14, SEC-02..SEC-09)

public protocol CoexistenceSystemExecutor: Sendable {
    var supportsServerRoutePriority: Bool { get }
    func routeTableSnapshot() -> RouteTableSnapshot?
    func dnsResolvers() -> [DNSResolverEntry]?
    func interfaceAddresses(for interfaceName: String) -> (ipv4: [String], ipv6: [String])
    func configureInterface(name: String, ipv4: String?, ipv6: String?, peerAddress: String?, mtu: Int?) -> Result<Void, VPNError>
    func addRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError>
    func addPreferredServerRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError>
    func verifyServerRoute(destination: String, interfaceName: String) -> Result<Void, VPNError>
    func stageServerRouteProtection(sessionID: UUID, routes: [String], interfaceName: String) -> Result<Void, VPNError>
    func finishServerRouteProtection(sessionID: UUID, commit: Bool)
    func releaseServerRouteProtection(sessionID: UUID)
    func applyServerDNSSuffix(sessionID: UUID, interfaceName: String, suffix: String?, domains: [String]) -> Result<Void, VPNError>
    func restoreServerDNSSuffix(sessionID: UUID) -> Result<Void, VPNError>
    func deleteRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError>
    func setSplitDNS(serviceKey: String, servers: [String], matchDomains: [String]) -> Result<Void, VPNError>
    func removeSplitDNS(serviceKey: String) -> Result<Void, VPNError>
    /// SEC-09: Distinguishes present (`success(some)`), confirmed absent (`success(nil)`), and read error (`failure`).
    func readSplitDNS(serviceKey: String) -> Result<(servers: [String], matchDomains: [String])?, VPNError>
}

public extension CoexistenceSystemExecutor {
    var supportsServerRoutePriority: Bool { false }
    func addPreferredServerRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError> {
        addRoute(cidr: cidr, family: family, interfaceName: interfaceName)
    }
    func verifyServerRoute(destination: String, interfaceName: String) -> Result<Void, VPNError> { .success(()) }
    func stageServerRouteProtection(sessionID: UUID, routes: [String], interfaceName: String) -> Result<Void, VPNError> { .success(()) }
    func finishServerRouteProtection(sessionID: UUID, commit: Bool) {}
    func releaseServerRouteProtection(sessionID: UUID) {}
    func applyServerDNSSuffix(sessionID: UUID, interfaceName: String, suffix: String?, domains: [String]) -> Result<Void, VPNError> { .success(()) }
    func restoreServerDNSSuffix(sessionID: UUID) -> Result<Void, VPNError> { .success(()) }
}

#if os(macOS)
/// Live macOS executor using `/sbin/ifconfig`, `/sbin/route`, and `SystemConfiguration` (`SCDynamicStore`).
/// Never runs `networksetup`, never sets `OverridePrimary`, and never invokes shell strings (VPN-07, VPN-09).
public struct LiveCoexistenceSystemExecutor: CoexistenceSystemExecutor {
    private let routeInspector = SystemRouteTableInspector()
    private let dnsInspector = SystemDNSConfigInspector()

    public init() {}

    public func routeTableSnapshot() -> RouteTableSnapshot? {
        routeInspector.snapshot()
    }

    public func dnsResolvers() -> [DNSResolverEntry]? {
        dnsInspector.resolvers()
    }

    public func interfaceAddresses(for interfaceName: String) -> (ipv4: [String], ipv6: [String]) {
        let matches = SystemTunnelVerifier.querySystemUtunInterfaces(interfaceFilter: interfaceName)
        guard let first = matches.first else { return ([], []) }
        return (first.ipv4, first.ipv6)
    }

    /// SEC-04: Always configures the point-to-point destination as the local tunnel IPv4 address,
    /// NEVER as the external VPN gateway `peerAddress`.
    public func configureInterface(name: String, ipv4: String?, ipv6: String?, peerAddress: String?, mtu: Int?) -> Result<Void, VPNError> {
        guard Self.isSafeUtunName(name) else {
            return .failure(.validationFailed("Недопустимое имя интерфейса туннеля: \(name)"))
        }
        if let ipv4, !ipv4.isEmpty {
            var args = [name, "inet", ipv4, ipv4, "netmask", "255.255.255.255", "up"]
            if let mtu, (576...9000).contains(mtu) {
                args.append(contentsOf: ["mtu", String(mtu)])
            }
            if case .failure(let err) = BoundedProcessRunner.run(executable: "/sbin/ifconfig", arguments: args, timeoutSeconds: 5.0) {
                return .failure(.unknown("Не удалось настроить IPv4 на \(name): \(err.displayMessage)"))
            }
        }
        if let ipv6, !ipv6.isEmpty {
            let cleanV6 = ipv6.split(separator: "/").first.map(String.init) ?? ipv6
            let args = [name, "inet6", cleanV6, "prefixlen", "128", "up"]
            if case .failure(let err) = BoundedProcessRunner.run(executable: "/sbin/ifconfig", arguments: args, timeoutSeconds: 5.0) {
                return .failure(.unknown("Не удалось настроить IPv6 на \(name): \(err.displayMessage)"))
            }
        }
        return .success(())
    }

    public func addRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError> {
        guard Self.isSafeUtunName(interfaceName),
              SessionPolicyCalculator.normalizeCIDR(cidr)?.family == family else {
            return .failure(.validationFailed("Недопустимые параметры маршрута: \(cidr)"))
        }
        let familyArgs = (family == .ipv6) ? ["-inet6", "-net", cidr] : ["-net", cidr]
        let args = ["-n", "add"] + familyArgs + ["-interface", interfaceName]
        return BoundedProcessRunner.run(executable: "/sbin/route", arguments: args, timeoutSeconds: 5.0).map { _ in () }
    }

    public func deleteRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError> {
        guard Self.isSafeUtunName(interfaceName),
              SessionPolicyCalculator.normalizeCIDR(cidr)?.family == family else {
            return .failure(.validationFailed("Недопустимые параметры удаления маршрута: \(cidr)"))
        }
        let familyArgs = (family == .ipv6) ? ["-inet6", "-net", cidr] : ["-net", cidr]
        let args = ["-n", "delete"] + familyArgs + ["-interface", interfaceName]
        return BoundedProcessRunner.run(executable: "/sbin/route", arguments: args, timeoutSeconds: 5.0).map { _ in () }
    }

    public func setSplitDNS(serviceKey: String, servers: [String], matchDomains: [String]) -> Result<Void, VPNError> {
        guard serviceKey.hasPrefix("State:/Network/Service/com.fedoseenkoff.TunvireoVPN."),
              serviceKey.hasSuffix("/DNS") else {
            return .failure(.validationFailed("Недопустимый ключ DNS SystemConfiguration"))
        }
        guard let store = SCDynamicStoreCreate(nil, "com.fedoseenkoff.TunvireoVPN.helper" as CFString, nil, nil) else {
            return .failure(.unknown("Не удалось открыть SCDynamicStore"))
        }
        let dict: [String: Any] = [
            kSCPropNetDNSServerAddresses as String: servers,
            kSCPropNetDNSSupplementalMatchDomains as String: matchDomains,
            kSCPropNetDNSSupplementalMatchOrders as String: matchDomains.map { _ in 50_000 }
        ]
        guard SCDynamicStoreSetValue(store, serviceKey as CFString, dict as CFDictionary) else {
            return .failure(.unknown("Не удалось записать Split DNS в SCDynamicStore"))
        }
        return .success(())
    }

    /// SEC-09: Checks `SCDynamicStoreRemoveValue` return value AND re-reads key to confirm removal.
    public func removeSplitDNS(serviceKey: String) -> Result<Void, VPNError> {
        guard serviceKey.hasPrefix("State:/Network/Service/com.fedoseenkoff.TunvireoVPN."),
              serviceKey.hasSuffix("/DNS") else {
            return .failure(.validationFailed("Недопустимый ключ DNS SystemConfiguration"))
        }
        guard let store = SCDynamicStoreCreate(nil, "com.fedoseenkoff.TunvireoVPN.helper" as CFString, nil, nil) else {
            return .failure(.unknown("Не удалось открыть SCDynamicStore"))
        }
        guard SCDynamicStoreRemoveValue(store, serviceKey as CFString) else {
            return .failure(.unknown("SCDynamicStoreRemoveValue не смог удалить ключ \(serviceKey)"))
        }
        switch readSplitDNS(serviceKey: serviceKey) {
        case .success(nil):
            return .success(())
        case .success(.some):
            return .failure(.unknown("Ключ Split DNS \(serviceKey) сохранился после удаления"))
        case .failure(let err):
            return .failure(err)
        }
    }

    /// SEC-09: Distinguishes present value, confirmed absent (`kSCStatusNoKey`), and read error.
    public func readSplitDNS(serviceKey: String) -> Result<(servers: [String], matchDomains: [String])?, VPNError> {
        guard let store = SCDynamicStoreCreate(nil, "com.fedoseenkoff.TunvireoVPN.helper" as CFString, nil, nil) else {
            return .failure(.unknown("Не удалось открыть SCDynamicStore для чтения \(serviceKey)"))
        }
        guard let rawAny = SCDynamicStoreCopyValue(store, serviceKey as CFString) else {
            let errCode = SCError()
            if errCode == Int32(kSCStatusNoKey) {
                return .success(nil)
            }
            return .failure(.unknown("Ошибка чтения SCDynamicStore для \(serviceKey) (код \(errCode))"))
        }
        guard let raw = rawAny as? [String: Any] else {
            return .failure(.unknown("Повреждённый формат записи DNS в SCDynamicStore для \(serviceKey)"))
        }
        let servers = raw[kSCPropNetDNSServerAddresses as String] as? [String] ?? []
        let domains = raw[kSCPropNetDNSSupplementalMatchDomains as String] as? [String] ?? []
        return .success((servers, domains))
    }

    private static func isSafeUtunName(_ name: String) -> Bool {
        guard name.hasPrefix("utun"), name.count > 4, name.count <= 16 else { return false }
        return name.dropFirst(4).unicodeScalars.allSatisfy { $0.value >= 0x30 && $0.value <= 0x39 }
    }
}
#endif

// MARK: - Ownership Journal (VPN-12, SEC-02, SEC-05)

public enum HelperJournalEntryKind: String, Codable, Equatable, Sendable {
    case route
    case splitDNS
}

public enum HelperJournalPhase: String, Codable, Equatable, Sendable {
    case preexisting
    case pending
    case applied
    case removing
    case removed
}

public struct HelperNetworkJournalEntry: Codable, Equatable, Sendable {
    public let sessionID: UUID
    public let ownerUID: UInt32
    public let interfaceName: String
    public let interfaceIPv4: String?
    public let interfaceIPv6: String?
    public let gateway: String?
    public let family: String
    public let kind: HelperJournalEntryKind
    public let target: String
    public let expectedState: String
    public let existedBefore: Bool
    public var phase: String
    // LNX-09: Optional platform identity metadata for reboot/netns/ifindex-reuse protection.
    public let interfaceIndex: Int?
    public let networkNamespaceID: String?
    public let bootID: String?
    public let routeTable: String?
    public let routeMetric: Int?
    public let routePriority: Int?
    public let dnsDefaultRoute: Bool?
    /// AUD4-LNX-04: Baseline DNS snapshot captured prior to mutating systemd-resolved.
    public let initialDNSBaseline: LinuxDNSBaselineSnapshot?

    public init(
        sessionID: UUID,
        ownerUID: UInt32,
        interfaceName: String,
        interfaceIPv4: String?,
        interfaceIPv6: String?,
        gateway: String? = nil,
        family: String,
        kind: HelperJournalEntryKind,
        target: String,
        expectedState: String,
        existedBefore: Bool,
        phase: String,
        interfaceIndex: Int? = nil,
        networkNamespaceID: String? = nil,
        bootID: String? = nil,
        routeTable: String? = nil,
        routeMetric: Int? = nil,
        routePriority: Int? = nil,
        dnsDefaultRoute: Bool? = nil,
        initialDNSBaseline: LinuxDNSBaselineSnapshot? = nil
    ) {
        self.sessionID = sessionID
        self.ownerUID = ownerUID
        self.interfaceName = interfaceName
        self.interfaceIPv4 = interfaceIPv4
        self.interfaceIPv6 = interfaceIPv6
        self.gateway = gateway
        self.family = family
        self.kind = kind
        self.target = target
        self.expectedState = expectedState
        self.existedBefore = existedBefore
        self.phase = phase
        self.interfaceIndex = interfaceIndex
        self.networkNamespaceID = networkNamespaceID
        self.bootID = bootID
        self.routeTable = routeTable
        self.routeMetric = routeMetric
        self.routePriority = routePriority
        self.dnsDefaultRoute = dnsDefaultRoute
        self.initialDNSBaseline = initialDNSBaseline
    }

    /// AUD4-LNX-03: Preserves ALL identity metadata fields while updating phase (and optionally gateway).
    public func updating(
        phase: String,
        gateway: String? = nil,
        preserveExistingGateway: Bool = true
    ) -> HelperNetworkJournalEntry {
        HelperNetworkJournalEntry(
            sessionID: sessionID,
            ownerUID: ownerUID,
            interfaceName: interfaceName,
            interfaceIPv4: interfaceIPv4,
            interfaceIPv6: interfaceIPv6,
            gateway: preserveExistingGateway ? self.gateway : gateway,
            family: family,
            kind: kind,
            target: target,
            expectedState: expectedState,
            existedBefore: existedBefore,
            phase: phase,
            interfaceIndex: interfaceIndex,
            networkNamespaceID: networkNamespaceID,
            bootID: bootID,
            routeTable: routeTable,
            routeMetric: routeMetric,
            routePriority: routePriority,
            dnsDefaultRoute: dnsDefaultRoute,
            initialDNSBaseline: initialDNSBaseline
        )
    }
}

public final class HelperNetworkJournalStore: @unchecked Sendable {
    private let lock = NSLock()
    private let filePath: String?
    private let expectedOwnerUID: uid_t?
    private let persistOverride: ((Data?) -> Result<Void, VPNError>)?
    private var inMemoryEntries: [HelperNetworkJournalEntry] = []
    private var storedLoadError: VPNError?

    #if os(macOS)
    public static let defaultJournalPath = "/var/run/tunvireo-vpn-helper/net-journal.json"
    #else
    // LNX-09: Durable state directory separated from ephemeral RuntimeDirectory secret files.
    public static let defaultJournalPath = "/var/lib/tunvireo-vpn-helper/net-journal.json"
    #endif

    public var loadError: VPNError? {
        lock.lock()
        defer { lock.unlock() }
        return storedLoadError
    }

    public init(
        filePath: String? = HelperNetworkJournalStore.defaultJournalPath,
        expectedOwnerUID: uid_t? = 0,
        loadOverride: (() -> Result<[HelperNetworkJournalEntry], VPNError>)? = nil,
        persistOverride: ((Data?) -> Result<Void, VPNError>)? = nil
    ) {
        self.filePath = filePath
        self.expectedOwnerUID = expectedOwnerUID
        self.persistOverride = persistOverride
        if let loadOverride {
            switch loadOverride() {
            case .success(let entries):
                self.inMemoryEntries = entries
            case .failure(let err):
                // SEC-05: Keep error explicitly and never reset/overwrite corrupted or insecure journal.
                self.storedLoadError = err
            }
        } else if let filePath {
            #if canImport(Darwin) || canImport(Glibc)
            switch Self.loadFromDisk(filePath: filePath, expectedOwnerUID: expectedOwnerUID) {
            case .success(let entries):
                self.inMemoryEntries = entries
            case .failure(let err):
                // SEC-05: Keep error explicitly and never reset/overwrite corrupted or insecure journal.
                self.storedLoadError = err
            }
            #else
            _ = expectedOwnerUID
            self.storedLoadError = nil
            #endif
        }
    }

    #if canImport(Darwin) || canImport(Glibc)
    private static func loadFromDisk(filePath: String, expectedOwnerUID: uid_t?) -> Result<[HelperNetworkJournalEntry], VPNError> {
        let dirPath = (filePath as NSString).deletingLastPathComponent
        var dirStat = stat()
        if lstat(dirPath, &dirStat) == 0 {
            if (dirStat.st_mode & S_IFMT) == S_IFLNK || (dirStat.st_mode & S_IFMT) != S_IFDIR {
                return .failure(.trustVerificationFailed("Каталог журнала не является безопасным обычным каталогом: \(dirPath)"))
            }
            if let expectedOwnerUID, dirStat.st_uid != expectedOwnerUID {
                return .failure(.trustVerificationFailed("Каталог журнала имеет недоверенного владельца (uid \(dirStat.st_uid))"))
            }
            if (dirStat.st_mode & (S_IWGRP | S_IWOTH)) != 0 {
                return .failure(.trustVerificationFailed("Каталог журнала доступен для записи группе или другим пользователям"))
            }
        }

        var fileStat = stat()
        if lstat(filePath, &fileStat) != 0 {
            if errno == ENOENT {
                return .success([])
            }
            return .failure(.unknown("Не удалось проверить журнал операций: errno=\(errno)"))
        }
        guard (fileStat.st_mode & S_IFMT) == S_IFREG else {
            return .failure(.trustVerificationFailed("Файл журнала не является обычным файлом"))
        }
        if let expectedOwnerUID, fileStat.st_uid != expectedOwnerUID {
            return .failure(.trustVerificationFailed("Файл журнала имеет недоверенного владельца (uid \(fileStat.st_uid))"))
        }
        if (fileStat.st_mode & (S_IWGRP | S_IWOTH | S_IRGRP | S_IROTH)) != 0 {
            return .failure(.trustVerificationFailed("Файл журнала имеет небезопасные права доступа"))
        }

        let data: Data
        do {
            data = try Data(contentsOf: URL(fileURLWithPath: filePath))
        } catch {
            return .failure(.unknown("Не удалось прочитать журнал операций: \(error.localizedDescription)"))
        }

        do {
            let decoded = try JSONDecoder().decode([HelperNetworkJournalEntry].self, from: data)
            return .success(decoded)
        } catch {
            return .failure(.unknown("Журнал операций повреждён: \(error.localizedDescription)"))
        }
    }
    #endif

    public func allEntries() -> [HelperNetworkJournalEntry] {
        lock.lock()
        defer { lock.unlock() }
        return inMemoryEntries
    }

    public func entries(for sessionID: UUID) -> [HelperNetworkJournalEntry] {
        lock.lock()
        defer { lock.unlock() }
        return inMemoryEntries.filter { $0.sessionID == sessionID }
    }

    /// SEC-05: Atomically persists the appended entry BEFORE caller mutates network state.
    @discardableResult
    public func append(_ entry: HelperNetworkJournalEntry) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        if let err = storedLoadError {
            return .failure(err)
        }
        var candidate = inMemoryEntries
        candidate.append(entry)
        switch persistLocked(entries: candidate) {
        case .success:
            inMemoryEntries = candidate
            return .success(())
        case .failure(let err):
            return .failure(err)
        }
    }

    @discardableResult
    public func updatePhase(sessionID: UUID, kind: HelperJournalEntryKind, target: String, phase: String) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        if let err = storedLoadError {
            return .failure(err)
        }
        guard let idx = inMemoryEntries.lastIndex(where: { $0.sessionID == sessionID && $0.kind == kind && $0.target == target }) else {
            return .success(())
        }
        var candidate = inMemoryEntries
        candidate[idx].phase = phase
        switch persistLocked(entries: candidate) {
        case .success:
            inMemoryEntries = candidate
            return .success(())
        case .failure(let err):
            return .failure(err)
        }
    }

    @discardableResult
    public func updateEntry(sessionID: UUID, kind: HelperJournalEntryKind, target: String, mutate: (inout HelperNetworkJournalEntry) -> Void) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        if let err = storedLoadError {
            return .failure(err)
        }
        guard let idx = inMemoryEntries.lastIndex(where: { $0.sessionID == sessionID && $0.kind == kind && $0.target == target }) else {
            return .success(())
        }
        var candidate = inMemoryEntries
        mutate(&candidate[idx])
        switch persistLocked(entries: candidate) {
        case .success:
            inMemoryEntries = candidate
            return .success(())
        case .failure(let err):
            return .failure(err)
        }
    }

    @discardableResult
    public func remove(sessionID: UUID, kind: HelperJournalEntryKind, target: String) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        if let err = storedLoadError {
            return .failure(err)
        }
        var candidate = inMemoryEntries
        candidate.removeAll { $0.sessionID == sessionID && $0.kind == kind && $0.target == target }
        switch persistLocked(entries: candidate) {
        case .success:
            inMemoryEntries = candidate
            return .success(())
        case .failure(let err):
            return .failure(err)
        }
    }

    #if canImport(Darwin) || canImport(Glibc)
    private func persistLocked(entries: [HelperNetworkJournalEntry]) -> Result<Void, VPNError> {
        if let persistOverride {
            if entries.isEmpty {
                return persistOverride(nil)
            }
            do {
                let data = try JSONEncoder().encode(entries)
                return persistOverride(data)
            } catch {
                return .failure(.unknown("Ошибка кодирования журнала: \(error.localizedDescription)"))
            }
        }

        guard let filePath else { return .success(()) }
        let url = URL(fileURLWithPath: filePath)
        let dir = url.deletingLastPathComponent()
        let dirPath = dir.path
        let fm = FileManager.default

        do {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        } catch {
            return .failure(.unknown("Не удалось создать каталог журнала \(dirPath): \(error.localizedDescription)"))
        }

        var dirStat = stat()
        guard lstat(dirPath, &dirStat) == 0,
              (dirStat.st_mode & S_IFMT) == S_IFDIR,
              (dirStat.st_mode & (S_IWGRP | S_IWOTH)) == 0 else {
            return .failure(.trustVerificationFailed("Каталог журнала \(dirPath) не соответствует требованиям безопасности"))
        }
        if let expectedOwnerUID, dirStat.st_uid != expectedOwnerUID {
            return .failure(.trustVerificationFailed("Каталог журнала \(dirPath) имеет недоверенного владельца (uid \(dirStat.st_uid))"))
        }

        if entries.isEmpty {
            do {
                if fm.fileExists(atPath: filePath) {
                    try fm.removeItem(at: url)
                }
                return .success(())
            } catch {
                return .failure(.unknown("Не удалось удалить пустой журнал: \(error.localizedDescription)"))
            }
        }
        let data: Data
        do {
            data = try JSONEncoder().encode(entries)
        } catch {
            return .failure(.unknown("Ошибка кодирования журнала: \(error.localizedDescription)"))
        }

        let tmpPath = "\(filePath).tmp.\(UUID().uuidString)"
        let fd = open(tmpPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            return .failure(.unknown("Не удалось создать временный файл журнала: errno=\(errno)"))
        }

        let writeOK: Bool = data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            guard let base = raw.baseAddress else { return true }
            var written = 0
            while written < raw.count {
                #if canImport(Darwin)
                let n = Darwin.write(fd, base.advanced(by: written), raw.count - written)
                #else
                let n = Glibc.write(fd, base.advanced(by: written), raw.count - written)
                #endif
                if n <= 0 { return false }
                written += n
            }
            return true
        }
        let fsyncOK = writeOK && (fsync(fd) == 0)
        let closeOK = (close(fd) == 0)
        guard writeOK && fsyncOK && closeOK else {
            unlink(tmpPath)
            return .failure(.unknown("Ошибка записи или синхронизации журнала операций"))
        }
        guard fchmod_or_chmod(path: tmpPath, mode: 0o600) else {
            unlink(tmpPath)
            return .failure(.unknown("Не удалось установить права 0600 для файла журнала"))
        }
        guard rename(tmpPath, filePath) == 0 else {
            let err = errno
            unlink(tmpPath)
            return .failure(.unknown("Не удалось атомарно обновить журнал операций: errno=\(err)"))
        }
        return .success(())
    }

    private func fchmod_or_chmod(path: String, mode: mode_t) -> Bool {
        chmod(path, mode) == 0
    }
    #endif

    #if !canImport(Darwin) && !canImport(Glibc)
    private func persistLocked(entries: [HelperNetworkJournalEntry]) -> Result<Void, VPNError> {
        if let persistOverride {
            if entries.isEmpty { return persistOverride(nil) }
            do { return persistOverride(try JSONEncoder().encode(entries)) }
            catch { return .failure(.unknown("Ошибка кодирования журнала: \(error.localizedDescription)")) }
        }
        _ = entries
        return .success(())
    }
    #endif
}

// MARK: - Conflict Detection, Safe Application & Ownership-Checked Rollback

public struct CoexistenceApplyFailure: Error, Equatable, Sendable {
    public let error: VPNError
    public let warnings: [String]

    public init(error: VPNError, warnings: [String] = []) {
        self.error = error
        self.warnings = warnings
    }
}

#if os(Windows)
public struct WindowsFallbackCoexistenceExecutor: CoexistenceSystemExecutor {
    public init() {}
    public func routeTableSnapshot() -> RouteTableSnapshot? { nil }
    public func dnsResolvers() -> [DNSResolverEntry]? { nil }
    public func interfaceAddresses(for interfaceName: String) -> (ipv4: [String], ipv6: [String]) { ([], []) }
    public func configureInterface(name: String, ipv4: String?, ipv6: String?, peerAddress: String?, mtu: Int?) -> Result<Void, VPNError> {
        .failure(.networkError("Configure Windows interfaces via WindowsCoexistenceExecutor"))
    }
    public func addRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError> {
        .failure(.networkError("Configure Windows routes via WindowsCoexistenceExecutor"))
    }
    public func deleteRoute(cidr: String, family: RouteAddressFamily, interfaceName: String) -> Result<Void, VPNError> {
        .failure(.networkError("Delete Windows routes via WindowsCoexistenceExecutor"))
    }
    public func setSplitDNS(serviceKey: String, servers: [String], matchDomains: [String]) -> Result<Void, VPNError> {
        .failure(.networkError("Configure Windows DNS via WindowsNRPTManager"))
    }
    public func removeSplitDNS(serviceKey: String) -> Result<Void, VPNError> {
        .failure(.networkError("Remove Windows DNS via WindowsNRPTManager"))
    }
    public func readSplitDNS(serviceKey: String) -> Result<(servers: [String], matchDomains: [String])?, VPNError> {
        .success(nil)
    }
}
#endif

public final class CoexistenceNetworkApplier: @unchecked Sendable {
    private let executor: CoexistenceSystemExecutor
    private let journal: HelperNetworkJournalStore

    #if os(macOS)
    public init(
        executor: CoexistenceSystemExecutor = LiveCoexistenceSystemExecutor(),
        journal: HelperNetworkJournalStore = HelperNetworkJournalStore()
    ) {
        self.executor = executor
        self.journal = journal
    }
    #elseif os(Linux)
    public init(
        executor: CoexistenceSystemExecutor = LinuxCoexistenceSystemExecutor(),
        journal: HelperNetworkJournalStore = HelperNetworkJournalStore()
    ) {
        self.executor = executor
        self.journal = journal
    }
    #else
    public init(
        executor: CoexistenceSystemExecutor = WindowsFallbackCoexistenceExecutor(),
        journal: HelperNetworkJournalStore = HelperNetworkJournalStore(filePath: nil)
    ) {
        self.executor = executor
        self.journal = journal
    }
    #endif

    public static func dnsServiceKey(for sessionID: UUID) -> String {
        "State:/Network/Service/com.fedoseenkoff.TunvireoVPN.\(sessionID.uuidString)/DNS"
    }

    /// VPN-04 / VPN-06 / VPN-10 / VPN-11: Pure conflict analysis against live route & DNS snapshots.
    public func precheckConflicts(
        policy: ComputedSessionPolicy,
        routeTable: RouteTableSnapshot,
        resolvers: [DNSResolverEntry]
    ) -> [NetworkConflictItem] {
        var conflicts: [NetworkConflictItem] = []
        let expectedIface = policy.interfaceName

        // 1. Gateway loop check (VPN-06): peerAddress must NOT fall inside any non-excluded include route
        if let rawPeer = policy.peerAddress,
           let normPeer = SessionPolicyCalculator.normalizeIPAddress(rawPeer) {
            if normPeer.family == .ipv4,
               let (pAddr, _) = IPPrefixMatcher.parseIPv4Prefix(normPeer.canonical) {
                let excluded = policy.ipv4Excludes.contains { exc in
                    guard let iv = IPv4Interval.fromCIDR(exc) else { return false }
                    return iv.start <= pAddr && pAddr <= iv.end
                }
                if !excluded {
                    for inc in policy.ipv4Includes + policy.dnsServerRoutes.filter({ !$0.contains(":") }) {
                        guard let iv = IPv4Interval.fromCIDR(inc) else { continue }
                        if iv.start <= pAddr && pAddr <= iv.end {
                            conflicts.append(NetworkConflictItem(
                                kind: "gateway",
                                target: normPeer.canonical,
                                currentInterface: routeTable.effectiveInterface(forDestination: normPeer.canonical),
                                expectedInterface: expectedIface,
                                detail: "Адрес VPN-шлюза (\(normPeer.canonical)) попадает внутрь маршрута \(inc); возможна петля маршрутизации."
                            ))
                        }
                    }
                }
            } else if normPeer.family == .ipv6,
                      let (pBytes, _) = IPPrefixMatcher.parseIPv6Prefix(normPeer.canonical) {
                let pVal = IPv6UInt128(bytes: pBytes)
                let excluded = policy.ipv6Excludes.contains { exc in
                    guard let iv = IPv6Interval.fromCIDR(exc) else { return false }
                    return iv.start <= pVal && pVal <= iv.end
                }
                if !excluded {
                    for inc in policy.ipv6Includes + policy.dnsServerRoutes.filter({ $0.contains(":") }) {
                        guard let iv = IPv6Interval.fromCIDR(inc) else { continue }
                        if iv.start <= pVal && pVal <= iv.end {
                            conflicts.append(NetworkConflictItem(
                                kind: "gateway",
                                target: normPeer.canonical,
                                currentInterface: routeTable.effectiveInterface(forDestination: normPeer.canonical),
                                expectedInterface: expectedIface,
                                detail: "Адрес VPN-шлюза IPv6 (\(normPeer.canonical)) попадает внутрь маршрута \(inc); возможна петля маршрутизации."
                            ))
                        }
                    }
                }
            }
        }

        // AUD2-07: Only exempt foreign `/1` entries when that exact interface explicitly holds BOTH `/1` halves
        // AND the planned route is strictly more specific (`prefixLen > 1`).
        let foreignHalfPairV4 = Set(routeTable.entries.filter { $0.addressFamily == .ipv4 && $0.interfaceName != expectedIface }.map(\.interfaceName))
            .filter { routeTable.hasExplicitHalfSpacePair(forInterface: $0, ipv6: false) }
        let foreignHalfPairV6 = Set(routeTable.entries.filter { $0.addressFamily == .ipv6 && $0.interfaceName != expectedIface }.map(\.interfaceName))
            .filter { routeTable.hasExplicitHalfSpacePair(forInterface: $0, ipv6: true) }

        // 2. Route conflict checks (both directions, IPv4 & IPv6)
        let plannedV4 = policy.ipv4Includes + policy.dnsServerRoutes.filter { !$0.contains(":") }
        let plannedV6 = policy.ipv6Includes + policy.dnsServerRoutes.filter { $0.contains(":") }

        for cidr in plannedV4 {
            guard let (targetIV, targetLen) = IPv4Interval.fromCIDRWithLen(cidr) else { continue }
            let excludeIVs = policy.ipv4Excludes.compactMap { IPv4Interval.fromCIDR($0) }
            for existing in routeTable.entries where existing.addressFamily == .ipv4 {
                // Row 1: default route on another interface is allowed & preserved
                if existing.destination == "default" || existing.destination == "0.0.0.0/0" {
                    continue
                }
                if targetLen > 1,
                   let (_, len) = IPPrefixMatcher.parseIPv4Prefix(existing.destination), len == 1,
                   foreignHalfPairV4.contains(existing.interfaceName) {
                    continue
                }
                if let expectedIface, existing.interfaceName == expectedIface {
                    continue
                }
                guard let existIV = IPv4Interval.fromCIDR(existing.destination) else { continue }
                guard targetIV.overlaps(existIV) else { continue }

                if excludeIVs.contains(where: { $0.start <= existIV.start && existIV.end <= $0.end }) {
                    continue
                }

                let isExact = (targetIV == existIV)
                let detail = isExact
                    ? "Сеть \(cidr) уже маршрутизируется через \(existing.interfaceName); перезапись запрещена."
                    : "Сеть \(cidr) пересекается с маршрутом \(existing.destination) на \(existing.interfaceName)."
                conflicts.append(NetworkConflictItem(
                    kind: "route",
                    target: cidr,
                    currentInterface: existing.interfaceName,
                    expectedInterface: expectedIface,
                    detail: detail
                ))
            }
        }

        for cidr in plannedV6 {
            guard let (targetIV, targetLen) = IPv6Interval.fromCIDRWithLen(cidr) else { continue }
            let excludeIVs = policy.ipv6Excludes.compactMap { IPv6Interval.fromCIDR($0) }
            for existing in routeTable.entries where existing.addressFamily == .ipv6 {
                if existing.destination == "default" || existing.destination == "::/0" {
                    continue
                }
                if targetLen > 1,
                   let (_, len) = IPPrefixMatcher.parseIPv6Prefix(existing.destination), len == 1,
                   foreignHalfPairV6.contains(existing.interfaceName) {
                    continue
                }
                if let expectedIface, existing.interfaceName == expectedIface {
                    continue
                }
                guard let existIV = IPv6Interval.fromCIDR(existing.destination) else { continue }
                guard targetIV.overlaps(existIV) else { continue }

                if excludeIVs.contains(where: { $0.start <= existIV.start && existIV.end <= $0.end }) {
                    continue
                }

                let isExact = (targetIV == existIV)
                let detail = isExact
                    ? "Сеть IPv6 \(cidr) уже маршрутизируется через \(existing.interfaceName); перезапись запрещена."
                    : "Сеть IPv6 \(cidr) пересекается с маршрутом \(existing.destination) на \(existing.interfaceName)."
                conflicts.append(NetworkConflictItem(
                    kind: "route",
                    target: cidr,
                    currentInterface: existing.interfaceName,
                    expectedInterface: expectedIface,
                    detail: detail
                ))
            }
        }

        if executor.supportsServerRoutePriority && policy.routingMode == .serverRoutesOnly {
            conflicts.removeAll { $0.kind == "route" }
        }

        // 3. DNS zone conflicts (VPN-10): ignore built-in mDNS and global default without matchDomain
        let policyDNSSet = Set(policy.dnsServers)
        let unscopedUnicast = resolvers.filter { !$0.isScoped && !$0.isMDNS && !$0.nameservers.isEmpty }
        for domain in policy.splitDNSDomains {
            for res in unscopedUnicast {
                guard let rawMD = res.matchDomain,
                      let md = SessionPolicyCalculator.normalizeDNSDomain(rawMD) else { continue }
                if let expectedIface, res.interfaceName == expectedIface { continue }
                let sameOrChild = (md == domain || md.hasSuffix(".\(domain)"))
                let isSameServers = res.nameservers.allSatisfy { policyDNSSet.contains($0) }
                if sameOrChild && !isSameServers {
                    conflicts.append(NetworkConflictItem(
                        kind: "dns",
                        target: domain,
                        currentInterface: res.interfaceName,
                        expectedInterface: expectedIface,
                        detail: "DNS-зона \(md) уже обслуживается сторонним резолвером (\(res.nameservers.joined(separator: ", ")))."
                    ))
                }
            }
        }

        return conflicts
    }

    /// VPN-04..VPN-12 / SEC-02/04/05/08/09: Applies coexistence network policy safely.
    public func apply(
        sessionID: UUID,
        ownerUID: uid_t,
        policy: ComputedSessionPolicy,
        isCancelled: @escaping @Sendable () -> Bool = { false }
    ) -> Result<(appliedPolicy: ComputedSessionPolicy, warnings: [String]), CoexistenceApplyFailure> {
        guard policy.preservePrimaryDefaultRoute else {
            return .failure(CoexistenceApplyFailure(error: .validationFailed("CoexistenceNetworkApplier используется только для совместного режима.")))
        }
        guard let ifname = policy.interfaceName, !ifname.isEmpty else {
            return .failure(CoexistenceApplyFailure(error: .unknown("libopenconnect не сообщил имя интерфейса туннеля.")))
        }
        // SEC-05: Refuse new network mutations if journal cannot be safely loaded/verified.
        if let journalErr = journal.loadError {
            return .failure(CoexistenceApplyFailure(error: journalErr))
        }
        if isCancelled() {
            return .failure(CoexistenceApplyFailure(error: .userCancelled))
        }

        // VPN-04: Pre-flight snapshot
        guard let preRoutes = executor.routeTableSnapshot() else {
            return .failure(CoexistenceApplyFailure(error: .unknown("Не удалось получить снимок маршрутов до применения политики.")))
        }
        let preResolvers: [DNSResolverEntry]
        if let linuxExecutor = executor as? LinuxCoexistenceSystemExecutor {
            switch linuxExecutor.readDNSResolvers() {
            case .success(let resolvers): preResolvers = resolvers
            case .failure(let error): return .failure(CoexistenceApplyFailure(error: error))
            }
        } else if let resolvers = executor.dnsResolvers() {
            preResolvers = resolvers
        } else {
            return .failure(CoexistenceApplyFailure(error: .unknown("Не удалось получить снимок DNS до применения политики.")))
        }

        // Check conflicts BEFORE touching any interface, route, or DNS entry (unified with reconcileReconnect — LNX-07/LNX-08).
        var conflicts = precheckConflicts(policy: policy, routeTable: preRoutes, resolvers: preResolvers)
        if let linuxExec = executor as? LinuxCoexistenceSystemExecutor {
            let controlTargets = policy.dnsServerRoutes.compactMap { $0.split(separator: "/").first.map(String.init) }
            conflicts.append(contentsOf: linuxExec.checkPolicyRoutingCompatibility(
                ownInterface: ifname,
                peerAddress: policy.peerAddress,
                controlDestinations: controlTargets,
                userUID: UInt32(ownerUID),
                isCancelled: isCancelled
            ))
        }
        if !conflicts.isEmpty {
            let summary = conflicts.map(\.detail).joined(separator: " ")
            return .failure(CoexistenceApplyFailure(error: .validationFailed("Обнаружен конфликт политики маршрутизации/DNS: \(summary)")))
        }

        // AUD2-03 / AUD3-02: Require valid external peerAddress and uniquely resolved baseline gateway path.
        guard let rawPeer = policy.peerAddress,
              !rawPeer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let normPeer = SessionPolicyCalculator.normalizeIPAddress(rawPeer) else {
            return .failure(CoexistenceApplyFailure(error: .validationFailed("В совместном режиме отсутствует или некорректен внешний адрес VPN-сервера; применение остановлено.")))
        }
        let baselineGatewayPath: RouteTableSnapshot.EffectiveRouteMatch
        switch preRoutes.resolveEffectiveRoute(forDestination: normPeer.canonical) {
        case .resolved(let match):
            if match.interfaceName == ifname {
                return .failure(CoexistenceApplyFailure(error: .validationFailed("Маршрут до VPN-сервера (\(normPeer.canonical)) уже проходит через \(ifname); возможна петля.")))
            }
            baselineGatewayPath = match
        case .missing:
            return .failure(CoexistenceApplyFailure(error: .validationFailed("Отсутствует маршрут до внешнего адреса VPN-сервера (\(normPeer.canonical)); применение остановлено.")))
        case .ambiguous(let candidates):
            let desc = candidates.map { "\($0.interfaceName)/\($0.gateway)" }.joined(separator: ", ")
            return .failure(CoexistenceApplyFailure(error: .validationFailed("Неоднозначный маршрут до внешнего адреса VPN-сервера (\(normPeer.canonical)): \(desc); применение остановлено.")))
        case .invalidTarget:
            return .failure(CoexistenceApplyFailure(error: .validationFailed("Некорректный внешний адрес VPN-сервера (\(normPeer.canonical)); применение остановлено.")))
        }

        if isCancelled() {
            return .failure(CoexistenceApplyFailure(error: .userCancelled))
        }

        // Configure tunnel interface IP & MTU (no vpnc-script! local destination = ipv4 per SEC-04)
        if case .failure(let err) = executor.configureInterface(
            name: ifname,
            ipv4: policy.ipv4Address,
            ipv6: policy.ipv6Address,
            peerAddress: policy.peerAddress,
            mtu: policy.mtu
        ) {
            return .failure(CoexistenceApplyFailure(error: err))
        }

        // SEC-04 / AUD2-03: Immediately verify post-ifconfig route snapshot (no default hijack, no loop, gateway path intact).
        if let postIfError = verifyPrimaryAndGatewayUnchanged(ifname: ifname, peerAddress: policy.peerAddress, baselineGatewayPath: baselineGatewayPath) {
            return .failure(CoexistenceApplyFailure(error: postIfError))
        }

        // Record actual interface identity after address assignment (incl. LNX-09 Linux host identity)
        let liveAddrs = executor.interfaceAddresses(for: ifname)
        let ifaceIP4 = policy.ipv4Address ?? liveAddrs.ipv4.first
        let ifaceIP6 = policy.ipv6Address ?? liveAddrs.ipv6.first
        let linuxExecForID = executor as? LinuxCoexistenceSystemExecutor
        let hostID = linuxExecForID?.currentHostIdentity()
        let ifIdx = linuxExecForID?.interfaceIndex(for: ifname)
        let routeTableName = (linuxExecForID != nil) ? "main" : nil

        func makeEntry(
            kind: HelperJournalEntryKind,
            family: String,
            target: String,
            expectedState: String,
            gateway: String?,
            existedBefore: Bool,
            phase: HelperJournalPhase,
            initialDNSBaseline: LinuxDNSBaselineSnapshot? = nil
        ) -> HelperNetworkJournalEntry {
            HelperNetworkJournalEntry(
                sessionID: sessionID,
                ownerUID: UInt32(ownerUID),
                interfaceName: ifname,
                interfaceIPv4: ifaceIP4,
                interfaceIPv6: ifaceIP6,
                gateway: gateway,
                family: family,
                kind: kind,
                target: target,
                expectedState: expectedState,
                existedBefore: existedBefore,
                phase: phase.rawValue,
                interfaceIndex: ifIdx,
                networkNamespaceID: hostID?.networkNamespaceID,
                bootID: hostID?.bootID,
                routeTable: (kind == .route) ? routeTableName : nil,
                dnsDefaultRoute: (kind == .splitDNS && linuxExecForID != nil) ? false : nil,
                initialDNSBaseline: initialDNSBaseline
            )
        }

        // Collect all routes to apply (includes + explicit DNS host routes)
        let allRoutes: [(cidr: String, family: RouteAddressFamily)]
        switch plannedRoutes(policy: policy, snapshot: preRoutes) {
        case .success(let routes): allRoutes = routes
        case .failure(let error):
            return .failure(CoexistenceApplyFailure(error: error, warnings: rollback(sessionID: sessionID, ownerUID: ownerUID)))
        }
        let protectRoutes = executor.supportsServerRoutePriority && policy.routingMode == .serverRoutesOnly
        var protectionCommitted = false
        if protectRoutes {
            if case .failure(let error) = executor.stageServerRouteProtection(sessionID: sessionID, routes: allRoutes.map { $0.cidr }, interfaceName: ifname) {
                return .failure(CoexistenceApplyFailure(error: error))
            }
        }
        defer {
            if protectRoutes { executor.finishServerRouteProtection(sessionID: sessionID, commit: protectionCommitted) }
        }

        var warnings: [String] = []
        for item in allRoutes {
            if isCancelled() {
                let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
                return .failure(CoexistenceApplyFailure(error: .userCancelled, warnings: rbWarnings))
            }

            // AUD3-01: Use system route normalization (accepting macOS shorthand) instead of strict CIDR parser.
            let preMatch = preRoutes.matchSystemRoutes(forCanonicalCIDR: item.cidr, family: item.family)
            let preexistingEntry = preMatch.matches.first { $0.interfaceName == ifname }
            if let preexistingEntry {
                // Row 4: Pre-existing matching entry is NOT owned by this session
                if case .failure(let jErr) = journal.append(makeEntry(
                    kind: .route,
                    family: item.family.rawValue,
                    target: item.cidr,
                    expectedState: ifname,
                    gateway: preexistingEntry.gateway,
                    existedBefore: true,
                    phase: .preexisting
                )) {
                    let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
                    return .failure(CoexistenceApplyFailure(error: jErr, warnings: rbWarnings))
                }
                continue
            }

            // SEC-05 / AUD4-LNX-03: Reliably persist `pending` intent with full Linux identity BEFORE mutating route table.
            if case .failure(let jErr) = journal.append(makeEntry(
                kind: .route,
                family: item.family.rawValue,
                target: item.cidr,
                expectedState: ifname,
                gateway: nil,
                existedBefore: false,
                phase: .pending
            )) {
                let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
                return .failure(CoexistenceApplyFailure(error: jErr, warnings: rbWarnings))
            }

            if case .failure(let err) = installRoute(item, policy: policy, interfaceName: ifname) {
                // AUD4-LNX-06 / SEC-02: Re-read route table independently before closing pending intent!
                if let checkSnap = executor.routeTableSnapshot() {
                    let checkMatch = checkSnap.matchSystemRoutes(forCanonicalCIDR: item.cidr, family: item.family)
                    let onIface = checkMatch.matches.filter { $0.interfaceName == ifname }
                    if checkMatch.unparseableCount == 0 && onIface.isEmpty {
                        if case .failure(let remErr) = journal.remove(sessionID: sessionID, kind: .route, target: item.cidr) {
                            warnings.append("Не удалось закрыть pending-запись для \(item.cidr): \(remErr.displayMessage)")
                        }
                    } else {
                        warnings.append("После ошибки addRoute исход для \(item.cidr) не подтверждён пустым; запись сохранена как pending.")
                    }
                } else {
                    warnings.append("Не удалось перечитать таблицу маршрутов после ошибки addRoute для \(item.cidr); запись сохранена как pending.")
                }
                let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
                warnings.append(contentsOf: rbWarnings)
                let msg = warnings.isEmpty
                    ? "Не удалось добавить маршрут \(item.cidr): \(err.displayMessage)"
                    : "Не удалось добавить маршрут \(item.cidr): \(err.displayMessage). Откат: \(warnings.joined(separator: " "))"
                return .failure(CoexistenceApplyFailure(error: .unknown(msg), warnings: warnings))
            }

            // AUD2-08 (T24) / AUD3-01 (T35–T36): Confirm exact single added route via fresh snapshot using system shorthand normalization.
            guard let postAddSnapshot = executor.routeTableSnapshot() else {
                let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
                warnings.append(contentsOf: rbWarnings)
                let msg = "Не удалось получить снимок маршрутов для подтверждения \(item.cidr) на \(ifname); операция сохранена как pending."
                return .failure(CoexistenceApplyFailure(error: .unknown(msg), warnings: warnings))
            }
            let postAddMatch = postAddSnapshot.matchSystemRoutes(forCanonicalCIDR: item.cidr, family: item.family)
            let onIface = postAddMatch.matches.filter { $0.interfaceName == ifname }
            guard postAddMatch.unparseableCount == 0, onIface.count == 1 else {
                // Keep `pending` entry (unconfirmed/ambiguous outcome), stop further mutations, rollback only confirmed entries.
                let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
                warnings.append(contentsOf: rbWarnings)
                let msg = "Не удалось однозначно подтвердить маршрут \(item.cidr) на \(ifname) после добавления (matches=\(onIface.count), unparseable=\(postAddMatch.unparseableCount)); операция сохранена как pending."
                return .failure(CoexistenceApplyFailure(error: .unknown(msg), warnings: warnings))
            }
            let addedEntry = onIface[0]

            if case .failure(let jErr) = journal.updateEntry(sessionID: sessionID, kind: .route, target: item.cidr, mutate: { e in
                e = e.updating(phase: HelperJournalPhase.applied.rawValue, gateway: addedEntry.gateway, preserveExistingGateway: false)
            }) {
                // SEC-05: Failed to persist `applied` after system op -> stop further mutations & rollback confirmed entries.
                let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
                warnings.append(contentsOf: rbWarnings)
                warnings.append("Не удалось обновить фазу журнала после добавления \(item.cidr): \(jErr.displayMessage)")
                return .failure(CoexistenceApplyFailure(error: jErr, warnings: warnings))
            }

            // AUD2-03: Check gateway path immediately after each route mutation.
            if let pathErr = verifyPrimaryAndGatewayUnchanged(ifname: ifname, peerAddress: policy.peerAddress, baselineGatewayPath: baselineGatewayPath) {
                let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
                warnings.append(contentsOf: rbWarnings)
                return .failure(CoexistenceApplyFailure(error: pathErr, warnings: warnings))
            }
        }

        if isCancelled() {
            let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
            return .failure(CoexistenceApplyFailure(error: .userCancelled, warnings: rbWarnings))
        }

        // VPN-09: Dedicated Split DNS entry (SystemConfiguration on macOS, systemd-resolved link on Linux)
        if !policy.dnsServers.isEmpty && !policy.splitDNSDomains.isEmpty {
            let serviceKey = Self.dnsServiceKey(for: sessionID)
            if let linuxExec = executor as? LinuxCoexistenceSystemExecutor {
                linuxExec.registerInterface(ifname, forServiceKey: serviceKey)
            }
            let expectedState = expectedDNSStateString(servers: policy.dnsServers, domains: policy.splitDNSDomains)
            var capturedBaseline: LinuxDNSBaselineSnapshot? = nil
            if let linuxExec = executor as? LinuxCoexistenceSystemExecutor {
                switch linuxExec.captureDNSBaseline(serviceKey: serviceKey) {
                case .success(let snap):
                    capturedBaseline = snap
                case .failure(let baseErr):
                    let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
                    warnings.append(contentsOf: rbWarnings)
                    return .failure(CoexistenceApplyFailure(error: baseErr, warnings: warnings))
                }
            }

            if case .failure(let jErr) = journal.append(makeEntry(
                kind: .splitDNS,
                family: "dns",
                target: serviceKey,
                expectedState: expectedState,
                gateway: nil,
                existedBefore: false,
                phase: .pending,
                initialDNSBaseline: capturedBaseline
            )) {
                let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
                return .failure(CoexistenceApplyFailure(error: jErr, warnings: rbWarnings))
            }

            if case .failure(let err) = executor.setSplitDNS(
                serviceKey: serviceKey,
                servers: policy.dnsServers,
                matchDomains: policy.splitDNSDomains
            ) {
                // LNX-06 / AUD-LNX-05 / REV-LNX-04 / AUD4-LNX-04: Require confirmed absence or full baseline restore!
                if let linuxExec = executor as? LinuxCoexistenceSystemExecutor {
                    switch linuxExec.confirmDNSRestored(ifname: ifname, baseline: capturedBaseline) {
                    case .confirmedAbsent, .confirmedRestored:
                        if case .failure(let remErr) = journal.remove(sessionID: sessionID, kind: .splitDNS, target: serviceKey) {
                            warnings.append("Не удалось закрыть pending-запись DNS: \(remErr.displayMessage)")
                        }
                    case .mismatch(let msg):
                        warnings.append("\(msg) Запись сохранена как pending.")
                    case .unknown(let msg):
                        warnings.append("\(msg) Запись сохранена как pending.")
                    }
                } else {
                    switch executor.readSplitDNS(serviceKey: serviceKey) {
                    case .success(nil):
                        if case .failure(let remErr) = journal.remove(sessionID: sessionID, kind: .splitDNS, target: serviceKey) {
                            warnings.append("Не удалось закрыть pending-запись DNS: \(remErr.displayMessage)")
                        }
                    case .success(.some):
                        warnings.append("Частичные настройки Split DNS остались после ошибки; запись сохранена как pending.")
                    case .failure(let readErr):
                        warnings.append("Не удалось проверить отсутствие Split DNS после ошибки (\(readErr.displayMessage)); запись сохранена как pending.")
                    }
                }
                let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
                warnings.append(contentsOf: rbWarnings)
                let msg = warnings.isEmpty
                    ? "Не удалось применить Split DNS: \(err.displayMessage)"
                    : "Не удалось применить Split DNS: \(err.displayMessage). Откат: \(warnings.joined(separator: " "))"
                return .failure(CoexistenceApplyFailure(error: .unknown(msg), warnings: warnings))
            }
            // AUD2-08 / AUD-LNX-05: Re-read full Split DNS state to confirm exact isolation before marking `applied`.
            if let linuxExec = executor as? LinuxCoexistenceSystemExecutor {
                switch linuxExec.readResolvedLinkStateEx(serviceKey: serviceKey) {
                case .present(let actual):
                    let actualState = expectedDNSStateString(servers: actual.dnsServers, domains: actual.routeOnlyDomains)
                    guard actual.defaultRoute == false,
                          actual.searchDomains.isEmpty,
                          actualState == expectedState else {
                        let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
                        warnings.append(contentsOf: rbWarnings)
                        return .failure(CoexistenceApplyFailure(error: .unknown("Состояние Split DNS (серверы/домены/search/default-route) после записи не совпадает с ожидаемым."), warnings: warnings))
                    }
                case .confirmedAbsent:
                    let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
                    warnings.append(contentsOf: rbWarnings)
                    return .failure(CoexistenceApplyFailure(error: .unknown("Не удалось подтвердить наличие записи Split DNS после применения."), warnings: warnings))
                case .unknown(let reason):
                    let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
                    warnings.append(contentsOf: rbWarnings)
                    return .failure(CoexistenceApplyFailure(error: .unknown(reason), warnings: warnings))
                }
            } else {
                switch executor.readSplitDNS(serviceKey: serviceKey) {
                case .success(.some(let actual)):
                    let actualState = expectedDNSStateString(servers: actual.servers, domains: actual.matchDomains)
                    guard actualState == expectedState else {
                        let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
                        warnings.append(contentsOf: rbWarnings)
                        return .failure(CoexistenceApplyFailure(error: .unknown("Состояние Split DNS после записи не совпадает с ожидаемым."), warnings: warnings))
                    }
                case .success(nil):
                    let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
                    warnings.append(contentsOf: rbWarnings)
                    return .failure(CoexistenceApplyFailure(error: .unknown("Не удалось подтвердить наличие записи Split DNS после применения."), warnings: warnings))
                case .failure(let err):
                    let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
                    warnings.append(contentsOf: rbWarnings)
                    return .failure(CoexistenceApplyFailure(error: err, warnings: warnings))
                }
            }
            if case .failure(let jErr) = journal.updatePhase(sessionID: sessionID, kind: .splitDNS, target: serviceKey, phase: HelperJournalPhase.applied.rawValue) {
                let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
                warnings.append(contentsOf: rbWarnings)
                warnings.append("Не удалось обновить фазу журнала DNS: \(jErr.displayMessage)")
                return .failure(CoexistenceApplyFailure(error: jErr, warnings: warnings))
            }
        }

        // SEC-04 / SEC-08 / AUD2-03: Final snapshot check ensuring primary routes & gateway path remain intact.
        if let postErr = verifyPrimaryAndGatewayUnchanged(ifname: ifname, peerAddress: policy.peerAddress, baselineGatewayPath: baselineGatewayPath) {
            let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
            return .failure(CoexistenceApplyFailure(error: postErr, warnings: rbWarnings))
        }

        // AUD-LNX-06: Post-apply kernel route lookup verification under owner UID.
        if let linuxExec = executor as? LinuxCoexistenceSystemExecutor {
            let postConflicts = linuxExec.checkPolicyRoutingCompatibility(
                ownInterface: ifname,
                peerAddress: policy.peerAddress,
                userUID: UInt32(ownerUID),
                includeProbeDestinations: policy.allIncludeRoutes,
                excludeProbeDestinations: policy.allExcludeRoutes,
                dnsServers: policy.dnsServers,
                isCancelled: isCancelled
            )
            if !postConflicts.isEmpty {
                let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
                let summary = postConflicts.map(\.detail).joined(separator: " ")
                return .failure(CoexistenceApplyFailure(error: .validationFailed("Проверка маршрутизации ядра после применения не пройдена: \(summary)"), warnings: rbWarnings))
            }
        }

        if isCancelled() {
            let rbWarnings = rollback(sessionID: sessionID, ownerUID: ownerUID)
            return .failure(CoexistenceApplyFailure(error: .userCancelled, warnings: rbWarnings))
        }

        if let error = verifyServerRoutePriority(policy: policy, interfaceName: ifname, installedRoutes: allRoutes.map { $0.cidr }) {
            warnings.append(contentsOf: rollback(sessionID: sessionID, ownerUID: ownerUID))
            return .failure(CoexistenceApplyFailure(error: error, warnings: warnings))
        }
        if protectRoutes, case .failure(let error) = executor.applyServerDNSSuffix(sessionID: sessionID, interfaceName: ifname, suffix: policy.dnsSearchDomain, domains: policy.splitDNSDomains) {
            warnings.append(error.displayMessage)
            if case .failure(let restoreError) = executor.restoreServerDNSSuffix(sessionID: sessionID) {
                warnings.append(restoreError.displayMessage)
            }
        }
        protectionCommitted = true
        return .success((appliedPolicy: policy, warnings: warnings))
    }

    /// AUD3-03 (T40–T41): Diff-based reconciliation for internal `libopenconnect` reconnects.
    /// Computes & validates the new policy BEFORE removing any obsolete routes so shared routes & DNS remain continuous.
    public func reconcileReconnect(
        sessionID: UUID,
        ownerUID: uid_t,
        previousPolicy: ComputedSessionPolicy?,
        newPolicy: ComputedSessionPolicy,
        isCancelled: @escaping @Sendable () -> Bool = { false }
    ) -> Result<(appliedPolicy: ComputedSessionPolicy, warnings: [String]), CoexistenceApplyFailure> {
        guard newPolicy.preservePrimaryDefaultRoute else {
            return .failure(CoexistenceApplyFailure(error: .validationFailed("CoexistenceNetworkApplier используется только для совместного режима.")))
        }
        guard let ifname = newPolicy.interfaceName, !ifname.isEmpty else {
            return .failure(CoexistenceApplyFailure(error: .unknown("libopenconnect не сообщил имя интерфейса туннеля.")))
        }
        if let journalErr = journal.loadError {
            return .failure(CoexistenceApplyFailure(error: journalErr))
        }
        if isCancelled() {
            return .failure(CoexistenceApplyFailure(error: .userCancelled))
        }

        // 1. Fresh pre-flight snapshots & baseline external gateway path (AUD3-02).
        guard let preRoutes = executor.routeTableSnapshot() else {
            return .failure(CoexistenceApplyFailure(error: .unknown("Не удалось получить снимок маршрутов при переподключении.")))
        }
        let preResolvers: [DNSResolverEntry]
        if let linuxExecutor = executor as? LinuxCoexistenceSystemExecutor {
            switch linuxExecutor.readDNSResolvers() {
            case .success(let resolvers): preResolvers = resolvers
            case .failure(let error): return .failure(CoexistenceApplyFailure(error: error))
            }
        } else if let resolvers = executor.dnsResolvers() {
            preResolvers = resolvers
        } else {
            return .failure(CoexistenceApplyFailure(error: .unknown("Не удалось получить снимок DNS при переподключении.")))
        }

        // LNX-07 / LNX-08: Unified pre-flight check including Linux policy routing & kernel route lookup.
        var conflicts = precheckConflicts(policy: newPolicy, routeTable: preRoutes, resolvers: preResolvers)
        if let linuxExec = executor as? LinuxCoexistenceSystemExecutor {
            let controlTargets = newPolicy.dnsServerRoutes.compactMap { $0.split(separator: "/").first.map(String.init) }
            conflicts.append(contentsOf: linuxExec.checkPolicyRoutingCompatibility(
                ownInterface: ifname,
                peerAddress: newPolicy.peerAddress,
                controlDestinations: controlTargets,
                userUID: UInt32(ownerUID),
                isCancelled: isCancelled
            ))
        }
        if !conflicts.isEmpty {
            let summary = conflicts.map(\.detail).joined(separator: " ")
            return .failure(CoexistenceApplyFailure(error: .validationFailed("Конфликт политики при переподключении: \(summary)")))
        }

        guard let rawPeer = newPolicy.peerAddress,
              !rawPeer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let normPeer = SessionPolicyCalculator.normalizeIPAddress(rawPeer) else {
            return .failure(CoexistenceApplyFailure(error: .validationFailed("При переподключении отсутствует или некорректен внешний адрес VPN-сервера.")))
        }
        let baselineGatewayPath: RouteTableSnapshot.EffectiveRouteMatch
        switch preRoutes.resolveEffectiveRoute(forDestination: normPeer.canonical) {
        case .resolved(let match):
            if match.interfaceName == ifname {
                return .failure(CoexistenceApplyFailure(error: .validationFailed("Маршрут до VPN-сервера (\(normPeer.canonical)) направлен через \(ifname); возможна петля.")))
            }
            baselineGatewayPath = match
        case .missing:
            return .failure(CoexistenceApplyFailure(error: .validationFailed("При переподключении потерян маршрут до внешнего адреса VPN-сервера (\(normPeer.canonical)).")))
        case .ambiguous(let candidates):
            let desc = candidates.map { "\($0.interfaceName)/\($0.gateway)" }.joined(separator: ", ")
            return .failure(CoexistenceApplyFailure(error: .validationFailed("Неоднозначный маршрут до VPN-сервера при переподключении: \(desc).")))
        case .invalidTarget:
            return .failure(CoexistenceApplyFailure(error: .validationFailed("Некорректный внешний адрес VPN-сервера (\(normPeer.canonical)).")))
        }

        // 2. Reconfigure interface ONLY if IP or MTU changed.
        let ifaceChanged = previousPolicy?.interfaceName != newPolicy.interfaceName
            || previousPolicy?.ipv4Address != newPolicy.ipv4Address
            || previousPolicy?.ipv6Address != newPolicy.ipv6Address
            || previousPolicy?.mtu != newPolicy.mtu
        if ifaceChanged {
            if case .failure(let err) = executor.configureInterface(
                name: ifname,
                ipv4: newPolicy.ipv4Address,
                ipv6: newPolicy.ipv6Address,
                peerAddress: newPolicy.peerAddress,
                mtu: newPolicy.mtu
            ) {
                return .failure(CoexistenceApplyFailure(error: err))
            }
            if let postIfErr = verifyPrimaryAndGatewayUnchanged(ifname: ifname, peerAddress: newPolicy.peerAddress, baselineGatewayPath: baselineGatewayPath) {
                return .failure(CoexistenceApplyFailure(error: postIfErr))
            }
        }

        let liveAddrs = executor.interfaceAddresses(for: ifname)
        let ifaceIP4 = newPolicy.ipv4Address ?? liveAddrs.ipv4.first
        let ifaceIP6 = newPolicy.ipv6Address ?? liveAddrs.ipv6.first
        let linuxExecForID = executor as? LinuxCoexistenceSystemExecutor
        let hostID = linuxExecForID?.currentHostIdentity()
        let ifIdx = linuxExecForID?.interfaceIndex(for: ifname)
        let routeTableName = (linuxExecForID != nil) ? "main" : nil

        func makeReconnectEntry(
            kind: HelperJournalEntryKind,
            family: String,
            target: String,
            expectedState: String,
            gateway: String?,
            existedBefore: Bool,
            phase: HelperJournalPhase,
            initialDNSBaseline: LinuxDNSBaselineSnapshot? = nil
        ) -> HelperNetworkJournalEntry {
            HelperNetworkJournalEntry(
                sessionID: sessionID,
                ownerUID: UInt32(ownerUID),
                interfaceName: ifname,
                interfaceIPv4: ifaceIP4,
                interfaceIPv6: ifaceIP6,
                gateway: gateway,
                family: family,
                kind: kind,
                target: target,
                expectedState: expectedState,
                existedBefore: existedBefore,
                phase: phase.rawValue,
                interfaceIndex: ifIdx,
                networkNamespaceID: hostID?.networkNamespaceID,
                bootID: hostID?.bootID,
                routeTable: (kind == .route) ? routeTableName : nil,
                dnsDefaultRoute: (kind == .splitDNS && linuxExecForID != nil) ? false : nil,
                initialDNSBaseline: initialDNSBaseline
            )
        }

        // 3. Determine owned applied entries and compute minimal diff.
        let existingEntries = journal.entries(for: sessionID)
        let ownedRouteEntries = existingEntries.filter {
            $0.kind == .route && !$0.existedBefore && $0.ownerUID == UInt32(ownerUID)
                && $0.phase != HelperJournalPhase.removed.rawValue
        }
        let ownedRouteTargets = Set(ownedRouteEntries.map { "\($0.family)|\($0.target)" })

        let desiredRoutes: [(cidr: String, family: RouteAddressFamily)]
        switch plannedRoutes(policy: newPolicy, snapshot: preRoutes) {
        case .success(let routes): desiredRoutes = routes
        case .failure(let error): return .failure(CoexistenceApplyFailure(error: error))
        }
        let protectRoutes = executor.supportsServerRoutePriority && newPolicy.routingMode == .serverRoutesOnly
        var protectionCommitted = false
        if protectRoutes {
            if case .failure(let error) = executor.stageServerRouteProtection(sessionID: sessionID, routes: desiredRoutes.map { $0.cidr }, interfaceName: ifname) {
                return .failure(CoexistenceApplyFailure(error: error))
            }
        }
        defer {
            if protectRoutes { executor.finishServerRouteProtection(sessionID: sessionID, commit: protectionCommitted) }
        }
        let desiredRouteKeys = Set(desiredRoutes.map { "\($0.family.rawValue)|\($0.cidr)" })

        var warnings: [String] = []
        var addedInTransition: [(cidr: String, family: RouteAddressFamily)] = []

        func rollbackTransitionAdditions() -> [String] {
            var tw: [String] = []
            for added in addedInTransition.reversed() {
                if let entry = journal.entries(for: sessionID).first(where: { $0.kind == .route && $0.target == added.cidr && $0.family == added.family.rawValue }) {
                    tw.append(contentsOf: rollbackSingleRouteEntry(entry, ownerUID: ownerUID))
                }
            }
            return tw
        }

        // 4. Add ONLY new routes (keeping shared routes continuously installed).
        for item in desiredRoutes {
            if isCancelled() {
                warnings.append(contentsOf: rollbackTransitionAdditions())
                return .failure(CoexistenceApplyFailure(error: .userCancelled, warnings: warnings))
            }
            let key = "\(item.family.rawValue)|\(item.cidr)"
            if ownedRouteTargets.contains(key) {
                if executor.supportsServerRoutePriority && newPolicy.routingMode == .serverRoutesOnly {
                    let match = preRoutes.matchSystemRoutes(forCanonicalCIDR: item.cidr, family: item.family)
                    if !match.matches.contains(where: { $0.interfaceName == ifname }) {
                        if case .failure(let error) = installRoute(item, policy: newPolicy, interfaceName: ifname) {
                            warnings.append(contentsOf: rollbackTransitionAdditions())
                            return .failure(CoexistenceApplyFailure(error: error, warnings: warnings))
                        }
                    }
                }
                continue // Shared route stays untouched!
            }
            let preMatch = preRoutes.matchSystemRoutes(forCanonicalCIDR: item.cidr, family: item.family)
            if let preexisting = preMatch.matches.first(where: { $0.interfaceName == ifname }) {
                if case .failure(let jErr) = journal.append(makeReconnectEntry(
                    kind: .route,
                    family: item.family.rawValue,
                    target: item.cidr,
                    expectedState: ifname,
                    gateway: preexisting.gateway,
                    existedBefore: true,
                    phase: .preexisting
                )) {
                    warnings.append(contentsOf: rollbackTransitionAdditions())
                    return .failure(CoexistenceApplyFailure(error: jErr, warnings: warnings))
                }
                continue
            }

            if case .failure(let jErr) = journal.append(makeReconnectEntry(
                kind: .route,
                family: item.family.rawValue,
                target: item.cidr,
                expectedState: ifname,
                gateway: nil,
                existedBefore: false,
                phase: .pending
            )) {
                warnings.append(contentsOf: rollbackTransitionAdditions())
                return .failure(CoexistenceApplyFailure(error: jErr, warnings: warnings))
            }

            if case .failure(let err) = installRoute(item, policy: newPolicy, interfaceName: ifname) {
                if let checkSnap = executor.routeTableSnapshot() {
                    let checkMatch = checkSnap.matchSystemRoutes(forCanonicalCIDR: item.cidr, family: item.family)
                    let onIface = checkMatch.matches.filter { $0.interfaceName == ifname }
                    if checkMatch.unparseableCount == 0 && onIface.isEmpty {
                        if case .failure(let remErr) = journal.remove(sessionID: sessionID, kind: .route, target: item.cidr) {
                            warnings.append("Не удалось закрыть pending-запись для \(item.cidr): \(remErr.displayMessage)")
                        }
                    } else {
                        warnings.append("После ошибки addRoute при переподключении исход для \(item.cidr) не подтверждён; запись сохранена как pending.")
                    }
                } else {
                    warnings.append("Не удалось перечитать таблицу маршрутов после ошибки addRoute при переподключении для \(item.cidr); запись сохранена как pending.")
                }
                warnings.append(contentsOf: rollbackTransitionAdditions())
                return .failure(CoexistenceApplyFailure(error: .unknown("Не удалось добавить маршрут \(item.cidr) при переподключении: \(err.displayMessage)"), warnings: warnings))
            }

            guard let postAddSnapshot = executor.routeTableSnapshot() else {
                warnings.append(contentsOf: rollbackTransitionAdditions())
                return .failure(CoexistenceApplyFailure(error: .unknown("Не удалось подтвердить маршрут \(item.cidr) при переподключении (таблица недоступна)."), warnings: warnings))
            }
            let postAddMatch = postAddSnapshot.matchSystemRoutes(forCanonicalCIDR: item.cidr, family: item.family)
            let onIface = postAddMatch.matches.filter { $0.interfaceName == ifname }
            guard postAddMatch.unparseableCount == 0, onIface.count == 1 else {
                warnings.append(contentsOf: rollbackTransitionAdditions())
                return .failure(CoexistenceApplyFailure(error: .unknown("Не удалось однозначно подтвердить маршрут \(item.cidr) при переподключении."), warnings: warnings))
            }
            let addedEntry = onIface[0]
            if case .failure(let jErr) = journal.updateEntry(sessionID: sessionID, kind: .route, target: item.cidr, mutate: { e in
                e = e.updating(phase: HelperJournalPhase.applied.rawValue, gateway: addedEntry.gateway, preserveExistingGateway: false)
            }) {
                warnings.append(contentsOf: rollbackTransitionAdditions())
                return .failure(CoexistenceApplyFailure(error: jErr, warnings: warnings))
            }
            addedInTransition.append(item)

            if let pathErr = verifyPrimaryAndGatewayUnchanged(ifname: ifname, peerAddress: newPolicy.peerAddress, baselineGatewayPath: baselineGatewayPath) {
                warnings.append(contentsOf: rollbackTransitionAdditions())
                return .failure(CoexistenceApplyFailure(error: pathErr, warnings: warnings))
            }
        }

        // 5. Update Split DNS ONLY if desired state changed.
        let serviceKey = Self.dnsServiceKey(for: sessionID)
        if let linuxExec = executor as? LinuxCoexistenceSystemExecutor {
            linuxExec.registerInterface(ifname, forServiceKey: serviceKey)
        }
        let wantsDNS = !newPolicy.dnsServers.isEmpty && !newPolicy.splitDNSDomains.isEmpty
        let existingDNSEntry = existingEntries.first { $0.kind == .splitDNS && $0.target == serviceKey && !$0.existedBefore }
        let desiredDNSState = wantsDNS ? expectedDNSStateString(servers: newPolicy.dnsServers, domains: newPolicy.splitDNSDomains) : nil
        if let desiredDNSState, existingDNSEntry?.expectedState != desiredDNSState {
            if let existingDNSEntry {
                warnings.append(contentsOf: rollbackSingleDNSEntry(existingDNSEntry))
            }
            var capturedBaseline: LinuxDNSBaselineSnapshot? = nil
            if let linuxExec = executor as? LinuxCoexistenceSystemExecutor {
                switch linuxExec.captureDNSBaseline(serviceKey: serviceKey) {
                case .success(let snap):
                    capturedBaseline = snap
                case .failure(let baseErr):
                    warnings.append(contentsOf: rollbackTransitionAdditions())
                    return .failure(CoexistenceApplyFailure(error: baseErr, warnings: warnings))
                }
            }
            if case .failure(let jErr) = journal.append(makeReconnectEntry(
                kind: .splitDNS,
                family: "dns",
                target: serviceKey,
                expectedState: desiredDNSState,
                gateway: nil,
                existedBefore: false,
                phase: .pending,
                initialDNSBaseline: capturedBaseline
            )) {
                warnings.append(contentsOf: rollbackTransitionAdditions())
                return .failure(CoexistenceApplyFailure(error: jErr, warnings: warnings))
            }
            if case .failure(let err) = executor.setSplitDNS(serviceKey: serviceKey, servers: newPolicy.dnsServers, matchDomains: newPolicy.splitDNSDomains) {
                // LNX-06 / AUD-LNX-05 / AUD4-LNX-04: Only remove pending DNS entry if confirmed absent or restored to baseline.
                if let linuxExec = executor as? LinuxCoexistenceSystemExecutor {
                    switch linuxExec.confirmDNSRestored(ifname: ifname, baseline: capturedBaseline) {
                    case .confirmedAbsent, .confirmedRestored:
                        _ = journal.remove(sessionID: sessionID, kind: .splitDNS, target: serviceKey)
                    case .mismatch(let msg), .unknown(let msg):
                        warnings.append("\(msg) Запись сохранена как pending.")
                    }
                } else {
                    if case .success(nil) = executor.readSplitDNS(serviceKey: serviceKey) {
                        _ = journal.remove(sessionID: sessionID, kind: .splitDNS, target: serviceKey)
                    } else {
                        warnings.append("После сбоя обновления Split DNS состояние не подтверждено; запись сохранена как pending.")
                    }
                }
                warnings.append(contentsOf: rollbackTransitionAdditions())
                return .failure(CoexistenceApplyFailure(error: .unknown("Не удалось обновить Split DNS при переподключении: \(err.displayMessage)"), warnings: warnings))
            }
            switch executor.readSplitDNS(serviceKey: serviceKey) {
            case .success(.some(let actual)) where expectedDNSStateString(servers: actual.servers, domains: actual.matchDomains) == desiredDNSState:
                break
            case .success:
                warnings.append(contentsOf: rollbackTransitionAdditions())
                return .failure(CoexistenceApplyFailure(error: .unknown("Не удалось подтвердить состояние Split DNS после переподключения."), warnings: warnings))
            case .failure(let err):
                warnings.append(contentsOf: rollbackTransitionAdditions())
                return .failure(CoexistenceApplyFailure(error: err, warnings: warnings))
            }
            if case .failure(let jErr) = journal.updatePhase(sessionID: sessionID, kind: .splitDNS, target: serviceKey, phase: HelperJournalPhase.applied.rawValue) {
                warnings.append(contentsOf: rollbackTransitionAdditions())
                return .failure(CoexistenceApplyFailure(error: jErr, warnings: warnings))
            }
        }

        // 6. Now safely remove obsolete owned routes & DNS entries (after new entries are verified).
        for entry in ownedRouteEntries.reversed() {
            let key = "\(entry.family)|\(entry.target)"
            if !desiredRouteKeys.contains(key) {
                warnings.append(contentsOf: rollbackSingleRouteEntry(entry, ownerUID: ownerUID))
            }
        }
        if !wantsDNS, let existingDNSEntry {
            warnings.append(contentsOf: rollbackSingleDNSEntry(existingDNSEntry))
        }

        // 7. Final snapshot verification.
        if let postErr = verifyPrimaryAndGatewayUnchanged(ifname: ifname, peerAddress: newPolicy.peerAddress, baselineGatewayPath: baselineGatewayPath) {
            return .failure(CoexistenceApplyFailure(error: postErr, warnings: warnings))
        }
        // AUD-LNX-06: Post-reconnect kernel route lookup verification under owner UID.
        if let linuxExec = executor as? LinuxCoexistenceSystemExecutor {
            let postConflicts = linuxExec.checkPolicyRoutingCompatibility(
                ownInterface: ifname,
                peerAddress: newPolicy.peerAddress,
                userUID: UInt32(ownerUID),
                includeProbeDestinations: newPolicy.allIncludeRoutes,
                excludeProbeDestinations: newPolicy.allExcludeRoutes,
                dnsServers: newPolicy.dnsServers,
                isCancelled: isCancelled
            )
            if !postConflicts.isEmpty {
                let summary = postConflicts.map(\.detail).joined(separator: " ")
                return .failure(CoexistenceApplyFailure(error: .validationFailed("Проверка маршрутизации ядра после переподключения не пройдена: \(summary)"), warnings: warnings))
            }
        }
        if isCancelled() {
            return .failure(CoexistenceApplyFailure(error: .userCancelled, warnings: warnings))
        }
        if let error = verifyServerRoutePriority(policy: newPolicy, interfaceName: ifname, installedRoutes: desiredRoutes.map { $0.cidr }) {
            warnings.append(contentsOf: rollback(sessionID: sessionID, ownerUID: ownerUID))
            return .failure(CoexistenceApplyFailure(error: error, warnings: warnings))
        }
        if protectRoutes, case .failure(let error) = executor.applyServerDNSSuffix(sessionID: sessionID, interfaceName: ifname, suffix: newPolicy.dnsSearchDomain, domains: newPolicy.splitDNSDomains) {
            warnings.append(error.displayMessage)
            if case .failure(let restoreError) = executor.restoreServerDNSSuffix(sessionID: sessionID) {
                warnings.append(restoreError.displayMessage)
            }
        }
        protectionCommitted = true
        return .success((appliedPolicy: newPolicy, warnings: warnings))
    }

    private func plannedRoutes(policy: ComputedSessionPolicy, snapshot: RouteTableSnapshot) -> Result<[(cidr: String, family: RouteAddressFamily)], VPNError> {
        let routes = policy.allIncludeRoutes + policy.dnsServerRoutes
        let planned = executor.supportsServerRoutePriority && policy.routingMode == .serverRoutesOnly
            ? ServerRoutePriority.plan(policy: policy, snapshot: snapshot) : .success(routes)
        return planned.map { $0.map { ($0, $0.contains(":") ? .ipv6 : .ipv4) } }
    }

    private func installRoute(_ route: (cidr: String, family: RouteAddressFamily), policy: ComputedSessionPolicy, interfaceName: String) -> Result<Void, VPNError> {
        if executor.supportsServerRoutePriority && policy.routingMode == .serverRoutesOnly {
            return executor.addPreferredServerRoute(cidr: route.cidr, family: route.family, interfaceName: interfaceName)
        }
        return executor.addRoute(cidr: route.cidr, family: route.family, interfaceName: interfaceName)
    }

    private func verifyServerRoutePriority(policy: ComputedSessionPolicy, interfaceName: String, installedRoutes: [String]) -> VPNError? {
        guard executor.supportsServerRoutePriority, policy.routingMode == .serverRoutesOnly else { return nil }
        guard let snapshot = executor.routeTableSnapshot() else {
            return .networkError("Не удалось подтвердить маршруты OpenConnect.")
        }
        for route in policy.allIncludeRoutes + policy.dnsServerRoutes {
            if case .failure(let error) = snapshot.verifyIncludeNetwork(route, expectedInterface: interfaceName, excluding: policy.allExcludeRoutes) {
                return error
            }
        }
        for route in installedRoutes {
            guard let address = route.split(separator: "/").first else { continue }
            if case .failure(let error) = executor.verifyServerRoute(destination: String(address), interfaceName: interfaceName) {
                return error
            }
        }
        return nil
    }

    private func verifyPrimaryAndGatewayUnchanged(
        ifname: String,
        peerAddress: String?,
        baselineGatewayPath: RouteTableSnapshot.EffectiveRouteMatch?
    ) -> VPNError? {
        guard let snap = executor.routeTableSnapshot() else {
            return .unknown("Не удалось выполнить повторную проверку таблицы маршрутов после настройки интерфейса.")
        }
        if snap.hasDefaultRoute(forInterface: ifname, ipv6: false) {
            return .validationFailed("Интерфейс \(ifname) захватил основной маршрут IPv4; применение остановлено.")
        }
        if snap.hasDefaultRoute(forInterface: ifname, ipv6: true) {
            return .validationFailed("Интерфейс \(ifname) захватил основной маршрут IPv6; применение остановлено.")
        }
        guard let rawPeer = peerAddress,
              !rawPeer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let normPeer = SessionPolicyCalculator.normalizeIPAddress(rawPeer) else {
            return .validationFailed("В совместном режиме отсутствует или некорректен внешний адрес VPN-сервера.")
        }
        switch snap.resolveEffectiveRoute(forDestination: normPeer.canonical) {
        case .missing:
            return .validationFailed("Путь до внешнего адреса VPN-сервера (\(normPeer.canonical)) потерян; применение остановлено.")
        case .ambiguous(let candidates):
            let desc = candidates.map { "\($0.interfaceName)/\($0.gateway)" }.joined(separator: ", ")
            return .validationFailed("Путь до VPN-сервера (\(normPeer.canonical)) стал неоднозначным: \(desc); применение остановлено.")
        case .invalidTarget:
            return .validationFailed("Некорректный внешний адрес VPN-сервера (\(normPeer.canonical)).")
        case .resolved(let livePath):
            if livePath.interfaceName == ifname {
                return .validationFailed("Путь к VPN-серверу (\(normPeer.canonical)) направлен через собственный туннель \(ifname); возможна петля маршрутизации.")
            }
            if let baseline = baselineGatewayPath {
                if livePath.family != baseline.family
                    || livePath.interfaceName != baseline.interfaceName
                    || livePath.gateway != baseline.gateway
                    || livePath.prefixLength != baseline.prefixLength {
                    return .validationFailed("Путь к VPN-серверу (\(normPeer.canonical)) изменился (\(baseline.interfaceName)/\(baseline.gateway)/\(baseline.prefixLength) → \(livePath.interfaceName)/\(livePath.gateway)/\(livePath.prefixLength)); требуется повторная проверка политики.")
                }
            }
        }
        return nil
    }

    /// VPN-13 / SEC-02 / SEC-09: Rolls back ONLY verified journal-owned entries in reverse order.
    @discardableResult
    public func rollback(sessionID: UUID, ownerUID: uid_t?) -> [String] {
        if let loadErr = journal.loadError {
            return ["Журнал операций недоступен для безопасного отката: \(loadErr.displayMessage)"]
        }
        let entries = journal.entries(for: sessionID).reversed()
        var warnings: [String] = []
        if case .failure(let error) = executor.restoreServerDNSSuffix(sessionID: sessionID) {
            warnings.append(error.displayMessage)
        }
        guard !entries.isEmpty else {
            if warnings.isEmpty { executor.releaseServerRouteProtection(sessionID: sessionID) }
            return warnings
        }

        for entry in entries {
            if let ownerUID, entry.ownerUID != UInt32(ownerUID) {
                warnings.append("Пропущена чужая запись журнала для \(entry.target)")
                continue
            }
            if entry.existedBefore || entry.phase == HelperJournalPhase.preexisting.rawValue || entry.phase == HelperJournalPhase.removed.rawValue {
                if case .failure(let remErr) = journal.remove(sessionID: entry.sessionID, kind: entry.kind, target: entry.target) {
                    warnings.append("Не удалось закрыть запись журнала для \(entry.target): \(remErr.displayMessage)")
                }
                continue
            }

            switch entry.kind {
            case .splitDNS:
                warnings.append(contentsOf: rollbackSingleDNSEntry(entry))
            case .route:
                warnings.append(contentsOf: rollbackSingleRouteEntry(entry, ownerUID: ownerUID))
            }
        }
        if warnings.isEmpty {
            executor.releaseServerRouteProtection(sessionID: sessionID)
        }
        return warnings
    }

    /// Once the explicitly stopped tunnel has closed, its packet guard is no
    /// longer needed. Retry DNS restoration if the adapter disappeared.
    public func finishManualDisconnect(sessionID: UUID) {
        _ = executor.restoreServerDNSSuffix(sessionID: sessionID)
        executor.releaseServerRouteProtection(sessionID: sessionID)
    }

    /// AUD4-LNX-03: Strict identity verification for Linux journal entries. Missing required fields
    /// (including legacy journal entries without bootID/netns/ifindex/routeTable) MUST defer deletion.
    private func verifyLinuxEntryIdentity(_ entry: HelperNetworkJournalEntry) -> String? {
        guard let linuxExec = executor as? LinuxCoexistenceSystemExecutor else { return nil }
        guard let savedBoot = entry.bootID, !savedBoot.isEmpty else {
            return "В журнале отсутствует boot_id для \(entry.target); автоматическая очистка пропущена."
        }
        guard let savedNetns = entry.networkNamespaceID, !savedNetns.isEmpty else {
            return "В журнале отсутствует networkNamespaceID для \(entry.target); автоматическая очистка пропущена."
        }
        guard let savedIfIndex = entry.interfaceIndex else {
            return "В журнале отсутствует ifindex интерфейса \(entry.interfaceName) для \(entry.target); автоматическая очистка пропущена."
        }
        if entry.kind == .route {
            guard let savedTable = entry.routeTable, !savedTable.isEmpty, savedTable == "main" else {
                return "В журнале отсутствует или отличается таблица маршрута (\(entry.routeTable ?? "nil")) для \(entry.target); очистка пропущена."
            }
        }
        let liveID = linuxExec.currentHostIdentity()
        guard let liveBoot = liveID.bootID, savedBoot == liveBoot else {
            return "ОС перезагружена или boot_id недоступен; автоматическая очистка \(entry.target) пропущена."
        }
        guard let liveNetns = liveID.networkNamespaceID, savedNetns == liveNetns else {
            return "Сетевое пространство имён изменилось или недоступно; автоматическая очистка \(entry.target) пропущена."
        }
        guard let liveIfIndex = linuxExec.interfaceIndex(for: entry.interfaceName), savedIfIndex == liveIfIndex else {
            return "Интерфейс \(entry.interfaceName) отсутствует или его ifindex переиспользован; очистка \(entry.target) пропущена."
        }
        return nil
    }

    private func rollbackSingleDNSEntry(_ entry: HelperNetworkJournalEntry) -> [String] {
        var warnings: [String] = []
        if let idErr = verifyLinuxEntryIdentity(entry) {
            warnings.append(idErr)
            return warnings
        }
        if let linuxExec = executor as? LinuxCoexistenceSystemExecutor {
            linuxExec.restoreInterfaceMappingIfAbsent(entry.interfaceName, forServiceKey: entry.target)
            switch linuxExec.readResolvedLinkStateEx(serviceKey: entry.target) {
            case .unknown(let reason):
                warnings.append("Не удалось проверить Split DNS \(entry.target): \(reason). Запись сохранена в журнале.")
            case .confirmedAbsent:
                if case .failure(let remErr) = journal.remove(sessionID: entry.sessionID, kind: entry.kind, target: entry.target) {
                    warnings.append("Не удалось удалить запись журнала DNS \(entry.target): \(remErr.displayMessage)")
                }
            case .present(let current):
                // AUD4-LNX-04: Confirm empty/restored strictly against initial baseline including DefaultRoute.
                switch linuxExec.confirmDNSRestored(ifname: entry.interfaceName, baseline: entry.initialDNSBaseline) {
                case .confirmedAbsent, .confirmedRestored:
                    if case .failure(let remErr) = journal.remove(sessionID: entry.sessionID, kind: entry.kind, target: entry.target) {
                        warnings.append("Не удалось удалить запись журнала DNS \(entry.target): \(remErr.displayMessage)")
                    }
                    return warnings
                case .mismatch, .unknown:
                    break
                }
                let currentState = expectedDNSStateString(servers: current.dnsServers, domains: current.routeOnlyDomains)
                if current.defaultRoute != false || !current.searchDomains.isEmpty || currentState != entry.expectedState {
                    warnings.append("Запись DNS \(entry.target) изменена извне (searchDomains/defaultRoute/servers); полный revert пропущен и запись сохранена.")
                    return warnings
                }
                if case .failure(let phaseErr) = journal.updatePhase(sessionID: entry.sessionID, kind: entry.kind, target: entry.target, phase: HelperJournalPhase.removing.rawValue) {
                    warnings.append("Не удалось зафиксировать фазу removing для Split DNS \(entry.target): \(phaseErr.displayMessage). Удаление пропущено.")
                    return warnings
                }
                if case .failure(let err) = linuxExec.safeRevertIfOwned(
                    ifname: entry.interfaceName,
                    expectedServers: current.dnsServers,
                    expectedRouteDomains: current.routeOnlyDomains,
                    expectedSearchDomains: [],
                    expectedDefaultRoute: false,
                    initialBaseline: entry.initialDNSBaseline
                ) {
                    warnings.append("Не удалось удалить Split DNS \(entry.target): \(err.displayMessage)")
                    return warnings
                }
                switch linuxExec.confirmDNSRestored(ifname: entry.interfaceName, baseline: entry.initialDNSBaseline) {
                case .confirmedAbsent, .confirmedRestored:
                    if case .failure(let remErr) = journal.remove(sessionID: entry.sessionID, kind: entry.kind, target: entry.target) {
                        warnings.append("Не удалось удалить запись журнала DNS \(entry.target): \(remErr.displayMessage)")
                    }
                case .mismatch(let msg), .unknown(let msg):
                    warnings.append("\(msg) Запись сохранена в журнале.")
                }
            }
            return warnings
        }
        switch executor.readSplitDNS(serviceKey: entry.target) {
        case .failure(let readErr):
            warnings.append("Не удалось проверить Split DNS \(entry.target): \(readErr.displayMessage). Запись сохранена в журнале.")
        case .success(nil):
            if case .failure(let remErr) = journal.remove(sessionID: entry.sessionID, kind: entry.kind, target: entry.target) {
                warnings.append("Не удалось удалить запись журнала DNS \(entry.target): \(remErr.displayMessage)")
            }
        case .success(.some(let current)):
            let currentState = expectedDNSStateString(servers: current.servers, domains: current.matchDomains)
            if currentState != entry.expectedState {
                warnings.append("Запись DNS \(entry.target) была изменена извне; удаление пропущено.")
                return warnings
            }
            if case .failure(let phaseErr) = journal.updatePhase(sessionID: entry.sessionID, kind: entry.kind, target: entry.target, phase: HelperJournalPhase.removing.rawValue) {
                warnings.append("Не удалось зафиксировать фазу removing для Split DNS \(entry.target): \(phaseErr.displayMessage). Удаление пропущено.")
                return warnings
            }
            if case .failure(let err) = executor.removeSplitDNS(serviceKey: entry.target) {
                warnings.append("Не удалось удалить Split DNS \(entry.target): \(err.displayMessage)")
                return warnings
            }
            switch executor.readSplitDNS(serviceKey: entry.target) {
            case .success(nil):
                if case .failure(let remErr) = journal.remove(sessionID: entry.sessionID, kind: entry.kind, target: entry.target) {
                    warnings.append("Не удалось удалить запись журнала DNS \(entry.target): \(remErr.displayMessage)")
                }
            case .success(.some):
                warnings.append("Запись Split DNS \(entry.target) всё ещё присутствует после удаления; запись сохранена в журнале.")
            case .failure(let verifyErr):
                warnings.append("Не удалось подтвердить удаление Split DNS \(entry.target): \(verifyErr.displayMessage). Запись сохранена в журнале.")
            }
        }
        return warnings
    }

    private func rollbackSingleRouteEntry(_ entry: HelperNetworkJournalEntry, ownerUID: uid_t?) -> [String] {
        var warnings: [String] = []
        guard let family = RouteAddressFamily(rawValue: entry.family) else {
            warnings.append("Неизвестное семейство адреса в журнале для \(entry.target); удаление пропущено.")
            return warnings
        }
        // AUD2-02 (T23) & SEC-02 (T12): Fresh route table snapshot immediately before EVERY deletion.
        guard let currentRoutes = executor.routeTableSnapshot() else {
            warnings.append("Таблица маршрутов недоступна; удаление маршрута \(entry.target) пропущено и запись сохранена.")
            return warnings
        }

        // AUD3-01: Normalize macOS shorthand routes and never treat unparseable entries as proof of absence.
        let matchResult = currentRoutes.matchSystemRoutes(forCanonicalCIDR: entry.target, family: family)
        let matching = matchResult.matches
        if matching.isEmpty {
            if matchResult.unparseableCount > 0 {
                warnings.append("В таблице маршрутов есть неразобранные записи (\(matchResult.unparseableCount)); отсутствие \(entry.target) не подтверждено, запись сохранена в журнале.")
                return warnings
            }
            if case .failure(let remErr) = journal.remove(sessionID: entry.sessionID, kind: entry.kind, target: entry.target) {
                warnings.append("Не удалось закрыть запись журнала для \(entry.target): \(remErr.displayMessage)")
            }
            return warnings
        }

        let hasRecordedIdentity = !(entry.interfaceIPv4?.isEmpty ?? true) || !(entry.interfaceIPv6?.isEmpty ?? true)
        guard hasRecordedIdentity else {
            warnings.append("В журнале отсутствуют идентификационные адреса интерфейса \(entry.interfaceName); удаление маршрута \(entry.target) пропущено.")
            return warnings
        }
        if let idErr = verifyLinuxEntryIdentity(entry) {
            warnings.append(idErr)
            return warnings
        }
        let liveAddrs = executor.interfaceAddresses(for: entry.interfaceName)
        if liveAddrs.ipv4.isEmpty && liveAddrs.ipv6.isEmpty {
            warnings.append("Интерфейс \(entry.interfaceName) отсутствует или не имеет адресов; удаление маршрута \(entry.target) пропущено.")
            return warnings
        }
        if let exp4 = entry.interfaceIPv4, !exp4.isEmpty, !liveAddrs.ipv4.contains(exp4) {
            warnings.append("Интерфейс \(entry.interfaceName) переиспользован с другим IP; удаление маршрута \(entry.target) остановлено.")
            return warnings
        }
        if let exp6 = entry.interfaceIPv6, !exp6.isEmpty, !liveAddrs.ipv6.contains(exp6) {
            warnings.append("Интерфейс \(entry.interfaceName) переиспользован с другим IPv6; удаление маршрута \(entry.target) остановлено.")
            return warnings
        }
        if matching.contains(where: { $0.interfaceName != entry.interfaceName }) {
            warnings.append("Маршрут \(entry.target) изменён другим клиентом; удаление остановлено.")
            return warnings
        }
        if let recordedGW = entry.gateway, !recordedGW.isEmpty {
            if matching.contains(where: { $0.gateway != recordedGW }) {
                warnings.append("Шлюз маршрута \(entry.target) изменился (ожидался \(recordedGW)); удаление остановлено.")
                return warnings
            }
        }
        if entry.phase == HelperJournalPhase.pending.rawValue && (entry.gateway?.isEmpty ?? true) {
            warnings.append("Незавершённая (pending) запись маршрута \(entry.target) не подтверждена; удаление пропущено и запись сохранена.")
            return warnings
        }

        if case .failure(let phaseErr) = journal.updatePhase(sessionID: entry.sessionID, kind: entry.kind, target: entry.target, phase: HelperJournalPhase.removing.rawValue) {
            warnings.append("Не удалось зафиксировать фазу removing для маршрута \(entry.target): \(phaseErr.displayMessage). Удаление пропущено.")
            return warnings
        }
        if case .failure(let err) = executor.deleteRoute(cidr: entry.target, family: family, interfaceName: entry.interfaceName) {
            // AUD4-LNX-06: Independent post-failure snapshot check; never drop journal on uncertain outcome.
            if let checkSnap = executor.routeTableSnapshot() {
                let checkMatch = checkSnap.matchSystemRoutes(forCanonicalCIDR: entry.target, family: family)
                let stillThere = checkMatch.matches.contains { e in
                    e.interfaceName == entry.interfaceName
                        && ((entry.gateway?.isEmpty ?? true) || e.gateway == entry.gateway)
                }
                if !stillThere && checkMatch.unparseableCount == 0 {
                    warnings.append("Команда удаления \(entry.target) вернула ошибку (\(err.displayMessage)), но независимый снимок подтверждает отсутствие маршрута.")
                    if case .failure(let remErr) = journal.remove(sessionID: entry.sessionID, kind: entry.kind, target: entry.target) {
                        warnings.append("Не удалось удалить запись журнала для \(entry.target): \(remErr.displayMessage)")
                    }
                    return warnings
                }
            }
            warnings.append("Не удалось удалить маршрут \(entry.target): \(err.displayMessage); запись сохранена в журнале.")
            return warnings
        }
        // AUD2-08 (T26) & AUD3-01: Re-read route table using system shorthand normalization before closing journal.
        guard let afterDeleteRoutes = executor.routeTableSnapshot() else {
            warnings.append("Не удалось подтвердить удаление маршрута \(entry.target) (таблица недоступна); запись сохранена в журнале.")
            return warnings
        }
        let afterMatch = afterDeleteRoutes.matchSystemRoutes(forCanonicalCIDR: entry.target, family: family)
        let stillPresent = afterMatch.matches.contains { e in
            e.interfaceName == entry.interfaceName
                && ((entry.gateway?.isEmpty ?? true) || e.gateway == entry.gateway)
        }
        if stillPresent {
            warnings.append("Маршрут \(entry.target) всё ещё присутствует после удаления; запись сохранена в журнале.")
            return warnings
        }
        if afterMatch.unparseableCount > 0 {
            warnings.append("После удаления \(entry.target) остались неразобранные записи маршрутов (\(afterMatch.unparseableCount)); запись сохранена в журнале.")
            return warnings
        }
        if case .failure(let remErr) = journal.remove(sessionID: entry.sessionID, kind: entry.kind, target: entry.target) {
            warnings.append("Не удалось удалить запись журнала для \(entry.target): \(remErr.displayMessage)")
        }
        return warnings
    }

    /// VPN-14: Recovers abandoned network journal entries left by a crashed helper instance.
    @discardableResult
    public func recoverAbandonedJournalEntries() -> [String] {
        if let loadErr = journal.loadError {
            return ["Не удалось восстановить журнал операций: \(loadErr.displayMessage)"]
        }
        let sessionIDs = Array(Set(journal.allEntries().map(\.sessionID)))
        var allWarnings: [String] = []
        for sid in sessionIDs {
            allWarnings.append(contentsOf: rollback(sessionID: sid, ownerUID: nil))
        }
        return allWarnings
    }

    private func expectedDNSStateString(servers: [String], domains: [String]) -> String {
        let s = servers.joined(separator: ",")
        let d = domains.joined(separator: ",")
        return "servers=\(s);domains=\(d)"
    }
}
