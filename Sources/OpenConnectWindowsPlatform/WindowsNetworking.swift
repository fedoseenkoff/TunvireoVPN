import Foundation
import OpenConnectCore
import CWindowsPlatform

// MARK: - Native JSON DTOs from CWindowsPlatform IP Helper wrappers

public struct WindowsAdapterInfo: Codable, Equatable, Sendable {
    public let guid: String
    public let luid: UInt64
    public let ifIndex: UInt32
    public let mtu: UInt32
    public let up: Bool
    public let friendlyName: String
    public let ipv4: [String]
    public let ipv6: [String]

    public init(guid: String, luid: UInt64, ifIndex: UInt32, mtu: UInt32, up: Bool, friendlyName: String, ipv4: [String], ipv6: [String]) {
        self.guid = guid
        self.luid = luid
        self.ifIndex = ifIndex
        self.mtu = mtu
        self.up = up
        self.friendlyName = friendlyName
        self.ipv4 = ipv4
        self.ipv6 = ipv6
    }
}

public struct WindowsRouteRow: Codable, Equatable, Sendable {
    public let guid: String
    public let luid: UInt64
    public let ifIndex: UInt32
    public let family: String
    public let prefix: String
    public let prefixLength: Int
    public let nextHop: String
    public let metric: UInt32

    public init(guid: String, luid: UInt64, ifIndex: UInt32, family: String, prefix: String, prefixLength: Int, nextHop: String, metric: UInt32) {
        self.guid = guid
        self.luid = luid
        self.ifIndex = ifIndex
        self.family = family
        self.prefix = prefix
        self.prefixLength = prefixLength
        self.nextHop = nextHop
        self.metric = metric
    }

    public var destinationCIDR: String {
        "\(prefix)/\(prefixLength)"
    }
}

public struct WindowsAdapterDNSRow: Codable, Equatable, Sendable {
    public let guid: String
    public let luid: UInt64
    public let ifIndex: UInt32
    public let dnsSuffix: String
    public let nameservers: [String]

    public init(guid: String, luid: UInt64, ifIndex: UInt32, dnsSuffix: String, nameservers: [String]) {
        self.guid = guid
        self.luid = luid
        self.ifIndex = ifIndex
        self.dnsSuffix = dnsSuffix
        self.nameservers = nameservers
    }
}

public struct WindowsBestRouteInfo: Codable, Equatable, Sendable {
    public let guid: String
    public let luid: UInt64
    public let ifIndex: UInt32
    public let prefix: String
    public let prefixLength: Int
    public let nextHop: String

    public init(guid: String, luid: UInt64, ifIndex: UInt32, prefix: String, prefixLength: Int, nextHop: String) {
        self.guid = guid
        self.luid = luid
        self.ifIndex = ifIndex
        self.prefix = prefix
        self.prefixLength = prefixLength
        self.nextHop = nextHop
    }
}

// MARK: - Route & DNS Inspectors (snapshot-testable)

public final class WindowsRouteInspector: RouteTableInspecting, Sendable {
    private let jsonProvider: @Sendable () -> Data?

    public init(jsonProvider: @escaping @Sendable () -> Data? = {
        var ptr: UnsafeMutablePointer<CChar>?
        guard oc_win_net_list_routes_json(&ptr) == OC_WIN_OK, let ptr else { return nil }
        defer { oc_win_free(ptr) }
        return Data(String(cString: ptr).utf8)
    }) {
        self.jsonProvider = jsonProvider
    }

    public static func parse(jsonData: Data) -> RouteTableSnapshot? {
        guard let rows = try? JSONDecoder().decode([WindowsRouteRow].self, from: jsonData) else { return nil }
        let entries: [RouteEntry] = rows.compactMap { row in
            let family: RouteAddressFamily = (row.family == "ipv6") ? .ipv6 : .ipv4
            // Use GUID as stable adapter identity (never localized FriendlyName).
            let ifaceID = row.guid.isEmpty ? "luid:\(row.luid)" : row.guid
            return RouteEntry(
                destination: row.destinationCIDR,
                gateway: row.nextHop,
                flags: "metric:\(row.metric)",
                interfaceName: ifaceID,
                addressFamily: family,
                metric: Int(row.metric)
            )
        }
        return RouteTableSnapshot(entries: entries)
    }

    public func snapshot() -> RouteTableSnapshot? {
        guard let data = jsonProvider() else { return nil }
        return Self.parse(jsonData: data)
    }
}

public final class WindowsDNSInspector: DNSConfigInspecting, Sendable {
    private let jsonProvider: @Sendable () -> Data?

    public init(jsonProvider: @escaping @Sendable () -> Data? = {
        var ptr: UnsafeMutablePointer<CChar>?
        guard oc_win_net_list_dns_json(&ptr) == OC_WIN_OK, let ptr else { return nil }
        defer { oc_win_free(ptr) }
        return Data(String(cString: ptr).utf8)
    }) {
        self.jsonProvider = jsonProvider
    }

    public static func parse(jsonData: Data) -> [DNSResolverEntry]? {
        guard let rows = try? JSONDecoder().decode([WindowsAdapterDNSRow].self, from: jsonData) else { return nil }
        return rows.map { row in
            let ifaceID = row.guid.isEmpty ? "luid:\(row.luid)" : row.guid
            let domains = row.dnsSuffix.isEmpty ? [] : [row.dnsSuffix]
            return DNSResolverEntry(
                nameservers: row.nameservers,
                searchDomains: domains,
                matchDomain: nil,
                interfaceName: ifaceID,
                isScoped: !row.nameservers.isEmpty,
                isMDNS: false,
                order: nil,
                interfaceIndex: Int(row.ifIndex),
                linuxDefaultRoute: nil,
                hasLinuxDefaultRouteState: false
            )
        }
    }

    public func resolvers() -> [DNSResolverEntry]? {
        guard let data = jsonProvider() else { return nil }
        return Self.parse(jsonData: data)
    }
}

// MARK: - NRPT Manager (typed input only, fixed trusted powershell.exe)

public struct WindowsNRPTRuleRecord: Codable, Equatable, Sendable {
    public let sessionID: UUID
    public let namespace: String
    public let nameServers: [String]
    public let commentTag: String

    public init(sessionID: UUID, namespace: String, nameServers: [String]) {
        self.sessionID = sessionID
        self.namespace = namespace.hasPrefix(".") ? namespace : ".\(namespace)"
        self.nameServers = nameServers
        self.commentTag = "TunvireoVPN:\(sessionID.uuidString)"
    }
}

public protocol WindowsNRPTManaging: Sendable {
    func addRule(_ rule: WindowsNRPTRuleRecord) -> Result<Void, VPNError>
    func removeRule(_ rule: WindowsNRPTRuleRecord) -> Result<Void, VPNError>
    func readRules(sessionID: UUID) -> Result<[WindowsNRPTRuleRecord], VPNError>
    func removeRules(sessionID: UUID) -> Result<Void, VPNError>
}

public extension WindowsNRPTManaging {
    func readRules(sessionID: UUID) -> Result<[WindowsNRPTRuleRecord], VPNError> {
        .success([])
    }
    func removeRules(sessionID: UUID) -> Result<Void, VPNError> {
        .success(())
    }
}

public final class WindowsNRPTManager: WindowsNRPTManaging, Sendable {
    private static let powerShellPath = #"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"#
    private let timeoutMs: UInt32

    public init(timeoutMs: UInt32 = 10_000) {
        self.timeoutMs = timeoutMs
    }

    /// Strict RFC 1035 validation prevents any command injection into typed PowerShell arguments.
    public static func isValidNamespace(_ raw: String) -> Bool {
        let stripped = raw.hasPrefix(".") ? String(raw.dropFirst()) : raw
        return SessionPolicyCalculator.normalizeDNSDomain(stripped) != nil
    }

    public func addRule(_ rule: WindowsNRPTRuleRecord) -> Result<Void, VPNError> {
        guard Self.isValidNamespace(rule.namespace),
              !rule.nameServers.isEmpty,
              rule.nameServers.allSatisfy({ SessionPolicyCalculator.normalizeIPAddress($0) != nil }) else {
            return .failure(.validationFailed("Некорректные параметры правила NRPT: \(rule.namespace)"))
        }
        let nsList = rule.nameServers.map { "'\($0)'" }.joined(separator: ",")
        let cmd = "-NoProfile -NonInteractive -Command \"Add-DnsClientNrptRule -Namespace '\(rule.namespace)' -NameServers @(\(nsList)) -Comment '\(rule.commentTag)' -ErrorAction Stop\""
        var exitCode: UInt32 = 1
        let rc = oc_win_exec_trusted(Self.powerShellPath, cmd, timeoutMs, &exitCode, nil, nil)
        guard rc == OC_WIN_OK, exitCode == 0 else {
            return .failure(.networkError("Не удалось добавить правило NRPT для \(rule.namespace) (rc=\(rc), exit=\(exitCode))"))
        }
        return .success(())
    }

    public func removeRule(_ rule: WindowsNRPTRuleRecord) -> Result<Void, VPNError> {
        // Delete ONLY rules whose exact Comment matches our session tag (never wipe all NRPT rules).
        let cmd = "-NoProfile -NonInteractive -Command \"Get-DnsClientNrptRule -ErrorAction Stop | Where-Object { $_.Comment -eq '\(rule.commentTag)' -and ($_.Namespace -contains '\(rule.namespace)') } | Remove-DnsClientNrptRule -Force -ErrorAction Stop\""
        var exitCode: UInt32 = 1
        let rc = oc_win_exec_trusted(Self.powerShellPath, cmd, timeoutMs, &exitCode, nil, nil)
        guard rc == OC_WIN_OK, exitCode == 0 else {
            return .failure(.networkError("Не удалось удалить правило NRPT для \(rule.namespace) (rc=\(rc), exit=\(exitCode))"))
        }
        return .success(())
    }

    public func readRules(sessionID: UUID) -> Result<[WindowsNRPTRuleRecord], VPNError> {
        struct Row: Decodable {
            let namespaces: [String]
            let servers: [String]
        }
        let tag = "TunvireoVPN:\(sessionID)"
        let command = "-NoProfile -NonInteractive -Command \"$ErrorActionPreference='Stop'; $rows = @(Get-DnsClientNrptRule | Where-Object { $_.Comment -eq '\(tag)' } | ForEach-Object { [pscustomobject]@{ namespaces=@($_.Namespace); servers=@($_.NameServers -split '[,; ]+' | Where-Object { $_ }) } }); ConvertTo-Json -InputObject $rows -Compress\""
        var exitCode: UInt32 = 1
        var output: UnsafeMutablePointer<CChar>?
        let rc = oc_win_exec_trusted(Self.powerShellPath, command, timeoutMs, &exitCode, &output, nil)
        defer { if let output { oc_win_free(output) } }
        guard rc == OC_WIN_OK, exitCode == 0, let output,
              let rows = try? JSONDecoder().decode([Row].self, from: Data(String(cString: output).utf8)) else {
            return .failure(.networkError("Не удалось прочитать правила NRPT для текущей сессии."))
        }
        return .success(rows.flatMap { row in
            row.namespaces.map { WindowsNRPTRuleRecord(sessionID: sessionID, namespace: $0, nameServers: row.servers) }
        })
    }

    public func removeRules(sessionID: UUID) -> Result<Void, VPNError> {
        let tag = "TunvireoVPN:\(sessionID)"
        let command = "-NoProfile -NonInteractive -Command \"$ErrorActionPreference='Stop'; Get-DnsClientNrptRule | Where-Object { $_.Comment -eq '\(tag)' } | Remove-DnsClientNrptRule -Force\""
        var exitCode: UInt32 = 1
        let rc = oc_win_exec_trusted(Self.powerShellPath, command, timeoutMs, &exitCode, nil, nil)
        guard rc == OC_WIN_OK, exitCode == 0 else {
            return .failure(.networkError("Не удалось удалить DNS-правила сессии (rc=\(rc), exit=\(exitCode))."))
        }
        return .success(())
    }
}

// MARK: - Windows Network Mutation Journal (intent-before-mutation, zero secrets)

public enum WindowsJournalOpKind: String, Codable, Sendable {
    case routeAdd
    case addressAdd
    case interfaceDNS
    case nrptRule
    case dnsSuffix
}

public enum WindowsJournalEntryPhase: String, Codable, Sendable {
    case pending
    case applied
    case removing
}

public struct WindowsNetworkJournalEntry: Codable, Equatable, Sendable {
    public let id: UUID
    public let sessionID: UUID
    public let ownerSID: String
    public let adapterGUID: String
    public let adapterLUID: UInt64
    public let kind: WindowsJournalOpKind
    public let target: String
    public let prefixLength: Int?
    public let nextHop: String?
    public let values: [String]
    public let verified: Bool
    public let createdAt: Date
    public let phase: String
    public let previousValues: [String]
    public let appliedValues: [String]

    private enum CodingKeys: String, CodingKey {
        case id, sessionID, ownerSID, adapterGUID, adapterLUID, kind, target
        case prefixLength, nextHop, values, verified, createdAt
        case phase, previousValues, appliedValues
    }

    public init(
        id: UUID = UUID(),
        sessionID: UUID,
        ownerSID: String,
        adapterGUID: String,
        adapterLUID: UInt64,
        kind: WindowsJournalOpKind,
        target: String,
        prefixLength: Int? = nil,
        nextHop: String? = nil,
        values: [String] = [],
        verified: Bool = false,
        createdAt: Date = Date(),
        phase: String? = nil,
        previousValues: [String] = [],
        appliedValues: [String] = []
    ) {
        self.id = id
        self.sessionID = sessionID
        self.ownerSID = ownerSID
        self.adapterGUID = adapterGUID
        self.adapterLUID = adapterLUID
        self.kind = kind
        self.target = target
        self.prefixLength = prefixLength
        self.nextHop = nextHop
        self.values = values
        self.verified = verified
        self.createdAt = createdAt
        self.phase = phase ?? (verified ? WindowsJournalEntryPhase.applied.rawValue : WindowsJournalEntryPhase.pending.rawValue)
        self.previousValues = previousValues
        self.appliedValues = appliedValues
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        sessionID = try c.decode(UUID.self, forKey: .sessionID)
        ownerSID = try c.decode(String.self, forKey: .ownerSID)
        adapterGUID = try c.decode(String.self, forKey: .adapterGUID)
        adapterLUID = try c.decode(UInt64.self, forKey: .adapterLUID)
        kind = try c.decode(WindowsJournalOpKind.self, forKey: .kind)
        target = try c.decode(String.self, forKey: .target)
        prefixLength = try c.decodeIfPresent(Int.self, forKey: .prefixLength)
        nextHop = try c.decodeIfPresent(String.self, forKey: .nextHop)
        values = try c.decodeIfPresent([String].self, forKey: .values) ?? []
        verified = try c.decodeIfPresent(Bool.self, forKey: .verified) ?? false
        createdAt = try c.decodeIfPresent(Date.self, forKey: .createdAt) ?? Date()
        phase = try c.decodeIfPresent(String.self, forKey: .phase) ?? (verified ? WindowsJournalEntryPhase.applied.rawValue : WindowsJournalEntryPhase.pending.rawValue)
        previousValues = try c.decodeIfPresent([String].self, forKey: .previousValues) ?? []
        appliedValues = try c.decodeIfPresent([String].self, forKey: .appliedValues) ?? []
    }

    public func updating(phase newPhase: WindowsJournalEntryPhase, verified newVerified: Bool? = nil) -> WindowsNetworkJournalEntry {
        WindowsNetworkJournalEntry(
            id: id, sessionID: sessionID, ownerSID: ownerSID,
            adapterGUID: adapterGUID, adapterLUID: adapterLUID,
            kind: kind, target: target, prefixLength: prefixLength,
            nextHop: nextHop, values: values, verified: newVerified ?? verified,
            createdAt: createdAt, phase: newPhase.rawValue,
            previousValues: previousValues, appliedValues: appliedValues
        )
    }
}

public final class WindowsNetworkJournalStore: @unchecked Sendable {
    private let lock = NSLock()
    private let filePath: String?
    private let systemOnly: Bool
    private var entries: [WindowsNetworkJournalEntry] = []
    private var storedLoadError: VPNError?

    public var loadError: VPNError? {
        lock.lock()
        defer { lock.unlock() }
        return storedLoadError
    }

    public init(filePath: String? = WindowsPlatformPaths.defaultNetworkJournalPath(), systemOnly: Bool = true) {
        self.filePath = filePath
        self.systemOnly = systemOnly
        if let filePath {
            var ptr: UnsafeMutablePointer<UInt8>?
            var len: Int = 0
            let rc = oc_win_read_file_bounded(filePath, 4 * 1024 * 1024, &ptr, &len)
            if rc == OC_WIN_ERR_NOT_FOUND {
                self.entries = []
                self.storedLoadError = nil
            } else if rc == OC_WIN_OK, let ptr {
                defer { oc_win_free(ptr) }
                do {
                    self.entries = try JSONDecoder().decode([WindowsNetworkJournalEntry].self, from: Data(bytes: ptr, count: len))
                    self.storedLoadError = nil
                } catch {
                    self.entries = []
                    self.storedLoadError = .unknown("Сетевой журнал повреждён и не будет перезаписан: \(error.localizedDescription)")
                }
            } else {
                self.entries = []
                self.storedLoadError = .unknown("Не удалось прочитать сетевой журнал службы (код \(rc))")
            }
        }
    }

    public func allEntries() -> [WindowsNetworkJournalEntry] {
        lock.lock()
        defer { lock.unlock() }
        return entries
    }

    public func recordIntent(_ entry: WindowsNetworkJournalEntry) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        if let err = storedLoadError { return .failure(err) }
        var candidate = entries
        candidate.append(entry)
        switch persistLocked(candidate) {
        case .success:
            entries = candidate
            return .success(())
        case .failure(let err):
            return .failure(err)
        }
    }

    public func markVerified(id: UUID) -> Result<Void, VPNError> {
        updatePhase(id: id, phase: .applied, verified: true)
    }

    public func updatePhase(id: UUID, phase: WindowsJournalEntryPhase, verified: Bool? = nil) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        if let err = storedLoadError { return .failure(err) }
        guard let idx = entries.firstIndex(where: { $0.id == id }) else {
            return .success(())
        }
        var candidate = entries
        candidate[idx] = candidate[idx].updating(phase: phase, verified: verified)
        switch persistLocked(candidate) {
        case .success:
            entries = candidate
            return .success(())
        case .failure(let err):
            return .failure(err)
        }
    }

    public func replaceEntry(id: UUID, with replacement: WindowsNetworkJournalEntry) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        if let err = storedLoadError { return .failure(err) }
        var candidate = entries
        if let idx = candidate.firstIndex(where: { $0.id == id }) {
            candidate[idx] = replacement
        } else {
            candidate.append(replacement)
        }
        switch persistLocked(candidate) {
        case .success:
            entries = candidate
            return .success(())
        case .failure(let err):
            return .failure(err)
        }
    }

    public func removeEntry(id: UUID) -> Result<Void, VPNError> {
        lock.lock()
        defer { lock.unlock() }
        if let err = storedLoadError { return .failure(err) }
        let candidate = entries.filter { $0.id != id }
        switch persistLocked(candidate) {
        case .success:
            entries = candidate
            return .success(())
        case .failure(let err):
            return .failure(err)
        }
    }

    private func persistLocked(_ snapshot: [WindowsNetworkJournalEntry]) -> Result<Void, VPNError> {
        guard let filePath else { return .success(()) }
        let dir = (filePath as NSString).deletingLastPathComponent
        guard oc_win_ensure_restricted_dir(dir, systemOnly ? 1 : 0) == OC_WIN_OK else {
            return .failure(.unknown("Не удалось подготовить каталог сетевого журнала службы"))
        }
        let data: Data
        do {
            data = try JSONEncoder().encode(snapshot)
        } catch {
            return .failure(.unknown("Ошибка кодирования сетевого журнала: \(error.localizedDescription)"))
        }
        var detail = oc_win_io_error_detail()
        let rc = data.withUnsafeBytes { raw -> Int32 in
            oc_win_write_file_atomic_ex(filePath, raw.baseAddress?.assumingMemoryBound(to: UInt8.self), raw.count, systemOnly ? 1 : 0, &detail)
        }
        guard rc == OC_WIN_OK else {
            return .failure(.unknown(WindowsPlatformPaths.formatAtomicWriteError("сетевого журнала", rc: rc, detail: detail)))
        }
        return .success(())
    }
}

// MARK: - Windows Network Executor & HelperNetworkApplierProtocol (W07)

public struct WindowsInterfaceDNSSettings: Equatable, Sendable {
    public let nameservers: [String]
    public let searchDomains: [String]

    public init(nameservers: [String], searchDomains: [String]) {
        self.nameservers = nameservers
        self.searchDomains = searchDomains
    }
}

public struct WindowsRollbackTimings: Equatable, Sendable {
    public let routesMs: Int
    public let nrptMs: Int
    public let interfaceDNSMs: Int
    public let dnsSuffixMs: Int
    public let totalMs: Int
}

public protocol WindowsIPHelperOperations: Sendable {
    func listAdapters() -> [WindowsAdapterInfo]?
    func listRoutes() -> Result<[WindowsRouteRow], VPNError>
    func addAddress(luid: UInt64, ip: String, prefixLength: Int) -> Result<Void, VPNError>
    func setMTU(luid: UInt64, ipv6: Bool, mtu: Int) -> Result<Void, VPNError>
    func bestRoute(destinationIP: String) -> WindowsBestRouteInfo?
    func addRoute(luid: UInt64, prefix: String, prefixLength: Int, nextHop: String, metric: UInt32) -> Result<Void, VPNError>
    func deleteRoute(luid: UInt64, prefix: String, prefixLength: Int, nextHop: String) -> Result<Void, VPNError>
    func setInterfaceDNS(guid: String, nameservers: [String], searchDomains: [String], ipv6: Bool) -> Result<Void, VPNError>
    func getInterfaceDNS(guid: String, ipv6: Bool) -> Result<WindowsInterfaceDNSSettings, VPNError>
    func clearInterfaceDNS(guid: String, ipv6: Bool) -> Result<Void, VPNError>
    func getInterfaceDNSSuffix(guid: String) -> (domain: String, searchList: String)?
    func setInterfaceDNSSuffix(guid: String, domain: String, searchList: String) -> Result<Void, VPNError>
}

public extension WindowsIPHelperOperations {
    func getInterfaceDNSSuffix(guid: String) -> (domain: String, searchList: String)? { nil }
    func setInterfaceDNSSuffix(guid: String, domain: String, searchList: String) -> Result<Void, VPNError> { .success(()) }
}

public struct LiveWindowsIPHelperOperations: WindowsIPHelperOperations {
    public init() {}

    public func listAdapters() -> [WindowsAdapterInfo]? {
        var ptr: UnsafeMutablePointer<CChar>?
        guard oc_win_net_list_adapters_json(&ptr) == OC_WIN_OK, let ptr else { return nil }
        defer { oc_win_free(ptr) }
        return try? JSONDecoder().decode([WindowsAdapterInfo].self, from: Data(String(cString: ptr).utf8))
    }

    public func listRoutes() -> Result<[WindowsRouteRow], VPNError> {
        var ptr: UnsafeMutablePointer<CChar>?
        let rc = oc_win_net_list_routes_json(&ptr)
        guard rc == OC_WIN_OK, let ptr else {
            return .failure(.networkError("Не удалось перечислить маршруты Windows (rc=\(rc))"))
        }
        defer { oc_win_free(ptr) }
        do {
            return .success(try JSONDecoder().decode([WindowsRouteRow].self, from: Data(String(cString: ptr).utf8)))
        } catch {
            return .failure(.networkError("Не удалось разобрать таблицу маршрутов Windows: \(error.localizedDescription)"))
        }
    }

    public func addAddress(luid: UInt64, ip: String, prefixLength: Int) -> Result<Void, VPNError> {
        let rc = oc_win_net_add_address(luid, ip, UInt8(prefixLength))
        return rc == OC_WIN_OK ? .success(()) : .failure(.networkError("CreateUnicastIpAddressEntry failed (rc=\(rc))"))
    }

    public func setMTU(luid: UInt64, ipv6: Bool, mtu: Int) -> Result<Void, VPNError> {
        let rc = oc_win_net_set_mtu(luid, ipv6 ? 6 : 4, UInt32(mtu))
        return rc == OC_WIN_OK ? .success(()) : .failure(.networkError("SetIpInterfaceEntry MTU failed (rc=\(rc))"))
    }

    public func bestRoute(destinationIP: String) -> WindowsBestRouteInfo? {
        var ptr: UnsafeMutablePointer<CChar>?
        guard oc_win_net_best_route_json(destinationIP, &ptr) == OC_WIN_OK, let ptr else { return nil }
        defer { oc_win_free(ptr) }
        return try? JSONDecoder().decode(WindowsBestRouteInfo.self, from: Data(String(cString: ptr).utf8))
    }

    public func addRoute(luid: UInt64, prefix: String, prefixLength: Int, nextHop: String, metric: UInt32) -> Result<Void, VPNError> {
        let rc = oc_win_net_add_route(luid, prefix, UInt8(prefixLength), nextHop, metric)
        return rc == OC_WIN_OK ? .success(()) : .failure(.networkError("CreateIpForwardEntry2 failed (rc=\(rc))"))
    }

    public func deleteRoute(luid: UInt64, prefix: String, prefixLength: Int, nextHop: String) -> Result<Void, VPNError> {
        let rc = oc_win_net_delete_route(luid, prefix, UInt8(prefixLength), nextHop)
        return rc == OC_WIN_OK ? .success(()) : .failure(.networkError("DeleteIpForwardEntry2 failed (rc=\(rc))"))
    }

    public func setInterfaceDNS(guid: String, nameservers: [String], searchDomains: [String], ipv6: Bool) -> Result<Void, VPNError> {
        let rc = oc_win_net_set_interface_dns(guid, nameservers.joined(separator: ","), searchDomains.joined(separator: ","), ipv6 ? 1 : 0)
        return rc == OC_WIN_OK ? .success(()) : .failure(.networkError("SetInterfaceDnsSettings failed (rc=\(rc))"))
    }

    public func getInterfaceDNS(guid: String, ipv6: Bool) -> Result<WindowsInterfaceDNSSettings, VPNError> {
        var nsPtr: UnsafeMutablePointer<CChar>?
        var searchPtr: UnsafeMutablePointer<CChar>?
        let rc = oc_win_net_get_interface_dns(guid, ipv6 ? 1 : 0, &nsPtr, &searchPtr)
        guard rc == OC_WIN_OK, let nsPtr, let searchPtr else {
            return .failure(.networkError("GetInterfaceDnsSettings failed (rc=\(rc))"))
        }
        defer {
            oc_win_free(nsPtr)
            oc_win_free(searchPtr)
        }
        let seps = CharacterSet(charactersIn: ",; ").union(.whitespacesAndNewlines)
        let ns = String(cString: nsPtr).components(separatedBy: seps).filter { !$0.isEmpty }
        let search = String(cString: searchPtr).components(separatedBy: seps).filter { !$0.isEmpty }
        return .success(WindowsInterfaceDNSSettings(nameservers: ns, searchDomains: search))
    }

    public func clearInterfaceDNS(guid: String, ipv6: Bool) -> Result<Void, VPNError> {
        let rc = oc_win_net_clear_interface_dns(guid, ipv6 ? 1 : 0)
        return rc == OC_WIN_OK ? .success(()) : .failure(.networkError("Clear interface DNS failed (rc=\(rc))"))
    }

    public func getInterfaceDNSSuffix(guid: String) -> (domain: String, searchList: String)? {
        var suffix: UnsafeMutablePointer<CChar>?
        var search: UnsafeMutablePointer<CChar>?
        guard oc_win_net_get_interface_dns_suffix(guid, &suffix, &search) == OC_WIN_OK,
              let suffix, let search else { return nil }
        defer {
            oc_win_free(suffix)
            oc_win_free(search)
        }
        return (String(cString: suffix), String(cString: search))
    }

    public func setInterfaceDNSSuffix(guid: String, domain: String, searchList: String) -> Result<Void, VPNError> {
        let rc = oc_win_net_set_interface_dns_suffix(guid, domain, searchList)
        return rc == OC_WIN_OK ? .success(()) : .failure(.networkError("Set interface DNS suffix failed (rc=\(rc))"))
    }
}

public final class WindowsCoexistenceExecutor: HelperNetworkApplierProtocol, @unchecked Sendable {
    private let ipHelper: WindowsIPHelperOperations
    private let nrpt: WindowsNRPTManaging
    private let timingsLock = NSLock()
    private var storedLastRollbackTimings: WindowsRollbackTimings?
    public let journal: WindowsNetworkJournalStore

    public var lastRollbackTimings: WindowsRollbackTimings? {
        timingsLock.lock()
        defer { timingsLock.unlock() }
        return storedLastRollbackTimings
    }

    public init(
        ipHelper: WindowsIPHelperOperations = LiveWindowsIPHelperOperations(),
        nrpt: WindowsNRPTManaging = WindowsNRPTManager(),
        journal: WindowsNetworkJournalStore = WindowsNetworkJournalStore()
    ) {
        self.ipHelper = ipHelper
        self.nrpt = nrpt
        self.journal = journal
    }

    public func applyPolicy(
        sessionID: UUID,
        owner: SessionOwnerIdentity,
        policy: ComputedSessionPolicy
    ) -> Result<Void, HelperNetworkApplyFailure> {
        if let loadErr = journal.loadError {
            return .failure(HelperNetworkApplyFailure(error: loadErr))
        }
        guard case .windowsSID(let sid) = owner else {
            return .failure(HelperNetworkApplyFailure(error: .validationFailed("Windows executor requires windowsSID owner identity")))
        }
        guard let adapters = ipHelper.listAdapters() else {
            return .failure(HelperNetworkApplyFailure(error: .networkError("Не удалось перечислить сетевые адаптеры Windows")))
        }
        guard let ifname = policy.interfaceName,
              let adapter = adapters.first(where: { $0.guid.caseInsensitiveCompare(ifname) == .orderedSame || $0.friendlyName == ifname }) else {
            return .failure(HelperNetworkApplyFailure(error: .networkError("Целевой адаптер Wintun не найден: \(policy.interfaceName ?? "nil")")))
        }

        // Assign tunnel IPv4/IPv6 addresses and MTU on the Wintun adapter (no vpnc-script on Windows).
        if let ipv4 = policy.ipv4Address, !ipv4.isEmpty, !adapter.ipv4.contains(ipv4) {
            if case .failure(let err) = ipHelper.addAddress(luid: adapter.luid, ip: ipv4, prefixLength: 32) {
                return .failure(HelperNetworkApplyFailure(error: err))
            }
        }
        var hasIPv6 = false
        if let ipv6 = policy.ipv6Address, !ipv6.isEmpty {
            hasIPv6 = true
            let cleanV6 = ipv6.split(separator: "/").first.map(String.init) ?? ipv6
            if !adapter.ipv6.contains(cleanV6) {
                if case .failure(let err) = ipHelper.addAddress(luid: adapter.luid, ip: cleanV6, prefixLength: 128) {
                    return .failure(HelperNetworkApplyFailure(error: err))
                }
            }
        }
        if let mtu = policy.mtu, (576...9000).contains(mtu) {
            if case .failure(let err) = ipHelper.setMTU(luid: adapter.luid, ipv6: false, mtu: mtu) {
                return .failure(HelperNetworkApplyFailure(error: err))
            }
            if hasIPv6 {
                if case .failure(let err) = ipHelper.setMTU(luid: adapter.luid, ipv6: true, mtu: mtu) {
                    return .failure(HelperNetworkApplyFailure(error: err))
                }
            }
        }

        // Apply include routes + optional DNS host routes (and gateway/exclude bypass routes for full-tunnel serverDefault).
        var tunnelRoutes = policy.allIncludeRoutes + policy.dnsServerRoutes
        var bypassedPeerCIDR: String? = nil
        if !policy.routingMode.isCoexistence {
            let fullTunnelV4 = (policy.ipv4Address.map { !$0.isEmpty } ?? false)
                && (policy.ipv4Includes.isEmpty || policy.ipv4Includes.contains("0.0.0.0/0"))
            let fullTunnelV6 = (policy.ipv6Address.map { !$0.isEmpty } ?? false)
                && (policy.ipv6Includes.isEmpty || policy.ipv6Includes.contains("::/0"))

            if (fullTunnelV4 || fullTunnelV6),
               let rawPeer = policy.peerAddress?.trimmingCharacters(in: .whitespacesAndNewlines),
               !rawPeer.isEmpty,
               let normPeer = SessionPolicyCalculator.normalizeIPAddress(rawPeer),
               let best = ipHelper.bestRoute(destinationIP: normPeer.canonical),
               best.luid != adapter.luid {
                let peerIsV6 = (normPeer.family == .ipv6)
                let peerPlen = peerIsV6 ? 128 : 32
                bypassedPeerCIDR = "\(normPeer.canonical)/\(peerPlen)"
                let peerEntry = WindowsNetworkJournalEntry(
                    sessionID: sessionID,
                    ownerSID: sid,
                    adapterGUID: best.guid,
                    adapterLUID: best.luid,
                    kind: .routeAdd,
                    target: normPeer.canonical,
                    prefixLength: peerPlen,
                    nextHop: best.nextHop
                )
                if case .failure(let jerr) = journal.recordIntent(peerEntry) {
                    let w = rollbackSession(sessionID: sessionID, owner: owner)
                    return .failure(HelperNetworkApplyFailure(error: jerr, warnings: w))
                }
                if case .failure(let rerr) = ipHelper.addRoute(luid: best.luid, prefix: normPeer.canonical, prefixLength: peerPlen, nextHop: best.nextHop, metric: 1) {
                    let w = rollbackSession(sessionID: sessionID, owner: owner)
                    return .failure(HelperNetworkApplyFailure(error: rerr, warnings: w))
                }
                if case .failure(let merr) = journal.markVerified(id: peerEntry.id) {
                    let w = rollbackSession(sessionID: sessionID, owner: owner)
                    return .failure(HelperNetworkApplyFailure(error: merr, warnings: w))
                }

                for exc in policy.allExcludeRoutes where exc.contains(":") == peerIsV6 {
                    let eParts = exc.split(separator: "/", maxSplits: 1)
                    guard eParts.count == 2, let ePlen = Int(eParts[1]) else { continue }
                    let ePrefix = String(eParts[0])
                    let excEntry = WindowsNetworkJournalEntry(
                        sessionID: sessionID,
                        ownerSID: sid,
                        adapterGUID: best.guid,
                        adapterLUID: best.luid,
                        kind: .routeAdd,
                        target: ePrefix,
                        prefixLength: ePlen,
                        nextHop: best.nextHop
                    )
                    if case .failure(let jerr) = journal.recordIntent(excEntry) {
                        let w = rollbackSession(sessionID: sessionID, owner: owner)
                        return .failure(HelperNetworkApplyFailure(error: jerr, warnings: w))
                    }
                    if case .failure(let rerr) = ipHelper.addRoute(luid: best.luid, prefix: ePrefix, prefixLength: ePlen, nextHop: best.nextHop, metric: 1) {
                        let w = rollbackSession(sessionID: sessionID, owner: owner)
                        return .failure(HelperNetworkApplyFailure(error: rerr, warnings: w))
                    }
                    if case .failure(let merr) = journal.markVerified(id: excEntry.id) {
                        let w = rollbackSession(sessionID: sessionID, owner: owner)
                        return .failure(HelperNetworkApplyFailure(error: merr, warnings: w))
                    }
                }
            }

            if fullTunnelV4 && !tunnelRoutes.contains("0.0.0.0/0") {
                tunnelRoutes.append("0.0.0.0/0")
            }
            if fullTunnelV6 && !tunnelRoutes.contains("::/0") {
                tunnelRoutes.append("::/0")
            }
        }

        if let bypassedPeerCIDR {
            tunnelRoutes.removeAll { $0 == bypassedPeerCIDR }
        }

        for cidr in tunnelRoutes {
            let parts = cidr.split(separator: "/", maxSplits: 1)
            guard parts.count == 2, let plen = Int(parts[1]) else {
                let w = rollbackSession(sessionID: sessionID, owner: owner)
                return .failure(HelperNetworkApplyFailure(error: .validationFailed("Некорректный CIDR маршрута: \(cidr)"), warnings: w))
            }
            let prefix = String(parts[0])
            let entry = WindowsNetworkJournalEntry(
                sessionID: sessionID,
                ownerSID: sid,
                adapterGUID: adapter.guid,
                adapterLUID: adapter.luid,
                kind: .routeAdd,
                target: prefix,
                prefixLength: plen,
                nextHop: ""
            )
            if case .failure(let jerr) = journal.recordIntent(entry) {
                let w = rollbackSession(sessionID: sessionID, owner: owner)
                return .failure(HelperNetworkApplyFailure(error: jerr, warnings: w))
            }
            if case .failure(let rerr) = ipHelper.addRoute(luid: adapter.luid, prefix: prefix, prefixLength: plen, nextHop: "", metric: 5) {
                let w = rollbackSession(sessionID: sessionID, owner: owner)
                return .failure(HelperNetworkApplyFailure(error: rerr, warnings: w))
            }
            if case .failure(let merr) = journal.markVerified(id: entry.id) {
                let w = rollbackSession(sessionID: sessionID, owner: owner)
                return .failure(HelperNetworkApplyFailure(error: merr, warnings: w))
            }
        }

        // Apply Split DNS rules via NRPT in coexistence modes (never wipe global DNS).
        if policy.routingMode.isCoexistence && !policy.splitDNSDomains.isEmpty && !policy.dnsServers.isEmpty {
            for domain in policy.splitDNSDomains {
                let rule = WindowsNRPTRuleRecord(sessionID: sessionID, namespace: domain, nameServers: policy.dnsServers)
                let entry = WindowsNetworkJournalEntry(
                    sessionID: sessionID,
                    ownerSID: sid,
                    adapterGUID: adapter.guid,
                    adapterLUID: adapter.luid,
                    kind: .nrptRule,
                    target: rule.namespace,
                    values: rule.nameServers
                )
                if case .failure(let jerr) = journal.recordIntent(entry) {
                    let w = rollbackSession(sessionID: sessionID, owner: owner)
                    return .failure(HelperNetworkApplyFailure(error: jerr, warnings: w))
                }
                if case .failure(let nerr) = nrpt.addRule(rule) {
                    let w = rollbackSession(sessionID: sessionID, owner: owner)
                    return .failure(HelperNetworkApplyFailure(error: nerr, warnings: w))
                }
                if case .failure(let merr) = journal.markVerified(id: entry.id) {
                    let w = rollbackSession(sessionID: sessionID, owner: owner)
                    return .failure(HelperNetworkApplyFailure(error: merr, warnings: w))
                }
            }
        } else if !policy.dnsServers.isEmpty {
            let v4DNS = policy.dnsServers.filter { !$0.contains(":") }
            let v6DNS = policy.dnsServers.filter { $0.contains(":") }
            if !v4DNS.isEmpty {
                let previousV4: WindowsInterfaceDNSSettings
                switch ipHelper.getInterfaceDNS(guid: adapter.guid, ipv6: false) {
                case .success(let prev): previousV4 = prev
                case .failure(let err):
                    let w = rollbackSession(sessionID: sessionID, owner: owner)
                    return .failure(HelperNetworkApplyFailure(error: err, warnings: w))
                }
                let entry = WindowsNetworkJournalEntry(
                    sessionID: sessionID, ownerSID: sid,
                    adapterGUID: adapter.guid, adapterLUID: adapter.luid,
                    kind: .interfaceDNS, target: "ipv4", values: v4DNS,
                    previousValues: [previousV4.nameservers.joined(separator: ","), previousV4.searchDomains.joined(separator: ",")],
                    appliedValues: [v4DNS.joined(separator: ","), policy.splitDNSDomains.joined(separator: ",")]
                )
                if case .failure(let jerr) = journal.recordIntent(entry) {
                    let w = rollbackSession(sessionID: sessionID, owner: owner)
                    return .failure(HelperNetworkApplyFailure(error: jerr, warnings: w))
                }
                if case .failure(let derr) = ipHelper.setInterfaceDNS(guid: adapter.guid, nameservers: v4DNS, searchDomains: policy.splitDNSDomains, ipv6: false) {
                    let w = rollbackSession(sessionID: sessionID, owner: owner)
                    return .failure(HelperNetworkApplyFailure(error: derr, warnings: w))
                }
                if case .failure(let merr) = journal.markVerified(id: entry.id) {
                    let w = rollbackSession(sessionID: sessionID, owner: owner)
                    return .failure(HelperNetworkApplyFailure(error: merr, warnings: w))
                }
            }
            if !v6DNS.isEmpty {
                let previousV6: WindowsInterfaceDNSSettings
                switch ipHelper.getInterfaceDNS(guid: adapter.guid, ipv6: true) {
                case .success(let prev): previousV6 = prev
                case .failure(let err):
                    let w = rollbackSession(sessionID: sessionID, owner: owner)
                    return .failure(HelperNetworkApplyFailure(error: err, warnings: w))
                }
                let entry = WindowsNetworkJournalEntry(
                    sessionID: sessionID, ownerSID: sid,
                    adapterGUID: adapter.guid, adapterLUID: adapter.luid,
                    kind: .interfaceDNS, target: "ipv6", values: v6DNS,
                    previousValues: [previousV6.nameservers.joined(separator: ","), previousV6.searchDomains.joined(separator: ",")],
                    appliedValues: [v6DNS.joined(separator: ","), policy.splitDNSDomains.joined(separator: ",")]
                )
                if case .failure(let jerr) = journal.recordIntent(entry) {
                    let w = rollbackSession(sessionID: sessionID, owner: owner)
                    return .failure(HelperNetworkApplyFailure(error: jerr, warnings: w))
                }
                if case .failure(let derr) = ipHelper.setInterfaceDNS(guid: adapter.guid, nameservers: v6DNS, searchDomains: policy.splitDNSDomains, ipv6: true) {
                    let w = rollbackSession(sessionID: sessionID, owner: owner)
                    return .failure(HelperNetworkApplyFailure(error: derr, warnings: w))
                }
                if case .failure(let merr) = journal.markVerified(id: entry.id) {
                    let w = rollbackSession(sessionID: sessionID, owner: owner)
                    return .failure(HelperNetworkApplyFailure(error: merr, warnings: w))
                }
            }
            if !policy.splitDNSDomains.isEmpty {
                for domain in policy.splitDNSDomains {
                    let rule = WindowsNRPTRuleRecord(sessionID: sessionID, namespace: domain, nameServers: policy.dnsServers)
                    let entry = WindowsNetworkJournalEntry(
                        sessionID: sessionID,
                        ownerSID: sid,
                        adapterGUID: adapter.guid,
                        adapterLUID: adapter.luid,
                        kind: .nrptRule,
                        target: rule.namespace,
                        values: rule.nameServers
                    )
                    if case .failure(let jerr) = journal.recordIntent(entry) {
                        let w = rollbackSession(sessionID: sessionID, owner: owner)
                        return .failure(HelperNetworkApplyFailure(error: jerr, warnings: w))
                    }
                    if case .failure(let nerr) = nrpt.addRule(rule) {
                        let w = rollbackSession(sessionID: sessionID, owner: owner)
                        return .failure(HelperNetworkApplyFailure(error: nerr, warnings: w))
                    }
                    if case .failure(let merr) = journal.markVerified(id: entry.id) {
                        let w = rollbackSession(sessionID: sessionID, owner: owner)
                        return .failure(HelperNetworkApplyFailure(error: merr, warnings: w))
                    }
                }
            }
        }

        return .success(())
    }

    public func rollbackSession(sessionID: UUID, owner: SessionOwnerIdentity) -> [String] {
        if let loadErr = journal.loadError {
            return ["Сетевой журнал недоступен для безопасного отката: \(loadErr.displayMessage)"]
        }
        let targetSID: String?
        if case .windowsSID(let s) = owner { targetSID = s } else { targetSID = nil }
        let sessionEntries = Array(
            journal.allEntries()
                .filter { $0.sessionID == sessionID && (targetSID == nil || $0.ownerSID == targetSID) }
                .reversed()
        )
        return rollbackEntries(sessionEntries)
    }

    public func recoverAbandonedSessions() -> [String] {
        if let loadErr = journal.loadError {
            return ["Сетевой журнал повреждён, автоматическое восстановление пропущено: \(loadErr.displayMessage)"]
        }
        let all = journal.allEntries().reversed()
        return rollbackEntries(Array(all))
    }

    private func rollbackEntries(_ entries: [WindowsNetworkJournalEntry]) -> [String] {
        let totalStart = Date()
        var routesMs = 0
        var nrptMs = 0
        var interfaceDNSMs = 0
        var dnsSuffixMs = 0

        let listedAdapters = ipHelper.listAdapters()
        var cachedRoutesResult: Result<[WindowsRouteRow], VPNError>?
        var warnings: [String] = []
        for entry in entries {
            var ok = true
            let adapterExists: Bool?
            if let listedAdapters {
                adapterExists = listedAdapters.contains(where: {
                    $0.luid == entry.adapterLUID || $0.guid.caseInsensitiveCompare(entry.adapterGUID) == .orderedSame
                })
            } else {
                adapterExists = nil
            }
            switch entry.kind {
            case .routeAdd:
                let t0 = Date()
                defer { routesMs += Int((Date().timeIntervalSince(t0) * 1000.0).rounded()) }
                guard let adapterExists else {
                    warnings.append("Не удалось перечислить адаптеры Windows при откате маршрута (\(entry.target))")
                    ok = false
                    break
                }
                if !adapterExists {
                    ok = true
                } else if let plen = entry.prefixLength {
                    if cachedRoutesResult == nil {
                        cachedRoutesResult = ipHelper.listRoutes()
                    }
                    switch cachedRoutesResult! {
                    case .failure(let err):
                        warnings.append("Route rollback warning (\(entry.target)/\(plen)): \(err.displayMessage)")
                        ok = false
                    case .success(let routes):
                        let expectedNH = Self.normalizeNextHop(entry.nextHop ?? "")
                        let routeExists = routes.contains { row in
                            row.luid == entry.adapterLUID
                                && row.prefixLength == plen
                                && row.prefix.caseInsensitiveCompare(entry.target) == .orderedSame
                                && Self.normalizeNextHop(row.nextHop) == expectedNH
                        }
                        if !routeExists {
                            ok = true
                        } else if case .failure(let err) = ipHelper.deleteRoute(luid: entry.adapterLUID, prefix: entry.target, prefixLength: plen, nextHop: entry.nextHop ?? "") {
                            warnings.append("Route rollback warning (\(entry.target)/\(plen)): \(err.displayMessage)")
                            ok = false
                        }
                    }
                }
            case .nrptRule:
                let t0 = Date()
                defer { nrptMs += Int((Date().timeIntervalSince(t0) * 1000.0).rounded()) }
                let rule = WindowsNRPTRuleRecord(sessionID: entry.sessionID, namespace: entry.target, nameServers: entry.values)
                if case .failure(let err) = nrpt.removeRule(rule) {
                    warnings.append("NRPT rollback warning (\(entry.target)): \(err.displayMessage)")
                    ok = false
                } else {
                    switch nrpt.readRules(sessionID: entry.sessionID) {
                    case .failure(let readErr):
                        warnings.append("NRPT rollback verification warning (\(entry.target)): \(readErr.displayMessage)")
                        ok = false
                    case .success(let remaining):
                        if remaining.contains(where: { $0.namespace.caseInsensitiveCompare(rule.namespace) == .orderedSame }) {
                            warnings.append("NRPT rollback incomplete (\(entry.target)): rule still present")
                            ok = false
                        }
                    }
                }
            case .interfaceDNS:
                let t0 = Date()
                defer { interfaceDNSMs += Int((Date().timeIntervalSince(t0) * 1000.0).rounded()) }
                guard let adapterExists else {
                    warnings.append("Не удалось перечислить адаптеры Windows при откате DNS (\(entry.adapterGUID))")
                    ok = false
                    break
                }
                if !adapterExists {
                    ok = true
                } else {
                    let isV6 = (entry.target == "ipv6")
                    switch ipHelper.getInterfaceDNS(guid: entry.adapterGUID, ipv6: isV6) {
                    case .failure(let readErr):
                        warnings.append("DNS rollback warning (\(entry.adapterGUID)): \(readErr.displayMessage)")
                        ok = false
                    case .success(let current):
                        let appliedNS = Self.normalizeList(entry.appliedValues.first ?? entry.values.joined(separator: ","))
                        let currentNS = Self.normalizeList(current.nameservers.joined(separator: ","))
                        if !appliedNS.isEmpty && currentNS == appliedNS {
                            let prevNS = Self.parseList(entry.previousValues.first ?? "")
                            let prevSearch = Self.parseList(entry.previousValues.dropFirst().first ?? "")
                            if prevNS.isEmpty && prevSearch.isEmpty {
                                if case .failure(let err) = ipHelper.clearInterfaceDNS(guid: entry.adapterGUID, ipv6: isV6) {
                                    warnings.append("DNS rollback warning (\(entry.adapterGUID)): \(err.displayMessage)")
                                    ok = false
                                }
                            } else {
                                if case .failure(let err) = ipHelper.setInterfaceDNS(guid: entry.adapterGUID, nameservers: prevNS, searchDomains: prevSearch, ipv6: isV6) {
                                    warnings.append("DNS rollback warning (\(entry.adapterGUID)): \(err.displayMessage)")
                                    ok = false
                                }
                            }
                        } else {
                            // User or OS modified DNS after our session, or entry was never applied.
                            ok = true
                        }
                    }
                }
            case .dnsSuffix:
                let t0 = Date()
                defer { dnsSuffixMs += Int((Date().timeIntervalSince(t0) * 1000.0).rounded()) }
                guard let adapterExists else {
                    warnings.append("Не удалось перечислить адаптеры Windows при откате DNS-суффикса (\(entry.adapterGUID))")
                    ok = false
                    break
                }
                if !adapterExists {
                    ok = true
                } else if let current = ipHelper.getInterfaceDNSSuffix(guid: entry.adapterGUID) {
                    let prevDomain = entry.previousValues.first ?? ""
                    let prevSearch = entry.previousValues.dropFirst().first ?? ""
                    let appDomain = entry.appliedValues.first ?? ""
                    let appSearch = entry.appliedValues.dropFirst().first ?? ""
                    if Self.suffixMatches(current.domain, current.searchList, appDomain, appSearch) {
                        if case .failure(let err) = ipHelper.setInterfaceDNSSuffix(guid: entry.adapterGUID, domain: prevDomain, searchList: prevSearch) {
                            warnings.append("DNS suffix rollback warning (\(entry.adapterGUID)): \(err.displayMessage)")
                            ok = false
                        }
                    }
                } else {
                    warnings.append("DNS suffix rollback warning (\(entry.adapterGUID)): unable to read current suffix")
                    ok = false
                }
            case .addressAdd:
                break
            }
            if ok {
                if case .failure(let rerr) = journal.removeEntry(id: entry.id) {
                    warnings.append("Journal cleanup warning (\(entry.target)): \(rerr.displayMessage)")
                }
            }
        }
        let totalMs = Int((Date().timeIntervalSince(totalStart) * 1000.0).rounded())
        timingsLock.lock()
        storedLastRollbackTimings = WindowsRollbackTimings(
            routesMs: routesMs, nrptMs: nrptMs,
            interfaceDNSMs: interfaceDNSMs, dnsSuffixMs: dnsSuffixMs, totalMs: totalMs
        )
        timingsLock.unlock()
        return warnings
    }

    private static func parseList(_ s: String) -> [String] {
        let seps = CharacterSet(charactersIn: ",; ").union(.whitespacesAndNewlines)
        return s.components(separatedBy: seps).filter { !$0.isEmpty }
    }

    private static func normalizeList(_ s: String) -> [String] {
        parseList(s).map { $0.lowercased() }
    }

    private static func normalizeNextHop(_ nh: String) -> String {
        let trimmed = nh.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed == "0.0.0.0" || trimmed == "::" { return "" }
        return trimmed.lowercased()
    }

    private static func suffixMatches(_ d1: String, _ s1: String, _ d2: String, _ s2: String) -> Bool {
        d1.caseInsensitiveCompare(d2) == .orderedSame && normalizeList(s1) == normalizeList(s2)
    }
}
