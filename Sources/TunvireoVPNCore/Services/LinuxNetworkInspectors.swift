import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// MARK: - Linux Command Execution Abstraction (shared by GUI & Helper, read-only in Core)

public protocol LinuxCommandExecuting: Sendable {
    func run(executable: String, arguments: [String], timeoutSeconds: TimeInterval) -> BoundedProcessResult
}

public struct LiveLinuxCommandRunner: LinuxCommandExecuting {
    public init() {}

    public func run(executable: String, arguments: [String], timeoutSeconds: TimeInterval = 5.0) -> BoundedProcessResult {
        BoundedProcessRunner.runCapturingResult(
            executable: executable,
            arguments: arguments,
            timeoutSeconds: timeoutSeconds,
            maxBytes: 262_144
        )
    }
}

public enum LinuxExecutableLocator {
    public static func resolveIPExecutable(preferred: String? = nil) -> String {
        if let preferred, !preferred.isEmpty, FileManager.default.isExecutableFile(atPath: preferred) {
            return preferred
        }
        for candidate in ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"] {
            if FileManager.default.isExecutableFile(atPath: candidate) {
                return candidate
            }
        }
        return preferred ?? "/sbin/ip"
    }

    public static func resolveResolvectlExecutable(preferred: String? = nil) -> String {
        if let preferred, !preferred.isEmpty, FileManager.default.isExecutableFile(atPath: preferred) {
            return preferred
        }
        for candidate in ["/usr/bin/resolvectl", "/bin/resolvectl", "/usr/sbin/resolvectl"] {
            if FileManager.default.isExecutableFile(atPath: candidate) {
                return candidate
            }
        }
        return preferred ?? "/usr/bin/resolvectl"
    }
}

// MARK: - Linux Policy Rule, Special Route & Route Lookup Models (LNX-01, LNX-07)

public struct LinuxSpecialRoute: Equatable, Sendable {
    public let kind: String // blackhole, prohibit, unreachable, throw
    public let destination: String
    public let family: RouteAddressFamily
    public let table: String
    public let metric: Int?
    public let rawLine: String

    public init(
        kind: String,
        destination: String,
        family: RouteAddressFamily,
        table: String = "main",
        metric: Int? = nil,
        rawLine: String
    ) {
        self.kind = kind
        self.destination = destination
        self.family = family
        self.table = table
        self.metric = metric
        self.rawLine = rawLine
    }
}

public struct LinuxParsedRouteTable: Equatable, Sendable {
    public let entries: [RouteEntry]
    public let specialRoutes: [LinuxSpecialRoute]
    public let hasMultipath: Bool
    public let unparseableLines: [String]

    public init(
        entries: [RouteEntry],
        specialRoutes: [LinuxSpecialRoute] = [],
        hasMultipath: Bool = false,
        unparseableLines: [String] = []
    ) {
        self.entries = entries
        self.specialRoutes = specialRoutes
        self.hasMultipath = hasMultipath
        self.unparseableLines = unparseableLines
    }
}

public struct LinuxPolicyRule: Equatable, Sendable {
    public let priority: Int
    public let rawLine: String
    public let selector: String
    public let fromPrefix: String?
    public let toPrefix: String?
    public let fwmark: String?
    public let uidRange: String?
    public let iif: String?
    public let oif: String?
    public let suppressPrefixLength: Int?
    public let isInverted: Bool
    public let table: String?
    public let action: String?
    public let family: RouteAddressFamily

    public var isDefaultSystemRule: Bool {
        guard action == nil,
              fwmark == nil,
              uidRange == nil,
              iif == nil,
              oif == nil,
              suppressPrefixLength == nil,
              !isInverted else {
            return false
        }
        return (table == "local" || table == "main" || table == "default")
            && (fromPrefix == nil || fromPrefix == "all")
            && (toPrefix == nil || toPrefix == "all")
    }

    public var isKillSwitchAction: Bool {
        guard let action else { return false }
        return action == "blackhole" || action == "prohibit" || action == "unreachable"
    }

    public var isCustomPolicyRule: Bool {
        if isKillSwitchAction { return true }
        if let fromPrefix, fromPrefix != "all" { return true }
        if let toPrefix, toPrefix != "all" { return true }
        if fwmark != nil || uidRange != nil || iif != nil || oif != nil || suppressPrefixLength != nil || isInverted {
            return true
        }
        if let table, table != "local" && table != "main" && table != "default" {
            return true
        }
        return false
    }
}

public struct LinuxRouteGetResult: Equatable, Sendable {
    public let destination: String
    public let interfaceName: String
    public let gateway: String?
    public let sourceAddress: String?
    public let table: String?
    public let uid: Int?
    public let mark: String?
    public let isProhibitedOrUnreachable: Bool
    public let errorDetail: String?

    public init(
        destination: String,
        interfaceName: String,
        gateway: String? = nil,
        sourceAddress: String? = nil,
        table: String? = nil,
        uid: Int? = nil,
        mark: String? = nil,
        isProhibitedOrUnreachable: Bool = false,
        errorDetail: String? = nil
    ) {
        self.destination = destination
        self.interfaceName = interfaceName
        self.gateway = gateway
        self.sourceAddress = sourceAddress
        self.table = table
        self.uid = uid
        self.mark = mark
        self.isProhibitedOrUnreachable = isProhibitedOrUnreachable
        self.errorDetail = errorDetail
    }
}

public struct LinuxResolvedLinkState: Equatable, Sendable {
    public let interfaceIndex: Int?
    public let interfaceName: String
    public let dnsServers: [String]
    public let routeOnlyDomains: [String]
    public let searchDomains: [String]
    /// AUD-LNX-04: `true` = explicitly enabled, `false` = explicitly disabled, `nil` = missing/unknown/conflicting.
    public let defaultRoute: Bool?

    public init(
        interfaceIndex: Int? = nil,
        interfaceName: String,
        dnsServers: [String],
        routeOnlyDomains: [String],
        searchDomains: [String],
        defaultRoute: Bool?
    ) {
        self.interfaceIndex = interfaceIndex
        self.interfaceName = interfaceName
        self.dnsServers = dnsServers
        self.routeOnlyDomains = routeOnlyDomains
        self.searchDomains = searchDomains
        self.defaultRoute = defaultRoute
    }
}

// MARK: - Host Identity Provider (LNX-09, T73)

public struct LinuxHostIdentity: Equatable, Sendable {
    public let bootID: String?
    public let networkNamespaceID: String?

    public init(bootID: String?, networkNamespaceID: String?) {
        self.bootID = bootID
        self.networkNamespaceID = networkNamespaceID
    }
}

public protocol LinuxHostIdentityProviding: Sendable {
    func currentIdentity() -> LinuxHostIdentity
    func interfaceIndex(for interfaceName: String) -> Int?
}

public struct LiveLinuxHostIdentityProvider: LinuxHostIdentityProviding {
    public init() {}

    public func currentIdentity() -> LinuxHostIdentity {
        let bootID = (try? String(contentsOfFile: "/proc/sys/kernel/random/boot_id", encoding: .utf8))?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let netns = try? FileManager.default.destinationOfSymbolicLink(atPath: "/proc/self/ns/net")
        return LinuxHostIdentity(
            bootID: (bootID?.isEmpty == false) ? bootID : nil,
            networkNamespaceID: (netns?.isEmpty == false) ? netns : nil
        )
    }

    public func interfaceIndex(for interfaceName: String) -> Int? {
        #if os(Linux)
        guard !interfaceName.isEmpty, interfaceName.count <= 15 else { return nil }
        let path = "/sys/class/net/\(interfaceName)/ifindex"
        guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { return nil }
        return Int(text.trimmingCharacters(in: .whitespacesAndNewlines))
        #else
        return nil
        #endif
    }
}

// MARK: - Pure Parsers for iproute2 & systemd-resolved (unit-tested on macOS & Linux)

public enum LinuxRouteTableParser {
    private static let specialKinds: Set<String> = ["blackhole", "prohibit", "unreachable", "throw"]

    /// Parses output of `ip -4/-6 route show table <table>`, preserving special prohibiting routes
    /// and flagging ECMP multipath entries (`LNX-07`).
    public static func parseIPRoutesWithSpecials(
        _ output: String,
        family: RouteAddressFamily,
        table: String = "main"
    ) -> LinuxParsedRouteTable {
        var entries: [RouteEntry] = []
        var specials: [LinuxSpecialRoute] = []
        var hasMultipath = false
        var unparseable: [String] = []
        var pendingMultipathDest: String? = nil

        for rawLine in output.split(separator: "\n") {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty else { continue }
            let tokens = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard let first = tokens.first else { continue }

            // Continuation line for ECMP multipath routes (`nexthop via ... dev ...`)
            if first == "nexthop" {
                hasMultipath = true
                var dev = ""
                var via = ""
                var idx = 1
                while idx < tokens.count {
                    if tokens[idx] == "dev", idx + 1 < tokens.count { dev = tokens[idx + 1]; idx += 2; continue }
                    if tokens[idx] == "via", idx + 1 < tokens.count { via = tokens[idx + 1]; idx += 2; continue }
                    idx += 1
                }
                if let dest = pendingMultipathDest, !dev.isEmpty {
                    entries.append(RouteEntry(
                        destination: dest,
                        gateway: via.isEmpty ? dev : via,
                        flags: via.isEmpty ? "US" : "UG",
                        interfaceName: dev,
                        addressFamily: family
                    ))
                }
                continue
            }

            // Special prohibiting routes MUST be retained so Kill Switch / blackhole rules are never lost
            if specialKinds.contains(first) {
                let rawDest = tokens.count > 1 ? tokens[1] : "default"
                let normDest: String
                if rawDest == "default" {
                    normDest = "default"
                } else if rawDest.contains("/") {
                    normDest = rawDest
                } else if family == .ipv6, rawDest.contains(":") {
                    normDest = "\(rawDest)/128"
                } else if family == .ipv4, IPPrefixMatcher.parseIPv4CIDRStrict(rawDest) != nil {
                    normDest = "\(rawDest)/32"
                } else {
                    normDest = rawDest
                }
                var metric: Int?
                if let mi = tokens.firstIndex(of: "metric"), mi + 1 < tokens.count {
                    metric = Int(tokens[mi + 1])
                }
                specials.append(LinuxSpecialRoute(
                    kind: first,
                    destination: normDest,
                    family: family,
                    table: table,
                    metric: metric,
                    rawLine: line
                ))
                pendingMultipathDest = nil
                continue
            }

            let dest: String
            if first == "default" {
                dest = "default"
            } else if first.contains("/") {
                dest = first
            } else if family == .ipv6, first.contains(":") {
                dest = "\(first)/128"
            } else if family == .ipv4, IPPrefixMatcher.parseIPv4CIDRStrict(first) != nil {
                dest = "\(first)/32"
            } else {
                unparseable.append(line)
                pendingMultipathDest = nil
                continue
            }

            if tokens.contains("nexthop") {
                hasMultipath = true
                pendingMultipathDest = dest
            } else {
                pendingMultipathDest = dest
            }

            var dev = ""
            var via = ""
            var idx = 1
            while idx < tokens.count {
                switch tokens[idx] {
                case "dev":
                    if idx + 1 < tokens.count { dev = tokens[idx + 1]; idx += 2; continue }
                case "via":
                    if idx + 1 < tokens.count { via = tokens[idx + 1]; idx += 2; continue }
                default:
                    break
                }
                idx += 1
            }
            if dev.isEmpty {
                if !tokens.contains("nexthop") && tokens.count > 1 {
                    // Header line of a multi-line ECMP route (e.g. "default proto static")
                    pendingMultipathDest = dest
                }
                continue
            }
            pendingMultipathDest = nil
            let gw = via.isEmpty ? dev : via
            entries.append(RouteEntry(
                destination: dest,
                gateway: gw,
                flags: via.isEmpty ? "US" : "UG",
                interfaceName: dev,
                addressFamily: family
            ))
        }
        return LinuxParsedRouteTable(
            entries: entries,
            specialRoutes: specials,
            hasMultipath: hasMultipath,
            unparseableLines: unparseable
        )
    }

    /// Backwards-compatible wrapper returning normal `RouteEntry` items.
    public static func parseIPRoutes(_ output: String, family: RouteAddressFamily) -> [RouteEntry] {
        parseIPRoutesWithSpecials(output, family: family).entries
    }

    /// Parses output of `ip -4 rule show` or `ip -6 rule show` with full selector extraction (`LNX-07`).
    public static func parseIPRules(_ output: String, family: RouteAddressFamily) -> [LinuxPolicyRule] {
        var rules: [LinuxPolicyRule] = []
        for rawLine in output.split(separator: "\n") {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty else { continue }
            let parts = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            guard parts.count == 2, let prio = Int(parts[0]) else { continue }
            let body = parts[1]
            let tokens = body.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)

            var fromPrefix: String?
            var toPrefix: String?
            var fwmark: String?
            var uidRange: String?
            var iif: String?
            var oif: String?
            var suppressPrefix: Int?
            var isInverted = false
            var table: String?
            var action: String?
            var i = 0
            while i < tokens.count {
                switch tokens[i] {
                case "not":
                    isInverted = true
                case "from":
                    if i + 1 < tokens.count { fromPrefix = tokens[i + 1]; i += 2; continue }
                case "to":
                    if i + 1 < tokens.count { toPrefix = tokens[i + 1]; i += 2; continue }
                case "fwmark":
                    if i + 1 < tokens.count { fwmark = tokens[i + 1]; i += 2; continue }
                case "uidrange":
                    if i + 1 < tokens.count { uidRange = tokens[i + 1]; i += 2; continue }
                case "iif":
                    if i + 1 < tokens.count { iif = tokens[i + 1]; i += 2; continue }
                case "oif":
                    if i + 1 < tokens.count { oif = tokens[i + 1]; i += 2; continue }
                case "suppress_prefixlength":
                    if i + 1 < tokens.count { suppressPrefix = Int(tokens[i + 1]); i += 2; continue }
                case "lookup", "table":
                    if i + 1 < tokens.count { table = tokens[i + 1]; i += 2; continue }
                case "blackhole", "prohibit", "unreachable":
                    action = tokens[i]
                default:
                    break
                }
                i += 1
            }
            rules.append(LinuxPolicyRule(
                priority: prio,
                rawLine: body,
                selector: body,
                fromPrefix: fromPrefix,
                toPrefix: toPrefix,
                fwmark: fwmark,
                uidRange: uidRange,
                iif: iif,
                oif: oif,
                suppressPrefixLength: suppressPrefix,
                isInverted: isInverted,
                table: table,
                action: action,
                family: family
            ))
        }
        return rules
    }

    /// Parses output of `ip route get <addr>` including prohibiting/error lines (`LNX-07`).
    public static func parseIPRouteGet(_ output: String) -> LinuxRouteGetResult? {
        guard let firstLine = output.split(separator: "\n").first else { return nil }
        let trimmed = firstLine.trimmingCharacters(in: .whitespaces)
        if trimmed.hasPrefix("RTNETLINK answers:")
            || trimmed.hasPrefix("unreachable ")
            || trimmed.hasPrefix("prohibit ")
            || trimmed.hasPrefix("blackhole ") {
            let tokens = trimmed.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            let dest = tokens.count > 1 ? tokens[1] : ""
            return LinuxRouteGetResult(
                destination: dest,
                interfaceName: "",
                isProhibitedOrUnreachable: true,
                errorDetail: trimmed
            )
        }
        let tokens = trimmed.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        guard let dest = tokens.first else { return nil }
        var dev: String?
        var via: String?
        var src: String?
        var table: String?
        var uid: Int?
        var mark: String?
        var i = 1
        while i < tokens.count {
            switch tokens[i] {
            case "dev":
                if i + 1 < tokens.count { dev = tokens[i + 1]; i += 2; continue }
            case "via":
                if i + 1 < tokens.count { via = tokens[i + 1]; i += 2; continue }
            case "src":
                if i + 1 < tokens.count { src = tokens[i + 1]; i += 2; continue }
            case "table":
                if i + 1 < tokens.count { table = tokens[i + 1]; i += 2; continue }
            case "uid":
                if i + 1 < tokens.count { uid = Int(tokens[i + 1]); i += 2; continue }
            case "mark":
                if i + 1 < tokens.count { mark = tokens[i + 1]; i += 2; continue }
            default:
                break
            }
            i += 1
        }
        guard let iface = dev, !iface.isEmpty else { return nil }
        return LinuxRouteGetResult(
            destination: dest,
            interfaceName: iface,
            gateway: via,
            sourceAddress: src,
            table: table,
            uid: uid,
            mark: mark
        )
    }

    /// Parses output of `ip -o addr show dev <iface>`.
    public static func parseIPAddresses(_ output: String) -> (ipv4: [String], ipv6: [String]) {
        var v4: [String] = []
        var v6: [String] = []
        for rawLine in output.split(separator: "\n") {
            let tokens = rawLine.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            var i = 0
            while i + 1 < tokens.count {
                if tokens[i] == "inet" {
                    let ip = tokens[i + 1].split(separator: "/").first.map(String.init) ?? tokens[i + 1]
                    if !ip.isEmpty { v4.append(ip) }
                    i += 2
                    continue
                }
                if tokens[i] == "inet6" {
                    let ip = tokens[i + 1].split(separator: "/").first.map(String.init) ?? tokens[i + 1]
                    if !ip.isEmpty { v6.append(ip) }
                    i += 2
                    continue
                }
                i += 1
            }
        }
        return (v4, v6)
    }
}

/// REV-LNX-04: Tri-state read result distinguishing present link, proven absence, and unknown/ambiguous output.
public enum LinuxResolvedLinkReadResult: Equatable, Sendable {
    case present(LinuxResolvedLinkState)
    case confirmedAbsent
    case unknown(String)
}

public enum LinuxResolvedParser {
    /// Parses `resolvectl status` output into portable `DNSResolverEntry` records,
    /// preserving full Linux tri-state `DefaultRoute` metadata (`REV-LNX-05`).
    public static func parseResolvectlStatus(_ output: String) -> [DNSResolverEntry] {
        parseResolvectlLinks(output).flatMap { link -> [DNSResolverEntry] in
            let isGlobal = link.interfaceIndex == nil && link.interfaceName == "Global"
            func entry(domain: String?, scoped: Bool) -> DNSResolverEntry {
                DNSResolverEntry(
                    nameservers: link.dnsServers,
                    searchDomains: link.searchDomains,
                    matchDomain: domain,
                    interfaceName: isGlobal ? nil : link.interfaceName,
                    isScoped: scoped,
                    isMDNS: false,
                    interfaceIndex: link.interfaceIndex,
                    linuxDefaultRoute: link.defaultRoute,
                    hasLinuxDefaultRouteState: !isGlobal
                )
            }
            guard !link.dnsServers.isEmpty else { return [] }
            // systemd-resolved routes queries for BOTH search domains and ~route-only domains
            // to this link. vpnc-script commonly supplies ordinary search domains.
            var seen = Set<String>()
            let domains = (link.routeOnlyDomains + link.searchDomains).filter { seen.insert($0.lowercased()).inserted }
            var entries = domains.map { entry(domain: $0, scoped: false) }
            // DefaultRoute is independent of the per-domain routing policy.
            if isGlobal || link.defaultRoute != false || entries.isEmpty {
                entries.append(entry(domain: nil, scoped: !isGlobal && link.defaultRoute == false))
            }
            return entries
        }
    }

    public static func parseResolvectlLinks(_ output: String) -> [LinuxResolvedLinkState] {
        var links: [LinuxResolvedLinkState] = []
        var currentIfIndex: Int?
        var currentIface: String?
        var servers: [String] = []
        var routeOnly: [String] = []
        var search: [String] = []
        var defaultRouteExplicit: Bool? = nil
        var protocolsDefaultRoute: Bool? = nil
        var defaultRouteConflict = false

        enum ActiveListField {
            case none
            case dnsServers
            case dnsDomain
        }
        var activeListField: ActiveListField = .none
        var activeListIndent: Int = 0

        func flush() {
            guard let iface = currentIface else { return }
            let resolvedDefaultRoute: Bool?
            if defaultRouteConflict {
                resolvedDefaultRoute = nil
            } else if let exp = defaultRouteExplicit, let proto = protocolsDefaultRoute {
                resolvedDefaultRoute = (exp == proto) ? exp : nil
            } else {
                resolvedDefaultRoute = defaultRouteExplicit ?? protocolsDefaultRoute
            }
            links.append(LinuxResolvedLinkState(
                interfaceIndex: currentIfIndex,
                interfaceName: iface,
                dnsServers: servers,
                routeOnlyDomains: routeOnly,
                searchDomains: search,
                defaultRoute: resolvedDefaultRoute
            ))
            currentIfIndex = nil
            currentIface = nil
            servers = []
            routeOnly = []
            search = []
            defaultRouteExplicit = nil
            protocolsDefaultRoute = nil
            defaultRouteConflict = false
            activeListField = .none
            activeListIndent = 0
        }

        func appendDNSServers(from text: Substring) {
            for tok in text.split(whereSeparator: { $0 == " " || $0 == "\t" }) {
                let s = tok.split(separator: "#").first.map(String.init) ?? String(tok)
                if !s.isEmpty {
                    servers.append(s)
                }
            }
        }

        func appendDNSDomains(from text: Substring) {
            for tok in text.split(whereSeparator: { $0 == " " || $0 == "\t" }) {
                let s = String(tok)
                if s.hasPrefix("~") {
                    let d = String(s.dropFirst())
                    if !d.isEmpty { routeOnly.append(d) }
                } else if !s.isEmpty {
                    search.append(s)
                }
            }
        }

        for rawLine in output.split(separator: "\n", omittingEmptySubsequences: false) {
            let lineStr = String(rawLine)
            let indent = lineStr.prefix(while: { $0 == " " || $0 == "\t" }).count
            let trimmed = lineStr.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty {
                activeListField = .none
                continue
            }
            if trimmed == "Global" {
                flush()
                currentIface = "Global"
                continue
            }
            if trimmed.hasPrefix("Link "),
               let open = trimmed.firstIndex(of: "("),
               let close = trimmed.firstIndex(of: ")"),
               open < close {
                flush()
                let idxStr = trimmed.dropFirst("Link ".count).prefix(while: { $0.isNumber })
                currentIfIndex = Int(idxStr)
                currentIface = String(trimmed[trimmed.index(after: open)..<close])
                continue
            }
            guard currentIface != nil else { continue }

            // AUD-LNX-04: Multi-line indented continuations for DNS Servers / DNS Domain.
            // Stop continuation when a new `Key:` label starts or indentation drops back to/below header.
            if activeListField != .none && indent > activeListIndent && !isResolvectlFieldHeader(trimmed) {
                switch activeListField {
                case .dnsServers:
                    appendDNSServers(from: trimmed[...])
                case .dnsDomain:
                    appendDNSDomains(from: trimmed[...])
                case .none:
                    break
                }
                continue
            }
            activeListField = .none

            if trimmed.hasPrefix("Protocols:") {
                let rest = trimmed.dropFirst("Protocols:".count)
                for tok in rest.split(whereSeparator: { $0 == " " || $0 == "\t" }) {
                    let s = String(tok)
                    if s == "+DefaultRoute" {
                        if protocolsDefaultRoute == false {
                            defaultRouteConflict = true
                        } else {
                            protocolsDefaultRoute = true
                        }
                    } else if s == "-DefaultRoute" {
                        if protocolsDefaultRoute == true {
                            defaultRouteConflict = true
                        } else {
                            protocolsDefaultRoute = false
                        }
                    }
                }
            } else if trimmed.hasPrefix("Default Route:") {
                let val = trimmed.dropFirst("Default Route:".count).trimmingCharacters(in: .whitespaces).lowercased()
                let parsed: Bool?
                if val == "yes" || val == "true" {
                    parsed = true
                } else if val == "no" || val == "false" {
                    parsed = false
                } else {
                    parsed = nil
                    defaultRouteConflict = true
                }
                if let p = parsed {
                    if let prev = defaultRouteExplicit, prev != p {
                        defaultRouteConflict = true
                    } else {
                        defaultRouteExplicit = p
                    }
                }
            } else if trimmed.hasPrefix("DNS Servers:") {
                servers.removeAll()
                let rest = trimmed.dropFirst("DNS Servers:".count)
                appendDNSServers(from: rest)
                activeListField = .dnsServers
                activeListIndent = indent
            } else if trimmed.hasPrefix("DNS Domain:") {
                routeOnly.removeAll()
                search.removeAll()
                let rest = trimmed.dropFirst("DNS Domain:".count)
                appendDNSDomains(from: rest)
                activeListField = .dnsDomain
                activeListIndent = indent
            }
        }
        flush()
        return links
    }

    /// REV-LNX-06: Detects `Key:` field headers strictly AFTER rejecting IPv4/IPv6 addresses
    /// (such as `fdab::53` or `2001:db8::53#dns.example.test`) on continuation lines.
    private static func isResolvectlFieldHeader(_ trimmed: String) -> Bool {
        if let firstTokenSub = trimmed.split(whereSeparator: { $0 == " " || $0 == "\t" }).first {
            var token = String(firstTokenSub)
            if token.hasPrefix("~") {
                token.removeFirst()
            }
            if let hash = token.firstIndex(of: "#") {
                token = String(token[..<hash])
            }
            if let pct = token.firstIndex(of: "%") {
                token = String(token[..<pct])
            }
            if SessionPolicyCalculator.normalizeIPAddress(token) != nil {
                return false
            }
        }
        if trimmed.contains("::") {
            return false
        }
        guard let colon = trimmed.firstIndex(of: ":") else { return false }
        let afterColon = trimmed.index(after: colon)
        if afterColon < trimmed.endIndex && !trimmed[afterColon].isWhitespace {
            return false
        }
        let key = trimmed[..<colon]
        return !key.isEmpty && key.allSatisfy { $0.isLetter || $0 == " " || $0 == "-" }
    }
}

// MARK: - Read-only Linux Inspectors shared by GUI & Helper (LNX-01, LNX-07)

public struct LinuxRouteTableInspector: RouteTableInspecting {
    private let commandRunner: LinuxCommandExecuting
    private let ipExecutable: String

    public init(
        commandRunner: LinuxCommandExecuting = LiveLinuxCommandRunner(),
        ipExecutable: String = LinuxExecutableLocator.resolveIPExecutable()
    ) {
        self.commandRunner = commandRunner
        self.ipExecutable = ipExecutable
    }

    public func snapshot() -> RouteTableSnapshot? {
        guard let parsed = detailedSnapshot() else { return nil }
        return RouteTableSnapshot(entries: parsed.entries)
    }

    public func detailedSnapshot() -> LinuxParsedRouteTable? {
        let r4 = commandRunner.run(executable: ipExecutable, arguments: ["-4", "route", "show", "table", "main"], timeoutSeconds: 3.0)
        let r6 = commandRunner.run(executable: ipExecutable, arguments: ["-6", "route", "show", "table", "main"], timeoutSeconds: 3.0)
        guard r4.exitCode == 0, !r4.timedOut, !r4.stdoutTruncated, !r4.hasReadError, r4.launchError == nil else {
            return nil
        }
        guard r6.exitCode == 0, !r6.timedOut, !r6.stdoutTruncated, !r6.hasReadError, r6.launchError == nil else {
            return nil
        }
        let p4 = LinuxRouteTableParser.parseIPRoutesWithSpecials(r4.stdout, family: .ipv4, table: "main")
        let p6 = LinuxRouteTableParser.parseIPRoutesWithSpecials(r6.stdout, family: .ipv6, table: "main")
        return LinuxParsedRouteTable(
            entries: p4.entries + p6.entries,
            specialRoutes: p4.specialRoutes + p6.specialRoutes,
            hasMultipath: p4.hasMultipath || p6.hasMultipath,
            unparseableLines: p4.unparseableLines + p6.unparseableLines
        )
    }
}

public struct LinuxDNSConfigInspector: DNSConfigInspecting {
    private let commandRunner: LinuxCommandExecuting
    private let resolvectlExecutable: String
    private let directResolverReader: @Sendable () -> String?

    public init(
        commandRunner: LinuxCommandExecuting = LiveLinuxCommandRunner(),
        resolvectlExecutable: String = LinuxExecutableLocator.resolveResolvectlExecutable(),
        directResolverReader: @escaping @Sendable () -> String? = { LinuxDNSConfigInspector.readDirectResolverFile() }
    ) {
        self.commandRunner = commandRunner
        self.resolvectlExecutable = resolvectlExecutable
        self.directResolverReader = directResolverReader
    }

    public func resolvers() -> [DNSResolverEntry]? {
        try? readResolvers(allowDirectResolvConf: false).get()
    }

    public func readResolvers(allowDirectResolvConf: Bool) -> Result<[DNSResolverEntry], VPNError> {
        let status = commandRunner.run(executable: resolvectlExecutable, arguments: ["status"], timeoutSeconds: 3.0)
        if Self.isComplete(status) {
            let links = LinuxResolvedParser.parseResolvectlLinks(status.stdout)
            if !links.isEmpty {
                return .success(LinuxResolvedParser.parseResolvectlStatus(status.stdout))
            }
        }

        // Some systemd releases or restricted environments cannot read all status properties.
        // Query the three DNS-specific properties independently and require matching link sets.
        if let entries = readSeparateProperties() {
            return .success(entries)
        }

        // Traditional resolv.conf is usable only for a full tunnel, following explicit absence of resolved.
        let reason = status.stderr.lowercased()
        let resolvedUnavailable = reason.contains("org.freedesktop.dbus.error.serviceunknown") ||
            reason.contains("org.freedesktop.resolve1") && (reason.contains("not found") || reason.contains("not provided") || reason.contains("not activatable")) ||
            reason.contains("systemd-resolved.service not found")
        if allowDirectResolvConf && status.exitCode != 0 && !status.timedOut && !status.truncated && !status.hasReadError {
            // A service may be installed but inactive (including D-Bus activation failure).
            // Verify that state independently; never fall back following an ambiguous read.
            func resolverInactive() -> Bool {
                let state = commandRunner.run(executable: "/usr/bin/systemctl",
                    arguments: ["is-active", "systemd-resolved.service"], timeoutSeconds: 2)
                let value = state.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
                return !state.timedOut && !state.truncated && !state.hasReadError && state.launchError == nil &&
                    ((state.exitCode == 3 && (value == "inactive" || value == "failed")) ||
                     (state.exitCode == 4 && value == "unknown"))
            }
            let activationFailed = reason.contains("launch helper exited") || reason.contains("failed to activate service")
            if (resolvedUnavailable || (activationFailed && resolverInactive())), let text = directResolverReader(),
               let entries = Self.parseDirectResolverFile(text), (resolvedUnavailable || resolverInactive()) {
                return .success(entries)
            }
        }
        let detail: String
        if status.timedOut { detail = L10n.tr("dns.read.timeout") }
        else if status.truncated || status.hasReadError { detail = L10n.tr("dns.read.incomplete") }
        else if let launch = status.launchError { detail = launch }
        else if !status.stderr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            detail = String(status.stderr.trimmingCharacters(in: .whitespacesAndNewlines).prefix(512))
        } else { detail = L10n.tr("dns.read.unrecognized") }
        return .failure(.unknown(L10n.tr("dns.read.detail", detail)))
    }

    /// The packaged Linux helper has a read-only system filesystem and configures
    /// per-link DNS through resolved. Merely having resolvectl installed is insufficient.
    public func validateSystemResolverReady(
        resolverPath: String = LinuxDNSConfigInspector.systemResolverPath()
    ) -> Result<Void, VPNError> {
        switch readResolvers(allowDirectResolvConf: false) {
        case .failure(let error):
            return .failure(.unknown(L10n.tr("dns.resolved.required", error.displayMessage)))
        case .success:
            let supportedPaths = ["/run/systemd/resolve/stub-resolv.conf", "/usr/lib/systemd/resolv.conf"]
            guard supportedPaths.contains(resolverPath) else {
                return .failure(.unknown(L10n.tr("dns.resolved.stubRequired")))
            }
            return .success(())
        }
    }

    public static func systemResolverPath() -> String {
        URL(fileURLWithPath: "/etc/resolv.conf").resolvingSymlinksInPath().path
    }

    private static func isComplete(_ result: BoundedProcessResult) -> Bool {
        result.exitCode == 0 && !result.timedOut && !result.truncated && !result.hasReadError && result.launchError == nil
    }

    private func readSeparateProperties() -> [DNSResolverEntry]? {
        typealias Sections = [String: String]
        func read(_ property: String) -> Sections? {
            let result = commandRunner.run(executable: resolvectlExecutable, arguments: [property], timeoutSeconds: 2)
            guard Self.isComplete(result) else { return nil }
            var sections: Sections = [:]
            for line in result.stdout.split(separator: "\n") {
                guard let colon = line.firstIndex(of: ":") else { return nil }
                let key = line[..<colon].trimmingCharacters(in: .whitespaces)
                guard key == "Global" || (key.hasPrefix("Link ") && key.contains("(") && key.hasSuffix(")")),
                      sections[key] == nil else { return nil }
                sections[key] = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            }
            return sections.isEmpty ? nil : sections
        }
        guard let dns = read("dns"), let domains = read("domain"), let routes = read("default-route"),
              Set(dns.keys) == Set(domains.keys),
              Set(dns.keys.filter { $0 != "Global" }) == Set(routes.keys.filter { $0 != "Global" }),
              dns == read("dns"), domains == read("domain"), routes == read("default-route") else { return nil }
        var status = ""
        for key in dns.keys.sorted() {
            let route = routes[key]
            if key != "Global", route != "yes" && route != "no" { return nil }
            status += "\(key)\n DNS Servers: \(dns[key] ?? "")\n DNS Domain: \(domains[key] ?? "")\n"
            if let route, key != "Global" { status += " Default Route: \(route)\n" }
        }
        return LinuxResolvedParser.parseResolvectlStatus(status)
    }

    public static func readDirectResolverFile() -> String? {
        #if os(Linux)
        let url = URL(fileURLWithPath: "/etc/resolv.conf")
        let path = url.resolvingSymlinksInPath().path
        // Never interpret systemd's stub or flattened runtime view as a direct resolver.
        guard !path.hasPrefix("/run/systemd/resolve/"), !path.hasPrefix("/usr/lib/systemd/"),
              (try? FileManager.default.attributesOfItem(atPath: path)[.type] as? FileAttributeType) == .typeRegular,
              let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? handle.close() }
        guard let bytes = try? handle.read(upToCount: 65_537), bytes.count <= 65_536 else { return nil }
        return String(data: bytes, encoding: .utf8)
        #else
        return nil
        #endif
    }

    public static func parseDirectResolverFile(_ text: String) -> [DNSResolverEntry]? {
        var servers: [String] = []
        for raw in text.split(separator: "\n") {
            let line = raw.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
            let tokens = line.split(whereSeparator: \.isWhitespace)
            guard tokens.first == "nameserver" else { continue }
            guard tokens.count == 2, let ip = SessionPolicyCalculator.normalizeIPAddress(String(tokens[1])),
                  !ip.canonical.hasPrefix("127."), ip.canonical != "::1", ip.canonical != "0.0.0.0", ip.canonical != "::" else { return nil }
            servers.append(ip.canonical)
        }
        guard !servers.isEmpty else { return nil }
        return [DNSResolverEntry(nameservers: servers)]
    }
}

/// Inspects `ip -4/-6 rule`, referenced policy tables, special prohibiting routes (`blackhole`/`prohibit`/`unreachable`),
/// ECMP multipath ambiguity, and kernel `ip route get` choices for control destinations (`LNX-07`, `LNX-08`).
public struct LinuxPolicyRoutingInspector: Sendable {
    private let commandRunner: LinuxCommandExecuting
    private let ipExecutable: String

    public init(
        commandRunner: LinuxCommandExecuting = LiveLinuxCommandRunner(),
        ipExecutable: String = LinuxExecutableLocator.resolveIPExecutable()
    ) {
        self.commandRunner = commandRunner
        self.ipExecutable = ipExecutable
    }

    /// AUD-LNX-06: Derives a representative host probe IP from a CIDR prefix for `ip route get`.
    public static func representativeProbeIP(forCIDR rawCIDR: String) -> String? {
        let trimmed = rawCIDR.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if let norm = SessionPolicyCalculator.normalizeIPAddress(trimmed) {
            return norm.canonical
        }
        guard let normCIDR = SessionPolicyCalculator.normalizeCIDR(trimmed) else {
            return nil
        }
        let baseIP = normCIDR.canonical.split(separator: "/").first.map(String.init) ?? ""
        guard !baseIP.isEmpty else { return nil }
        if normCIDR.family == .ipv4,
           let parsed = IPPrefixMatcher.parseIPv4CIDRStrict(normCIDR.canonical) {
            if parsed.prefixLen == 32 {
                return baseIP
            }
            let host = parsed.prefixLen <= 30 ? (parsed.address &+ 1) : parsed.address
            return "\((host >> 24) & 0xFF).\((host >> 16) & 0xFF).\((host >> 8) & 0xFF).\(host & 0xFF)"
        }
        if normCIDR.family == .ipv6,
           let slash = normCIDR.canonical.firstIndex(of: "/"),
           let prefixLen = Int(normCIDR.canonical[normCIDR.canonical.index(after: slash)...]),
           let _ = IPPrefixMatcher.parseIPv6Prefix(baseIP) {
            if prefixLen == 128 {
                return baseIP
            }
            if baseIP.hasSuffix("::") {
                return "\(baseIP)1"
            }
            return baseIP
        }
        return baseIP
    }

    // MARK: - AUD4-LNX-02 / AUD4-LNX-07: Exact 128-bit interval arithmetic for space-partitioned probing

    private struct UInt128Bits: Comparable, Hashable, Sendable {
        var hi: UInt64
        var lo: UInt64

        static let zero = UInt128Bits(hi: 0, lo: 0)

        static func < (lhs: UInt128Bits, rhs: UInt128Bits) -> Bool {
            lhs.hi != rhs.hi ? lhs.hi < rhs.hi : lhs.lo < rhs.lo
        }

        func addingOne() -> UInt128Bits? {
            if lo < UInt64.max {
                return UInt128Bits(hi: hi, lo: lo &+ 1)
            }
            guard hi < UInt64.max else { return nil }
            return UInt128Bits(hi: hi &+ 1, lo: 0)
        }

        func subtractingOne() -> UInt128Bits? {
            if lo > 0 {
                return UInt128Bits(hi: hi, lo: lo &- 1)
            }
            guard hi > 0 else { return nil }
            return UInt128Bits(hi: hi &- 1, lo: UInt64.max)
        }

        func format(family: RouteAddressFamily) -> String? {
            switch family {
            case .ipv4:
                return IPAddressCodec.formatIPv4(UInt32(lo & 0xFFFF_FFFF))
            case .ipv6:
                var bytes = [UInt8](repeating: 0, count: 16)
                for i in 0..<8 {
                    bytes[i] = UInt8((hi >> ((7 - i) * 8)) & 0xFF)
                    bytes[8 + i] = UInt8((lo >> ((7 - i) * 8)) & 0xFF)
                }
                return IPAddressCodec.formatIPv6(bytes)
            }
        }
    }

    private struct AddressInterval: Comparable, Sendable {
        var lo: UInt128Bits
        var hi: UInt128Bits

        static func < (lhs: AddressInterval, rhs: AddressInterval) -> Bool {
            lhs.lo != rhs.lo ? lhs.lo < rhs.lo : lhs.hi < rhs.hi
        }

        func contains(_ value: UInt128Bits) -> Bool {
            lo <= value && value <= hi
        }
    }

    private static func parseInterval(cidr raw: String, family: RouteAddressFamily) -> AddressInterval? {
        guard let norm = SessionPolicyCalculator.normalizeCIDR(raw), norm.family == family else { return nil }
        let parts = norm.canonical.split(separator: "/", maxSplits: 1)
        guard parts.count == 2, let prefixLen = Int(parts[1]) else { return nil }
        let ipStr = String(parts[0])
        switch family {
        case .ipv4:
            guard (0...32).contains(prefixLen) else { return nil }
            guard let raw32 = IPAddressCodec.parseIPv4(ipStr) else { return nil }
            let mask: UInt32 = (prefixLen == 0) ? 0 : (~UInt32(0) << (32 - prefixLen))
            let net = raw32 & mask
            let end = net | ~mask
            return AddressInterval(lo: UInt128Bits(hi: 0, lo: UInt64(net)), hi: UInt128Bits(hi: 0, lo: UInt64(end)))
        case .ipv6:
            guard (0...128).contains(prefixLen) else { return nil }
            guard let bytes = IPAddressCodec.parseIPv6(ipStr, allowZone: false) else { return nil }
            var hi: UInt64 = 0
            var lo: UInt64 = 0
            for i in 0..<8 {
                hi = (hi << 8) | UInt64(bytes[i])
                lo = (lo << 8) | UInt64(bytes[8 + i])
            }
            let hiMask: UInt64
            let loMask: UInt64
            if prefixLen == 0 {
                hiMask = 0; loMask = 0
            } else if prefixLen < 64 {
                hiMask = ~UInt64(0) << (64 - prefixLen); loMask = 0
            } else if prefixLen == 64 {
                hiMask = ~UInt64(0); loMask = 0
            } else if prefixLen < 128 {
                hiMask = ~UInt64(0); loMask = ~UInt64(0) << (128 - prefixLen)
            } else {
                hiMask = ~UInt64(0); loMask = ~UInt64(0)
            }
            let netHi = hi & hiMask
            let netLo = lo & loMask
            return AddressInterval(
                lo: UInt128Bits(hi: netHi, lo: netLo),
                hi: UInt128Bits(hi: netHi | ~hiMask, lo: netLo | ~loMask)
            )
        }
    }

    private static func unionIntervals(_ raw: [AddressInterval]) -> [AddressInterval] {
        guard !raw.isEmpty else { return [] }
        let sorted = raw.sorted()
        var merged: [AddressInterval] = [sorted[0]]
        for cur in sorted.dropFirst() {
            var last = merged[merged.count - 1]
            let adjacentOrOverlapping: Bool
            if cur.lo <= last.hi {
                adjacentOrOverlapping = true
            } else if let nextAfterLast = last.hi.addingOne(), nextAfterLast == cur.lo {
                adjacentOrOverlapping = true
            } else {
                adjacentOrOverlapping = false
            }
            if adjacentOrOverlapping {
                if cur.hi > last.hi { last.hi = cur.hi }
                merged[merged.count - 1] = last
            } else {
                merged.append(cur)
            }
        }
        return merged
    }

    private static func subtractIntervals(_ base: [AddressInterval], _ cuts: [AddressInterval], shouldAbort: () -> Bool) -> [AddressInterval]? {
        var result: [AddressInterval] = []
        var cursor = 0
        for seg in base {
            if shouldAbort() { return nil }
            var curLo: UInt128Bits? = seg.lo
            while cursor < cuts.count, let start = curLo {
                if shouldAbort() { return nil }
                let cut = cuts[cursor]
                if cut.lo > seg.hi { break }
                if cut.hi < start {
                    cursor += 1
                    continue
                }
                if cut.lo > start, let leftEnd = cut.lo.subtractingOne() {
                    result.append(AddressInterval(lo: start, hi: leftEnd))
                }
                if cut.hi >= seg.hi {
                    curLo = nil
                    break
                }
                curLo = cut.hi.addingOne()
                cursor += 1
            }
            if let start = curLo, start <= seg.hi {
                result.append(AddressInterval(lo: start, hi: seg.hi))
            }
        }
        return result
    }

    private static func containsAddress(_ intervals: [AddressInterval], _ addr: UInt128Bits) -> Bool {
        intervals.contains { $0.contains(addr) }
    }

    private static func partitionIntervals(_ segments: [AddressInterval], cutStarts: [UInt128Bits], limit: Int, shouldAbort: () -> Bool) -> [AddressInterval]? {
        guard !segments.isEmpty, !cutStarts.isEmpty else { return segments }
        let sortedCuts = Array(Set(cutStarts)).sorted()
        var out: [AddressInterval] = []
        var cursor = 0
        for seg in segments {
            if shouldAbort() { return nil }
            var start = seg.lo
            while cursor < sortedCuts.count {
                if shouldAbort() { return nil }
                let cut = sortedCuts[cursor]
                if cut > seg.hi { break }
                cursor += 1
                if cut <= start { continue }
                guard out.count < limit else { return nil }
                if let prev = cut.subtractingOne() {
                    out.append(AddressInterval(lo: start, hi: prev))
                }
                start = cut
            }
            guard out.count < limit else { return nil }
            out.append(AddressInterval(lo: start, hi: seg.hi))
        }
        return out
    }

    private static func representativeAddress(in interval: AddressInterval) -> UInt128Bits {
        if interval.lo == interval.hi {
            return interval.lo
        }
        // Avoid picking network base (.0 / ::) when segment contains interior addresses.
        if (interval.lo.lo & 1) == 0,
           let plusOne = interval.lo.addingOne(),
           let plusTwo = plusOne.addingOne(),
           plusTwo <= interval.hi {
            return plusOne
        }
        return interval.lo
    }

    /// REV-LNX-10 / AUD4-LNX-02 / AUD4-LNX-07: Space-partitioned probe planner.
    /// Splits inclusions, exclusions, and observed route boundaries into disjoint non-empty intervals,
    /// verifies membership invariants before deduplication, keeps include/exclude deduplication separate,
    /// enforces shared deadline & cancellation, and reports incomplete coverage whenever any segment is skipped.
    public static func deriveProbePlan(
        includes: [String],
        excludes: [String],
        observedRoutes: [RouteEntry],
        maxProbes: Int = 32,
        deadlineUptimeNs: UInt64? = nil,
        isCancelled: (@Sendable () -> Bool)? = nil
    ) -> (includeProbes: [String], excludeProbes: [String], incompleteReason: String?) {
        var includeProbes: [String] = []
        var excludeProbes: [String] = []
        var totalProbes = 0
        var incompleteReason: String? = nil
        let limit = min(4096, max(1, maxProbes))

        func checkAbort() -> Bool {
            if isCancelled?() == true {
                if incompleteReason == nil {
                    incompleteReason = "Проверка контрольных адресов отменена."
                }
                return true
            }
            if let deadline = deadlineUptimeNs, DispatchTime.now().uptimeNanoseconds >= deadline {
                if incompleteReason == nil {
                    incompleteReason = "Превышен общий бюджет времени при построении плана контрольных адресов."
                }
                return true
            }
            return false
        }

        guard includes.count <= 1024, excludes.count <= 1024, observedRoutes.count <= 16384 else {
            return ([], [], "Превышен лимит входных диапазонов контрольных адресов.")
        }
        for family in [RouteAddressFamily.ipv4, RouteAddressFamily.ipv6] {
            if checkAbort() { break }
            var seenInclude = Set<UInt128Bits>()
            var seenExclude = Set<UInt128Bits>()

            let famIncludes = includes.filter { !checkAbort() && SessionPolicyCalculator.normalizeCIDR($0)?.family == family }
            let famExcludes = excludes.filter { !checkAbort() && SessionPolicyCalculator.normalizeCIDR($0)?.family == family }
            if checkAbort() { break }
            let famObservedIntervals = observedRoutes.compactMap { entry -> AddressInterval? in
                guard !checkAbort() else { return nil }
                guard entry.addressFamily == family,
                      entry.destination != "default",
                      entry.destination != "0.0.0.0/0",
                      entry.destination != "::/0" else { return nil }
                return parseInterval(cidr: entry.destination, family: family)
            }

            let includeIntervals = unionIntervals(famIncludes.compactMap { parseInterval(cidr: $0, family: family) })
            let excludeIntervals = unionIntervals(famExcludes.compactMap { parseInterval(cidr: $0, family: family) })
            guard !checkAbort(), let effectiveUnion = subtractIntervals(includeIntervals, excludeIntervals, shouldAbort: checkAbort) else { break }

            var cutStarts: [UInt128Bits] = []
            for obs in famObservedIntervals {
                if checkAbort() { break }
                cutStarts.append(obs.lo)
                if let afterHi = obs.hi.addingOne() {
                    cutStarts.append(afterHi)
                }
            }
            if checkAbort() { break }

            // Preserve canonical CIDR boundaries after subtracting exclusions (e.g. 192.0.2.64/26 & 192.0.2.128/25)
            // so distinct sub-prefixes are probed independently even when adjacent.
            let baseIncludeSegments: [AddressInterval]
            if !includeIntervals.isEmpty {
                switch SessionPolicyCalculator.subtractCIDRs(
                    includes: famIncludes,
                    excludes: famExcludes,
                    family: family,
                    maxResultPrefixes: max(256, limit * 8)
                ) {
                case .success(let cidrList):
                    let parsed = cidrList.compactMap { parseInterval(cidr: $0, family: family) }
                    baseIncludeSegments = parsed.isEmpty ? effectiveUnion : parsed.sorted()
                case .failure:
                    if incompleteReason == nil {
                        incompleteReason = "Не удалось полностью вычислить разделённые CIDR-диапазоны (\(family.rawValue))."
                    }
                    baseIncludeSegments = effectiveUnion
                }
            } else {
                baseIncludeSegments = []
            }

            guard !checkAbort(),
                  let includeSegments = partitionIntervals(baseIncludeSegments, cutStarts: cutStarts, limit: max(256, limit), shouldAbort: checkAbort),
                  let excludeSegments = partitionIntervals(excludeIntervals, cutStarts: cutStarts, limit: max(256, limit), shouldAbort: checkAbort) else {
                if incompleteReason == nil { incompleteReason = "Превышен лимит сегментов контрольных адресов." }
                break
            }

            // Emit include probes strictly inside effectiveUnion and strictly outside excludeIntervals.
            for seg in includeSegments {
                if checkAbort() { break }
                let candidate = representativeAddress(in: seg)
                guard containsAddress(effectiveUnion, candidate), !containsAddress(excludeIntervals, candidate) else {
                    incompleteReason = incompleteReason ?? "Не удалось подтвердить принадлежность контрольного адреса."
                    continue
                }
                guard let ipStr = candidate.format(family: family) else {
                    incompleteReason = incompleteReason ?? "Не удалось сформировать контрольный адрес."
                    continue
                }
                if seenInclude.contains(candidate) { continue }
                guard totalProbes < limit else {
                    if incompleteReason == nil {
                        incompleteReason = "Превышен лимит контрольных адресов (\(limit)); охват проверки неполный."
                    }
                    break
                }
                seenInclude.insert(candidate)
                includeProbes.append(ipStr)
                totalProbes += 1
            }

            // Emit exclude probes strictly inside excludeIntervals using a SEPARATE dedup set.
            for seg in excludeSegments {
                if checkAbort() { break }
                let candidate = representativeAddress(in: seg)
                guard containsAddress(excludeIntervals, candidate) else { continue }
                guard let ipStr = candidate.format(family: family) else {
                    incompleteReason = incompleteReason ?? "Не удалось сформировать контрольный адрес."
                    continue
                }
                if seenExclude.contains(candidate) { continue }
                guard totalProbes < limit else {
                    if incompleteReason == nil {
                        incompleteReason = "Превышен лимит контрольных адресов (\(limit)); охват проверки неполный."
                    }
                    break
                }
                seenExclude.insert(candidate)
                excludeProbes.append(ipStr)
                totalProbes += 1
            }
        }

        return (includeProbes, excludeProbes, incompleteReason)
    }

    public func checkCompatibility(
        ownInterface: String,
        peerAddress: String? = nil,
        controlDestinations: [String] = [],
        userUID: UInt32? = nil,
        includeProbeDestinations: [String] = [],
        excludeProbeDestinations: [String] = [],
        dnsServers: [String] = [],
        sourceIPv4: String? = nil,
        sourceIPv6: String? = nil,
        fwmark: UInt32? = nil,
        totalBudgetSeconds: TimeInterval = 2.0,
        maxProbes: Int = 32,
        isCancelled: (@Sendable () -> Bool)? = nil
    ) -> [NetworkConflictItem] {
        var conflicts: [NetworkConflictItem] = []
        var referencedTables: Set<String> = ["main"]
        var observedRoutes: [RouteEntry] = []
        let budgetStart = DispatchTime.now().uptimeNanoseconds
        let budgetDeadline = budgetStart &+ UInt64(max(0.05, totalBudgetSeconds) * 1_000_000_000)

        func checkCancelled(_ stage: String) -> Bool {
            guard isCancelled?() == true else { return false }
            conflicts.append(NetworkConflictItem(
                kind: "incomplete",
                target: "cancelled:\(stage)",
                currentInterface: nil,
                expectedInterface: ownInterface,
                detail: "Проверка маршрутизации отменена на этапе \(stage)."
            ))
            return true
        }

        func remainingTimeout(defaultTimeout: TimeInterval = 3.0) -> TimeInterval? {
            let now = DispatchTime.now().uptimeNanoseconds
            guard now < budgetDeadline else { return nil }
            let left = TimeInterval(budgetDeadline - now) / 1_000_000_000
            return max(0.05, min(defaultTimeout, left))
        }

        for (flag, family) in [("-4", RouteAddressFamily.ipv4), ("-6", RouteAddressFamily.ipv6)] {
            if checkCancelled("ip-rule-\(family.rawValue)") { return conflicts }
            guard let t = remainingTimeout() else {
                conflicts.append(NetworkConflictItem(
                    kind: "incomplete",
                    target: "budget-exhausted:rules",
                    currentInterface: nil,
                    expectedInterface: ownInterface,
                    detail: "Превышен общий бюджет времени при проверке правил маршрутизации."
                ))
                return conflicts
            }
            let res = commandRunner.run(executable: ipExecutable, arguments: [flag, "rule", "show"], timeoutSeconds: t)
            guard res.exitCode == 0, !res.timedOut, !res.stdoutTruncated, !res.hasReadError, res.launchError == nil else {
                conflicts.append(NetworkConflictItem(
                    kind: "incomplete",
                    target: "ip-rule-\(family.rawValue)",
                    currentInterface: nil,
                    expectedInterface: ownInterface,
                    detail: "Не удалось полностью проверить правила policy routing (\(family.rawValue))."
                ))
                continue
            }
            for rule in LinuxRouteTableParser.parseIPRules(res.stdout, family: family) {
                if let table = rule.table, table != "local" && table != "default" {
                    referencedTables.insert(table)
                }
                if (rule.fromPrefix != nil && rule.fromPrefix != "all") || rule.fwmark != nil {
                    // A tunnel address is not proof of the source/mark of another application's flow,
                    // or of the transport socket. Do not certify such rules from a synthetic lookup.
                    conflicts.append(NetworkConflictItem(
                        kind: "incomplete", target: "context:\(family.rawValue):\(rule.priority)",
                        currentInterface: rule.table, expectedInterface: ownInterface,
                        detail: "Не подтверждён контекст источника или метки потоков для правила priority \(rule.priority)."
                    ))
                }
                if rule.isCustomPolicyRule {
                    let kind = rule.isKillSwitchAction ? "killswitch" : "policy"
                    conflicts.append(NetworkConflictItem(
                        kind: kind,
                        target: "prio:\(rule.priority)",
                        currentInterface: rule.table,
                        expectedInterface: ownInterface,
                        detail: "Обнаружено правило маршрутизации (\(family.rawValue), priority \(rule.priority)): совместимость не гарантируется и правила второго VPN не обходятся."
                    ))
                }
            }
        }

        // Inspect main + all referenced policy tables for prohibiting routes and ECMP multipath ambiguity
        for table in referencedTables.sorted() {
            for (flag, family) in [("-4", RouteAddressFamily.ipv4), ("-6", RouteAddressFamily.ipv6)] {
                if checkCancelled("table-\(table)-\(family.rawValue)") { return conflicts }
                guard let t = remainingTimeout() else {
                    conflicts.append(NetworkConflictItem(
                        kind: "incomplete",
                        target: "budget-exhausted:table-\(table)",
                        currentInterface: table,
                        expectedInterface: ownInterface,
                        detail: "Превышен общий бюджет времени при чтении таблицы маршрутизации \(table)."
                    ))
                    return conflicts
                }
                let res = commandRunner.run(
                    executable: ipExecutable,
                    arguments: [flag, "route", "show", "table", table],
                    timeoutSeconds: t
                )
                guard res.exitCode == 0, !res.timedOut, !res.stdoutTruncated, !res.hasReadError, res.launchError == nil else {
                    if table == "main" {
                        conflicts.append(NetworkConflictItem(
                            kind: "incomplete",
                            target: "table-\(table)-\(family.rawValue)",
                            currentInterface: table,
                            expectedInterface: ownInterface,
                            detail: "Не удалось полностью прочитать таблицу маршрутизации \(table) (\(family.rawValue))."
                        ))
                    }
                    continue
                }
                let parsed = LinuxRouteTableParser.parseIPRoutesWithSpecials(res.stdout, family: family, table: table)
                observedRoutes.append(contentsOf: parsed.entries)
                for special in parsed.specialRoutes {
                    conflicts.append(NetworkConflictItem(
                        kind: "killswitch",
                        target: "\(table):\(special.kind):\(special.destination)",
                        currentInterface: table,
                        expectedInterface: ownInterface,
                        detail: "Обнаружен запрещающий маршрут \(special.kind) \(special.destination) в таблице \(table) (\(family.rawValue))."
                    ))
                }
                if parsed.hasMultipath {
                    conflicts.append(NetworkConflictItem(
                        kind: "policy",
                        target: "multipath:\(table):\(family.rawValue)",
                        currentInterface: table,
                        expectedInterface: ownInterface,
                        detail: "Обнаружены равнозначные multipath-маршруты в таблице \(table) (\(family.rawValue)); однозначная проверка невозможна."
                    ))
                }
            }
        }

        var queriedKeys = Set<String>()
        func probeRouteGet(
            destination rawDest: String,
            uid: UInt32?,
            fromSource: String?,
            mark: UInt32?,
            expectation: RouteGetExpectation,
            label: String
        ) {
            let trimmed = rawDest.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, let norm = SessionPolicyCalculator.normalizeIPAddress(trimmed) else { return }
            let cleanSrc = fromSource?.trimmingCharacters(in: .whitespacesAndNewlines)
            let validSrc: String? = (cleanSrc?.isEmpty == false) ? SessionPolicyCalculator.normalizeIPAddress(cleanSrc!)?.canonical : nil
            var tagParts = ["route-get:\(norm.canonical)"]
            if let uid { tagParts.append("uid\(uid)") }
            if let validSrc { tagParts.append("from\(validSrc)") }
            if let mark { tagParts.append("mark\(mark)") }
            let targetTag = tagParts.joined(separator: ":")
            let queryKey = targetTag + ":" + String(describing: expectation)
            if queriedKeys.contains(queryKey) { return }
            if checkCancelled(targetTag) { return }
            guard let t = remainingTimeout() else {
                conflicts.append(NetworkConflictItem(
                    kind: "incomplete",
                    target: "budget-exhausted:\(targetTag)",
                    currentInterface: nil,
                    expectedInterface: ownInterface,
                    detail: "Превышен общий бюджет времени до проверки \(label) (\(norm.canonical))."
                ))
                return
            }
            queriedKeys.insert(queryKey)
            let flag = norm.family == .ipv6 ? "-6" : "-4"
            var args = [flag, "route", "get", norm.canonical]
            if let validSrc {
                args.append(contentsOf: ["from", validSrc])
            }
            if let mark {
                args.append(contentsOf: ["mark", String(mark)])
            }
            if let uid {
                args.append(contentsOf: ["uid", String(uid)])
            }
            let res = commandRunner.run(executable: ipExecutable, arguments: args, timeoutSeconds: t)
            if res.timedOut || res.launchError != nil || res.stdoutTruncated || res.hasReadError {
                conflicts.append(NetworkConflictItem(
                    kind: "incomplete",
                    target: targetTag,
                    currentInterface: nil,
                    expectedInterface: ownInterface,
                    detail: "Не удалось проверить выбор ядра для \(label) (\(norm.canonical))."
                ))
                return
            }
            if res.exitCode != 0 {
                let errText = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                conflicts.append(NetworkConflictItem(
                    kind: "killswitch",
                    target: targetTag,
                    currentInterface: nil,
                    expectedInterface: ownInterface,
                    detail: "Ядро запретило или не нашло маршрут для \(label) (\(norm.canonical)): \(errText)."
                ))
                return
            }
            guard let lookup = LinuxRouteTableParser.parseIPRouteGet(res.stdout) else {
                conflicts.append(NetworkConflictItem(
                    kind: "incomplete",
                    target: targetTag,
                    currentInterface: nil,
                    expectedInterface: ownInterface,
                    detail: "Неоднозначный ответ ip route get для \(label) (\(norm.canonical))."
                ))
                return
            }
            if lookup.isProhibitedOrUnreachable {
                conflicts.append(NetworkConflictItem(
                    kind: "killswitch",
                    target: targetTag,
                    currentInterface: nil,
                    expectedInterface: ownInterface,
                    detail: "Маршрут ядра для \(label) (\(norm.canonical)) заблокирован: \(lookup.errorDetail ?? "")."
                ))
                return
            }
            if let tName = lookup.table, tName != "main" && tName != "local" {
                conflicts.append(NetworkConflictItem(
                    kind: "policy",
                    target: targetTag,
                    currentInterface: lookup.interfaceName,
                    expectedInterface: ownInterface,
                    detail: "Маршрут ядра для \(label) (\(norm.canonical)) использует нестандартную таблицу \(tName) через \(lookup.interfaceName)."
                ))
            }
            switch expectation {
            case .outsideOwnTunnel:
                if lookup.interfaceName == ownInterface {
                    conflicts.append(NetworkConflictItem(
                        kind: "loop",
                        target: targetTag,
                        currentInterface: lookup.interfaceName,
                        expectedInterface: ownInterface,
                        detail: "Маршрут ядра для \(label) (\(norm.canonical)) проходит через собственный туннель \(ownInterface)."
                    ))
                }
            case .insideOwnTunnel:
                if lookup.interfaceName != ownInterface {
                    conflicts.append(NetworkConflictItem(
                        kind: "policy",
                        target: targetTag,
                        currentInterface: lookup.interfaceName,
                        expectedInterface: ownInterface,
                        detail: "Маршрут ядра для \(label) (\(norm.canonical)) идёт через \(lookup.interfaceName) вместо \(ownInterface)."
                    ))
                }
            case .anyAllowed:
                break
            }
        }

        func sourceFor(_ rawDest: String) -> String? {
            guard let fam = SessionPolicyCalculator.normalizeIPAddress(rawDest.trimmingCharacters(in: .whitespacesAndNewlines))?.family else {
                return nil
            }
            return fam == .ipv6 ? sourceIPv6 : sourceIPv4
        }

        // Verify kernel effective choice (`ip route get`) for VPN peer (root transport must NOT loop through ownInterface)
        if let peer = peerAddress {
            probeRouteGet(destination: peer, uid: 0, fromSource: nil, mark: nil, expectation: .outsideOwnTunnel, label: "VPN-сервера")
        }

        // Verify kernel route choice for explicit control destinations
        for dest in controlDestinations {
            probeRouteGet(destination: dest, uid: 0, fromSource: nil, mark: nil, expectation: .anyAllowed, label: "контрольного адреса")
            if let uid = userUID {
                probeRouteGet(destination: dest, uid: uid, fromSource: sourceFor(dest), mark: fwmark, expectation: .anyAllowed, label: "контрольного адреса (uid \(uid))")
            }
        }

        // REV-LNX-10 / AUD4-LNX-02 / AUD4-LNX-07: Space-partitioned probing under shared budget & cancellation.
        if !includeProbeDestinations.isEmpty || !excludeProbeDestinations.isEmpty {
            let plan = Self.deriveProbePlan(
                includes: includeProbeDestinations,
                excludes: excludeProbeDestinations,
                observedRoutes: observedRoutes,
                maxProbes: maxProbes,
                deadlineUptimeNs: budgetDeadline,
                isCancelled: isCancelled
            )
            if let incomplete = plan.incompleteReason {
                conflicts.append(NetworkConflictItem(
                    kind: "incomplete",
                    target: "probe-plan-incomplete",
                    currentInterface: nil,
                    expectedInterface: ownInterface,
                    detail: incomplete
                ))
            }
            for ip in plan.includeProbes {
                probeRouteGet(destination: ip, uid: userUID, fromSource: sourceFor(ip), mark: fwmark, expectation: .insideOwnTunnel, label: "включённой сети")
            }
            for ip in plan.excludeProbes {
                probeRouteGet(destination: ip, uid: userUID, fromSource: sourceFor(ip), mark: fwmark, expectation: .outsideOwnTunnel, label: "исключённой сети")
            }
        }
        for dns in dnsServers {
            probeRouteGet(destination: dns, uid: userUID, fromSource: sourceFor(dns), mark: fwmark, expectation: .insideOwnTunnel, label: "DNS-сервера")
        }

        return conflicts
    }

    private enum RouteGetExpectation {
        case outsideOwnTunnel
        case insideOwnTunnel
        case anyAllowed
    }
}
