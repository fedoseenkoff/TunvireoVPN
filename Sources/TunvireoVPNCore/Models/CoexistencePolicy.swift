import Foundation

/// VPN-01: Profile routing mode controlling coexistence with another VPN client on macOS.
public enum RoutingMode: String, Codable, CaseIterable, Equatable, Hashable, Sendable {
    case serverDefault
    case serverRoutesOnly
    case customRoutes

    public static let mvpSupportedCases: [RoutingMode] = [.serverDefault, .serverRoutesOnly]
    public static let selectableCases: [RoutingMode] = [.serverDefault, .serverRoutesOnly, .customRoutes]

    public var displayName: String {
        switch self {
        case .serverDefault:
            return L10n.tr("routing.mode.serverDefault")
        case .serverRoutesOnly:
            return L10n.tr("routing.mode.serverRoutesOnly")
        case .customRoutes:
            return L10n.tr("routing.mode.customRoutes")
        }
    }

    public var isCoexistence: Bool {
        self != .serverDefault
    }
}

/// VPN-19: User-configured subset of allowed server networks, additional exclusions, and DNS domains.
public struct CustomRoutingConfig: Codable, Equatable, Sendable {
    public let includeRoutes: [String]
    public let excludeRoutes: [String]
    public let dnsDomains: [String]

    public init(
        includeRoutes: [String] = [],
        excludeRoutes: [String] = [],
        dnsDomains: [String] = []
    ) {
        self.includeRoutes = includeRoutes
        self.excludeRoutes = excludeRoutes
        self.dnsDomains = dnsDomains
    }
}

/// VPN-01: Transient network configuration offered by the VPN server for a single session.
/// Never persisted into `VPNProfile`.
public struct ServerNetworkOffer: Codable, Equatable, Sendable {
    public let interfaceName: String?
    public let ipv4Address: String?
    public let ipv6Address: String?
    public let peerAddress: String?
    public let includeRoutes: [String]
    public let excludeRoutes: [String]
    public let dnsServers: [String]
    public let splitDNSDomains: [String]
    public let dnsDomain: String?
    public let mtu: Int?
    public let isTruncated: Bool

    public init(
        interfaceName: String? = nil,
        ipv4Address: String? = nil,
        ipv6Address: String? = nil,
        peerAddress: String? = nil,
        includeRoutes: [String] = [],
        excludeRoutes: [String] = [],
        dnsServers: [String] = [],
        splitDNSDomains: [String] = [],
        dnsDomain: String? = nil,
        mtu: Int? = nil,
        isTruncated: Bool = false
    ) {
        self.interfaceName = interfaceName
        self.ipv4Address = ipv4Address
        self.ipv6Address = ipv6Address
        self.peerAddress = peerAddress
        self.includeRoutes = includeRoutes
        self.excludeRoutes = excludeRoutes
        self.dnsServers = dnsServers
        self.splitDNSDomains = splitDNSDomains
        self.dnsDomain = dnsDomain
        self.mtu = mtu
        self.isTruncated = isTruncated
    }
}

/// VPN-01 / VPN-02: Computed, validated per-session routing & DNS policy.
public struct ComputedSessionPolicy: Codable, Equatable, Sendable {
    public let routingMode: RoutingMode
    public let preservePrimaryDefaultRoute: Bool
    public let interfaceName: String?
    public let ipv4Address: String?
    public let ipv6Address: String?
    public let peerAddress: String?
    public let ipv4Includes: [String]
    public let ipv6Includes: [String]
    public let ipv4Excludes: [String]
    public let ipv6Excludes: [String]
    public let dnsServers: [String]
    public let splitDNSDomains: [String]
    public let dnsServerRoutes: [String]
    public let dnsSearchDomain: String?
    public let mtu: Int?

    public var allIncludeRoutes: [String] { ipv4Includes + ipv6Includes }
    public var allExcludeRoutes: [String] { ipv4Excludes + ipv6Excludes }

    public init(
        routingMode: RoutingMode,
        preservePrimaryDefaultRoute: Bool,
        interfaceName: String? = nil,
        ipv4Address: String? = nil,
        ipv6Address: String? = nil,
        peerAddress: String? = nil,
        ipv4Includes: [String] = [],
        ipv6Includes: [String] = [],
        ipv4Excludes: [String] = [],
        ipv6Excludes: [String] = [],
        dnsServers: [String] = [],
        splitDNSDomains: [String] = [],
        dnsServerRoutes: [String] = [],
        dnsSearchDomain: String? = nil,
        mtu: Int? = nil
    ) {
        self.routingMode = routingMode
        self.preservePrimaryDefaultRoute = preservePrimaryDefaultRoute
        self.interfaceName = interfaceName
        self.ipv4Address = ipv4Address
        self.ipv6Address = ipv6Address
        self.peerAddress = peerAddress
        self.ipv4Includes = ipv4Includes
        self.ipv6Includes = ipv6Includes
        self.ipv4Excludes = ipv4Excludes
        self.ipv6Excludes = ipv6Excludes
        self.dnsServers = dnsServers
        self.splitDNSDomains = splitDNSDomains
        self.dnsServerRoutes = dnsServerRoutes
        self.dnsSearchDomain = dnsSearchDomain
        self.mtu = mtu
    }
}

/// VPN-11 / VPN-18: Structured conflict record describing an incompatible route, DNS zone, or policy condition.
public struct NetworkConflictItem: Codable, Equatable, Sendable, Identifiable {
    public var id: String { "\(kind)|\(target)|\(currentInterface ?? "")|\(expectedInterface ?? "")" }
    public let kind: String
    public let target: String
    public let currentInterface: String?
    public let expectedInterface: String?
    public let detail: String

    public init(
        kind: String,
        target: String,
        currentInterface: String? = nil,
        expectedInterface: String? = nil,
        detail: String
    ) {
        self.kind = kind
        self.target = target
        self.currentInterface = currentInterface
        self.expectedInterface = expectedInterface
        self.detail = detail
    }
}

/// VPN-17 / VPN-18: Result of conflict inspection shown in UI.
public struct ConflictPrecheckReport: Equatable, Sendable {
    public let isPreliminary: Bool
    public let isCompatible: Bool
    public let conflicts: [NetworkConflictItem]
    public let summary: String
    public let primaryIPv4Interface: String?
    public let primaryIPv6Interface: String?

    public init(
        isPreliminary: Bool,
        isCompatible: Bool,
        conflicts: [NetworkConflictItem],
        summary: String,
        primaryIPv4Interface: String? = nil,
        primaryIPv6Interface: String? = nil
    ) {
        self.isPreliminary = isPreliminary
        self.isCompatible = isCompatible
        self.conflicts = conflicts
        self.summary = summary
        self.primaryIPv4Interface = primaryIPv4Interface
        self.primaryIPv6Interface = primaryIPv6Interface
    }
}

/// VPN-02 / VPN-08: Pure, side-effect-free session policy calculator.
public enum SessionPolicyCalculator {
    public static let maxRoutes = 256
    public static let maxDomains = 128
    public static let maxDNSServers = 16

    public static func normalizeCIDR(_ raw: String) -> (canonical: String, family: RouteAddressFamily)? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.rangeOfCharacter(from: .whitespacesAndNewlines) == nil else {
            return nil
        }
        if trimmed == "default" {
            return nil
        }
        if trimmed.contains(":") {
            guard let (bytes, len) = IPPrefixMatcher.parseIPv6Prefix(trimmed), (0...128).contains(len) else {
                return nil
            }
            let bounds = IPv6UInt128(bytes: bytes).prefixBounds(prefixLength: len)
            let netBytes = bounds.start.bigEndianBytes
            guard let formatted = IPAddressCodec.formatIPv6(netBytes) else {
                return nil
            }
            return ("\(formatted)/\(len)", .ipv6)
        } else {
            // AUD2-04: Strict IPv4 CIDR parsing (4 dotted octets, valid mask, zero unsafe indexing).
            guard let (addr, len) = IPPrefixMatcher.parseIPv4CIDRStrict(trimmed), (0...32).contains(len) else {
                return nil
            }
            let mask: UInt32 = len == 0 ? 0 : (len == 32 ? UInt32.max : (UInt32.max << (32 - len)))
            let net = addr & mask
            let a = (net >> 24) & 0xFF
            let b = (net >> 16) & 0xFF
            let c = (net >> 8) & 0xFF
            let d = net & 0xFF
            return ("\(a).\(b).\(c).\(d)/\(len)", .ipv4)
        }
    }

    public static func normalizeIPAddress(_ raw: String) -> (canonical: String, family: RouteAddressFamily)? {
        IPAddressCodec.canonicalizeIP(raw, allowIPv6Zone: true)
    }

    /// VPN-08: Normalizes DNS domain labels according to RFC 1035; rejects empty or malformed values.
    public static func normalizeDNSDomain(_ raw: String) -> String? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while s.hasPrefix(".") { s.removeFirst() }
        while s.hasSuffix(".") { s.removeLast() }
        guard !s.isEmpty, s.count <= 253 else { return nil }
        let labels = s.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty else { return nil }
        for label in labels {
            guard (1...63).contains(label.count),
                  !label.hasPrefix("-"),
                  !label.hasSuffix("-"),
                  label.unicodeScalars.allSatisfy({ sc in
                      (sc.value >= 0x61 && sc.value <= 0x7A)
                          || (sc.value >= 0x30 && sc.value <= 0x39)
                          || sc.value == 0x2D
                  }) else {
                return nil
            }
        }
        return s
    }

    /// VPN-02: Checks whether the union of CIDRs covers the entire IPv4 or IPv6 address space
    /// (catches `0.0.0.0/0`, `::/0`, `0/1 + 128/1`, `0/2 + 64/2 + 128/2 + 192/2`, etc.).
    public static func coversEntireAddressSpace(cidrs: [String], family: RouteAddressFamily) -> Bool {
        if family == .ipv4 {
            var intervals: [IPv4Interval] = []
            for c in cidrs {
                if c == "default" { return true }
                guard !c.contains(":"), let iv = IPv4Interval.fromCIDR(c) else { continue }
                intervals.append(iv)
            }
            guard !intervals.isEmpty else { return false }
            intervals.sort { $0.start == $1.start ? $0.end < $1.end : $0.start < $1.start }
            guard intervals[0].start == 0 else { return false }
            var coveredEnd = intervals[0].end
            for iv in intervals.dropFirst() {
                if coveredEnd == UInt32.max { return true }
                if iv.start > coveredEnd + 1 { return false }
                if iv.end > coveredEnd { coveredEnd = iv.end }
            }
            return coveredEnd == UInt32.max
        } else {
            var intervals: [IPv6Interval] = []
            for c in cidrs {
                if c == "default" { return true }
                guard c.contains(":"), let iv = IPv6Interval.fromCIDR(c) else { continue }
                intervals.append(iv)
            }
            guard !intervals.isEmpty else { return false }
            intervals.sort { $0.start == $1.start ? $0.end < $1.end : $0.start < $1.start }
            guard intervals[0].start == .zero else { return false }
            var coveredEnd = intervals[0].end
            for iv in intervals.dropFirst() {
                if coveredEnd == .max { return true }
                guard let nextRequired = coveredEnd.next() else { return true }
                if iv.start > nextRequired { return false }
                if iv.end > coveredEnd { coveredEnd = iv.end }
            }
            return coveredEnd == .max
        }
    }

    public static func parseCommaOrLineList(_ raw: String) -> [String] {
        raw.split(whereSeparator: { $0 == "," || $0 == ";" || $0.isWhitespace || $0.isNewline })
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    /// VPN-19: Validates user-entered custom routes and DNS domains before saving or connecting.
    public static func validateCustomConfig(_ config: CustomRoutingConfig) -> Result<CustomRoutingConfig, VPNError> {
        if config.includeRoutes.count > maxRoutes || config.excludeRoutes.count > maxRoutes {
            return .failure(.validationFailed("Количество пользовательских маршрутов превышает допустимый лимит (\(maxRoutes))."))
        }
        if config.dnsDomains.count > maxDomains {
            return .failure(.validationFailed("Количество пользовательских DNS-доменов превышает допустимый лимит (\(maxDomains))."))
        }

        var normInc: [String] = []
        var incV4: [String] = []
        var incV6: [String] = []
        for raw in config.includeRoutes {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed == "default" {
                return .failure(.validationFailed("Маршрут default запрещён в пользовательских маршрутах."))
            }
            guard let norm = normalizeCIDR(trimmed) else {
                return .failure(.validationFailed("Некорректный CIDR включения: \(trimmed)"))
            }
            normInc.append(norm.canonical)
            if norm.family == .ipv4 { incV4.append(norm.canonical) } else { incV6.append(norm.canonical) }
        }
        if coversEntireAddressSpace(cidrs: incV4, family: .ipv4) {
            return .failure(.validationFailed("Пользовательские маршруты IPv4 не могут покрывать всё адресное пространство."))
        }
        if coversEntireAddressSpace(cidrs: incV6, family: .ipv6) {
            return .failure(.validationFailed("Пользовательские маршруты IPv6 не могут покрывать всё адресное пространство."))
        }

        var normExc: [String] = []
        for raw in config.excludeRoutes {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let norm = normalizeCIDR(trimmed) else {
                return .failure(.validationFailed("Некорректный CIDR исключения: \(trimmed)"))
            }
            normExc.append(norm.canonical)
        }

        var normDomains: [String] = []
        for raw in config.dnsDomains {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let norm = normalizeDNSDomain(trimmed) else {
                return .failure(.validationFailed("Некорректный DNS-домен: \(trimmed)"))
            }
            normDomains.append(norm)
        }

        return .success(CustomRoutingConfig(
            includeRoutes: uniquePreservingOrder(normInc),
            excludeRoutes: uniquePreservingOrder(normExc),
            dnsDomains: uniquePreservingOrder(normDomains)
        ))
    }

    public static func compute(
        mode: RoutingMode,
        offer: ServerNetworkOffer,
        customConfig: CustomRoutingConfig? = nil,
        allowExtraDNSServerRoutes: Bool = true,
        allowCustomDomainExpansion: Bool = false
    ) -> Result<ComputedSessionPolicy, VPNError> {
        if offer.isTruncated {
            return .failure(.validationFailed("Список маршрутов или DNS от сервера был обрезан; применение политики отклонено."))
        }
        if offer.includeRoutes.count > maxRoutes || offer.excludeRoutes.count > maxRoutes {
            return .failure(.validationFailed("Количество маршрутов превышает допустимый лимит (\(maxRoutes))."))
        }
        if offer.dnsServers.count > maxDNSServers {
            return .failure(.validationFailed("Количество DNS-серверов превышает допустимый лимит (\(maxDNSServers))."))
        }
        if offer.splitDNSDomains.count > maxDomains {
            return .failure(.validationFailed("Количество DNS-доменов превышает допустимый лимит (\(maxDomains))."))
        }

        if mode == .serverDefault {
            let normIncV4 = uniquePreservingOrder(offer.includeRoutes.compactMap { normalizeCIDR($0) }.filter { $0.family == .ipv4 }.map(\.canonical))
            let normIncV6 = uniquePreservingOrder(offer.includeRoutes.compactMap { normalizeCIDR($0) }.filter { $0.family == .ipv6 }.map(\.canonical))
            let normExcV4 = uniquePreservingOrder(offer.excludeRoutes.compactMap { normalizeCIDR($0) }.filter { $0.family == .ipv4 }.map(\.canonical))
            let normExcV6 = uniquePreservingOrder(offer.excludeRoutes.compactMap { normalizeCIDR($0) }.filter { $0.family == .ipv6 }.map(\.canonical))
            let normDNS = uniquePreservingOrder(offer.dnsServers.compactMap { normalizeIPAddress($0)?.canonical })
            var rawDomains = offer.splitDNSDomains
            if let d = offer.dnsDomain, !d.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                rawDomains.append(d)
            }
            let normDomains = uniquePreservingOrder(rawDomains.compactMap { normalizeDNSDomain($0) })
            return .success(ComputedSessionPolicy(
                routingMode: .serverDefault,
                preservePrimaryDefaultRoute: false,
                interfaceName: offer.interfaceName,
                ipv4Address: offer.ipv4Address,
                ipv6Address: offer.ipv6Address,
                peerAddress: offer.peerAddress,
                ipv4Includes: normIncV4,
                ipv6Includes: normIncV6,
                ipv4Excludes: normExcV4,
                ipv6Excludes: normExcV6,
                dnsServers: normDNS,
                splitDNSDomains: normDomains,
                dnsServerRoutes: [],
                mtu: offer.mtu
            ))
        }

        // Coexistence mode: `.serverRoutesOnly`
        var ipv4Includes: [String] = []
        var ipv6Includes: [String] = []
        for raw in offer.includeRoutes {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed == "default" {
                return .failure(.validationFailed("Сервер прислал маршрут по умолчанию (default). В совместном режиме переход на полный туннель запрещён."))
            }
            guard let norm = normalizeCIDR(trimmed) else {
                return .failure(.validationFailed("Получен некорректный маршрут включения от сервера: \(trimmed)"))
            }
            if norm.family == .ipv4 {
                ipv4Includes.append(norm.canonical)
            } else {
                ipv6Includes.append(norm.canonical)
            }
        }
        ipv4Includes = uniquePreservingOrder(ipv4Includes)
        ipv6Includes = uniquePreservingOrder(ipv6Includes)

        var ipv4Excludes: [String] = []
        var ipv6Excludes: [String] = []
        for raw in offer.excludeRoutes {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let norm = normalizeCIDR(trimmed) else {
                return .failure(.validationFailed("Получен некорректный маршрут исключения от сервера: \(trimmed)"))
            }
            if norm.family == .ipv4 {
                ipv4Excludes.append(norm.canonical)
            } else {
                ipv6Excludes.append(norm.canonical)
            }
        }
        ipv4Excludes = uniquePreservingOrder(ipv4Excludes)
        ipv6Excludes = uniquePreservingOrder(ipv6Excludes)

        if coversEntireAddressSpace(cidrs: ipv4Includes, family: .ipv4) {
            return .failure(.validationFailed("Маршруты IPv4 от сервера покрывают всё адресное пространство (эквивалент полного туннеля). В совместном режиме это запрещено."))
        }
        if coversEntireAddressSpace(cidrs: ipv6Includes, family: .ipv6) {
            return .failure(.validationFailed("Маршруты IPv6 от сервера покрывают всё адресное пространство (эквивалент полного туннеля). В совместном режиме это запрещено."))
        }

        if ipv4Includes.isEmpty && ipv6Includes.isEmpty {
            return .failure(.validationFailed("Сервер не прислал явных корпоративных сетей; автоматический переход на полный туннель запрещён."))
        }

        // VPN-08: Normalize DNS servers & corporate match domains
        var normDNS: [String] = []
        for rawDNS in offer.dnsServers {
            let trimmed = rawDNS.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            guard let norm = normalizeIPAddress(trimmed) else {
                return .failure(.validationFailed("Получен некорректный адрес DNS-сервера: \(trimmed)"))
            }
            normDNS.append(norm.canonical)
        }
        normDNS = uniquePreservingOrder(normDNS)

        var normDomains: [String] = []
        if !normDNS.isEmpty {
            var rawDomains = offer.splitDNSDomains
            if let d = offer.dnsDomain, !d.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                rawDomains.append(d)
            }
            for rawDom in rawDomains {
                let trimmed = rawDom.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else { continue }
                guard let clean = normalizeDNSDomain(trimmed) else {
                    return .failure(.validationFailed("Получен некорректный DNS-домен от сервера: \(trimmed)"))
                }
                normDomains.append(clean)
            }
            normDomains = uniquePreservingOrder(normDomains)
            if normDomains.isEmpty {
                return .failure(.validationFailed("Невозможно определить корпоративные DNS-зоны для раздельного DNS; применение глобального DNS запрещено."))
            }
        }

        // VPN-19 & SEC-01: Compute exact allowed CIDR difference per family BEFORE any system write.
        let serverIncV4IVs = ipv4Includes.compactMap { IPv4Interval.fromCIDR($0) }
        let serverExcV4IVs = ipv4Excludes.compactMap { IPv4Interval.fromCIDR($0) }
        let serverAllowedV4IVs = subtractIPv4Intervals(includes: serverIncV4IVs, excludes: serverExcV4IVs)

        let serverIncV6IVs = ipv6Includes.compactMap { IPv6Interval.fromCIDR($0) }
        let serverExcV6IVs = ipv6Excludes.compactMap { IPv6Interval.fromCIDR($0) }
        let serverAllowedV6IVs = subtractIPv6Intervals(includes: serverIncV6IVs, excludes: serverExcV6IVs)

        var chosenV4IVs = serverAllowedV4IVs
        var chosenV6IVs = serverAllowedV6IVs
        var effectiveIPv4Excludes = ipv4Excludes
        var effectiveIPv6Excludes = ipv6Excludes
        var effectiveDomains = normDomains

        if mode == .customRoutes {
            let validatedCustom: CustomRoutingConfig
            switch validateCustomConfig(customConfig ?? CustomRoutingConfig()) {
            case .success(let c): validatedCustom = c
            case .failure(let err): return .failure(err)
            }

            if !validatedCustom.includeRoutes.isEmpty {
                var userV4: [IPv4Interval] = []
                var userV6: [IPv6Interval] = []
                for cidr in validatedCustom.includeRoutes {
                    if cidr.contains(":") {
                        guard let uiv = IPv6Interval.fromCIDR(cidr) else {
                            return .failure(.validationFailed("Некорректный IPv6-маршрут: \(cidr)"))
                        }
                        var remaining = [uiv]
                        for s in serverAllowedV6IVs {
                            remaining = remaining.flatMap { $0.subtracting(s) }
                        }
                        guard remaining.isEmpty else {
                            return .failure(.validationFailed("Подсеть \(cidr) не входит в разрешённые сети IPv6 сервера (или попадает в исключение)."))
                        }
                        userV6.append(uiv)
                    } else {
                        guard let uiv = IPv4Interval.fromCIDR(cidr) else {
                            return .failure(.validationFailed("Некорректный IPv4-маршрут: \(cidr)"))
                        }
                        var remaining = [uiv]
                        for s in serverAllowedV4IVs {
                            remaining = remaining.flatMap { $0.subtracting(s) }
                        }
                        guard remaining.isEmpty else {
                            return .failure(.validationFailed("Подсеть \(cidr) не входит в разрешённые сети IPv4 сервера (или попадает в исключение)."))
                        }
                        userV4.append(uiv)
                    }
                }
                chosenV4IVs = userV4
                chosenV6IVs = userV6
            }

            if !validatedCustom.excludeRoutes.isEmpty {
                let extraV4 = validatedCustom.excludeRoutes.filter { !$0.contains(":") }
                let extraV6 = validatedCustom.excludeRoutes.filter { $0.contains(":") }
                effectiveIPv4Excludes = uniquePreservingOrder(ipv4Excludes + extraV4)
                effectiveIPv6Excludes = uniquePreservingOrder(ipv6Excludes + extraV6)
                chosenV4IVs = subtractIPv4Intervals(includes: chosenV4IVs, excludes: extraV4.compactMap { IPv4Interval.fromCIDR($0) })
                chosenV6IVs = subtractIPv6Intervals(includes: chosenV6IVs, excludes: extraV6.compactMap { IPv6Interval.fromCIDR($0) })
            }

            if !normDNS.isEmpty && !validatedCustom.dnsDomains.isEmpty {
                if !allowCustomDomainExpansion {
                    for dom in validatedCustom.dnsDomains {
                        let allowed = normDomains.contains { serverDom in
                            dom == serverDom || dom.hasSuffix(".\(serverDom)")
                        }
                        guard allowed else {
                            return .failure(.validationFailed("Пользовательский DNS-домен \(dom) выходит за пределы зон, разрешённых сервером."))
                        }
                    }
                }
                effectiveDomains = validatedCustom.dnsDomains
            }
        }

        // SEC-01: Decompose exact interval differences into canonical minimal CIDRs and enforce split limit.
        let effectiveIPv4Includes: [String]
        switch ipv4IntervalsToCIDRs(chosenV4IVs, maxPrefixes: maxRoutes) {
        case .success(let list): effectiveIPv4Includes = list
        case .failure(let err): return .failure(err)
        }
        let effectiveIPv6Includes: [String]
        switch ipv6IntervalsToCIDRs(chosenV6IVs, maxPrefixes: maxRoutes) {
        case .success(let list): effectiveIPv6Includes = list
        case .failure(let err): return .failure(err)
        }

        if effectiveIPv4Includes.count + effectiveIPv6Includes.count > maxRoutes {
            return .failure(.validationFailed("Количество маршрутов после учёта исключений превышает допустимый лимит (\(maxRoutes))."))
        }

        if effectiveIPv4Includes.isEmpty && effectiveIPv6Includes.isEmpty {
            return .failure(.validationFailed("После применения исключений не осталось ни одной разрешённой сети; применение политики отклонено."))
        }

        // VPN-10 & SEC-03: Check DNS server paths against exclusions (exclusions take precedence) and allowed policy.
        let effectiveExcV4IVs = effectiveIPv4Excludes.compactMap { IPv4Interval.fromCIDR($0) }
        let effectiveExcV6IVs = effectiveIPv6Excludes.compactMap { IPv6Interval.fromCIDR($0) }
        var dnsServerRoutes: [String] = []
        for dnsIP in normDNS {
            guard let norm = normalizeIPAddress(dnsIP) else { continue }
            if norm.family == .ipv4 {
                guard let (addr, _) = IPPrefixMatcher.parseIPv4Prefix(norm.canonical) else { continue }
                if effectiveExcV4IVs.contains(where: { $0.start <= addr && addr <= $0.end }) {
                    return .failure(.validationFailed("Обязательный DNS-сервер \(norm.canonical) попадает в исключённую сеть; обход исключения запрещён."))
                }
                let covered = effectiveIPv4Includes.contains { inc in
                    guard let iv = IPv4Interval.fromCIDR(inc) else { return false }
                    return iv.start <= addr && addr <= iv.end
                }
                if !covered {
                    guard allowExtraDNSServerRoutes else {
                        return .failure(.validationFailed("DNS-сервер \(norm.canonical) находится вне разрешённых сетей, а добавление отдельных /32 маршрутов запрещено политикой."))
                    }
                    dnsServerRoutes.append("\(norm.canonical)/32")
                }
            } else {
                guard let (bytes, _) = IPPrefixMatcher.parseIPv6Prefix(norm.canonical) else { continue }
                let val = IPv6UInt128(bytes: bytes)
                if effectiveExcV6IVs.contains(where: { $0.start <= val && val <= $0.end }) {
                    return .failure(.validationFailed("Обязательный DNS-сервер IPv6 \(norm.canonical) попадает в исключённую сеть; обход исключения запрещён."))
                }
                let covered = effectiveIPv6Includes.contains { inc in
                    guard let iv = IPv6Interval.fromCIDR(inc) else { return false }
                    return iv.start <= val && val <= iv.end
                }
                if !covered {
                    guard allowExtraDNSServerRoutes else {
                        return .failure(.validationFailed("DNS-сервер IPv6 \(norm.canonical) находится вне разрешённых сетей, а добавление отдельных /128 маршрутов запрещено политикой."))
                    }
                    dnsServerRoutes.append("\(norm.canonical)/128")
                }
            }
        }
        dnsServerRoutes = uniquePreservingOrder(dnsServerRoutes)
        if effectiveIPv4Includes.count + effectiveIPv6Includes.count + dnsServerRoutes.count > maxRoutes {
            return .failure(.validationFailed("Суммарное количество маршрутов с учётом DNS превышает допустимый лимит (\(maxRoutes))."))
        }

        // AUD2-01: Reject coexistence policy if a required family has no assigned tunnel IP.
        let needsIPv4 = !effectiveIPv4Includes.isEmpty || dnsServerRoutes.contains { !$0.contains(":") }
        let needsIPv6 = !effectiveIPv6Includes.isEmpty || dnsServerRoutes.contains { $0.contains(":") }
        let hasIPv4Addr = !(offer.ipv4Address?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        let hasIPv6Addr = !(offer.ipv6Address?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        if needsIPv4 && !hasIPv4Addr {
            return .failure(.validationFailed("Политика требует маршруты IPv4, но сервер не назначил адрес IPv4 туннелю."))
        }
        if needsIPv6 && !hasIPv6Addr {
            return .failure(.validationFailed("Политика требует маршруты IPv6, но сервер не назначил адрес IPv6 туннелю."))
        }

        return .success(ComputedSessionPolicy(
            routingMode: mode,
            preservePrimaryDefaultRoute: true,
            interfaceName: offer.interfaceName,
            ipv4Address: offer.ipv4Address,
            ipv6Address: offer.ipv6Address,
            peerAddress: offer.peerAddress,
            ipv4Includes: effectiveIPv4Includes,
            ipv6Includes: effectiveIPv6Includes,
            ipv4Excludes: effectiveIPv4Excludes,
            ipv6Excludes: effectiveIPv6Excludes,
            dnsServers: normDNS,
            splitDNSDomains: effectiveDomains,
            dnsServerRoutes: dnsServerRoutes,
            dnsSearchDomain: offer.dnsDomain.flatMap { normalizeDNSDomain($0) }.flatMap {
                effectiveDomains.contains($0) ? $0 : nil
            } ?? (effectiveDomains.count == 1 ? effectiveDomains.first : nil),
            mtu: offer.mtu
        ))
    }

    public static func subtractCIDRs(
        includes: [String],
        excludes: [String],
        family: RouteAddressFamily,
        maxResultPrefixes: Int = maxRoutes
    ) -> Result<[String], VPNError> {
        if family == .ipv4 {
            let inc = includes.compactMap { IPv4Interval.fromCIDR($0) }
            let exc = excludes.compactMap { IPv4Interval.fromCIDR($0) }
            let rem = subtractIPv4Intervals(includes: inc, excludes: exc)
            return ipv4IntervalsToCIDRs(rem, maxPrefixes: maxResultPrefixes)
        } else {
            let inc = includes.compactMap { IPv6Interval.fromCIDR($0) }
            let exc = excludes.compactMap { IPv6Interval.fromCIDR($0) }
            let rem = subtractIPv6Intervals(includes: inc, excludes: exc)
            return ipv6IntervalsToCIDRs(rem, maxPrefixes: maxResultPrefixes)
        }
    }

    private static func coalesceIPv4Intervals(_ intervals: [IPv4Interval]) -> [IPv4Interval] {
        guard !intervals.isEmpty else { return [] }
        let sorted = intervals.sorted { $0.start == $1.start ? $0.end < $1.end : $0.start < $1.start }
        var out: [IPv4Interval] = [sorted[0]]
        for iv in sorted.dropFirst() {
            let last = out[out.count - 1]
            if last.end == UInt32.max || iv.start <= last.end + 1 {
                if iv.end > last.end {
                    out[out.count - 1] = IPv4Interval(start: last.start, end: iv.end)
                }
            } else {
                out.append(iv)
            }
        }
        return out
    }

    private static func subtractIPv4Intervals(includes: [IPv4Interval], excludes: [IPv4Interval]) -> [IPv4Interval] {
        var remaining = coalesceIPv4Intervals(includes)
        for exc in excludes {
            remaining = remaining.flatMap { $0.subtracting(exc) }
        }
        return coalesceIPv4Intervals(remaining)
    }

    private static func ipv4IntervalsToCIDRs(_ intervals: [IPv4Interval], maxPrefixes: Int) -> Result<[String], VPNError> {
        let merged = coalesceIPv4Intervals(intervals)
        var out: [String] = []
        for iv in merged {
            var cur = iv.start
            while true {
                let trailingZeros = cur == 0 ? 32 : cur.trailingZeroBitCount
                let remainingSpan: UInt64 = UInt64(iv.end) - UInt64(cur) + 1
                var maxBlockBits = 63 - remainingSpan.leadingZeroBitCount
                if maxBlockBits > trailingZeros {
                    maxBlockBits = trailingZeros
                }
                let prefixLen = 32 - maxBlockBits
                let a = (cur >> 24) & 0xFF
                let b = (cur >> 16) & 0xFF
                let c = (cur >> 8) & 0xFF
                let d = cur & 0xFF
                out.append("\(a).\(b).\(c).\(d)/\(prefixLen)")
                if out.count > maxPrefixes {
                    return .failure(.validationFailed("Разбиение сетей IPv4 с учётом исключений превышает лимит префиксов (\(maxPrefixes))."))
                }
                let blockSize: UInt64 = UInt64(1) << UInt64(maxBlockBits)
                let nextVal: UInt64 = UInt64(cur) + blockSize
                if nextVal > UInt64(iv.end) { break }
                cur = UInt32(nextVal)
            }
        }
        return .success(out)
    }

    private static func coalesceIPv6Intervals(_ intervals: [IPv6Interval]) -> [IPv6Interval] {
        guard !intervals.isEmpty else { return [] }
        let sorted = intervals.sorted { $0.start == $1.start ? $0.end < $1.end : $0.start < $1.start }
        var out: [IPv6Interval] = [sorted[0]]
        for iv in sorted.dropFirst() {
            let last = out[out.count - 1]
            let adjacentOrOverlap: Bool
            if last.end == .max {
                adjacentOrOverlap = true
            } else if let next = last.end.next() {
                adjacentOrOverlap = (iv.start <= next)
            } else {
                adjacentOrOverlap = true
            }
            if adjacentOrOverlap {
                if iv.end > last.end {
                    out[out.count - 1] = IPv6Interval(start: last.start, end: iv.end)
                }
            } else {
                out.append(iv)
            }
        }
        return out
    }

    private static func subtractIPv6Intervals(includes: [IPv6Interval], excludes: [IPv6Interval]) -> [IPv6Interval] {
        var remaining = coalesceIPv6Intervals(includes)
        for exc in excludes {
            remaining = remaining.flatMap { $0.subtracting(exc) }
        }
        return coalesceIPv6Intervals(remaining)
    }

    private static func ipv6IntervalsToCIDRs(_ intervals: [IPv6Interval], maxPrefixes: Int) -> Result<[String], VPNError> {
        let merged = coalesceIPv6Intervals(intervals)
        var out: [String] = []
        for iv in merged {
            var cur = iv.start
            while true {
                let trailingZeros: Int
                if cur == .zero {
                    trailingZeros = 128
                } else if cur.low != 0 {
                    trailingZeros = cur.low.trailingZeroBitCount
                } else {
                    trailingZeros = 64 + cur.high.trailingZeroBitCount
                }

                // Find largest prefixLen in (128 - trailingZeros)...128 whose block end <= iv.end
                var chosenPrefixLen = 128
                for blockBits in stride(from: trailingZeros, through: 0, by: -1) {
                    let candLen = 128 - blockBits
                    let bounds = cur.prefixBounds(prefixLength: candLen)
                    if bounds.start == cur && bounds.end <= iv.end {
                        chosenPrefixLen = candLen
                        break
                    }
                }

                let bounds = cur.prefixBounds(prefixLength: chosenPrefixLen)
                let netBytes = bounds.start.bigEndianBytes
                guard let formatted = IPAddressCodec.formatIPv6(netBytes) else {
                    return .failure(.validationFailed("Не удалось отформатировать IPv6 CIDR."))
                }
                out.append("\(formatted)/\(chosenPrefixLen)")
                if out.count > maxPrefixes {
                    return .failure(.validationFailed("Разбиение сетей IPv6 с учётом исключений превышает лимит префиксов (\(maxPrefixes))."))
                }
                if bounds.end >= iv.end { break }
                guard let nextCur = bounds.end.next() else { break }
                cur = nextCur
            }
        }
        return .success(out)
    }

    private static func uniquePreservingOrder(_ items: [String]) -> [String] {
        var seen: Set<String> = []
        var out: [String] = []
        for item in items where seen.insert(item).inserted {
            out.append(item)
        }
        return out
    }
}
