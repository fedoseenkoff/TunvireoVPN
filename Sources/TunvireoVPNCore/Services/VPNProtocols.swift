import Foundation
#if os(macOS)
import Network
import Security
import ServiceManagement
#endif
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// MARK: - Typed XPC outcomes & protocols (AUD-02, AUD-03, AUD-06)

public enum XPCStartOutcome: Equatable, Sendable {
    case started(SessionStatusSnapshot)
    case preSendFailure(VPNError)
    case confirmedRejection(VPNError)
    case uncertainAfterSend(reason: String)
}

public struct VerifiedTunnelInfo: Equatable, Sendable {
    public let interfaceName: String
    public let ipAddress: String
    public let ip6Address: String?
    public let routes: [String]
    public let excludeRoutes: [String]
    public let dnsServers: [String]
    public let splitDNS: [String]

    public init(
        interfaceName: String,
        ipAddress: String,
        ip6Address: String? = nil,
        routes: [String],
        excludeRoutes: [String] = [],
        dnsServers: [String] = [],
        splitDNS: [String] = []
    ) {
        self.interfaceName = interfaceName
        self.ipAddress = ipAddress
        self.ip6Address = ip6Address
        self.routes = routes
        self.excludeRoutes = excludeRoutes
        self.dnsServers = dnsServers
        self.splitDNS = splitDNS
    }
}

public struct TunnelPolicyExpectation: Equatable, Sendable {
    public let interfaceName: String?
    public let ipv4: String?
    public let ipv6: String?
    public let includeRoutes: [String]
    public let excludeRoutes: [String]
    public let dnsServers: [String]
    public let splitDNSDomains: [String]
    public let dnsServerRoutes: [String]
    public let routingMode: RoutingMode
    public let preservePrimaryDefaultRoute: Bool
    public let peerAddress: String?

    public init(
        interfaceName: String?,
        ipv4: String?,
        ipv6: String? = nil,
        includeRoutes: [String] = [],
        excludeRoutes: [String] = [],
        dnsServers: [String] = [],
        splitDNSDomains: [String] = [],
        dnsServerRoutes: [String] = [],
        routingMode: RoutingMode = .serverDefault,
        preservePrimaryDefaultRoute: Bool = false,
        peerAddress: String? = nil
    ) {
        self.interfaceName = interfaceName
        self.ipv4 = ipv4
        self.ipv6 = ipv6
        self.includeRoutes = includeRoutes
        self.excludeRoutes = excludeRoutes
        self.dnsServers = dnsServers
        self.splitDNSDomains = splitDNSDomains
        self.dnsServerRoutes = dnsServerRoutes
        self.routingMode = routingMode
        self.preservePrimaryDefaultRoute = preservePrimaryDefaultRoute
        self.peerAddress = peerAddress
    }

    public init(snapshot: SessionStatusSnapshot) {
        let policy = snapshot.appliedPolicy
        let includes = policy?.allIncludeRoutes ?? snapshot.routes
        let excludes = policy?.allExcludeRoutes ?? snapshot.excludeRoutes
        let dns = policy?.dnsServers ?? snapshot.dnsServers
        let domains = policy?.splitDNSDomains ?? snapshot.splitDNS
        let dnsRoutes = policy?.dnsServerRoutes ?? []
        let preserve = policy?.preservePrimaryDefaultRoute ?? snapshot.routingMode.isCoexistence
        self.init(
            interfaceName: policy?.interfaceName ?? snapshot.interfaceName,
            ipv4: policy?.ipv4Address ?? snapshot.ipAddress,
            ipv6: policy?.ipv6Address ?? snapshot.ip6Address,
            includeRoutes: includes,
            excludeRoutes: excludes,
            dnsServers: dns,
            splitDNSDomains: domains,
            dnsServerRoutes: dnsRoutes,
            routingMode: snapshot.routingMode,
            preservePrimaryDefaultRoute: preserve,
            peerAddress: policy?.peerAddress
        )
    }
}

public protocol VPNSessionClient: Sendable {
    func startSession(
        request: TypedConnectRequest,
        credentials: TypedCredentials
    ) async -> XPCStartOutcome

    func stopSession(sessionID: UUID) async -> Result<Void, VPNError>

    func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError>

    func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError>

    func claimActiveSession(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError>

    func healthCheck() async -> Result<String, VPNError>

    func submitAuthChallenge(_ response: AuthFormChallengeResponse) async -> Result<Void, VPNError>

    func awaitKeychainSignRequest(sessionID: UUID, attemptID: UUID) async -> Result<KeychainSignRequest?, VPNError>

    func submitKeychainSignResponse(_ response: KeychainSignResponse) async -> Result<Void, VPNError>
}

public extension VPNSessionClient {
    func claimActiveSession(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
        await queryStatus(sessionID: sessionID)
    }

    func submitAuthChallenge(_ response: AuthFormChallengeResponse) async -> Result<Void, VPNError> {
        .failure(.helperUnavailable(L10n.tr("auth.prompt.error.helperNoInteractiveAuth")))
    }

    func awaitKeychainSignRequest(sessionID: UUID, attemptID: UUID) async -> Result<KeychainSignRequest?, VPNError> {
        .failure(.helperUnavailable(L10n.tr("cert.error.helperUnsupported")))
    }

    func submitKeychainSignResponse(_ response: KeychainSignResponse) async -> Result<Void, VPNError> {
        .failure(.helperUnavailable(L10n.tr("cert.error.helperUnsupported")))
    }
}

/// SEC-07 / VPN-16: Distinguishes verified tunnel, incomplete diagnostics, and confirmed policy violation.
public enum TunnelVerificationOutcome: Equatable, Sendable {
    case verified(VerifiedTunnelInfo)
    case incompleteDiagnostics(String)
    case policyViolation(VPNError)
}

public protocol TunnelVerifierProtocol: Sendable {
    func verifyTunnel(policy: TunnelPolicyExpectation) -> VerifiedTunnelInfo?
    func verifyTunnelDetailed(policy: TunnelPolicyExpectation) -> Result<VerifiedTunnelInfo, VPNError>
    func verifyTunnelClassified(policy: TunnelPolicyExpectation) -> TunnelVerificationOutcome
}

public extension TunnelVerifierProtocol {
    func verifyTunnelDetailed(policy: TunnelPolicyExpectation) -> Result<VerifiedTunnelInfo, VPNError> {
        if let info = verifyTunnel(policy: policy) {
            return .success(info)
        }
        return .failure(.unknown("Не удалось подтвердить интерфейс туннеля, маршруты или DNS"))
    }

    func verifyTunnelClassified(policy: TunnelPolicyExpectation) -> TunnelVerificationOutcome {
        switch verifyTunnelDetailed(policy: policy) {
        case .success(let info):
            return .verified(info)
        case .failure(let err):
            return .policyViolation(err)
        }
    }

    func verifyTunnel(
        reportedInterface: String?,
        reportedIP: String?,
        reportedIP6: String? = nil,
        reportedRoutes: [String],
        reportedDNS: [String] = []
    ) -> VerifiedTunnelInfo? {
        verifyTunnel(policy: TunnelPolicyExpectation(
            interfaceName: reportedInterface,
            ipv4: reportedIP,
            ipv6: reportedIP6,
            includeRoutes: reportedRoutes,
            excludeRoutes: [],
            dnsServers: reportedDNS,
            splitDNSDomains: []
        ))
    }
}

// MARK: - Route & DNS Models (AUD-03, REV-01, REV-02, REV-03)

public enum RouteAddressFamily: String, Equatable, Sendable {
    case ipv4
    case ipv6
}

public struct RouteEntry: Equatable, Sendable {
    public let destination: String
    public let gateway: String
    public let flags: String
    public let interfaceName: String
    public let addressFamily: RouteAddressFamily
    public let metric: Int?

    public init(
        destination: String,
        gateway: String,
        flags: String,
        interfaceName: String,
        addressFamily: RouteAddressFamily? = nil,
        metric: Int? = nil
    ) {
        self.destination = destination
        self.gateway = gateway
        self.flags = flags
        self.interfaceName = interfaceName
        self.addressFamily = addressFamily ?? (destination.contains(":") ? .ipv6 : .ipv4)
        self.metric = metric
    }
}

public struct RouteTableSnapshot: Equatable, Sendable {
    public let entries: [RouteEntry]

    public init(entries: [RouteEntry]) {
        self.entries = entries
    }

    public func hasDefaultRoute(forInterface interfaceName: String, ipv6: Bool = false) -> Bool {
        let family: RouteAddressFamily = ipv6 ? .ipv6 : .ipv4
        let ifaceRoutes = entries.filter { $0.addressFamily == family && $0.interfaceName == interfaceName }
        if ipv6 {
            var hasLowHalf = false
            var hasHighHalf = false
            for e in ifaceRoutes {
                if e.destination == "default" || e.destination == "::/0" {
                    return true
                }
                if let (bytes, len) = IPPrefixMatcher.parseIPv6Prefix(e.destination), len == 1 {
                    let val = IPv6UInt128(bytes: bytes)
                    if val == .zero { hasLowHalf = true }
                    if val == IPv6UInt128(high: 0x8000_0000_0000_0000, low: 0) { hasHighHalf = true }
                }
            }
            return hasLowHalf && hasHighHalf
        } else {
            var hasLowHalf = false
            var hasHighHalf = false
            for e in ifaceRoutes {
                if e.destination == "default" || e.destination == "0.0.0.0/0" {
                    return true
                }
                if let (addr, len) = IPPrefixMatcher.parseIPv4Prefix(e.destination), len == 1 {
                    if (addr & 0x8000_0000) == 0 { hasLowHalf = true }
                    if (addr & 0x8000_0000) == 0x8000_0000 { hasHighHalf = true }
                }
            }
            return hasLowHalf && hasHighHalf
        }
    }

    /// AUD2-07: True ONLY when this interface explicitly holds BOTH halves of the address space
    /// (`0.0.0.0/1` + `128.0.0.0/1` for IPv4, or `::/1` + `8000::/1` for IPv6), NOT a plain `default` route.
    public func hasExplicitHalfSpacePair(forInterface interfaceName: String, ipv6: Bool = false) -> Bool {
        let family: RouteAddressFamily = ipv6 ? .ipv6 : .ipv4
        let ifaceRoutes = entries.filter { $0.addressFamily == family && $0.interfaceName == interfaceName }
        var hasLowHalf = false
        var hasHighHalf = false
        if ipv6 {
            for e in ifaceRoutes {
                guard let (bytes, len) = IPPrefixMatcher.parseIPv6Prefix(e.destination), len == 1 else { continue }
                let val = IPv6UInt128(bytes: bytes)
                if val == .zero { hasLowHalf = true }
                if val == IPv6UInt128(high: 0x8000_0000_0000_0000, low: 0) { hasHighHalf = true }
            }
        } else {
            for e in ifaceRoutes {
                guard let (addr, len) = IPPrefixMatcher.parseIPv4Prefix(e.destination), len == 1 else { continue }
                if (addr & 0x8000_0000) == 0 { hasLowHalf = true }
                if (addr & 0x8000_0000) == 0x8000_0000 { hasHighHalf = true }
            }
        }
        return hasLowHalf && hasHighHalf
    }

    /// AUD3-02: Structured effective route match used for strict gateway/path comparison and ambiguity detection.
    public struct EffectiveRouteMatch: Equatable, Hashable, Sendable {
        public let interfaceName: String
        public let gateway: String
        public let prefixLength: Int
        public let family: RouteAddressFamily

        public init(interfaceName: String, gateway: String, prefixLength: Int, family: RouteAddressFamily) {
            self.interfaceName = interfaceName
            self.gateway = gateway
            self.prefixLength = prefixLength
            self.family = family
        }
    }

    public enum EffectiveRouteResolution: Equatable, Sendable {
        case resolved(EffectiveRouteMatch)
        case missing
        case ambiguous([EffectiveRouteMatch])
        case invalidTarget
    }

    /// AUD3-01: Matches all same-family system route entries against a canonical CIDR using macOS netstat shorthand normalization.
    /// Returns both exact matches and the count of unparseable same-family entries so callers never treat parse failures as absence.
    public func matchSystemRoutes(
        forCanonicalCIDR cidr: String,
        family: RouteAddressFamily
    ) -> (matches: [RouteEntry], unparseableCount: Int) {
        let targetNorm = IPPrefixMatcher.normalizeSystemRouteDestination(cidr, family: family)?.canonical
            ?? SessionPolicyCalculator.normalizeCIDR(cidr)?.canonical
            ?? cidr
        var matches: [RouteEntry] = []
        var unparseableCount = 0
        for e in entries where e.addressFamily == family {
            guard let norm = IPPrefixMatcher.normalizeSystemRouteDestination(e.destination, family: family) else {
                unparseableCount += 1
                continue
            }
            if norm.canonical == targetNorm {
                matches.append(e)
            }
        }
        return (matches, unparseableCount)
    }

    private static func selectLowestMetricMatches<T>(_ candidates: [(item: T, metric: Int?)]) -> [T] {
        guard candidates.count > 1 else { return candidates.map(\.item) }
        // Only disambiguate by metric when every tied route reports an effective metric.
        let metrics = candidates.compactMap(\.metric)
        guard metrics.count == candidates.count, let minMetric = metrics.min() else {
            return candidates.map(\.item)
        }
        return candidates.compactMap { $0.metric == minMetric ? $0.item : nil }
    }

    /// AUD3-02: Order-independent longest-prefix match (with lowest-effective-metric tie-breaking when all tied routes report a metric)
    /// distinguishing resolved, missing, invalid, and ambiguous routes.
    public func resolveEffectiveRoute(forDestination target: String) -> EffectiveRouteResolution {
        let trimmed = target.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return .invalidTarget }

        if trimmed.contains(":") {
            guard let (tAddr, _) = IPPrefixMatcher.parseIPv6Prefix(trimmed) else { return .invalidTarget }
            var bestPrefix = -1
            var bestCandidates: [(item: EffectiveRouteMatch, metric: Int?)] = []
            for e in entries where e.addressFamily == .ipv6 {
                if e.destination == "default" || e.destination == "::/0" {
                    let m = EffectiveRouteMatch(interfaceName: e.interfaceName, gateway: e.gateway, prefixLength: 0, family: .ipv6)
                    if bestPrefix < 0 {
                        bestPrefix = 0
                        bestCandidates = [(m, e.metric)]
                    } else if bestPrefix == 0 {
                        if let idx = bestCandidates.firstIndex(where: { $0.item == m }) {
                            if let rm = e.metric, let bm = bestCandidates[idx].metric, rm < bm {
                                bestCandidates[idx].metric = rm
                            } else if e.metric == nil {
                                bestCandidates[idx].metric = nil
                            }
                        } else {
                            bestCandidates.append((m, e.metric))
                        }
                    }
                    continue
                }
                guard let (rAddr, rLen) = IPPrefixMatcher.parseIPv6Prefix(e.destination) else { continue }
                guard IPPrefixMatcher.ipv6Matches(target: tAddr, prefix: rAddr, prefixLength: rLen) else { continue }
                let m = EffectiveRouteMatch(interfaceName: e.interfaceName, gateway: e.gateway, prefixLength: rLen, family: .ipv6)
                if rLen > bestPrefix {
                    bestPrefix = rLen
                    bestCandidates = [(m, e.metric)]
                } else if rLen == bestPrefix {
                    if let idx = bestCandidates.firstIndex(where: { $0.item == m }) {
                        if let rm = e.metric, let bm = bestCandidates[idx].metric, rm < bm {
                            bestCandidates[idx].metric = rm
                        } else if e.metric == nil {
                            bestCandidates[idx].metric = nil
                        }
                    } else {
                        bestCandidates.append((m, e.metric))
                    }
                }
            }
            if bestCandidates.isEmpty { return .missing }
            let winners = Self.selectLowestMetricMatches(bestCandidates)
            if winners.count == 1 { return .resolved(winners[0]) }
            let sorted = winners.sorted {
                ($0.interfaceName, $0.gateway, $0.prefixLength) < ($1.interfaceName, $1.gateway, $1.prefixLength)
            }
            return .ambiguous(sorted)
        } else {
            guard let (tAddr, _) = IPPrefixMatcher.parseIPv4Prefix(trimmed) else { return .invalidTarget }
            var bestPrefix = -1
            var bestCandidates: [(item: EffectiveRouteMatch, metric: Int?)] = []
            for e in entries where e.addressFamily == .ipv4 {
                if e.destination == "default" || e.destination == "0.0.0.0/0" {
                    let m = EffectiveRouteMatch(interfaceName: e.interfaceName, gateway: e.gateway, prefixLength: 0, family: .ipv4)
                    if bestPrefix < 0 {
                        bestPrefix = 0
                        bestCandidates = [(m, e.metric)]
                    } else if bestPrefix == 0 {
                        if let idx = bestCandidates.firstIndex(where: { $0.item == m }) {
                            if let rm = e.metric, let bm = bestCandidates[idx].metric, rm < bm {
                                bestCandidates[idx].metric = rm
                            } else if e.metric == nil {
                                bestCandidates[idx].metric = nil
                            }
                        } else {
                            bestCandidates.append((m, e.metric))
                        }
                    }
                    continue
                }
                guard let (rAddr, rLen) = IPPrefixMatcher.parseIPv4Prefix(e.destination) else { continue }
                guard IPPrefixMatcher.ipv4Matches(target: tAddr, prefix: rAddr, prefixLength: rLen) else { continue }
                let m = EffectiveRouteMatch(interfaceName: e.interfaceName, gateway: e.gateway, prefixLength: rLen, family: .ipv4)
                if rLen > bestPrefix {
                    bestPrefix = rLen
                    bestCandidates = [(m, e.metric)]
                } else if rLen == bestPrefix {
                    if let idx = bestCandidates.firstIndex(where: { $0.item == m }) {
                        if let rm = e.metric, let bm = bestCandidates[idx].metric, rm < bm {
                            bestCandidates[idx].metric = rm
                        } else if e.metric == nil {
                            bestCandidates[idx].metric = nil
                        }
                    } else {
                        bestCandidates.append((m, e.metric))
                    }
                }
            }
            if bestCandidates.isEmpty { return .missing }
            let winners = Self.selectLowestMetricMatches(bestCandidates)
            if winners.count == 1 { return .resolved(winners[0]) }
            let sorted = winners.sorted {
                ($0.interfaceName, $0.gateway, $0.prefixLength) < ($1.interfaceName, $1.gateway, $1.prefixLength)
            }
            return .ambiguous(sorted)
        }
    }

    /// Longest-prefix match returning interface and gateway only when uniquely resolved (AUD2-03, AUD3-02).
    public func effectiveRoute(forDestination target: String) -> (interfaceName: String, gateway: String)? {
        guard case .resolved(let match) = resolveEffectiveRoute(forDestination: target) else {
            return nil
        }
        return (match.interfaceName, match.gateway)
    }

    /// Longest-prefix match choosing the effective interface for an IPv4 or IPv6 destination/prefix,
    /// strictly separated by address family (REV-01).
    public func effectiveInterface(forDestination target: String) -> String? {
        effectiveRoute(forDestination: target)?.interfaceName
    }

    /// REV-02: Verifies that EVERY address in `cidr` (minus same-family `excluding` CIDRs)
    /// unambiguously resolves via longest-prefix match to `expectedInterface`.
    public func verifyIncludeNetwork(
        _ cidr: String,
        expectedInterface: String,
        excluding: [String] = []
    ) -> Result<Void, VPNError> {
        let trimmed = cidr.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.contains(":") {
            guard let targetInterval = IPv6Interval.fromCIDR(trimmed) else {
                return .failure(.unknown("Некорректный IPv6-префикс маршрута: \(cidr)"))
            }
            var required = [targetInterval]
            for exc in excluding where exc.contains(":") {
                guard let excInt = IPv6Interval.fromCIDR(exc) else { continue }
                required = required.flatMap { $0.subtracting(excInt) }
            }
            let routes = ipv6RouteIntervals()
            for req in required {
                var starts: Set<IPv6UInt128> = [req.start]
                for r in routes {
                    if r.end < req.start || r.start > req.end { continue }
                    if r.start > req.start && r.start <= req.end {
                        starts.insert(r.start)
                    }
                    if let after = r.end.next(), after > req.start && after <= req.end {
                        starts.insert(after)
                    }
                }
                for point in starts.sorted() {
                    var bestLen = -1
                    var candidates: [(item: String, metric: Int?)] = []
                    for r in routes where r.start <= point && point <= r.end {
                        if r.prefixLen > bestLen {
                            bestLen = r.prefixLen
                            candidates = [(r.interfaceName, r.metric)]
                        } else if r.prefixLen == bestLen {
                            candidates.append((r.interfaceName, r.metric))
                        }
                    }
                    let winners = Set(Self.selectLowestMetricMatches(candidates))
                    if winners.isEmpty {
                        return .failure(.unknown("Часть сети IPv6 \(cidr) не покрыта маршрутом"))
                    }
                    if winners.count > 1 {
                        return .failure(.unknown("Неоднозначный маршрут IPv6 для \(cidr): \(winners.sorted().joined(separator: ", "))"))
                    }
                    if winners.first != expectedInterface {
                        return .failure(.unknown("Часть сети IPv6 \(cidr) направлена в \(winners.first ?? "none") вместо \(expectedInterface)"))
                    }
                }
            }
            return .success(())
        } else {
            guard let targetInterval = IPv4Interval.fromCIDR(trimmed) else {
                return .failure(.unknown("Некорректный IPv4-префикс маршрута: \(cidr)"))
            }
            var required = [targetInterval]
            for exc in excluding where !exc.contains(":") {
                guard let excInt = IPv4Interval.fromCIDR(exc) else { continue }
                required = required.flatMap { $0.subtracting(excInt) }
            }
            let routes = ipv4RouteIntervals()
            for req in required {
                var starts: Set<UInt32> = [req.start]
                for r in routes {
                    if r.end < req.start || r.start > req.end { continue }
                    if r.start > req.start && r.start <= req.end {
                        starts.insert(r.start)
                    }
                    if r.end < UInt32.max {
                        let after = r.end + 1
                        if after > req.start && after <= req.end {
                            starts.insert(after)
                        }
                    }
                }
                for point in starts.sorted() {
                    var bestLen = -1
                    var candidates: [(item: String, metric: Int?)] = []
                    for r in routes where r.start <= point && point <= r.end {
                        if r.prefixLen > bestLen {
                            bestLen = r.prefixLen
                            candidates = [(r.interfaceName, r.metric)]
                        } else if r.prefixLen == bestLen {
                            candidates.append((r.interfaceName, r.metric))
                        }
                    }
                    let winners = Set(Self.selectLowestMetricMatches(candidates))
                    if winners.isEmpty {
                        return .failure(.unknown("Часть сети \(cidr) не покрыта маршрутом"))
                    }
                    if winners.count > 1 {
                        return .failure(.unknown("Неоднозначный маршрут для \(cidr): \(winners.sorted().joined(separator: ", "))"))
                    }
                    if winners.first != expectedInterface {
                        return .failure(.unknown("Часть сети \(cidr) направлена в \(winners.first ?? "none") вместо \(expectedInterface)"))
                    }
                }
            }
            return .success(())
        }
    }

    /// REV-02: Verifies that NO address (including nested sub-prefixes) inside an excluded CIDR
    /// resolves to `forbiddenInterface`.
    public func verifyExcludedNetwork(_ cidr: String, forbiddenInterface: String) -> Result<Void, VPNError> {
        let trimmed = cidr.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.contains(":") {
            guard let target = IPv6Interval.fromCIDR(trimmed) else {
                return .failure(.unknown("Некорректный IPv6-префикс исключения: \(cidr)"))
            }
            let routes = ipv6RouteIntervals()
            var starts: Set<IPv6UInt128> = [target.start]
            for r in routes {
                if r.end < target.start || r.start > target.end { continue }
                if r.start > target.start && r.start <= target.end {
                    starts.insert(r.start)
                }
                if let after = r.end.next(), after > target.start && after <= target.end {
                    starts.insert(after)
                }
            }
            for point in starts.sorted() {
                var bestLen = -1
                var candidates: [(item: String, metric: Int?)] = []
                for r in routes where r.start <= point && point <= r.end {
                    if r.prefixLen > bestLen {
                        bestLen = r.prefixLen
                        candidates = [(r.interfaceName, r.metric)]
                    } else if r.prefixLen == bestLen {
                        candidates.append((r.interfaceName, r.metric))
                    }
                }
                let winners = Set(Self.selectLowestMetricMatches(candidates))
                if winners.contains(forbiddenInterface) {
                    return .failure(.unknown("Исключённая сеть IPv6 \(cidr) (или её подсеть) направлена через \(forbiddenInterface)"))
                }
            }
            return .success(())
        } else {
            guard let target = IPv4Interval.fromCIDR(trimmed) else {
                return .failure(.unknown("Некорректный IPv4-префикс исключения: \(cidr)"))
            }
            let routes = ipv4RouteIntervals()
            var starts: Set<UInt32> = [target.start]
            for r in routes {
                if r.end < target.start || r.start > target.end { continue }
                if r.start > target.start && r.start <= target.end {
                    starts.insert(r.start)
                }
                if r.end < UInt32.max {
                    let after = r.end + 1
                    if after > target.start && after <= target.end {
                        starts.insert(after)
                    }
                }
            }
            for point in starts.sorted() {
                var bestLen = -1
                var candidates: [(item: String, metric: Int?)] = []
                for r in routes where r.start <= point && point <= r.end {
                    if r.prefixLen > bestLen {
                        bestLen = r.prefixLen
                        candidates = [(r.interfaceName, r.metric)]
                    } else if r.prefixLen == bestLen {
                        candidates.append((r.interfaceName, r.metric))
                    }
                }
                let winners = Set(Self.selectLowestMetricMatches(candidates))
                if winners.contains(forbiddenInterface) {
                    return .failure(.unknown("Исключённая сеть \(cidr) (или её подсеть) направлена через \(forbiddenInterface)"))
                }
            }
            return .success(())
        }
    }

    private struct IPv4RouteInterval {
        let start: UInt32
        let end: UInt32
        let prefixLen: Int
        let interfaceName: String
        let metric: Int?
    }

    private struct IPv6RouteInterval {
        let start: IPv6UInt128
        let end: IPv6UInt128
        let prefixLen: Int
        let interfaceName: String
        let metric: Int?
    }

    private func ipv4RouteIntervals() -> [IPv4RouteInterval] {
        var result: [IPv4RouteInterval] = []
        for e in entries where e.addressFamily == .ipv4 {
            if e.destination == "default" || e.destination == "0.0.0.0/0" {
                result.append(IPv4RouteInterval(start: 0, end: UInt32.max, prefixLen: 0, interfaceName: e.interfaceName, metric: e.metric))
                continue
            }
            guard let (interval, len) = IPv4Interval.fromCIDRWithLen(e.destination) else { continue }
            result.append(IPv4RouteInterval(start: interval.start, end: interval.end, prefixLen: len, interfaceName: e.interfaceName, metric: e.metric))
        }
        return result
    }

    private func ipv6RouteIntervals() -> [IPv6RouteInterval] {
        var result: [IPv6RouteInterval] = []
        for e in entries where e.addressFamily == .ipv6 {
            if e.destination == "default" || e.destination == "::/0" {
                result.append(IPv6RouteInterval(start: .zero, end: .max, prefixLen: 0, interfaceName: e.interfaceName, metric: e.metric))
                continue
            }
            guard let (interval, len) = IPv6Interval.fromCIDRWithLen(e.destination) else { continue }
            result.append(IPv6RouteInterval(start: interval.start, end: interval.end, prefixLen: len, interfaceName: e.interfaceName, metric: e.metric))
        }
        return result
    }
}

public struct IPv4Interval: Equatable, Sendable {
    public let start: UInt32
    public let end: UInt32

    public init(start: UInt32, end: UInt32) {
        self.start = start
        self.end = end
    }

    public static func fromCIDR(_ raw: String) -> IPv4Interval? {
        fromCIDRWithLen(raw)?.0
    }

    public static func fromCIDRWithLen(_ raw: String) -> (IPv4Interval, Int)? {
        guard let (addr, len) = IPPrefixMatcher.parseIPv4Prefix(raw) else { return nil }
        let mask: UInt32 = len == 0 ? 0 : (len == 32 ? UInt32.max : (UInt32.max << (32 - len)))
        let start = addr & mask
        let end = addr | ~mask
        return (IPv4Interval(start: start, end: end), len)
    }

    public func overlaps(_ other: IPv4Interval) -> Bool {
        !(other.end < start || other.start > end)
    }

    public func subtracting(_ other: IPv4Interval) -> [IPv4Interval] {
        if other.end < start || other.start > end { return [self] }
        var out: [IPv4Interval] = []
        if other.start > start {
            out.append(IPv4Interval(start: start, end: other.start - 1))
        }
        if other.end < end {
            out.append(IPv4Interval(start: other.end + 1, end: end))
        }
        return out
    }
}

public struct IPv6UInt128: Comparable, Hashable, Sendable {
    public let high: UInt64
    public let low: UInt64

    public static let zero = IPv6UInt128(high: 0, low: 0)
    public static let max = IPv6UInt128(high: UInt64.max, low: UInt64.max)

    public init(high: UInt64, low: UInt64) {
        self.high = high
        self.low = low
    }

    public init(bytes: [UInt8]) {
        var h: UInt64 = 0
        var l: UInt64 = 0
        for i in 0..<8 {
            h = (h << 8) | UInt64(bytes[i])
        }
        for i in 8..<16 {
            l = (l << 8) | UInt64(bytes[i])
        }
        self.high = h
        self.low = l
    }

    public var bigEndianBytes: [UInt8] {
        var out = [UInt8](repeating: 0, count: 16)
        for i in 0..<8 {
            out[i] = UInt8((high >> (56 - i * 8)) & 0xFF)
            out[8 + i] = UInt8((low >> (56 - i * 8)) & 0xFF)
        }
        return out
    }

    public static func < (lhs: IPv6UInt128, rhs: IPv6UInt128) -> Bool {
        if lhs.high != rhs.high { return lhs.high < rhs.high }
        return lhs.low < rhs.low
    }

    public func next() -> IPv6UInt128? {
        if low < UInt64.max {
            return IPv6UInt128(high: high, low: low + 1)
        }
        if high < UInt64.max {
            return IPv6UInt128(high: high + 1, low: 0)
        }
        return nil
    }

    public func prev() -> IPv6UInt128? {
        if low > 0 {
            return IPv6UInt128(high: high, low: low - 1)
        }
        if high > 0 {
            return IPv6UInt128(high: high - 1, low: UInt64.max)
        }
        return nil
    }

    public func prefixBounds(prefixLength: Int) -> (start: IPv6UInt128, end: IPv6UInt128) {
        if prefixLength <= 0 {
            return (.zero, .max)
        }
        if prefixLength >= 128 {
            return (self, self)
        }
        if prefixLength < 64 {
            let hMask = UInt64.max << (64 - prefixLength)
            return (
                IPv6UInt128(high: high & hMask, low: 0),
                IPv6UInt128(high: high | ~hMask, low: UInt64.max)
            )
        }
        if prefixLength == 64 {
            return (
                IPv6UInt128(high: high, low: 0),
                IPv6UInt128(high: high, low: UInt64.max)
            )
        }
        let lBits = prefixLength - 64
        let lMask = UInt64.max << (64 - lBits)
        return (
            IPv6UInt128(high: high, low: low & lMask),
            IPv6UInt128(high: high, low: low | ~lMask)
        )
    }
}

public struct IPv6Interval: Equatable, Sendable {
    public let start: IPv6UInt128
    public let end: IPv6UInt128

    public init(start: IPv6UInt128, end: IPv6UInt128) {
        self.start = start
        self.end = end
    }

    public static func fromCIDR(_ raw: String) -> IPv6Interval? {
        fromCIDRWithLen(raw)?.0
    }

    public static func fromCIDRWithLen(_ raw: String) -> (IPv6Interval, Int)? {
        guard let (bytes, len) = IPPrefixMatcher.parseIPv6Prefix(raw) else { return nil }
        let bounds = IPv6UInt128(bytes: bytes).prefixBounds(prefixLength: len)
        return (IPv6Interval(start: bounds.start, end: bounds.end), len)
    }

    public func overlaps(_ other: IPv6Interval) -> Bool {
        !(other.end < start || other.start > end)
    }

    public func subtracting(_ other: IPv6Interval) -> [IPv6Interval] {
        if other.end < start || other.start > end { return [self] }
        var out: [IPv6Interval] = []
        if other.start > start, let prev = other.start.prev() {
            out.append(IPv6Interval(start: start, end: prev))
        }
        if other.end < end, let next = other.end.next() {
            out.append(IPv6Interval(start: next, end: end))
        }
        return out
    }
}

public struct DNSResolverEntry: Equatable, Sendable {
    public let nameservers: [String]
    public let searchDomains: [String]
    public let matchDomain: String?
    public let interfaceName: String?
    public let isScoped: Bool
    public let isMDNS: Bool
    public let order: Int?
    /// REV-LNX-05: Optional Linux systemd-resolved metadata preserving tri-state DefaultRoute.
    public let interfaceIndex: Int?
    public let linuxDefaultRoute: Bool?
    public let hasLinuxDefaultRouteState: Bool

    public init(
        nameservers: [String],
        searchDomains: [String] = [],
        matchDomain: String? = nil,
        interfaceName: String? = nil,
        isScoped: Bool = false,
        isMDNS: Bool = false,
        order: Int? = nil,
        interfaceIndex: Int? = nil,
        linuxDefaultRoute: Bool? = nil,
        hasLinuxDefaultRouteState: Bool = false
    ) {
        self.nameservers = nameservers
        self.searchDomains = searchDomains
        self.matchDomain = matchDomain
        self.interfaceName = interfaceName
        self.isScoped = isScoped
        self.isMDNS = isMDNS
        self.order = order
        self.interfaceIndex = interfaceIndex
        self.linuxDefaultRoute = linuxDefaultRoute
        self.hasLinuxDefaultRouteState = hasLinuxDefaultRouteState
    }
}

public enum IPPrefixMatcher {
    private static func isASCIIDigits(_ s: Substring) -> Bool {
        !s.isEmpty && s.unicodeScalars.allSatisfy { $0.value >= 0x30 && $0.value <= 0x39 }
    }

    private static func isASCIIDigits(_ s: String) -> Bool {
        !s.isEmpty && s.unicodeScalars.allSatisfy { $0.value >= 0x30 && $0.value <= 0x39 }
    }

    /// AUD2-04: Safe IPv4 prefix parser accepting macOS `netstat -rn` classful shorthand (e.g. `10`, `10.200`).
    /// Never indexes empty arrays or crashes on malformed inputs such as `/`, `//`, `10./24`, or `10.0.0.0/`.
    public static func parseIPv4Prefix(_ raw: String) -> (address: UInt32, prefixLen: Int)? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }
        let parts = s.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 1 || parts.count == 2 else { return nil }
        let ipPart = parts[0]
        guard !ipPart.isEmpty else { return nil }
        let rawOctets = ipPart.split(separator: ".", omittingEmptySubsequences: false)
        guard (1...4).contains(rawOctets.count) else { return nil }
        var octets: [UInt8] = []
        octets.reserveCapacity(4)
        for o in rawOctets {
            guard isASCIIDigits(o), let val = UInt8(o) else { return nil }
            octets.append(val)
        }
        let originalOctetCount = octets.count
        while octets.count < 4 {
            octets.append(0)
        }
        let addr = (UInt32(octets[0]) << 24) | (UInt32(octets[1]) << 16) | (UInt32(octets[2]) << 8) | UInt32(octets[3])
        if parts.count == 1 {
            // macOS netstat -rn prints classful prefixes without /N (e.g. "10" -> /8, "10.200" -> /16, "198.18.24" -> /24)
            return (addr, originalOctetCount * 8)
        }
        let maskStr = String(parts[1])
        guard !maskStr.isEmpty else { return nil }
        if isASCIIDigits(maskStr), let n = Int(maskStr), (0...32).contains(n) {
            return (addr, n)
        }
        if let n = maskToPrefixLength(maskStr) {
            return (addr, n)
        }
        return nil
    }

    /// AUD2-04: Strict IPv4 CIDR parser for user and server inputs (requires all 4 dotted octets, no shorthand).
    public static func parseIPv4CIDRStrict(_ raw: String) -> (address: UInt32, prefixLen: Int)? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty, s.rangeOfCharacter(from: .whitespacesAndNewlines) == nil else { return nil }
        let parts = s.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 1 || parts.count == 2 else { return nil }
        let ipPart = parts[0]
        guard !ipPart.isEmpty else { return nil }
        let rawOctets = ipPart.split(separator: ".", omittingEmptySubsequences: false)
        guard rawOctets.count == 4 else { return nil }
        var octets: [UInt8] = []
        octets.reserveCapacity(4)
        for o in rawOctets {
            guard isASCIIDigits(o), let val = UInt8(o) else { return nil }
            octets.append(val)
        }
        let addr = (UInt32(octets[0]) << 24) | (UInt32(octets[1]) << 16) | (UInt32(octets[2]) << 8) | UInt32(octets[3])
        if parts.count == 1 {
            return (addr, 32)
        }
        let maskStr = String(parts[1])
        guard !maskStr.isEmpty else { return nil }
        if isASCIIDigits(maskStr), let n = Int(maskStr), (0...32).contains(n) {
            return (addr, n)
        }
        if let n = maskToPrefixLength(maskStr) {
            return (addr, n)
        }
        return nil
    }

    public static func ipv4Matches(target: UInt32, prefix: UInt32, prefixLength: Int) -> Bool {
        if prefixLength == 0 { return true }
        let mask: UInt32 = prefixLength == 32 ? 0xFFFF_FFFF : (~UInt32(0) << (32 - prefixLength))
        return (target & mask) == (prefix & mask)
    }

    /// AUD2-04: Safe IPv6 prefix parser rejecting `/`, `//`, `::/`, empty mask, and non-ASCII digits.
    public static func parseIPv6Prefix(_ raw: String) -> (bytes: [UInt8], prefixLen: Int)? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty, s.rangeOfCharacter(from: .whitespacesAndNewlines) == nil else { return nil }
        let parts = s.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 1 || parts.count == 2 else { return nil }
        var ipStr = String(parts[0])
        guard !ipStr.isEmpty else { return nil }
        if let pct = ipStr.firstIndex(of: "%") {
            ipStr = String(ipStr[..<pct])
            guard !ipStr.isEmpty else { return nil }
        }
        guard let bytes = IPAddressCodec.parseIPv6(ipStr, allowZone: false) else {
            return nil
        }
        if parts.count == 1 {
            return (bytes, 128)
        }
        let lenStr = String(parts[1])
        guard isASCIIDigits(lenStr), let len = Int(lenStr), (0...128).contains(len) else {
            return nil
        }
        return (bytes, len)
    }

    public static func ipv6Matches(target: [UInt8], prefix: [UInt8], prefixLength: Int) -> Bool {
        guard target.count == 16 && prefix.count == 16 else { return false }
        let fullBytes = prefixLength / 8
        let remBits = prefixLength % 8
        for i in 0..<fullBytes {
            if target[i] != prefix[i] { return false }
        }
        if remBits > 0 && fullBytes < 16 {
            let mask: UInt8 = 0xFF << (8 - remBits)
            if (target[fullBytes] & mask) != (prefix[fullBytes] & mask) { return false }
        }
        return true
    }

    /// AUD3-01: Normalizes a system route table destination (including macOS `netstat -rn` classful shorthand
    /// such as `10`, `10.200`, `198.18.24`, or `default`) into canonical masked CIDR form.
    /// Strict user/server input MUST continue using `SessionPolicyCalculator.normalizeCIDR` / `parseIPv4CIDRStrict`.
    public static func normalizeSystemRouteDestination(
        _ raw: String,
        family: RouteAddressFamily
    ) -> (canonical: String, family: RouteAddressFamily, prefixLength: Int)? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }
        switch family {
        case .ipv4:
            if s == "default" || s == "0.0.0.0/0" {
                return ("0.0.0.0/0", .ipv4, 0)
            }
            guard let (addr, len) = parseIPv4Prefix(s) else { return nil }
            let mask: UInt32 = len == 0 ? 0 : (len == 32 ? 0xFFFF_FFFF : (~UInt32(0) << (32 - len)))
            let masked = addr & mask
            let o1 = (masked >> 24) & 0xFF
            let o2 = (masked >> 16) & 0xFF
            let o3 = (masked >> 8) & 0xFF
            let o4 = masked & 0xFF
            return ("\(o1).\(o2).\(o3).\(o4)/\(len)", .ipv4, len)
        case .ipv6:
            if s == "default" || s == "::/0" {
                return ("::/0", .ipv6, 0)
            }
            guard let (bytes, len) = parseIPv6Prefix(s), bytes.count == 16 else { return nil }
            var masked = bytes
            let fullBytes = len / 8
            let remBits = len % 8
            if fullBytes < 16 {
                if remBits > 0 {
                    let mask: UInt8 = 0xFF << (8 - remBits)
                    masked[fullBytes] &= mask
                    for i in (fullBytes + 1)..<16 { masked[i] = 0 }
                } else {
                    for i in fullBytes..<16 { masked[i] = 0 }
                }
            }
            guard let formatted = IPAddressCodec.formatIPv6(masked) else { return nil }
            return ("\(formatted)/\(len)", .ipv6, len)
        }
    }

    private static func maskToPrefixLength(_ mask: String) -> Int? {
        let rawOctets = mask.split(separator: ".", omittingEmptySubsequences: false)
        guard rawOctets.count == 4 else { return nil }
        var octets: [UInt8] = []
        octets.reserveCapacity(4)
        for o in rawOctets {
            guard isASCIIDigits(o), let val = UInt8(o) else { return nil }
            octets.append(val)
        }
        let val = (UInt32(octets[0]) << 24) | (UInt32(octets[1]) << 16) | (UInt32(octets[2]) << 8) | UInt32(octets[3])
        var bits = 0
        var seenZero = false
        for shift in stride(from: 31, through: 0, by: -1) {
            if ((val >> shift) & 1) == 1 {
                if seenZero { return nil }
                bits += 1
            } else {
                seenZero = true
            }
        }
        return bits
    }
}

public protocol RouteTableInspecting: Sendable {
    func snapshot() -> RouteTableSnapshot?
}

public protocol DNSConfigInspecting: Sendable {
    func resolvers() -> [DNSResolverEntry]?
    func readResolvers(allowDirectResolvConf: Bool) -> Result<[DNSResolverEntry], VPNError>
}

public extension DNSConfigInspecting {
    func readResolvers(allowDirectResolvConf: Bool) -> Result<[DNSResolverEntry], VPNError> {
        guard let entries = resolvers() else {
            return .failure(.unknown(L10n.tr("dns.read.failed")))
        }
        return .success(entries)
    }
}

public protocol NetworkMonitorProtocol: AnyObject, Sendable {
    var isAvailable: Bool { get }
    func start(handler: @escaping @Sendable (Bool) -> Void)
    func cancel()
}

public enum ServiceRegistrationStatus: Equatable, Sendable {
    case notRegistered
    case enabled
    case requiresApproval
    case notFound
    case error(String)

    public var displayText: String {
        switch self {
        case .notRegistered: return L10n.tr("service.notRegistered")
        case .enabled: return L10n.tr("service.enabled")
        case .requiresApproval: return L10n.tr("service.requiresApproval")
        case .notFound: return L10n.tr("service.notFound")
        case .error(let msg): return L10n.tr("service.error", msg)
        }
    }
}

public protocol LoginItemServiceProtocol: Sendable {
    func mainAppStatus() -> ServiceRegistrationStatus
    func setMainAppEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError>
    func helperDaemonStatus() -> ServiceRegistrationStatus
    func setHelperDaemonEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError>
}

public protocol ClockProtocol: Sendable {
    func now() -> Date
    func sleep(seconds: UInt64) async throws
}

public struct SystemClock: ClockProtocol {
    public init() {}
    public func now() -> Date { Date() }
    public func sleep(seconds: UInt64) async throws {
        try await Task.sleep(nanoseconds: seconds * 1_000_000_000)
    }
}

// MARK: - Bounded Process Runner (AUD-06, AUD3-10)

public struct BoundedProcessResult: Equatable, Sendable {
    public let exitCode: Int32?
    public let stdout: String
    public let stderr: String
    public let timedOut: Bool
    public let stdoutTruncated: Bool
    public let stderrTruncated: Bool
    public let stdoutReadError: String?
    public let stderrReadError: String?
    public let launchError: String?

    public var truncated: Bool { stdoutTruncated || stderrTruncated }
    public var hasReadError: Bool { stdoutReadError != nil || stderrReadError != nil }

    public init(
        exitCode: Int32?,
        stdout: String,
        stderr: String,
        timedOut: Bool,
        truncated: Bool = false,
        stdoutTruncated: Bool? = nil,
        stderrTruncated: Bool? = nil,
        stdoutReadError: String? = nil,
        stderrReadError: String? = nil,
        launchError: String?
    ) {
        self.exitCode = exitCode
        self.stdout = stdout
        self.stderr = stderr
        self.timedOut = timedOut
        self.stdoutTruncated = stdoutTruncated ?? truncated
        self.stderrTruncated = stderrTruncated ?? truncated
        self.stdoutReadError = stdoutReadError
        self.stderrReadError = stderrReadError
        self.launchError = launchError
    }
}

public enum BoundedProcessRunner {
    /// AUD3-10: Captures exit code, stdout, stderr, timeout, truncation, and launch errors explicitly.
    public static func runCapturingResult(
        executable: String,
        arguments: [String],
        timeoutSeconds: TimeInterval = 3.0,
        drainTimeoutSeconds: TimeInterval = 1.0,
        maxBytes: Int = 262_144
    ) -> BoundedProcessResult {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executable)
        proc.arguments = arguments
        proc.environment = ["PATH": "/usr/sbin:/sbin:/usr/bin:/bin", "LC_ALL": "C"]

        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        proc.standardOutput = stdoutPipe
        proc.standardError = stderrPipe

        let outData = BoundedStreamAccumulator(maxBytes: maxBytes)
        let errData = BoundedStreamAccumulator(maxBytes: maxBytes)
        let drainControl = PipeDrainControl(
            deadlineUptimeNs: DispatchTime.now().uptimeNanoseconds
                &+ UInt64(max(0.1, timeoutSeconds + drainTimeoutSeconds) * 1_000_000_000)
        )
        let exitSem = DispatchSemaphore(value: 0)

        proc.terminationHandler = { _ in
            exitSem.signal()
        }

        do {
            try proc.run()
        } catch {
            return BoundedProcessResult(
                exitCode: nil,
                stdout: "",
                stderr: "",
                timedOut: false,
                truncated: false,
                launchError: "Не удалось запустить \(executable): \(error.localizedDescription)"
            )
        }

        #if canImport(Darwin) || canImport(Glibc)
        // Close parent write ends immediately so EOF is delivered as soon as the child exits.
        try? stdoutPipe.fileHandleForWriting.close()
        try? stderrPipe.fileHandleForWriting.close()

        let outFd = stdoutPipe.fileHandleForReading.fileDescriptor
        let errFd = stderrPipe.fileHandleForReading.fileDescriptor
        let drainGroup = DispatchGroup()

        // AUD-LNX-11: Retain Pipe objects inside reader closures until POSIX poll+read finishes
        // so fds are NEVER closed out from under active readers and Foundation `availableData`
        // (which crashes with SIGILL/Signal 4 on EINTR/EBADF under Linux amd64 emulation) is avoided.
        drainGroup.enter()
        DispatchQueue.global(qos: .utility).async { [stdoutPipe] in
            defer {
                withExtendedLifetime(stdoutPipe) {}
                drainGroup.leave()
            }
            Self.drainPOSIX(fd: outFd, control: drainControl, into: outData)
        }
        drainGroup.enter()
        DispatchQueue.global(qos: .utility).async { [stderrPipe] in
            defer {
                withExtendedLifetime(stderrPipe) {}
                drainGroup.leave()
            }
            Self.drainPOSIX(fd: errFd, control: drainControl, into: errData)
        }

        if exitSem.wait(timeout: .now() + timeoutSeconds) == .timedOut {
            proc.terminate()
            if exitSem.wait(timeout: .now() + 1.0) == .timedOut {
                kill(proc.processIdentifier, SIGKILL)
                _ = exitSem.wait(timeout: .now() + 0.5)
            }
            drainControl.cancel()
            _ = drainGroup.wait(timeout: .now() + 1.0)
            return BoundedProcessResult(
                exitCode: nil,
                stdout: "",
                stderr: "",
                timedOut: true,
                truncated: false,
                launchError: nil
            )
        }
        #else
        if exitSem.wait(timeout: .now() + timeoutSeconds) == .timedOut {
            proc.terminate()
            _ = exitSem.wait(timeout: .now() + 0.5)
            drainControl.cancel()
            return BoundedProcessResult(
                exitCode: nil,
                stdout: "",
                stderr: "",
                timedOut: true,
                truncated: false,
                launchError: nil
            )
        }
        let drainGroup = DispatchGroup()
        outData.append(stdoutPipe.fileHandleForReading.readDataToEndOfFile())
        errData.append(stderrPipe.fileHandleForReading.readDataToEndOfFile())
        #endif

        // Bound drain window after process exit so orphaned grandchildren holding the pipe cannot hang us.
        let postExitDeadline = DispatchTime.now().uptimeNanoseconds
            &+ UInt64(max(0.05, drainTimeoutSeconds) * 1_000_000_000)
        drainControl.updateDeadline(postExitDeadline)

        let drainRes = drainGroup.wait(timeout: .now() + drainTimeoutSeconds)
        if drainRes != .success || drainControl.didTimeOut {
            drainControl.cancel()
            _ = drainGroup.wait(timeout: .now() + 0.25)
            return BoundedProcessResult(
                exitCode: proc.terminationStatus,
                stdout: "",
                stderr: "",
                timedOut: true,
                truncated: false,
                launchError: nil
            )
        }

        let stdoutStr = String(data: outData.data, encoding: .utf8) ?? ""
        let stderrStr = String(data: errData.data, encoding: .utf8) ?? ""
        return BoundedProcessResult(
            exitCode: proc.terminationStatus,
            stdout: stdoutStr,
            stderr: stderrStr,
            timedOut: false,
            stdoutTruncated: outData.wasTruncated,
            stderrTruncated: errData.wasTruncated,
            stdoutReadError: outData.readError,
            stderrReadError: errData.readError,
            launchError: nil
        )
    }

    /// Runs an external command with concurrent stdout/stderr draining, size caps, timeout,
    /// truncation detection (REV-07), drain timeout, POSIX read error propagation (REV-LNX-12),
    /// and exit-code check.
    public static func run(
        executable: String,
        arguments: [String],
        timeoutSeconds: TimeInterval = 3.0,
        drainTimeoutSeconds: TimeInterval = 1.0,
        maxBytes: Int = 262_144
    ) -> Result<String, VPNError> {
        let res = runCapturingResult(
            executable: executable,
            arguments: arguments,
            timeoutSeconds: timeoutSeconds,
            drainTimeoutSeconds: drainTimeoutSeconds,
            maxBytes: maxBytes
        )
        if let launchError = res.launchError {
            return .failure(.unknown(launchError))
        }
        if res.timedOut {
            return .failure(.networkError("Превышено время выполнения команды диагностики"))
        }
        if let outErr = res.stdoutReadError {
            return .failure(.unknown("Ошибка чтения stdout команды диагностики: \(outErr)"))
        }
        if let errErr = res.stderrReadError {
            return .failure(.unknown("Ошибка чтения stderr команды диагностики: \(errErr)"))
        }
        guard let code = res.exitCode, code == 0 else {
            return .failure(.unknown("Команда диагностики завершилась с кодом \(res.exitCode ?? -1)"))
        }
        guard !res.stdoutTruncated else {
            return .failure(.unknown("Вывод команды диагностики усечён по лимиту"))
        }
        return .success(res.stdout)
    }

    /// REV-LNX-12: Deterministic test hook exposing POSIX descriptor drain classification.
    public static func drainDescriptorForTesting(
        fd: Int32,
        timeoutSeconds: TimeInterval = 0.5,
        maxBytes: Int = 4096
    ) -> (data: Data, truncated: Bool, timedOut: Bool, readError: String?) {
        let acc = BoundedStreamAccumulator(maxBytes: maxBytes)
        let deadline = DispatchTime.now().uptimeNanoseconds &+ UInt64(max(0.05, timeoutSeconds) * 1_000_000_000)
        let control = PipeDrainControl(deadlineUptimeNs: deadline)
        drainPOSIX(fd: fd, control: control, into: acc)
        return (acc.data, acc.wasTruncated, control.didTimeOut, acc.readError)
    }

    private static func drainPOSIX(fd: Int32, control: PipeDrainControl, into acc: BoundedStreamAccumulator) {
        #if canImport(Darwin) || canImport(Glibc)
        guard fd >= 0 else {
            acc.recordReadError("invalid file descriptor (EBADF)")
            return
        }
        #if canImport(Darwin)
        let flags = Darwin.fcntl(fd, F_GETFL, 0)
        if flags < 0 {
            let e = errno
            acc.recordReadError("fcntl(F_GETFL) failed: errno=\(e)")
            return
        }
        _ = Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        #else
        let flags = Glibc.fcntl(fd, F_GETFL, 0)
        if flags < 0 {
            let e = errno
            acc.recordReadError("fcntl(F_GETFL) failed: errno=\(e)")
            return
        }
        _ = Glibc.fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        #endif

        var chunk = [UInt8](repeating: 0, count: 16_384)
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let pollMask = Int16(POLLIN | POLLHUP | POLLERR | POLLNVAL)

        while !control.isCancelled {
            let now = DispatchTime.now().uptimeNanoseconds
            let deadline = control.deadlineUptimeNs
            if now >= deadline {
                control.markTimedOut()
                break
            }
            let remainingMs = min(Int32(25), max(Int32(1), Int32((deadline - now) / 1_000_000)))
            pfd.revents = 0
            #if canImport(Darwin)
            let pr = Darwin.poll(&pfd, 1, remainingMs)
            #else
            let pr = Glibc.poll(&pfd, 1, remainingMs)
            #endif
            if pr < 0 {
                let e = errno
                if e == EINTR { continue }
                acc.recordReadError("poll() failed: errno=\(e)")
                break
            }
            if pr == 0 {
                continue
            }
            if (pfd.revents & Int16(POLLNVAL)) != 0 {
                acc.recordReadError("poll() reported POLLNVAL")
                break
            }
            guard (pfd.revents & pollMask) != 0 else {
                continue
            }

            var reachedEOF = false
            var fatalReadError = false
            while !control.isCancelled {
                let n: Int = chunk.withUnsafeMutableBytes { rawBuf in
                    guard let base = rawBuf.baseAddress else { return 0 }
                    #if canImport(Darwin)
                    return Darwin.read(fd, base, rawBuf.count)
                    #else
                    return Glibc.read(fd, base, rawBuf.count)
                    #endif
                }
                if n > 0 {
                    acc.append(Data(chunk[0..<n]))
                    continue
                }
                if n == 0 {
                    reachedEOF = true
                    break
                }
                let e = errno
                if e == EINTR {
                    continue
                }
                if e == EAGAIN || e == EWOULDBLOCK {
                    break
                }
                acc.recordReadError("read() failed: errno=\(e)")
                fatalReadError = true
                break
            }
            if !reachedEOF && !fatalReadError && (pfd.revents & Int16(POLLERR)) != 0 && (pfd.revents & Int16(POLLIN)) == 0 {
                acc.recordReadError("poll() reported POLLERR without readable data")
                break
            }
            if reachedEOF || fatalReadError {
                break
            }
        }
        #else
        _ = fd
        _ = control
        acc.recordReadError("POSIX pipe drain is unavailable on this platform")
        #endif
    }
}

private final class PipeDrainControl: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false
    private var timedOut = false
    private var deadline: UInt64

    init(deadlineUptimeNs: UInt64) {
        self.deadline = deadlineUptimeNs
    }

    var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }

    var didTimeOut: Bool {
        lock.lock()
        defer { lock.unlock() }
        return timedOut
    }

    var deadlineUptimeNs: UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return deadline
    }

    func cancel() {
        lock.lock()
        cancelled = true
        lock.unlock()
    }

    func markTimedOut() {
        lock.lock()
        timedOut = true
        lock.unlock()
    }

    func updateDeadline(_ nextDeadline: UInt64) {
        lock.lock()
        deadline = nextDeadline
        lock.unlock()
    }
}

private final class BoundedStreamAccumulator: @unchecked Sendable {
    private let lock = NSLock()
    private let maxBytes: Int
    private var buffer = Data()
    private var truncated = false
    private var _readError: String?

    init(maxBytes: Int) {
        self.maxBytes = maxBytes
    }

    func append(_ chunk: Data) {
        lock.lock()
        let remaining = maxBytes - buffer.count
        if chunk.count > remaining {
            truncated = true
        }
        if remaining > 0 {
            buffer.append(chunk.prefix(remaining))
        }
        lock.unlock()
    }

    func recordReadError(_ message: String) {
        lock.lock()
        if _readError == nil {
            _readError = message
        }
        lock.unlock()
    }

    var data: Data {
        lock.lock()
        defer { lock.unlock() }
        return buffer
    }

    var wasTruncated: Bool {
        lock.lock()
        defer { lock.unlock() }
        return truncated
    }

    var readError: String? {
        lock.lock()
        defer { lock.unlock() }
        return _readError
    }
}

#if os(macOS)
// MARK: - Live XPC client with mutual code-signing verification, timeouts & typed start outcome (AUD-02, NEW-06)

public final class XPCVPNSessionClient: VPNSessionClient, @unchecked Sendable {
    private let serviceName: String
    private let startTimeoutSeconds: TimeInterval
    private let controlTimeoutSeconds: TimeInterval
    private let teamIDProvider: @Sendable () -> String?
    private let adHocHelperCDHashProvider: @Sendable () -> String?
    private let timeoutQueue = DispatchQueue(label: "com.fedoseenkoff.TunvireoVPN.xpc.timeout")

    public init(
        serviceName: String = VPNHelperConstants.machServiceName,
        startTimeoutSeconds: TimeInterval = 45.0,
        controlTimeoutSeconds: TimeInterval = 10.0,
        teamIDProvider: @escaping @Sendable () -> String? = { XPCVPNSessionClient.currentProcessTeamID() },
        adHocHelperCDHashProvider: @escaping @Sendable () -> String? = { XPCVPNSessionClient.bundledAdHocHelperCDHash() }
    ) {
        self.serviceName = serviceName
        self.startTimeoutSeconds = startTimeoutSeconds
        self.controlTimeoutSeconds = controlTimeoutSeconds
        self.teamIDProvider = teamIDProvider
        self.adHocHelperCDHashProvider = adHocHelperCDHashProvider
    }

    public static func currentProcessTeamID() -> String? {
        XPCTrustRequirements.currentProcessTeamID()
    }

    public static func bundledAdHocHelperCDHash() -> String? {
        guard XPCTrustRequirements.currentProcessIsAdHocSigned(),
              let helperURL = XPCTrustRequirements.siblingHelperURL() else {
            return nil
        }
        return XPCTrustRequirements.verifiedAdHocCDHash(
            at: helperURL,
            expectedIdentifier: VPNHelperConstants.helperBundleIdentifier
        )
    }

    private func makeVerifiedConnection() -> Result<NSXPCConnection, VPNError> {
        let requirement: String
        if let teamID = teamIDProvider(),
           let teamReq = XPCTrustRequirements.helperRequirement(
               bundleID: VPNHelperConstants.helperBundleIdentifier,
               teamID: teamID
           ) {
            requirement = teamReq
        } else if let cdHash = adHocHelperCDHashProvider(),
                  let adHocReq = XPCTrustRequirements.adHocHelperRequirement(
                      bundleID: VPNHelperConstants.helperBundleIdentifier,
                      cdHashHex: cdHash
                  ) {
            requirement = adHocReq
        } else {
            return .failure(.trustVerificationFailed(
                "Не удалось подтвердить подпись приложения для взаимной проверки XPC-сервиса"
            ))
        }

        let conn = NSXPCConnection(machServiceName: serviceName, options: .privileged)
        conn.remoteObjectInterface = NSXPCInterface(with: VPNHelperXPCProtocol.self)
        conn.setCodeSigningRequirement(requirement)
        conn.resume()
        return .success(conn)
    }

    private func runWithTimeout<T: Sendable>(
        connection: NSXPCConnection,
        timeout: TimeInterval,
        onTimeoutValue: @escaping @Sendable () -> T,
        onTransportError: @escaping @Sendable (Error) -> T,
        onNoProxy: @escaping @Sendable () -> T,
        body: @escaping @Sendable (VPNHelperXPCProtocol, @escaping @Sendable (T) -> Void) -> Void
    ) async -> T {
        await withCheckedContinuation { continuation in
            let state = OnceValueState<T>(connection: connection, continuation: continuation)

            let workItem = DispatchWorkItem { [state] in
                state.complete(onTimeoutValue())
            }
            state.attachTimer(workItem)
            timeoutQueue.asyncAfter(deadline: .now() + timeout, execute: workItem)

            let proxy = connection.remoteObjectProxyWithErrorHandler { error in
                state.complete(onTransportError(error))
            } as? VPNHelperXPCProtocol

            guard let proxy else {
                state.complete(onNoProxy())
                return
            }

            body(proxy) { value in
                state.complete(value)
            }
        }
    }

    public func startSession(
        request: TypedConnectRequest,
        credentials: TypedCredentials
    ) async -> XPCStartOutcome {
        let encoder = JSONEncoder()
        guard let reqData = try? encoder.encode(request),
              let credData = try? encoder.encode(credentials) else {
            return .preSendFailure(.validationFailed("Не удалось подготовить данные запроса XPC"))
        }

        let conn: NSXPCConnection
        switch makeVerifiedConnection() {
        case .success(let c): conn = c
        case .failure(let err): return .preSendFailure(err)
        }

        // AUD-02: Distinct outcomes for pre-send, confirmed rejection, and post-send uncertainty
        return await runWithTimeout(
            connection: conn,
            timeout: startTimeoutSeconds,
            onTimeoutValue: {
                .uncertainAfterSend(reason: "Превышено время ожидания ответа XPC (startSession)")
            },
            onTransportError: { error in
                .uncertainAfterSend(reason: "Обрыв XPC-соединения после отправки запроса: \(error.localizedDescription)")
            },
            onNoProxy: {
                .preSendFailure(.helperUnavailable("Не удалось создать прокси XPC-сервиса"))
            }
        ) { proxy, finish in
            proxy.startSession(requestData: reqData, credentialsData: credData) { ok, snapshotData, errMsg in
                if let snapshotData,
                   let snapshot = try? JSONDecoder().decode(SessionStatusSnapshot.self, from: snapshotData) {
                    if ok && snapshot.phase == .connected && snapshot.errorCategory == nil {
                        finish(.started(snapshot))
                    } else if let mapped = snapshot.mappedError() {
                        finish(.confirmedRejection(mapped))
                    } else if !ok {
                        finish(.confirmedRejection(.unknown(errMsg ?? "Сервис отклонил запуск сеанса")))
                    } else {
                        finish(.uncertainAfterSend(reason: "Несогласованный ответ сервиса при старте (phase=\(snapshot.phase.rawValue))"))
                    }
                } else if ok {
                    finish(.uncertainAfterSend(reason: "Сервис подтвердил старт, но ответ состояния повреждён или отсутствует"))
                } else if let errMsg, !errMsg.isEmpty {
                    finish(.confirmedRejection(.helperUnavailable(errMsg)))
                } else {
                    finish(.uncertainAfterSend(reason: "Пустой ответ XPC-сервиса после отправки запроса"))
                }
            }
        }
    }

    public func stopSession(sessionID: UUID) async -> Result<Void, VPNError> {
        let conn: NSXPCConnection
        switch makeVerifiedConnection() {
        case .success(let c): conn = c
        case .failure(let err): return .failure(err)
        }

        return await runWithTimeout(
            connection: conn,
            timeout: controlTimeoutSeconds,
            onTimeoutValue: { .failure(.helperUnavailable("Превышено время ожидания XPC (stopSession)")) },
            onTransportError: { err in .failure(.helperUnavailable("Сервис XPC недоступен: \(err.localizedDescription)")) },
            onNoProxy: { .failure(.helperUnavailable("Не удалось создать прокси XPC-сервиса")) }
        ) { proxy, finish in
            proxy.stopSession(sessionID: sessionID.uuidString) { ok, errMsg in
                if ok {
                    finish(.success(()))
                } else {
                    finish(.failure(.stopFailed(errMsg ?? "Не удалось подтвердить остановку сеанса")))
                }
            }
        }
    }

    public func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
        let conn: NSXPCConnection
        switch makeVerifiedConnection() {
        case .success(let c): conn = c
        case .failure(let err): return .failure(err)
        }

        return await runWithTimeout(
            connection: conn,
            timeout: controlTimeoutSeconds,
            onTimeoutValue: { .failure(.helperUnavailable("Превышено время ожидания XPC (queryStatus)")) },
            onTransportError: { err in .failure(.helperUnavailable("Сервис XPC недоступен: \(err.localizedDescription)")) },
            onNoProxy: { .failure(.helperUnavailable("Не удалось создать прокси XPC-сервиса")) }
        ) { proxy, finish in
            proxy.queryStatus(sessionID: sessionID.uuidString) { data, errMsg in
                if let data,
                   let snapshot = try? JSONDecoder().decode(SessionStatusSnapshot.self, from: data) {
                    finish(.success(snapshot))
                } else {
                    finish(.failure(.helperUnavailable(errMsg ?? "Нет данных состояния от сервиса")))
                }
            }
        }
    }

    public func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> {
        let conn: NSXPCConnection
        switch makeVerifiedConnection() {
        case .success(let c): conn = c
        case .failure(let err): return .failure(err)
        }

        return await runWithTimeout(
            connection: conn,
            timeout: controlTimeoutSeconds,
            onTimeoutValue: { .failure(.helperUnavailable("Превышено время ожидания XPC (queryActiveSession)")) },
            onTransportError: { err in .failure(.helperUnavailable("Сервис XPC недоступен: \(err.localizedDescription)")) },
            onNoProxy: { .failure(.helperUnavailable("Не удалось создать прокси XPC-сервиса")) }
        ) { proxy, finish in
            proxy.queryActiveSession { data, errMsg in
                if let errMsg, !errMsg.isEmpty {
                    finish(.failure(.helperUnavailable(errMsg)))
                    return
                }
                guard let data else {
                    finish(.success(nil))
                    return
                }
                if let snapshot = try? JSONDecoder().decode(SessionStatusSnapshot.self, from: data) {
                    finish(.success(snapshot))
                } else {
                    finish(.failure(.helperUnavailable("Не удалось декодировать активный сеанс")))
                }
            }
        }
    }

    public func healthCheck() async -> Result<String, VPNError> {
        let conn: NSXPCConnection
        switch makeVerifiedConnection() {
        case .success(let c): conn = c
        case .failure(let err): return .failure(err)
        }

        return await runWithTimeout(
            connection: conn,
            timeout: controlTimeoutSeconds,
            onTimeoutValue: { .failure(.helperUnavailable("Превышено время ожидания XPC (healthCheck)")) },
            onTransportError: { err in .failure(.helperUnavailable("Сервис XPC недоступен: \(err.localizedDescription)")) },
            onNoProxy: { .failure(.helperUnavailable("Не удалось создать прокси XPC-сервиса")) }
        ) { proxy, finish in
            proxy.healthCheck { ok, message in
                if ok {
                    finish(.success(message))
                } else {
                    finish(.failure(.helperUnavailable(message)))
                }
            }
        }
    }

    public func submitAuthChallenge(_ response: AuthFormChallengeResponse) async -> Result<Void, VPNError> {
        guard let data = try? JSONEncoder().encode(response) else {
            return .failure(.validationFailed("Не удалось сериализовать ответ формы аутентификации"))
        }
        let conn: NSXPCConnection
        switch makeVerifiedConnection() {
        case .success(let c): conn = c
        case .failure(let err): return .failure(err)
        }
        return await runWithTimeout(
            connection: conn,
            timeout: controlTimeoutSeconds,
            onTimeoutValue: { .failure(.helperUnavailable("Превышено время ожидания XPC (submitAuthChallenge)")) },
            onTransportError: { err in .failure(.helperUnavailable("Сервис XPC недоступен: \(err.localizedDescription)")) },
            onNoProxy: { .failure(.helperUnavailable("Не удалось создать прокси XPC-сервиса")) }
        ) { proxy, finish in
            proxy.submitAuthChallenge(responseData: data) { ok, errMsg in
                if ok {
                    finish(.success(()))
                } else {
                    finish(.failure(.validationFailed(errMsg ?? "Ответ формы аутентификации отклонён")))
                }
            }
        }
    }

    public func awaitKeychainSignRequest(sessionID: UUID, attemptID: UUID) async -> Result<KeychainSignRequest?, VPNError> {
        let conn: NSXPCConnection
        switch makeVerifiedConnection() {
        case .success(let c): conn = c
        case .failure(let err): return .failure(err)
        }
        return await runWithTimeout(
            connection: conn,
            timeout: 25.0,
            onTimeoutValue: { .success(nil) },
            onTransportError: { err in .failure(.helperUnavailable("Сервис XPC недоступен: \(err.localizedDescription)")) },
            onNoProxy: { .failure(.helperUnavailable("Не удалось создать прокси XPC-сервиса")) }
        ) { proxy, finish in
            proxy.awaitKeychainSignRequest(sessionID: sessionID.uuidString, attemptID: attemptID.uuidString) { data, errMsg in
                if let errMsg, !errMsg.isEmpty {
                    finish(.failure(.certificateError(errMsg)))
                    return
                }
                guard let data else {
                    finish(.success(nil))
                    return
                }
                if let req = try? JSONDecoder().decode(KeychainSignRequest.self, from: data) {
                    finish(.success(req))
                } else {
                    finish(.failure(.certificateError("Не удалось декодировать запрос подписи Keychain")))
                }
            }
        }
    }

    public func submitKeychainSignResponse(_ response: KeychainSignResponse) async -> Result<Void, VPNError> {
        guard let data = try? JSONEncoder().encode(response) else {
            return .failure(.validationFailed("Не удалось сериализовать ответ подписи Keychain"))
        }
        let conn: NSXPCConnection
        switch makeVerifiedConnection() {
        case .success(let c): conn = c
        case .failure(let err): return .failure(err)
        }
        return await runWithTimeout(
            connection: conn,
            timeout: controlTimeoutSeconds,
            onTimeoutValue: { .failure(.helperUnavailable("Превышено время ожидания XPC (submitKeychainSignResponse)")) },
            onTransportError: { err in .failure(.helperUnavailable("Сервис XPC недоступен: \(err.localizedDescription)")) },
            onNoProxy: { .failure(.helperUnavailable("Не удалось создать прокси XPC-сервиса")) }
        ) { proxy, finish in
            proxy.submitKeychainSignResponse(responseData: data) { ok, errMsg in
                if ok {
                    finish(.success(()))
                } else {
                    finish(.failure(.certificateError(errMsg ?? "Ответ подписи Keychain отклонён")))
                }
            }
        }
    }
}

private final class OnceValueState<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var resumed = false
    private let connection: NSXPCConnection
    private let continuation: CheckedContinuation<T, Never>
    private var timerItem: DispatchWorkItem?

    init(connection: NSXPCConnection, continuation: CheckedContinuation<T, Never>) {
        self.connection = connection
        self.continuation = continuation
    }

    func attachTimer(_ item: DispatchWorkItem) {
        lock.lock()
        if resumed {
            lock.unlock()
            item.cancel()
            return
        }
        timerItem = item
        lock.unlock()
    }

    func complete(_ value: T) {
        lock.lock()
        guard !resumed else {
            lock.unlock()
            return
        }
        resumed = true
        let item = timerItem
        timerItem = nil
        lock.unlock()

        item?.cancel()
        connection.invalidate()
        continuation.resume(returning: value)
    }
}
#endif

// MARK: - Route & DNS Inspectors using BoundedProcessRunner (AUD-03, AUD-06)

public struct SystemRouteTableInspector: RouteTableInspecting {
    public init() {}

    public func snapshot() -> RouteTableSnapshot? {
        #if os(macOS)
        guard case .success(let output) = BoundedProcessRunner.run(
            executable: "/usr/sbin/netstat",
            arguments: ["-rn"],
            timeoutSeconds: 3.0,
            maxBytes: 262_144
        ) else {
            return nil
        }
        return Self.parseNetstatOutput(output)
        #elseif os(Linux)
        return LinuxRouteTableInspector().snapshot()
        #else
        return nil
        #endif
    }

    /// REV-01: Preserves address family (`Internet:` -> IPv4, `Internet6:` -> IPv6) from netstat output.
    public static func parseNetstatOutput(_ output: String) -> RouteTableSnapshot {
        var entries: [RouteEntry] = []
        var currentFamily: RouteAddressFamily? = nil
        for line in output.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed == "Internet:" {
                currentFamily = .ipv4
                continue
            }
            if trimmed == "Internet6:" {
                currentFamily = .ipv6
                continue
            }
            if trimmed.hasPrefix("Routing tables") || trimmed.isEmpty {
                continue
            }
            let parts = trimmed.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard parts.count >= 4 else { continue }
            let dest = String(parts[0])
            if dest == "Destination" { continue }
            guard let family = currentFamily else { continue }
            entries.append(RouteEntry(
                destination: dest,
                gateway: String(parts[1]),
                flags: String(parts[2]),
                interfaceName: String(parts[3]),
                addressFamily: family
            ))
        }
        return RouteTableSnapshot(entries: entries)
    }
}

public struct SystemDNSConfigInspector: DNSConfigInspecting {
    public init() {}

    public func resolvers() -> [DNSResolverEntry]? {
        #if os(macOS)
        guard case .success(let output) = BoundedProcessRunner.run(
            executable: "/usr/sbin/scutil",
            arguments: ["--dns"],
            timeoutSeconds: 3.0,
            maxBytes: 262_144
        ) else {
            return nil
        }
        return Self.parseScutilOutput(output)
        #elseif os(Linux)
        return LinuxDNSConfigInspector().resolvers()
        #else
        return nil
        #endif
    }

    public func readResolvers(allowDirectResolvConf: Bool) -> Result<[DNSResolverEntry], VPNError> {
        #if os(Linux)
        return LinuxDNSConfigInspector().readResolvers(allowDirectResolvConf: allowDirectResolvConf)
        #else
        guard let entries = resolvers() else { return .failure(.unknown(L10n.tr("dns.read.failed"))) }
        return .success(entries)
        #endif
    }

    public static func parseScutilOutput(_ text: String) -> [DNSResolverEntry] {
        var result: [DNSResolverEntry] = []
        var nameservers: [String] = []
        var domains: [String] = []
        var matchDomain: String? = nil
        var iface: String? = nil
        var isScoped = false
        var isMDNS = false
        var order: Int? = nil
        var inResolver = false

        func flush() {
            if inResolver && (!nameservers.isEmpty || !domains.isEmpty || matchDomain != nil) {
                result.append(DNSResolverEntry(
                    nameservers: nameservers,
                    searchDomains: domains,
                    matchDomain: matchDomain,
                    interfaceName: iface,
                    isScoped: isScoped,
                    isMDNS: isMDNS,
                    order: order
                ))
            }
            nameservers = []
            domains = []
            matchDomain = nil
            iface = nil
            isScoped = false
            isMDNS = false
            order = nil
        }

        for line in text.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed == "DNS configuration (for scoped queries)" {
                flush()
                inResolver = false
                isScoped = true
                continue
            }
            if trimmed.hasPrefix("resolver #") {
                let wasScoped = isScoped
                flush()
                inResolver = true
                isScoped = wasScoped
                continue
            }
            if !inResolver { continue }
            if trimmed.hasPrefix("nameserver[") {
                if let colon = trimmed.firstIndex(of: ":") {
                    let ip = trimmed[trimmed.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                    if !ip.isEmpty { nameservers.append(ip) }
                }
            } else if trimmed.hasPrefix("search domain[") {
                if let colon = trimmed.firstIndex(of: ":") {
                    let d = trimmed[trimmed.index(after: colon)...].trimmingCharacters(in: .whitespaces).lowercased()
                    if !d.isEmpty { domains.append(d) }
                }
            } else if trimmed.hasPrefix("domain") && trimmed.contains(":") {
                if let colon = trimmed.firstIndex(of: ":") {
                    let key = trimmed[..<colon].trimmingCharacters(in: .whitespaces)
                    if key == "domain" {
                        let d = trimmed[trimmed.index(after: colon)...].trimmingCharacters(in: .whitespaces).lowercased()
                        if !d.isEmpty { matchDomain = d }
                    }
                }
            } else if trimmed.hasPrefix("options") {
                if let colon = trimmed.firstIndex(of: ":") {
                    let opts = trimmed[trimmed.index(after: colon)...].lowercased().split(whereSeparator: { $0.isWhitespace || $0 == "," })
                    if opts.contains("mdns") { isMDNS = true }
                }
            } else if trimmed.hasPrefix("order") && trimmed.contains(":") {
                if let colon = trimmed.firstIndex(of: ":") {
                    let key = trimmed[..<colon].trimmingCharacters(in: .whitespaces)
                    if key == "order" {
                        let raw = trimmed[trimmed.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                        order = Int(raw)
                    }
                }
            } else if trimmed.hasPrefix("if_index") {
                if let open = trimmed.firstIndex(of: "("), let close = trimmed.firstIndex(of: ")"), open < close {
                    iface = String(trimmed[trimmed.index(after: open)..<close])
                }
            }
        }
        flush()
        return result
    }
}

// MARK: - Policy-aware tunnel verifier (AUD-03, AUD-06)

public struct SystemTunnelVerifier: TunnelVerifierProtocol {
    public typealias InterfaceIPProvider = @Sendable (_ interfaceFilter: String?) -> [(name: String, ipv4: [String], ipv6: [String])]

    private let interfaceIPProvider: InterfaceIPProvider
    private let routeInspector: RouteTableInspecting
    private let dnsInspector: DNSConfigInspecting
    private let policyInspector: LinuxPolicyRoutingInspector?

    public init(
        routeInspector: RouteTableInspecting = SystemRouteTableInspector(),
        dnsInspector: DNSConfigInspecting = SystemDNSConfigInspector(),
        policyInspector: LinuxPolicyRoutingInspector? = nil,
        interfaceIPProvider: @escaping InterfaceIPProvider = { SystemTunnelVerifier.querySystemUtunInterfaces(interfaceFilter: $0) }
    ) {
        self.routeInspector = routeInspector
        self.dnsInspector = dnsInspector
        self.policyInspector = policyInspector
        self.interfaceIPProvider = interfaceIPProvider
    }

    public func verifyTunnel(policy: TunnelPolicyExpectation) -> VerifiedTunnelInfo? {
        if case .success(let info) = verifyTunnelDetailed(policy: policy) {
            return info
        }
        return nil
    }

    public func verifyTunnelDetailed(policy: TunnelPolicyExpectation) -> Result<VerifiedTunnelInfo, VPNError> {
        switch verifyTunnelClassified(policy: policy) {
        case .verified(let info):
            return .success(info)
        case .incompleteDiagnostics(let msg):
            return .failure(.unknown(msg))
        case .policyViolation(let err):
            return .failure(err)
        }
    }

    /// SEC-03 / SEC-07 / VPN-15: Classifies inspection failures as `incompleteDiagnostics` and
    /// confirmed route/DNS/default-route violations (including DNS server paths!) as `policyViolation`.
    public func verifyTunnelClassified(policy: TunnelPolicyExpectation) -> TunnelVerificationOutcome {
        let wantIP4 = policy.ipv4?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let wantIP6Raw = policy.ipv6?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let wantIP6 = wantIP6Raw.split(separator: "/").first.map(String.init) ?? ""
        guard !wantIP4.isEmpty || !wantIP6.isEmpty else {
            return .incompleteDiagnostics(L10n.tr("verify.tunnelIPMissing"))
        }

        // 1. Verify EVERY requested address family on the SAME utun* interface (AUD-03)
        let candidates = interfaceIPProvider(policy.interfaceName)
        guard let matched = candidates.first(where: { iface in
            let ok4 = wantIP4.isEmpty || iface.ipv4.contains(wantIP4)
            let ok6 = wantIP6.isEmpty || iface.ipv6.contains(wantIP6)
            return ok4 && ok6
        }) else {
            return .policyViolation(.unknown("Интерфейс \(policy.interfaceName ?? "utun*") с ожидаемым IP не найден (ip4=\(wantIP4.isEmpty ? "none" : wantIP4), ip6=\(wantIP6.isEmpty ? "none" : wantIP6))"))
        }

        // 2. Take ONE route table snapshot per verification (AUD-06); incomplete diagnostics on read error
        guard let routeTable = routeInspector.snapshot() else {
            return .incompleteDiagnostics(L10n.tr("verify.routesReadFailed"))
        }

        let includeV4 = policy.includeRoutes.filter { !$0.contains(":") }
        let includeV6 = policy.includeRoutes.filter { $0.contains(":") }
        let excludeV4 = policy.excludeRoutes.filter { !$0.contains(":") }
        let excludeV6 = policy.excludeRoutes.filter { $0.contains(":") }

        // VPN-15: In coexistence mode, ensure this VPN interface did NOT hijack either default route.
        if policy.preservePrimaryDefaultRoute {
            if routeTable.hasDefaultRoute(forInterface: matched.name, ipv6: false) {
                return .policyViolation(.unknown("Нарушение совместного режима: интерфейс \(matched.name) перехватил маршрут IPv4 по умолчанию"))
            }
            if routeTable.hasDefaultRoute(forInterface: matched.name, ipv6: true) {
                return .policyViolation(.unknown("Нарушение совместного режима: интерфейс \(matched.name) перехватил маршрут IPv6 по умолчанию"))
            }
        }

        let dnsV4 = policy.dnsServerRoutes.filter { !$0.contains(":") }
        let dnsV6 = policy.dnsServerRoutes.filter { $0.contains(":") }
        let needsIPv4 = !includeV4.isEmpty || !dnsV4.isEmpty
        let needsIPv6 = !includeV6.isEmpty || !dnsV6.isEmpty

        // AUD2-01: Independently enforce every required address family even if the tunnel lacks that family's IP.
        if includeV4.isEmpty {
            if !wantIP4.isEmpty && !policy.preservePrimaryDefaultRoute {
                guard routeTable.hasDefaultRoute(forInterface: matched.name, ipv6: false) else {
                    return .policyViolation(.unknown("Отсутствует маршрут IPv4 по умолчанию через \(matched.name)"))
                }
            }
        } else {
            if wantIP4.isEmpty && matched.ipv4.isEmpty {
                return .policyViolation(.unknown("Обязательные маршруты IPv4 заданы, но у интерфейса \(matched.name) отсутствует адрес IPv4"))
            }
            for inc in includeV4 {
                if case .failure(let err) = routeTable.verifyIncludeNetwork(inc, expectedInterface: matched.name, excluding: excludeV4) {
                    return .policyViolation(err)
                }
            }
        }

        if includeV6.isEmpty {
            if !wantIP6.isEmpty && !policy.preservePrimaryDefaultRoute {
                guard routeTable.hasDefaultRoute(forInterface: matched.name, ipv6: true) else {
                    return .policyViolation(.unknown("Отсутствует маршрут IPv6 по умолчанию через \(matched.name)"))
                }
            }
        } else {
            if wantIP6.isEmpty && matched.ipv6.isEmpty {
                return .policyViolation(.unknown("Обязательные маршруты IPv6 заданы, но у интерфейса \(matched.name) отсутствует адрес IPv6"))
            }
            for inc in includeV6 {
                if case .failure(let err) = routeTable.verifyIncludeNetwork(inc, expectedInterface: matched.name, excluding: excludeV6) {
                    return .policyViolation(err)
                }
            }
        }

        // Verify explicit DNS host routes (`dnsServerRoutes`) independently of address assignment (AUD2-01, SEC-03)
        if needsIPv4 && wantIP4.isEmpty && matched.ipv4.isEmpty {
            return .policyViolation(.unknown("Обязательные DNS-маршруты IPv4 заданы, но у интерфейса \(matched.name) отсутствует адрес IPv4"))
        }
        if needsIPv6 && wantIP6.isEmpty && matched.ipv6.isEmpty {
            return .policyViolation(.unknown("Обязательные DNS-маршруты IPv6 заданы, но у интерфейса \(matched.name) отсутствует адрес IPv6"))
        }
        for dnsRoute in policy.dnsServerRoutes {
            let excludes = dnsRoute.contains(":") ? excludeV6 : excludeV4
            if case .failure(let err) = routeTable.verifyIncludeNetwork(dnsRoute, expectedInterface: matched.name, excluding: excludes) {
                return .policyViolation(err)
            }
        }

        // Excluded networks (including nested sub-prefixes) MUST NOT route via the VPN interface (REV-02)
        for exc in policy.excludeRoutes {
            if case .failure(let err) = routeTable.verifyExcludedNetwork(exc, forbiddenInterface: matched.name) {
                return .policyViolation(err)
            }
        }

        // SEC-03: In coexistence mode, verify the effective route to EVERY mandatory DNS server IP points to matched.name.
        if policy.preservePrimaryDefaultRoute {
            for dnsIP in policy.dnsServers {
                let effective = routeTable.effectiveInterface(forDestination: dnsIP)
                if effective != matched.name {
                    return .policyViolation(.unknown(L10n.tr("dns.route.wrongPath", dnsIP, effective ?? "none", matched.name)))
                }
            }
        }

        // 3. Verify DNS policy with specificity, scope, order & interface checks (AUD-03, REV-03, REV-LNX-05)
        if !policy.dnsServers.isEmpty {
            let resolvers: [DNSResolverEntry]
            switch dnsInspector.readResolvers(allowDirectResolvConf: !policy.preservePrimaryDefaultRoute) {
            case .success(let entries): resolvers = entries
            case .failure(let error): return .incompleteDiagnostics(error.displayMessage)
            }
            // Flat resolv.conf is meaningful only if each listed VPN DNS server is routed through this tunnel.
            if dnsInspector is LinuxDNSConfigInspector, !policy.preservePrimaryDefaultRoute {
                for server in policy.dnsServers where routeTable.effectiveInterface(forDestination: server) != matched.name {
                    return .policyViolation(.unknown(L10n.tr("dns.route.wrongInterface", server, matched.name)))
                }
            }
            // REV-LNX-05: In coexistence mode, enforce Linux systemd-resolved DefaultRoute tri-state on own interface.
            if policy.preservePrimaryDefaultRoute {
                let ownLinuxEntries = resolvers.filter { $0.interfaceName == matched.name && $0.hasLinuxDefaultRouteState }
                if ownLinuxEntries.contains(where: { $0.matchDomain == "." }) {
                    return .policyViolation(.unknown(L10n.tr("dns.rootDomain.conflict", matched.name)))
                }
                if ownLinuxEntries.contains(where: { $0.linuxDefaultRoute == true }) {
                    return .policyViolation(.unknown(L10n.tr("dns.defaultRoute.enabled", matched.name)))
                }
                if ownLinuxEntries.contains(where: { $0.linuxDefaultRoute == nil }) {
                    return .incompleteDiagnostics(L10n.tr("dns.defaultRoute.unknown", matched.name))
                }
            }
            let policyDNSSet = Set(policy.dnsServers)
            let unscopedUnicast = resolvers.filter { !$0.isScoped && !$0.isMDNS && !$0.nameservers.isEmpty }
            func isVPNResolver(_ res: DNSResolverEntry) -> Bool {
                let ifaceOK = (res.interfaceName == nil || res.interfaceName == matched.name)
                return ifaceOK && !res.nameservers.isEmpty && res.nameservers.allSatisfy { policyDNSSet.contains($0) }
            }
            func selectWinners(_ list: [DNSResolverEntry]) -> [DNSResolverEntry] {
                guard !list.isEmpty else { return [] }
                if list.allSatisfy({ $0.order != nil }), let minOrder = list.compactMap(\.order).min() {
                    return list.filter { $0.order == minOrder }
                }
                return list
            }
            func cleanDomain(_ raw: String) -> String {
                raw.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
            }

            let expectedDomains = Set(policy.splitDNSDomains.map(cleanDomain).filter { !$0.isEmpty })

            if !expectedDomains.isEmpty {
                let globalDefaults = selectWinners(unscopedUnicast.filter { $0.matchDomain == nil })
                for domain in expectedDomains {
                    var subdomainGroups: [String: [DNSResolverEntry]] = [:]
                    for res in unscopedUnicast {
                        guard let md = res.matchDomain else { continue }
                        let cleanMD = cleanDomain(md)
                        if cleanMD.hasSuffix(".\(domain)") {
                            subdomainGroups[cleanMD, default: []].append(res)
                        }
                    }
                    for (sub, group) in subdomainGroups {
                        let winners = selectWinners(group)
                        if winners.isEmpty || !winners.allSatisfy(isVPNResolver) {
                            return .policyViolation(.unknown(L10n.tr("dns.split.subdomain", sub, domain)))
                        }
                    }

                    let matchingCandidates = unscopedUnicast.filter { res in
                        guard let md = res.matchDomain else { return false }
                        let cleanMD = cleanDomain(md)
                        return md == "." || (!cleanMD.isEmpty && (cleanMD == domain || domain.hasSuffix(".\(cleanMD)")))
                    }
                    let isLinuxDNS = dnsInspector is LinuxDNSConfigInspector || resolvers.contains { $0.hasLinuxDefaultRouteState }
                    if isLinuxDNS && (domain == "local" || domain.hasSuffix(".local")) &&
                        !matchingCandidates.contains(where: { $0.matchDomain != "." }) {
                        return .policyViolation(.unknown(L10n.tr("dns.local.explicitRequired", domain)))
                    }
                    if !matchingCandidates.isEmpty {
                        let maxLabels = matchingCandidates.compactMap { res in
                            res.matchDomain.map { cleanDomain($0).split(separator: ".").count }
                        }.max() ?? 0
                        let mostSpecific = matchingCandidates.filter { res in
                            guard let md = res.matchDomain else { return false }
                            return cleanDomain(md).split(separator: ".").count == maxLabels
                        }
                        let winners = selectWinners(mostSpecific)
                        if winners.isEmpty || !winners.allSatisfy(isVPNResolver) {
                            return .policyViolation(.unknown(L10n.tr("dns.split.conflict", domain)))
                        }
                        continue
                    }

                    guard !globalDefaults.isEmpty && globalDefaults.allSatisfy(isVPNResolver) else {
                        return .policyViolation(.unknown(L10n.tr("dns.split.missing", domain)))
                    }
                }
            } else {
                let rootResolvers = unscopedUnicast.filter { $0.matchDomain == "." }
                let globalDefaults = selectWinners(rootResolvers.isEmpty
                    ? unscopedUnicast.filter { $0.matchDomain == nil }
                    : rootResolvers)
                let allowedResolvers = unscopedUnicast.filter { $0.matchDomain == nil || $0.interfaceName == matched.name }
                for server in policy.dnsServers {
                    let matchedServer = allowedResolvers.contains { isVPNResolver($0) && $0.nameservers.contains(server) }
                    if !matchedServer {
                        return .policyViolation(.unknown(L10n.tr("dns.server.missing", server)))
                    }
                }
                if !globalDefaults.isEmpty && !globalDefaults.allSatisfy(isVPNResolver) {
                    return .policyViolation(.unknown(L10n.tr("dns.global.conflict")))
                }
            }
        }

        // AUD-LNX-06: On Linux with policyInspector configured, confirm kernel `ip route get` choices
        // (including user UID) and absence of conflicting policy rules / Kill Switch / multipath routes.
        #if canImport(Darwin) || canImport(Glibc)
        let currentUID = UInt32(getuid())
        #else
        let currentUID: UInt32 = 0
        #endif
        if let policyInspector, policy.preservePrimaryDefaultRoute {
            let conflicts = policyInspector.checkCompatibility(
                ownInterface: matched.name,
                peerAddress: policy.peerAddress,
                userUID: currentUID,
                includeProbeDestinations: policy.includeRoutes,
                excludeProbeDestinations: policy.excludeRoutes,
                dnsServers: policy.dnsServers
            )
            if let firstViolation = conflicts.first(where: { $0.kind != "incomplete" }) {
                return .policyViolation(.unknown("Нарушение маршрутизации ядра: \(firstViolation.detail)"))
            }
            if let firstIncomplete = conflicts.first {
                return .incompleteDiagnostics("Неполная проверка маршрутизации ядра: \(firstIncomplete.detail)")
            }
        }

        return .verified(VerifiedTunnelInfo(
            interfaceName: matched.name,
            ipAddress: !wantIP4.isEmpty ? wantIP4 : wantIP6,
            ip6Address: !wantIP6.isEmpty ? wantIP6 : matched.ipv6.first,
            routes: policy.includeRoutes,
            excludeRoutes: policy.excludeRoutes,
            dnsServers: policy.dnsServers,
            splitDNS: policy.splitDNSDomains
        ))
    }

    public static func querySystemUtunInterfaces(interfaceFilter: String?) -> [(name: String, ipv4: [String], ipv6: [String])] {
        #if canImport(Darwin) || canImport(Glibc)
        var ifaddrsPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrsPtr) == 0, let first = ifaddrsPtr else {
            return []
        }
        defer { freeifaddrs(ifaddrsPtr) }

        var byName: [String: (ipv4: [String], ipv6: [String])] = [:]
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let current = ptr {
            let name = String(cString: current.pointee.ifa_name)
            let flags = UInt32(current.pointee.ifa_flags)
            let isUpAndRunning = (flags & UInt32(IFF_UP)) != 0 && (flags & UInt32(IFF_RUNNING)) != 0

            if isUpAndRunning,
               (name.hasPrefix("utun") || name.hasPrefix("tun") || name.hasPrefix("ocvpn")),
               interfaceFilter == nil || interfaceFilter == name,
               let addr = current.pointee.ifa_addr {
                let family = Int32(addr.pointee.sa_family)
                if family == AF_INET || family == AF_INET6 {
                    #if canImport(Darwin)
                    let addrLen = socklen_t(addr.pointee.sa_len)
                    #else
                    let addrLen = socklen_t(family == AF_INET ? MemoryLayout<sockaddr_in>.size : MemoryLayout<sockaddr_in6>.size)
                    #endif
                    var hostBuffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    let res = getnameinfo(
                        addr,
                        addrLen,
                        &hostBuffer,
                        socklen_t(hostBuffer.count),
                        nil,
                        0,
                        NI_NUMERICHOST
                    )
                    if res == 0 {
                        var ip = String(cString: hostBuffer)
                        if let pct = ip.firstIndex(of: "%") {
                            ip = String(ip[..<pct])
                        }
                        var entry = byName[name] ?? ([], [])
                        if family == AF_INET {
                            entry.ipv4.append(ip)
                        } else {
                            entry.ipv6.append(ip)
                        }
                        byName[name] = entry
                    }
                }
            }
            ptr = current.pointee.ifa_next
        }
        return byName.keys.sorted().map { name in
            let entry = byName[name]!
            return (name: name, ipv4: entry.ipv4, ipv6: entry.ipv6)
        }
        #else
        _ = interfaceFilter
        return []
        #endif
    }
}

#if os(macOS)
// MARK: - Live network monitor

public final class SystemNetworkMonitor: NetworkMonitorProtocol, @unchecked Sendable {
    private let monitor = NWPathMonitor()
    private let queue = DispatchQueue(label: "com.fedoseenkoff.TunvireoVPN.pathMonitor")
    private let lock = NSLock()
    private var _isAvailable: Bool = true

    public init() {}

    public var isAvailable: Bool {
        lock.lock()
        defer { lock.unlock() }
        return _isAvailable
    }

    public func start(handler: @escaping @Sendable (Bool) -> Void) {
        monitor.pathUpdateHandler = { [weak self] path in
            let available = (path.status == .satisfied)
            self?.lock.lock()
            self?._isAvailable = available
            self?.lock.unlock()
            handler(available)
        }
        monitor.start(queue: queue)
    }

    public func cancel() {
        monitor.cancel()
    }
}

// MARK: - SMAppService login item & privileged daemon registration

public final class SystemLoginItemService: LoginItemServiceProtocol, @unchecked Sendable {
    public init() {}

    public func mainAppStatus() -> ServiceRegistrationStatus {
        Self.map(SMAppService.mainApp.status)
    }

    public func setMainAppEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> {
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
            return .success(mainAppStatus())
        } catch {
            return .failure(.unknown(error.localizedDescription))
        }
    }

    public func helperDaemonStatus() -> ServiceRegistrationStatus {
        let daemon = SMAppService.daemon(plistName: VPNHelperConstants.daemonPlistName)
        return Self.map(daemon.status)
    }

    public func setHelperDaemonEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> {
        let daemon = SMAppService.daemon(plistName: VPNHelperConstants.daemonPlistName)
        do {
            if enabled {
                try daemon.register()
            } else {
                try daemon.unregister()
            }
            return .success(Self.map(daemon.status))
        } catch {
            // SMAppService may return an authorization error while the new job is
            // awaiting approval in System Settings. Surface the actionable status.
            if enabled && daemon.status == .requiresApproval {
                return .success(.requiresApproval)
            }
            return .failure(.helperUnavailable(error.localizedDescription))
        }
    }

    private static func map(_ status: SMAppService.Status) -> ServiceRegistrationStatus {
        switch status {
        case .notRegistered: return .notRegistered
        case .enabled: return .enabled
        case .requiresApproval: return .requiresApproval
        case .notFound: return .notFound
        @unknown default: return .error("Неизвестный статус службы")
        }
    }
}
#endif

/// Portable fallbacks for non-macOS hosts or headless tests.
public final class StaticNetworkMonitor: NetworkMonitorProtocol, @unchecked Sendable {
    public var isAvailable: Bool
    public init(isAvailable: Bool = true) { self.isAvailable = isAvailable }
    public func start(handler: @escaping @Sendable (Bool) -> Void) {}
    public func cancel() {}
}

public struct UnavailableVPNSessionClient: VPNSessionClient {
    public init() {}
    public func startSession(request: TypedConnectRequest, credentials: TypedCredentials) async -> XPCStartOutcome {
        .preSendFailure(.helperUnavailable("Служба VPN не подключена"))
    }
    public func stopSession(sessionID: UUID) async -> Result<Void, VPNError> {
        .failure(.helperUnavailable("Служба VPN не подключена"))
    }
    public func queryStatus(sessionID: UUID) async -> Result<SessionStatusSnapshot, VPNError> {
        .failure(.helperUnavailable("Служба VPN не подключена"))
    }
    public func queryActiveSession() async -> Result<SessionStatusSnapshot?, VPNError> {
        .failure(.helperUnavailable("Служба VPN не подключена"))
    }
    public func healthCheck() async -> Result<String, VPNError> {
        .failure(.helperUnavailable("Служба VPN не подключена"))
    }
}

public struct NoOpLoginItemService: LoginItemServiceProtocol {
    public init() {}
    public func mainAppStatus() -> ServiceRegistrationStatus { .notRegistered }
    public func setMainAppEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> {
        .failure(.helperUnavailable("Не поддерживается"))
    }
    public func helperDaemonStatus() -> ServiceRegistrationStatus { .notRegistered }
    public func setHelperDaemonEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> {
        .failure(.helperUnavailable("Не поддерживается"))
    }
}
