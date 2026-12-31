import Foundation

/// Builds routes contained entirely within the server's effective policy.
/// Windows uses longest-prefix matching before comparing effective metrics.
public enum ServerRoutePriority {
    public static func plan(policy: ComputedSessionPolicy, snapshot: RouteTableSnapshot) -> Result<[String], VPNError> {
        var result: [String] = []
        for family in [RouteAddressFamily.ipv4, .ipv6] {
            let isV6 = family == .ipv6
            let includes = (policy.allIncludeRoutes + policy.dnsServerRoutes).filter { $0.contains(":") == isV6 }
            let excludes = policy.allExcludeRoutes.filter { $0.contains(":") == isV6 }
            let roots: [String]
            switch SessionPolicyCalculator.subtractCIDRs(includes: includes, excludes: excludes, family: family) {
            case .success(let routes): roots = routes
            case .failure(let error): return .failure(error)
            }
            guard !SessionPolicyCalculator.coversEntireAddressSpace(cidrs: roots, family: family) else {
                return .failure(.validationFailed("Режим серверных маршрутов не допускает маршрут по умолчанию."))
            }
            let competitors = snapshot.entries.filter {
                $0.addressFamily == family && $0.interfaceName.caseInsensitiveCompare(policy.interfaceName ?? "") != .orderedSame
            }
            var pending = roots
            while let route = pending.popLast() {
                let children = splitIfNeeded(route, family: family, competitors: competitors)
                if children.isEmpty {
                    result.append(route)
                } else {
                    pending.append(contentsOf: children)
                }
                if result.count + pending.count > SessionPolicyCalculator.maxRoutes {
                    return .failure(.validationFailed("Слишком много пересекающихся маршрутов для безопасной маршрутизации OpenConnect."))
                }
            }
        }
        return .success(result.sorted())
    }

    private static func splitIfNeeded(_ cidr: String, family: RouteAddressFamily, competitors: [RouteEntry]) -> [String] {
        if family == .ipv4 {
            guard let (range, length) = IPv4Interval.fromCIDRWithLen(cidr), length < 32,
                  competitors.contains(where: {
                      guard let (other, otherLength) = IPv4Interval.fromCIDRWithLen($0.destination) else { return false }
                      return otherLength >= length && range.overlaps(other)
                  }) else { return [] }
            let next = length + 1
            let midpoint = range.start | (UInt32(1) << (32 - next))
            return ["\(IPAddressCodec.formatIPv4(range.start))/\(next)", "\(IPAddressCodec.formatIPv4(midpoint))/\(next)"]
        }
        guard let (range, length) = IPv6Interval.fromCIDRWithLen(cidr), length < 128,
              competitors.contains(where: {
                  guard let (other, otherLength) = IPv6Interval.fromCIDRWithLen($0.destination) else { return false }
                  return otherLength >= length && range.overlaps(other)
              }) else { return [] }
        var midpoint = range.start.bigEndianBytes
        midpoint[length / 8] |= UInt8(1) << (7 - length % 8)
        guard let first = IPAddressCodec.formatIPv6(range.start.bigEndianBytes),
              let second = IPAddressCodec.formatIPv6(midpoint) else { return [] }
        return ["\(first)/\(length + 1)", "\(second)/\(length + 1)"]
    }
}
