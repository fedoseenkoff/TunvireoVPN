import XCTest
import OpenConnectCore

final class ServerRoutePriorityTests: XCTestCase {
    private func route(_ cidr: String, interface: String = "Other VPN", metric: Int = 0) -> RouteEntry {
        RouteEntry(destination: cidr, gateway: "", flags: "", interfaceName: interface, metric: metric)
    }

    func testNestedAndEqualRoutesStayWithinServerPolicy() throws {
        let policy = ComputedSessionPolicy(
            routingMode: .serverRoutesOnly, preservePrimaryDefaultRoute: true,
            interfaceName: "OpenConnect", ipv4Includes: ["10.200.0.0/16"],
            ipv6Includes: ["2001:db8:100::/48"], ipv4Excludes: ["10.200.9.0/24"]
        )
        let foreign = [route("0.0.0.0/0"), route("10.0.0.0/8"), route("10.200.0.0/16"),
                       route("10.200.7.0/24"), route("2001:db8:100::/48"), route("2001:db8:100:7::/64")]
        let planned = try ServerRoutePriority.plan(policy: policy, snapshot: .init(entries: foreign)).get()
        let installed = planned.map { route($0, interface: "OpenConnect", metric: 100) }
        let snapshot = RouteTableSnapshot(entries: foreign + installed)
        for cidr in policy.allIncludeRoutes {
            try snapshot.verifyIncludeNetwork(cidr, expectedInterface: "OpenConnect", excluding: policy.allExcludeRoutes).get()
        }
        XCTAssertEqual(snapshot.effectiveInterface(forDestination: "10.200.7.15"), "OpenConnect")
        XCTAssertEqual(snapshot.effectiveInterface(forDestination: "10.200.9.1"), "Other VPN")
        XCTAssertEqual(snapshot.effectiveInterface(forDestination: "10.201.0.1"), "Other VPN")
        XCTAssertEqual(snapshot.effectiveInterface(forDestination: "2001:db8:100:7::42"), "OpenConnect")
    }

    func testBroaderForeignRouteNeedsNoExtraPrefixes() throws {
        let policy = ComputedSessionPolicy(routingMode: .serverRoutesOnly, preservePrimaryDefaultRoute: true,
                                           interfaceName: "OpenConnect", ipv4Includes: ["10.200.0.0/16"])
        let planned = try ServerRoutePriority.plan(policy: policy, snapshot: .init(entries: [route("10.0.0.0/8")])).get()
        XCTAssertEqual(planned, ["10.200.0.0/16"])
    }

    func testHostConflictMustStillPassEffectiveMetricVerification() throws {
        let policy = ComputedSessionPolicy(routingMode: .serverRoutesOnly, preservePrimaryDefaultRoute: true,
                                           interfaceName: "OpenConnect", ipv4Includes: ["10.200.0.42/32"])
        let foreign = route("10.200.0.42/32")
        let planned = try ServerRoutePriority.plan(policy: policy, snapshot: .init(entries: [foreign])).get()
        XCTAssertEqual(planned, ["10.200.0.42/32"])
        let snapshot = RouteTableSnapshot(entries: [foreign, route(planned[0], interface: "OpenConnect", metric: 5)])
        XCTAssertThrowsError(try snapshot.verifyIncludeNetwork(planned[0], expectedInterface: "OpenConnect").get())
    }

    func testServerDefaultDomainIsPreservedForShortHostnames() throws {
        let offer = ServerNetworkOffer(
            interfaceName: "OpenConnect", ipv4Address: "198.18.0.2", peerAddress: "192.0.2.10",
            includeRoutes: ["10.200.0.0/16"], dnsServers: ["10.200.0.53"],
            splitDNSDomains: ["corp.example.test"], dnsDomain: "dept.example.test"
        )
        let policy = try SessionPolicyCalculator.compute(mode: .serverRoutesOnly, offer: offer).get()
        XCTAssertEqual(policy.dnsSearchDomain, "dept.example.test")
        XCTAssertEqual(Set(policy.splitDNSDomains), Set(["corp.example.test", "dept.example.test"]))
        let data = try JSONEncoder().encode(policy)
        var legacy = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        legacy.removeValue(forKey: "dnsSearchDomain")
        let decoded = try JSONDecoder().decode(ComputedSessionPolicy.self, from: JSONSerialization.data(withJSONObject: legacy))
        XCTAssertNil(decoded.dnsSearchDomain)
    }

    func testSplitDomainsRemainAvailableWithoutPrimarySuffix() throws {
        let offer = ServerNetworkOffer(
            interfaceName: "OpenConnect", ipv4Address: "198.18.0.2", peerAddress: "192.0.2.10",
            includeRoutes: ["10.200.0.0/16"], dnsServers: ["10.200.0.53"],
            splitDNSDomains: ["corp.example.test", "dept.example.test"]
        )
        let policy = try SessionPolicyCalculator.compute(mode: .serverRoutesOnly, offer: offer).get()
        XCTAssertNil(policy.dnsSearchDomain)
        XCTAssertEqual(policy.splitDNSDomains, ["corp.example.test", "dept.example.test"])
    }
}
