import Foundation

public struct VPNRoutesReport: Equatable, Sendable {
    public let title: String
    public let body: String
    public let isConnected: Bool

    public init(title: String, body: String, isConnected: Bool) {
        self.title = title
        self.body = body
        self.isConnected = isConnected
    }
}

/// Formats a secret-free, localized summary of all routes covered by the active VPN session
/// (or a preliminary profile view when disconnected).
public enum VPNRoutesReportFormatter {
    public static func format(
        state: ConnectionState,
        appliedPolicy: ComputedSessionPolicy?,
        lastServerOffer: ServerNetworkOffer?,
        draftProfile: VPNProfile,
        activeServerAddress: String?
    ) -> VPNRoutesReport {
        let title = L10n.tr("routes.viewer.title")
        let noneLabel = L10n.tr("routes.viewer.none")
        var lines: [String] = []

        if case .connected(let session) = state {
            lines.append("\(L10n.tr("routes.viewer.mode")): \(session.routingMode.displayName)")
            let server = (activeServerAddress?.isEmpty == false) ? activeServerAddress! : draftProfile.server
            if !server.isEmpty {
                lines.append("\(L10n.tr("routes.viewer.server")): \(server)")
            }
            lines.append("\(L10n.tr("routes.viewer.interface")): \(session.interfaceName)")
            lines.append("\(L10n.tr("routes.viewer.tunnelIP")): \(session.ipAddress)")
            if let mtu = appliedPolicy?.mtu {
                lines.append("\(L10n.tr("routes.viewer.mtu")): \(mtu)")
            }
            lines.append("")

            let coveredRoutes = appliedPolicy?.allIncludeRoutes ?? session.routes
            let isFullTunnel: Bool
            if let pol = appliedPolicy {
                isFullTunnel = !pol.routingMode.isCoexistence && (pol.ipv4Includes.isEmpty || pol.ipv4Includes.contains("0.0.0.0/0") || pol.ipv6Includes.contains("::/0"))
            } else {
                isFullTunnel = !session.routingMode.isCoexistence && (session.routes.isEmpty || session.routes.contains("0.0.0.0/0") || session.routes.contains("::/0"))
            }

            lines.append("\(L10n.tr("routes.viewer.covered")):")
            if isFullTunnel {
                lines.append("  • \(L10n.tr("routes.viewer.fullTunnel"))")
            }
            if coveredRoutes.isEmpty {
                if !isFullTunnel {
                    lines.append("  • \(noneLabel)")
                }
            } else {
                for route in coveredRoutes {
                    lines.append("  • \(route)")
                }
            }

            let dnsRoutes = appliedPolicy?.dnsServerRoutes ?? []
            if !dnsRoutes.isEmpty {
                lines.append("")
                lines.append("\(L10n.tr("routes.viewer.dnsRoutes")):")
                for route in dnsRoutes {
                    lines.append("  • \(route)")
                }
            }

            let excluded = appliedPolicy?.allExcludeRoutes ?? session.excludeRoutes
            lines.append("")
            lines.append("\(L10n.tr("routes.viewer.excluded")):")
            if excluded.isEmpty {
                lines.append("  • \(noneLabel)")
            } else {
                for route in excluded {
                    lines.append("  • \(route)")
                }
            }

            let domains = appliedPolicy?.splitDNSDomains ?? session.splitDNSDomains
            let servers = appliedPolicy?.dnsServers ?? session.dnsServers
            if !domains.isEmpty || !servers.isEmpty {
                lines.append("")
                let domText = domains.isEmpty ? noneLabel : domains.joined(separator: ", ")
                let srvText = servers.isEmpty ? noneLabel : servers.joined(separator: ", ")
                lines.append("\(L10n.tr("routes.viewer.splitDNS")): \(domText) → \(srvText)")
            }

            if let offered = lastServerOffer?.includeRoutes, !offered.isEmpty, offered != coveredRoutes {
                lines.append("")
                lines.append("\(L10n.tr("routes.viewer.serverOffered")):")
                for route in offered {
                    lines.append("  • \(route)")
                }
            }

            return VPNRoutesReport(title: title, body: lines.joined(separator: "\n"), isConnected: true)
        }

        lines.append(L10n.tr("routes.viewer.disconnected"))
        lines.append("")
        lines.append("\(L10n.tr("routes.viewer.mode")): \(draftProfile.routingMode.displayName)")
        if !draftProfile.server.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            lines.append("\(L10n.tr("routes.viewer.server")): \(draftProfile.server)")
        }
        if draftProfile.routingMode == .customRoutes {
            lines.append("")
            lines.append("\(L10n.tr("routes.viewer.configuredCustom")):")
            if draftProfile.customIncludeRoutes.isEmpty {
                lines.append("  • \(noneLabel)")
            } else {
                for route in draftProfile.customIncludeRoutes {
                    lines.append("  • \(route)")
                }
            }
            if !draftProfile.customExcludeRoutes.isEmpty {
                lines.append("")
                lines.append("\(L10n.tr("routes.viewer.excluded")):")
                for route in draftProfile.customExcludeRoutes {
                    lines.append("  • \(route)")
                }
            }
            if !draftProfile.customDNSDomains.isEmpty {
                lines.append("")
                lines.append("\(L10n.tr("routes.viewer.splitDNS")): \(draftProfile.customDNSDomains.joined(separator: ", "))")
            }
        }
        return VPNRoutesReport(title: title, body: lines.joined(separator: "\n"), isConnected: false)
    }
}
