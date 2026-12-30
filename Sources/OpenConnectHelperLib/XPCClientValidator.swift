#if os(macOS)
import Foundation
import Security
import Darwin
import OpenConnectCore

public struct XPCClientIdentity: Equatable, Sendable {
    public let uid: uid_t
    public let pid: pid_t
    public let teamID: String

    public init(uid: uid_t, pid: pid_t, teamID: String) {
        self.uid = uid
        self.pid = pid
        self.teamID = teamID
    }
}

public enum XPCClientValidator {
    /// Verifies the connecting XPC client's code signature via its audit token.
    /// Enforces mutual Team ID verification when signed with an Apple certificate,
    /// or sibling app bundle CDHash verification when both binaries are ad-hoc signed.
    /// Returns the verified identity including effective UID for session ownership checks.
    public static func validate(connection: NSXPCConnection) -> XPCClientIdentity? {
        let resolvedTeamID: String
        let requirementString: String

        if let teamID = currentProcessTeamID(),
           let teamReq = XPCTrustRequirements.clientRequirement(
               bundleID: VPNHelperConstants.appBundleIdentifier,
               teamID: teamID
           ) {
            resolvedTeamID = teamID
            requirementString = teamReq
        } else if let appCDHash = bundledAdHocAppCDHash(),
                  let adHocReq = XPCTrustRequirements.adHocClientRequirement(
                      bundleID: VPNHelperConstants.appBundleIdentifier,
                      cdHashHex: appCDHash
                  ) {
            resolvedTeamID = "ADHOC"
            requirementString = adHocReq
        } else {
            // Fail closed when helper lacks both a valid Team ID and a verified sibling ad-hoc app bundle.
            return nil
        }

        guard let auditToken = extractAuditToken(from: connection) else {
            return nil
        }

        var tokenCopy = auditToken
        let tokenData = Data(bytes: &tokenCopy, count: MemoryLayout<audit_token_t>.size)
        let attributes: [String: Any] = [
            kSecGuestAttributeAudit as String: tokenData
        ]

        var guestCode: SecCode?
        let copyStatus = SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, [], &guestCode)
        guard copyStatus == errSecSuccess, let guestCode else {
            return nil
        }

        var requirement: SecRequirement?
        let reqStatus = SecRequirementCreateWithString(requirementString as CFString, [], &requirement)
        guard reqStatus == errSecSuccess, let requirement else {
            return nil
        }

        var error: Unmanaged<CFError>?
        let validStatus = SecCodeCheckValidityWithErrors(guestCode, [], requirement, &error)
        guard validStatus == errSecSuccess else {
            return nil
        }

        let uid = audit_token_to_euid(auditToken)
        let pid = audit_token_to_pid(auditToken)
        return XPCClientIdentity(uid: uid, pid: pid, teamID: resolvedTeamID)
    }

    private static func extractAuditToken(from connection: NSXPCConnection) -> audit_token_t? {
        let sel = NSSelectorFromString("auditToken")
        guard connection.responds(to: sel),
              let value = connection.value(forKey: "auditToken") as? NSValue else {
            return nil
        }
        var token = audit_token_t()
        value.getValue(&token, size: MemoryLayout<audit_token_t>.size)
        return token
    }

    public static func currentProcessTeamID() -> String? {
        XPCTrustRequirements.currentProcessTeamID()
    }

    public static func bundledAdHocAppCDHash() -> String? {
        guard XPCTrustRequirements.currentProcessIsAdHocSigned(),
              let appURL = XPCTrustRequirements.siblingAppURL() else {
            return nil
        }
        return XPCTrustRequirements.verifiedAdHocCDHash(
            at: appURL,
            expectedIdentifier: VPNHelperConstants.appBundleIdentifier
        )
    }
}
#endif
