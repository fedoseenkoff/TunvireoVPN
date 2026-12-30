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
    /// Rejects unsigned, ad-hoc, tampered, or mismatched bundle identifiers / Team IDs.
    /// Returns the verified identity including effective UID for session ownership checks.
    public static func validate(connection: NSXPCConnection) -> XPCClientIdentity? {
        guard let teamID = currentProcessTeamID(), !teamID.isEmpty else {
            // NEW-06: Fail closed when helper itself lacks a valid Team ID.
            return nil
        }
        guard let requirementString = XPCTrustRequirements.clientRequirement(
            bundleID: VPNHelperConstants.appBundleIdentifier,
            teamID: teamID
        ) else {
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
        return XPCClientIdentity(uid: uid, pid: pid, teamID: teamID)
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
        var selfCode: SecCode?
        guard SecCodeCopySelf([], &selfCode) == errSecSuccess, let selfCode else {
            return nil
        }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(selfCode, [], &staticCode) == errSecSuccess, let staticCode else {
            return nil
        }
        var infoCF: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF) == errSecSuccess,
              let info = infoCF as? [String: Any] else {
            return nil
        }
        return info[kSecCodeInfoTeamIdentifier as String] as? String
    }
}
#endif
