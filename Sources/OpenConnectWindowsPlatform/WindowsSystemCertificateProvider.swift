import Foundation
import OpenConnectCore
import CWindowsPlatform

/// Enumerates candidate client certificates from Windows `CurrentUser\My` (and optionally `LocalMachine\My`)
/// without ever exporting private key material.
public struct WindowsSystemCertificateProvider: SystemCertificateEnumerating {
    public init() {}

    public func enumerateCandidates(includeLocalMachine: Bool) -> Result<[SystemCertificateCandidate], VPNError> {
        var jsonPtr: UnsafeMutablePointer<CChar>?
        let rc = oc_win_cert_store_enumerate_json(includeLocalMachine ? 1 : 0, &jsonPtr)
        guard rc == OC_WIN_OK, let jsonPtr else {
            return .failure(.certificateError("Не удалось прочитать системное хранилище сертификатов Windows (код \(rc))"))
        }
        defer { oc_win_free(jsonPtr) }
        let data = Data(String(cString: jsonPtr).utf8)
        do {
            let candidates = try JSONDecoder().decode([SystemCertificateCandidate].self, from: data)
            return .success(candidates)
        } catch {
            return .failure(.certificateError("Ошибка разбора списка сертификатов Windows: \(error.localizedDescription)"))
        }
    }
}
