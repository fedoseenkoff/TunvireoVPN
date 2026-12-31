#if os(macOS)
import XCTest
import Foundation
import Security
import CryptoKit
import COpenConnect
@testable import TunvireoVPNCore
@testable import TunvireoVPNHelperLib

final class MacKeychainCertificateTests: XCTestCase {
    private struct GeneratedChainFixtures {
        let directory: URL
        let caCertPEM: Data
        let serverCertPEM: Data
        let serverKeyPEM: Data
        let rsaClientCertPEM: Data
        let rsaClientP12Path: String
        let rsaClientSHA256: String
        let rsaWrongKeyP12Path: String
        let ecClientCertPEM: Data
        let ecClientP12Path: String
        let ecClientSHA256: String
        let p12Password: String
        let keychain: SecKeychain
        let keychainPath: String

        func cleanup() {
            SecKeychainDelete(keychain)
            try? FileManager.default.removeItem(at: directory)
        }
    }

    private func runTool(_ path: String, _ args: [String], cwd: URL? = nil) throws {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: path)
        proc.arguments = args
        proc.currentDirectoryURL = cwd
        let errPipe = Pipe()
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = errPipe
        try proc.run()
        proc.waitUntilExit()
        if proc.terminationStatus != 0 {
            let errText = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            throw NSError(domain: "FixtureToolError", code: Int(proc.terminationStatus), userInfo: [NSLocalizedDescriptionKey: "\(path) failed: \(errText)"])
        }
    }

    private func sha256HexOfCertPEM(_ pemData: Data) throws -> String {
        guard let pemStr = String(data: pemData, encoding: .utf8),
              let begin = pemStr.range(of: "-----BEGIN CERTIFICATE-----"),
              let end = pemStr.range(of: "-----END CERTIFICATE-----") else {
            throw NSError(domain: "PEMParse", code: 1)
        }
        let body = pemStr[begin.upperBound..<end.lowerBound]
            .components(separatedBy: .whitespacesAndNewlines)
            .joined()
        guard let der = Data(base64Encoded: body) else {
            throw NSError(domain: "PEMParse", code: 2)
        }
        return SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
    }

    private func generateFixtures() throws -> GeneratedChainFixtures {
        let dir = URL(fileURLWithPath: "/tmp/tunvireo-kc-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let p12Pass = UUID().uuidString
        let kcPass = UUID().uuidString
        let kcPath = dir.appendingPathComponent("test.keychain-db").path

        let caCnf = """
        [req]
        distinguished_name = dn
        x509_extensions = v3_ca
        prompt = no
        [dn]
        CN = Tunvireo Synthetic CA
        O = Example Test Org
        [v3_ca]
        basicConstraints = critical,CA:TRUE
        keyUsage = critical,keyCertSign,cRLSign
        subjectKeyIdentifier = hash
        """
        try caCnf.write(to: dir.appendingPathComponent("ca.cnf"), atomically: true, encoding: .utf8)

        let srvCnf = """
        [v3_srv]
        basicConstraints = CA:FALSE
        keyUsage = critical,digitalSignature,keyEncipherment
        extendedKeyUsage = serverAuth
        subjectAltName = DNS:vpn.example.test
        """
        try srvCnf.write(to: dir.appendingPathComponent("srv.cnf"), atomically: true, encoding: .utf8)

        let cliCnf = """
        [v3_cli]
        basicConstraints = CA:FALSE
        keyUsage = critical,digitalSignature
        extendedKeyUsage = clientAuth
        """
        try cliCnf.write(to: dir.appendingPathComponent("cli.cnf"), atomically: true, encoding: .utf8)

        let wrongEKUCnf = """
        [v3_bad]
        basicConstraints = CA:FALSE
        keyUsage = critical,digitalSignature
        extendedKeyUsage = serverAuth
        """
        try wrongEKUCnf.write(to: dir.appendingPathComponent("bad_eku.cnf"), atomically: true, encoding: .utf8)

        let wrongKUCnf = """
        [v3_badku]
        basicConstraints = CA:FALSE
        keyUsage = critical,keyEncipherment
        extendedKeyUsage = clientAuth
        """
        try wrongKUCnf.write(to: dir.appendingPathComponent("bad_ku.cnf"), atomically: true, encoding: .utf8)

        // Generate CA
        try runTool("/usr/bin/openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-config", "ca.cnf"], cwd: dir)

        // Generate Server cert
        try runTool("/usr/bin/openssl", ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr", "-subj", "/CN=vpn.example.test/O=Example Test Org"], cwd: dir)
        try runTool("/usr/bin/openssl", ["x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "srv.pem", "-days", "2", "-extfile", "srv.cnf", "-extensions", "v3_srv"], cwd: dir)

        // Generate RSA-2048 valid client cert
        try runTool("/usr/bin/openssl", ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "rsa_cli.key", "-out", "rsa_cli.csr", "-subj", "/CN=alice-rsa.example.test/O=Example Test Org"], cwd: dir)
        try runTool("/usr/bin/openssl", ["x509", "-req", "-in", "rsa_cli.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "rsa_cli.pem", "-days", "2", "-extfile", "cli.cnf", "-extensions", "v3_cli"], cwd: dir)
        try runTool("/usr/bin/openssl", ["pkcs12", "-export", "-in", "rsa_cli.pem", "-inkey", "rsa_cli.key", "-out", "rsa_cli.p12", "-passout", "pass:\(p12Pass)"], cwd: dir)

        // Generate ECDSA P-256 valid client cert
        try runTool("/usr/bin/openssl", ["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-pkeyopt", "ec_param_enc:named_curve", "-nodes", "-keyout", "ec_cli.key", "-out", "ec_cli.csr", "-subj", "/CN=alice-ec.example.test/O=Example Test Org"], cwd: dir)
        try runTool("/usr/bin/openssl", ["x509", "-req", "-in", "ec_cli.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "ec_cli.pem", "-days", "2", "-extfile", "cli.cnf", "-extensions", "v3_cli"], cwd: dir)
        try runTool("/usr/bin/openssl", ["pkcs12", "-export", "-in", "ec_cli.pem", "-inkey", "ec_cli.key", "-out", "ec_cli.p12", "-passout", "pass:\(p12Pass)"], cwd: dir)

        // Generate unrelated RSA key for wrong-key handshake test
        try runTool("/usr/bin/openssl", ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "wrong.key", "-out", "wrong.csr", "-subj", "/CN=wrong.example.test/O=Example Test Org"], cwd: dir)
        try runTool("/usr/bin/openssl", ["x509", "-req", "-in", "wrong.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "wrong.pem", "-days", "2", "-extfile", "cli.cnf", "-extensions", "v3_cli"], cwd: dir)
        try runTool("/usr/bin/openssl", ["pkcs12", "-export", "-in", "wrong.pem", "-inkey", "wrong.key", "-out", "wrong.p12", "-passout", "pass:\(p12Pass)"], cwd: dir)

        // Generate wrong-EKU client cert
        try runTool("/usr/bin/openssl", ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "badeku.key", "-out", "badeku.csr", "-subj", "/CN=bad-eku.example.test"], cwd: dir)
        try runTool("/usr/bin/openssl", ["x509", "-req", "-in", "badeku.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "badeku.pem", "-days", "2", "-extfile", "bad_eku.cnf", "-extensions", "v3_bad"], cwd: dir)
        try runTool("/usr/bin/openssl", ["pkcs12", "-export", "-in", "badeku.pem", "-inkey", "badeku.key", "-out", "badeku.p12", "-passout", "pass:\(p12Pass)"], cwd: dir)

        // Generate wrong-KeyUsage client cert
        try runTool("/usr/bin/openssl", ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "badku.key", "-out", "badku.csr", "-subj", "/CN=bad-ku.example.test"], cwd: dir)
        try runTool("/usr/bin/openssl", ["x509", "-req", "-in", "badku.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "badku.pem", "-days", "2", "-extfile", "bad_ku.cnf", "-extensions", "v3_badku"], cwd: dir)
        try runTool("/usr/bin/openssl", ["pkcs12", "-export", "-in", "badku.pem", "-inkey", "badku.key", "-out", "badku.p12", "-passout", "pass:\(p12Pass)"], cwd: dir)

        // Create isolated temporary keychain (never touches user's login keychain)
        do {
            try runTool("/usr/bin/security", ["create-keychain", "-p", kcPass, kcPath])
        } catch let err as NSError where err.code == 206 && err.localizedDescription.contains("One or more parameters passed to a function were not valid") {
            try? FileManager.default.removeItem(at: dir)
            throw XCTSkip("Isolated temporary Keychain creation blocked by sandbox; run outside sandbox to execute live macOS Keychain test")
        }
        try runTool("/usr/bin/security", ["unlock-keychain", "-p", kcPass, kcPath])
        var kcRef: SecKeychain?
        let openStatus = kcPath.withCString { cPath in
            SecKeychainOpen(cPath, &kcRef)
        }
        guard openStatus == errSecSuccess, let kc = kcRef else {
            try? FileManager.default.removeItem(at: dir)
            throw NSError(domain: "KeychainOpen", code: Int(openStatus))
        }

        // Import identities as non-extractable (-x) and allow codesign/test binary access (-A)
        for p12 in ["rsa_cli.p12", "ec_cli.p12", "wrong.p12", "badeku.p12", "badku.p12"] {
            let full = dir.appendingPathComponent(p12).path
            try runTool("/usr/bin/security", ["import", full, "-k", kcPath, "-P", p12Pass, "-x", "-A"])
        }

        let caPEM = try Data(contentsOf: dir.appendingPathComponent("ca.pem"))
        let srvPEM = try Data(contentsOf: dir.appendingPathComponent("srv.pem"))
        let srvKeyPEM = try Data(contentsOf: dir.appendingPathComponent("srv.key"))
        let rsaPEM = try Data(contentsOf: dir.appendingPathComponent("rsa_cli.pem"))
        let ecPEM = try Data(contentsOf: dir.appendingPathComponent("ec_cli.pem"))

        return GeneratedChainFixtures(
            directory: dir,
            caCertPEM: caPEM,
            serverCertPEM: srvPEM,
            serverKeyPEM: srvKeyPEM,
            rsaClientCertPEM: rsaPEM,
            rsaClientP12Path: dir.appendingPathComponent("rsa_cli.p12").path,
            rsaClientSHA256: try sha256HexOfCertPEM(rsaPEM),
            rsaWrongKeyP12Path: dir.appendingPathComponent("wrong.p12").path,
            ecClientCertPEM: ecPEM,
            ecClientP12Path: dir.appendingPathComponent("ec_cli.p12").path,
            ecClientSHA256: try sha256HexOfCertPEM(ecPEM),
            p12Password: p12Pass,
            keychain: kc,
            keychainPath: kcPath
        )
    }

    private final class SignCallbackBox: @unchecked Sendable {
        let sign: @Sendable (KeychainSignAlgorithm, KeychainSignInputKind, Data) -> KeychainSignOutcome
        var callCount = 0
        init(sign: @escaping @Sendable (KeychainSignAlgorithm, KeychainSignInputKind, Data) -> KeychainSignOutcome) {
            self.sign = sign
        }
    }

    private static let bridgeSignCallback: oc_shim_ext_sign_fn = { ctx, algRaw, inputKindRaw, payloadPtr, payloadLen, outSigPtr, inoutSigLenPtr, outErrPtr, outErrSize in
        guard let ctx, let payloadPtr, let outSigPtr, let inoutSigLenPtr else { return OC_SHIM_SIGN_ERR_FAILED }
        let box = Unmanaged<SignCallbackBox>.fromOpaque(ctx).takeUnretainedValue()
        box.callCount += 1
        guard let alg = KeychainSignAlgorithm(rawValue: Int(algRaw)),
              let kind = KeychainSignInputKind(rawValue: Int(inputKindRaw)) else {
            return OC_SHIM_SIGN_ERR_UNSUPPORTED
        }
        let payload = Data(bytes: payloadPtr, count: payloadLen)
        let outcome = box.sign(alg, kind, payload)
        if let sig = outcome.signature, !sig.isEmpty, sig.count <= inoutSigLenPtr.pointee {
            sig.withUnsafeBytes { raw in
                if let base = raw.baseAddress {
                    memcpy(outSigPtr, base, sig.count)
                }
            }
            inoutSigLenPtr.pointee = sig.count
            return OC_SHIM_SIGN_OK
        }
        if let outErrPtr, outErrSize > 0, let msg = outcome.errorMessage {
            let bytes = Array(msg.utf8.prefix(outErrSize - 1))
            for i in 0..<bytes.count {
                outErrPtr[i] = CChar(bitPattern: bytes[i])
            }
            outErrPtr[bytes.count] = 0
        }
        return outcome.errorCode.map { Int32($0.rawValue) } ?? OC_SHIM_SIGN_ERR_FAILED
    }

    private func verifyHandshake(
        fixtures: GeneratedChainFixtures,
        clientChainPEM: Data,
        certURI: String,
        priority: String,
        signer: @escaping @Sendable (KeychainSignAlgorithm, KeychainSignInputKind, Data) -> KeychainSignOutcome
    ) -> (rc: Int32, calls: Int, error: String) {
        let box = SignCallbackBox(sign: signer)
        let ptr = Unmanaged.passRetained(box).toOpaque()
        defer { Unmanaged<SignCallbackBox>.fromOpaque(ptr).release() }

        var errBuf = [CChar](repeating: 0, count: 512)
        let rc: Int32 = clientChainPEM.withUnsafeBytes { cliBytes in
            fixtures.serverCertPEM.withUnsafeBytes { srvBytes in
                fixtures.serverKeyPEM.withUnsafeBytes { srvKeyBytes in
                    fixtures.caCertPEM.withUnsafeBytes { caBytes in
                        certURI.withCString { cURI in
                            priority.withCString { cPrio in
                                oc_shim_verify_extkey_gnutls_handshake(
                                    cliBytes.bindMemory(to: UInt8.self).baseAddress,
                                    clientChainPEM.count,
                                    cURI,
                                    srvBytes.bindMemory(to: UInt8.self).baseAddress,
                                    fixtures.serverCertPEM.count,
                                    srvKeyBytes.bindMemory(to: UInt8.self).baseAddress,
                                    fixtures.serverKeyPEM.count,
                                    caBytes.bindMemory(to: UInt8.self).baseAddress,
                                    fixtures.caCertPEM.count,
                                    cPrio,
                                    Self.bridgeSignCallback,
                                    ptr,
                                    &errBuf,
                                    errBuf.count
                                )
                            }
                        }
                    }
                }
            }
        }
        let errStr = String(cString: errBuf)
        return (rc, box.callCount, errStr)
    }

    func testKeychainEnumerationMetadataAndRealGnuTLSHandshakes() throws {
        let fixtures = try generateFixtures()
        defer { fixtures.cleanup() }

        let provider = MacSystemCertificateProvider(searchList: [fixtures.keychain])
        let candidates = try provider.enumerateCandidates(includeLocalMachine: false).get()
        XCTAssertGreaterThanOrEqual(candidates.count, 5)

        let rsa = try XCTUnwrap(candidates.first(where: { $0.subjectName == "alice-rsa.example.test" }))
        let ec = try XCTUnwrap(candidates.first(where: { $0.subjectName == "alice-ec.example.test" }))
        let wrongKey = try XCTUnwrap(candidates.first(where: { $0.subjectName == "wrong.example.test" }))
        let badEKU = try XCTUnwrap(candidates.first(where: { $0.subjectName == "bad-eku.example.test" }))
        let badKU = try XCTUnwrap(candidates.first(where: { $0.subjectName == "bad-ku.example.test" }))

        XCTAssertEqual(rsa.uri, "system:mac:sha256=\(fixtures.rsaClientSHA256)")
        XCTAssertEqual(rsa.issuerName, "Tunvireo Synthetic CA")
        XCTAssertTrue(rsa.hasPrivateKey)
        XCTAssertTrue(rsa.hasClientAuthEKU)
        XCTAssertTrue(rsa.hasDigitalSignatureUsage)
        XCTAssertTrue(rsa.isKeyUsableAlgorithm)
        XCTAssertEqual(rsa.keyAlgorithmDescription, "RSA-2048")

        XCTAssertEqual(ec.uri, "system:mac:sha256=\(fixtures.ecClientSHA256)")
        XCTAssertEqual(ec.issuerName, "Tunvireo Synthetic CA")
        XCTAssertTrue(ec.hasPrivateKey)
        XCTAssertTrue(ec.hasClientAuthEKU)
        XCTAssertTrue(ec.hasDigitalSignatureUsage)
        XCTAssertTrue(ec.isKeyUsableAlgorithm)
        XCTAssertEqual(ec.keyAlgorithmDescription, "ECDSA P-256")

        XCTAssertFalse(badEKU.hasClientAuthEKU, "serverAuth-only cert must be rejected")
        XCTAssertFalse(badKU.hasDigitalSignatureUsage, "keyEncipherment-only cert must be rejected (bit 0 check)")

        // Prepare non-extractable identities (zero private key export)
        let preparedRSA = try provider.prepareIdentity(for: rsa, preference: nil, isBackground: false).get()
        let preparedEC = try provider.prepareIdentity(for: ec, preference: nil, isBackground: false).get()
        let preparedWrong = try provider.prepareIdentity(for: wrongKey, preference: nil, isBackground: false).get()

        let rsaChainStr = String(decoding: preparedRSA.publicChainPEM, as: UTF8.self)
        XCTAssertFalse(rsaChainStr.contains("PRIVATE KEY"))

        // 1. RSA-2048 TLS 1.2 (PKCS#1)
        let r12 = verifyHandshake(
            fixtures: fixtures,
            clientChainPEM: preparedRSA.publicChainPEM,
            certURI: rsa.uri,
            priority: "NORMAL:-VERS-ALL:+VERS-TLS1.2",
            signer: preparedRSA.sign
        )
        XCTAssertEqual(r12.rc, 0, "RSA TLS 1.2 handshake failed: \(r12.error)")
        XCTAssertGreaterThanOrEqual(r12.calls, 1)

        // 2. RSA-2048 TLS 1.3 (RSA-PSS)
        let r13 = verifyHandshake(
            fixtures: fixtures,
            clientChainPEM: preparedRSA.publicChainPEM,
            certURI: rsa.uri,
            priority: "NORMAL:-VERS-ALL:+VERS-TLS1.3",
            signer: preparedRSA.sign
        )
        XCTAssertEqual(r13.rc, 0, "RSA TLS 1.3 handshake failed: \(r13.error)")
        XCTAssertGreaterThanOrEqual(r13.calls, 1)

        // 3. ECDSA P-256 TLS 1.2
        let e12 = verifyHandshake(
            fixtures: fixtures,
            clientChainPEM: preparedEC.publicChainPEM,
            certURI: ec.uri,
            priority: "NORMAL:-VERS-ALL:+VERS-TLS1.2",
            signer: preparedEC.sign
        )
        XCTAssertEqual(e12.rc, 0, "ECDSA TLS 1.2 handshake failed: \(e12.error)")
        XCTAssertGreaterThanOrEqual(e12.calls, 1)

        // 4. ECDSA P-256 TLS 1.3
        let e13 = verifyHandshake(
            fixtures: fixtures,
            clientChainPEM: preparedEC.publicChainPEM,
            certURI: ec.uri,
            priority: "NORMAL:-VERS-ALL:+VERS-TLS1.3",
            signer: preparedEC.sign
        )
        XCTAssertEqual(e13.rc, 0, "ECDSA TLS 1.3 handshake failed: \(e13.error)")
        XCTAssertGreaterThanOrEqual(e13.calls, 1)

        // 5. Wrong private key must fail verification
        let bad = verifyHandshake(
            fixtures: fixtures,
            clientChainPEM: preparedRSA.publicChainPEM,
            certURI: rsa.uri,
            priority: "NORMAL:-VERS-ALL:+VERS-TLS1.2",
            signer: preparedWrong.sign
        )
        XCTAssertNotEqual(bad.rc, 0, "Handshake with wrong private key must fail")

        // 6. User cancellation aborts handshake cleanly
        let cancelled = verifyHandshake(
            fixtures: fixtures,
            clientChainPEM: preparedRSA.publicChainPEM,
            certURI: rsa.uri,
            priority: "NORMAL:-VERS-ALL:+VERS-TLS1.3",
            signer: { _, _, _ in .failure(.cancelled, message: "cancelled by test") }
        )
        XCTAssertNotEqual(cancelled.rc, 0, "Handshake must abort when signer cancels")
    }

    func testGnuTLSExtKeyHandshakesViaCustomURLWithOpenSSLSigner() throws {
        let dir = URL(fileURLWithPath: "/tmp/tunvireo-gnutls-ext-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: dir) }

        let caCnf = """
        [req]
        distinguished_name = dn
        x509_extensions = v3_ca
        prompt = no
        [dn]
        CN = Tunvireo ExtKey CA
        [v3_ca]
        basicConstraints = critical,CA:TRUE
        keyUsage = critical,keyCertSign,cRLSign
        """
        let srvCnf = """
        [v3_srv]
        basicConstraints = CA:FALSE
        keyUsage = critical,digitalSignature,keyEncipherment
        extendedKeyUsage = serverAuth
        """
        let cliCnf = """
        [v3_cli]
        basicConstraints = CA:FALSE
        keyUsage = critical,digitalSignature
        extendedKeyUsage = clientAuth
        """
        try caCnf.write(to: dir.appendingPathComponent("ca.cnf"), atomically: true, encoding: .utf8)
        try srvCnf.write(to: dir.appendingPathComponent("srv.cnf"), atomically: true, encoding: .utf8)
        try cliCnf.write(to: dir.appendingPathComponent("cli.cnf"), atomically: true, encoding: .utf8)

        try runTool("/usr/bin/openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-config", "ca.cnf"], cwd: dir)
        try runTool("/usr/bin/openssl", ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr", "-subj", "/CN=vpn.example.test"], cwd: dir)
        try runTool("/usr/bin/openssl", ["x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "srv.pem", "-days", "2", "-extfile", "srv.cnf", "-extensions", "v3_srv"], cwd: dir)

        try runTool("/usr/bin/openssl", ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "rsa.key", "-out", "rsa.csr", "-subj", "/CN=rsa-ext.example.test"], cwd: dir)
        try runTool("/usr/bin/openssl", ["x509", "-req", "-in", "rsa.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "rsa.pem", "-days", "2", "-extfile", "cli.cnf", "-extensions", "v3_cli"], cwd: dir)

        try runTool("/usr/bin/openssl", ["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-pkeyopt", "ec_param_enc:named_curve", "-nodes", "-keyout", "ec.key", "-out", "ec.csr", "-subj", "/CN=ec-ext.example.test"], cwd: dir)
        try runTool("/usr/bin/openssl", ["x509", "-req", "-in", "ec.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "ec.pem", "-days", "2", "-extfile", "cli.cnf", "-extensions", "v3_cli"], cwd: dir)

        try runTool("/usr/bin/openssl", ["genrsa", "-out", "wrong.key", "2048"], cwd: dir)

        let caPEM = try Data(contentsOf: dir.appendingPathComponent("ca.pem"))
        let srvPEM = try Data(contentsOf: dir.appendingPathComponent("srv.pem"))
        let srvKeyPEM = try Data(contentsOf: dir.appendingPathComponent("srv.key"))
        let rsaPEM = try Data(contentsOf: dir.appendingPathComponent("rsa.pem"))
        let ecPEM = try Data(contentsOf: dir.appendingPathComponent("ec.pem"))
        let rsaURI = "system:mac:sha256=\(try sha256HexOfCertPEM(rsaPEM))"
        let ecURI = "system:mac:sha256=\(try sha256HexOfCertPEM(ecPEM))"

        let makeOpenSSLSigner: (URL) -> (@Sendable (KeychainSignAlgorithm, KeychainSignInputKind, Data) -> KeychainSignOutcome) = { keyURL in
            return { alg, kind, payload in
                let tmp = URL(fileURLWithPath: "/tmp/tunvireo-sign-\(UUID().uuidString)")
                let inURL = tmp.appendingPathExtension("in")
                let outURL = tmp.appendingPathExtension("sig")
                defer {
                    try? FileManager.default.removeItem(at: inURL)
                    try? FileManager.default.removeItem(at: outURL)
                }
                do {
                    try payload.write(to: inURL)
                    let digest: String
                    let isPSS: Bool
                    switch alg {
                    case .rsaPKCS1SHA1, .ecdsaSHA1: digest = "sha1"; isPSS = false
                    case .rsaPKCS1SHA256, .ecdsaSHA256: digest = "sha256"; isPSS = false
                    case .rsaPKCS1SHA384, .ecdsaSHA384: digest = "sha384"; isPSS = false
                    case .rsaPKCS1SHA512, .ecdsaSHA512: digest = "sha512"; isPSS = false
                    case .rsaPSSSHA256: digest = "sha256"; isPSS = true
                    case .rsaPSSSHA384: digest = "sha384"; isPSS = true
                    case .rsaPSSSHA512: digest = "sha512"; isPSS = true
                    }
                    var args: [String]
                    if kind == .data {
                        args = ["dgst", "-\(digest)"]
                        if isPSS {
                            args += ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest"]
                        }
                        args += ["-sign", keyURL.path, "-out", outURL.path, inURL.path]
                    } else {
                        args = ["pkeyutl", "-sign", "-inkey", keyURL.path, "-pkeyopt", "digest:\(digest)"]
                        if isPSS {
                            args += ["-pkeyopt", "rsa_padding_mode:pss", "-pkeyopt", "rsa_pss_saltlen:digest"]
                        }
                        args += ["-in", inURL.path, "-out", outURL.path]
                    }
                    let p = Process()
                    p.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
                    p.arguments = args
                    p.standardOutput = FileHandle.nullDevice
                    p.standardError = FileHandle.nullDevice
                    try p.run()
                    p.waitUntilExit()
                    guard p.terminationStatus == 0 else {
                        return .failure(.failed, message: "openssl sign exit \(p.terminationStatus)")
                    }
                    return .success(try Data(contentsOf: outURL))
                } catch {
                    return .failure(.failed, message: error.localizedDescription)
                }
            }
        }

        func runHS(chain: Data, uri: String, prio: String, signer: @escaping @Sendable (KeychainSignAlgorithm, KeychainSignInputKind, Data) -> KeychainSignOutcome) -> (rc: Int32, calls: Int, error: String) {
            let box = SignCallbackBox(sign: signer)
            let ptr = Unmanaged.passRetained(box).toOpaque()
            defer { Unmanaged<SignCallbackBox>.fromOpaque(ptr).release() }
            var errBuf = [CChar](repeating: 0, count: 512)
            let rc: Int32 = chain.withUnsafeBytes { cliBytes in
                srvPEM.withUnsafeBytes { srvBytes in
                    srvKeyPEM.withUnsafeBytes { srvKeyBytes in
                        caPEM.withUnsafeBytes { caBytes in
                            uri.withCString { cURI in
                                prio.withCString { cPrio in
                                    oc_shim_verify_extkey_gnutls_handshake(
                                        cliBytes.bindMemory(to: UInt8.self).baseAddress, chain.count,
                                        cURI,
                                        srvBytes.bindMemory(to: UInt8.self).baseAddress, srvPEM.count,
                                        srvKeyBytes.bindMemory(to: UInt8.self).baseAddress, srvKeyPEM.count,
                                        caBytes.bindMemory(to: UInt8.self).baseAddress, caPEM.count,
                                        cPrio,
                                        Self.bridgeSignCallback, ptr,
                                        &errBuf, errBuf.count
                                    )
                                }
                            }
                        }
                    }
                }
            }
            return (rc, box.callCount, String(cString: errBuf))
        }

        let r12 = runHS(chain: rsaPEM, uri: rsaURI, prio: "NORMAL:-VERS-ALL:+VERS-TLS1.2", signer: makeOpenSSLSigner(dir.appendingPathComponent("rsa.key")))
        XCTAssertEqual(r12.rc, 0, "RSA TLS 1.2 failed: \(r12.error)")
        XCTAssertGreaterThanOrEqual(r12.calls, 1)

        let r13 = runHS(chain: rsaPEM, uri: rsaURI, prio: "NORMAL:-VERS-ALL:+VERS-TLS1.3", signer: makeOpenSSLSigner(dir.appendingPathComponent("rsa.key")))
        XCTAssertEqual(r13.rc, 0, "RSA TLS 1.3 (PSS) failed: \(r13.error)")
        XCTAssertGreaterThanOrEqual(r13.calls, 1)

        let e12 = runHS(chain: ecPEM, uri: ecURI, prio: "NORMAL:-VERS-ALL:+VERS-TLS1.2", signer: makeOpenSSLSigner(dir.appendingPathComponent("ec.key")))
        XCTAssertEqual(e12.rc, 0, "ECDSA TLS 1.2 failed: \(e12.error)")
        XCTAssertGreaterThanOrEqual(e12.calls, 1)

        let e13 = runHS(chain: ecPEM, uri: ecURI, prio: "NORMAL:-VERS-ALL:+VERS-TLS1.3", signer: makeOpenSSLSigner(dir.appendingPathComponent("ec.key")))
        XCTAssertEqual(e13.rc, 0, "ECDSA TLS 1.3 failed: \(e13.error)")
        XCTAssertGreaterThanOrEqual(e13.calls, 1)

        let wrong = runHS(chain: rsaPEM, uri: rsaURI, prio: "NORMAL:-VERS-ALL:+VERS-TLS1.2", signer: makeOpenSSLSigner(dir.appendingPathComponent("wrong.key")))
        XCTAssertNotEqual(wrong.rc, 0, "Wrong key must fail mutual TLS")

        let cancelled = runHS(chain: rsaPEM, uri: rsaURI, prio: "NORMAL:-VERS-ALL:+VERS-TLS1.3", signer: { _, _, _ in .failure(.cancelled, message: "cancelled") })
        XCTAssertNotEqual(cancelled.rc, 0, "Cancelled signing must abort handshake")
    }

    func testRunnerKeychainSigningChannelSecurityAndCancellation() throws {
        final class SigningMockBackend: ShimSessionBackend, @unchecked Sendable {
            let lock = NSLock()
            var signHandler: ShimExternalSignHandler?
            var didSignSucceed = false
            var signErrorCode: KeychainSignErrorCode?
            let mainloopStarted = DispatchSemaphore(value: 0)
            let cancelSignal = DispatchSemaphore(value: 0)

            func libraryVersion() -> String { "mock-9.21" }
            func create(logContext: SessionLogContext) -> OpaquePointer? {
                OpaquePointer(bitPattern: 0x1000)
            }
            func setExternalSignHandler(session: OpaquePointer, handler: ShimExternalSignHandler?) {
                lock.lock(); signHandler = handler; lock.unlock()
            }
            func connect(session: OpaquePointer, serverURL: String, protocolName: String, username: String, vpnPassword: String, authGroup: String, certData: Data?, certPassword: String, otp: String, vpncScript: String, mtu: Int32, skipVpncScript: Bool) -> ShimConnectOutcome {
                ShimConnectOutcome(status: OC_SHIM_STATUS_OTHER)
            }
            func connectWithSystemCert(session: OpaquePointer, serverURL: String, protocolName: String, username: String, vpnPassword: String, authGroup: String, certData: Data?, certPassword: String, otp: String, vpncScript: String, mtu: Int32, skipVpncScript: Bool, systemCertURI: String?, certStoreLocalMachine: Bool, impersonationToken: UnsafeMutableRawPointer?) -> ShimConnectOutcome {
                lock.lock(); let h = signHandler; lock.unlock()
                let digest = Data(repeating: 0x42, count: 32)
                if let res = h?(.rsaPSSSHA256, .hash, digest) {
                    lock.lock()
                    didSignSucceed = (res.signature != nil)
                    signErrorCode = res.errorCode
                    lock.unlock()
                    if res.signature == nil {
                        return ShimConnectOutcome(status: OC_SHIM_STATUS_CANCELLED, errorMessage: "cancelled")
                    }
                }
                return ShimConnectOutcome(status: OC_SHIM_STATUS_OK, interfaceName: "utun9", ipAddress: "198.18.0.2", routes: ["10.0.0.0/8"])
            }
            func runMainloop(session: OpaquePointer) -> Int32 {
                mainloopStarted.signal()
                _ = cancelSignal.wait(timeout: .now() + 5)
                return 0
            }
            func cancel(session: OpaquePointer) -> Int32 {
                cancelSignal.signal()
                return 0
            }
            func destroy(session: OpaquePointer, logContext: SessionLogContext) {}
        }

        let validURI = "system:mac:sha256=\(String(repeating: "a", count: 64))"
        let validChain = Data("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".utf8)
        let ownerUID: uid_t = 501
        let foreignUID: uid_t = 502

        // 1. Reject inconsistent requests before calling backend
        do {
            let runner = LibOpenConnectRunner(backend: SigningMockBackend(), vpncScriptResolver: { .success("/usr/bin/true") })
            let badReqNoAttempt = TypedConnectRequest(
                sessionID: UUID(), server: "vpn.example.test", port: 443, protocolName: "anyconnect",
                username: "alice", authGroup: "", certificatePath: "", mtu: nil,
                clientCertificateSource: .systemStoreAuto, systemCertificateURI: validURI,
                keychainAttemptID: nil, clientCertificateChainPEM: validChain
            )
            let r1 = runner.startSession(request: badReqNoAttempt, credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: ""), ownerUID: ownerUID)
            XCTAssertFalse(r1.ok)

            let badReqWithCertData = TypedConnectRequest(
                sessionID: UUID(), server: "vpn.example.test", port: 443, protocolName: "anyconnect",
                username: "alice", authGroup: "", certificatePath: "", mtu: nil,
                clientCertificateSource: .systemStoreAuto, systemCertificateURI: validURI,
                keychainAttemptID: UUID(), clientCertificateChainPEM: validChain
            )
            let r2 = runner.startSession(request: badReqWithCertData, credentials: TypedCredentials(vpnPassword: "pw", certPassword: "secret", otp: "", certificateData: Data([1, 2])), ownerUID: ownerUID)
            XCTAssertFalse(r2.ok)

            let badReqPrivateKey = TypedConnectRequest(
                sessionID: UUID(), server: "vpn.example.test", port: 443, protocolName: "anyconnect",
                username: "alice", authGroup: "", certificatePath: "", mtu: nil,
                clientCertificateSource: .systemStoreAuto, systemCertificateURI: validURI,
                keychainAttemptID: UUID(),
                clientCertificateChainPEM: Data(("-----BEGIN " + "PRIVATE KEY-----\nAAAA\n-----END " + "PRIVATE KEY-----\n").utf8)
            )
            let r3 = runner.startSession(request: badReqPrivateKey, credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: ""), ownerUID: ownerUID)
            XCTAssertFalse(r3.ok)
        }

        // 2. Reject foreign UID, wrong attemptID, wrong requestID, and accept valid response
        do {
            let backend = SigningMockBackend()
            let runner = LibOpenConnectRunner(backend: backend, signTimeoutSeconds: 3.0, vpncScriptResolver: { .success("/usr/bin/true") })
            let sid = UUID()
            let aid = UUID()
            let req = TypedConnectRequest(
                sessionID: sid, server: "vpn.example.test", port: 443, protocolName: "anyconnect",
                username: "alice", authGroup: "", certificatePath: "", mtu: nil,
                clientCertificateSource: .systemStoreAuto, systemCertificateURI: validURI,
                keychainAttemptID: aid, clientCertificateChainPEM: validChain
            )

            let done = expectation(description: "startSession finishes")
            DispatchQueue.global().async {
                let res = runner.startSession(request: req, credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: ""), ownerUID: ownerUID)
                XCTAssertTrue(res.ok)
                done.fulfill()
            }

            let waitForeign = runner.awaitKeychainSignRequest(sessionID: sid, attemptID: aid, callerUID: foreignUID, waitTimeoutSeconds: 2.0)
            XCTAssertNil(waitForeign.request)
            XCTAssertNotNil(waitForeign.errorMessage)

            let waitOK = runner.awaitKeychainSignRequest(sessionID: sid, attemptID: aid, callerUID: ownerUID, waitTimeoutSeconds: 2.0)
            let signReq = try XCTUnwrap(waitOK.request)
            XCTAssertEqual(signReq.certificateURI, validURI)

            // Reject foreign UID response
            XCTAssertFalse(runner.submitKeychainSignResponse(
                response: KeychainSignResponse(sessionID: sid, attemptID: aid, requestID: signReq.requestID, signature: Data([1, 2, 3])),
                callerUID: foreignUID
            ).ok)
            // Reject wrong attemptID
            XCTAssertFalse(runner.submitKeychainSignResponse(
                response: KeychainSignResponse(sessionID: sid, attemptID: UUID(), requestID: signReq.requestID, signature: Data([1, 2, 3])),
                callerUID: ownerUID
            ).ok)
            // Reject wrong requestID
            XCTAssertFalse(runner.submitKeychainSignResponse(
                response: KeychainSignResponse(sessionID: sid, attemptID: aid, requestID: UUID(), signature: Data([1, 2, 3])),
                callerUID: ownerUID
            ).ok)
            // Accept valid response
            XCTAssertTrue(runner.submitKeychainSignResponse(
                response: KeychainSignResponse(sessionID: sid, attemptID: aid, requestID: signReq.requestID, signature: Data([0x01, 0x02, 0x03])),
                callerUID: ownerUID
            ).ok)

            wait(for: [done], timeout: 5.0)
            XCTAssertTrue(backend.didSignSucceed)
            XCTAssertTrue(runner.stopSession(sessionID: sid, callerUID: ownerUID).ok)
        }

        // 3. stopSession during pending sign unblocks immediately without deadlock
        do {
            let backend = SigningMockBackend()
            let runner = LibOpenConnectRunner(backend: backend, signTimeoutSeconds: 10.0, vpncScriptResolver: { .success("/usr/bin/true") })
            let sid = UUID()
            let aid = UUID()
            let req = TypedConnectRequest(
                sessionID: sid, server: "vpn.example.test", port: 443, protocolName: "anyconnect",
                username: "alice", authGroup: "", certificatePath: "", mtu: nil,
                clientCertificateSource: .systemStoreAuto, systemCertificateURI: validURI,
                keychainAttemptID: aid, clientCertificateChainPEM: validChain
            )
            let done = expectation(description: "cancelled startSession exits cleanly")
            DispatchQueue.global().async {
                let res = runner.startSession(request: req, credentials: TypedCredentials(vpnPassword: "pw", certPassword: "", otp: ""), ownerUID: ownerUID)
                XCTAssertFalse(res.ok)
                done.fulfill()
            }
            let waitOK = runner.awaitKeychainSignRequest(sessionID: sid, attemptID: aid, callerUID: ownerUID, waitTimeoutSeconds: 2.0)
            XCTAssertNotNil(waitOK.request)

            let stopStart = Date()
            XCTAssertTrue(runner.stopSession(sessionID: sid, callerUID: ownerUID).ok)
            XCTAssertLessThan(Date().timeIntervalSince(stopStart), 2.0, "stopSession must not block waiting for signature")
            wait(for: [done], timeout: 3.0)
            XCTAssertEqual(backend.signErrorCode, .cancelled)
        }
    }
}
#endif
