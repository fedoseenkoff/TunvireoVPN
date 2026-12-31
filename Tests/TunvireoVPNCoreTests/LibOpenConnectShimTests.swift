import XCTest
import Foundation
import COpenConnect

final class LibOpenConnectShimTests: XCTestCase {
    func testLibraryVersionIsNonEmpty() {
        guard let cVer = oc_shim_library_version() else {
            XCTFail("oc_shim_library_version() returned NULL")
            return
        }
        let version = String(cString: cVer)
        XCTAssertFalse(version.isEmpty)
    }

    #if os(Linux)
    func testLinuxPKCS12ValidationBeforeConnecting() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("ocvpn-p12-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }

        func openssl(_ args: [String]) throws {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
            process.currentDirectoryURL = directory
            process.arguments = args
            process.standardOutput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice
            try process.run()
            process.waitUntilExit()
            guard process.terminationStatus == 0 else { throw NSError(domain: "SyntheticPKCS12", code: Int(process.terminationStatus)) }
        }
        try openssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=synthetic-client", "-keyout", "key.pem", "-out", "cert.pem", "-days", "1"])
        let fixturePassword = UUID().uuidString
        for legacy in [false, true] {
            var args = ["pkcs12", "-export", "-in", "cert.pem", "-inkey", "key.pem", "-out", "client.p12", "-passout", "pass:" + fixturePassword]
            if legacy { args.append("-legacy") }
            try openssl(args)
            let data = try Data(contentsOf: directory.appendingPathComponent("client.p12"))
            func connect(password: String) throws -> Int32 {
                let session = try XCTUnwrap(oc_shim_create(nil, nil))
                defer { oc_shim_destroy(session) }
                var result = oc_shim_connect_result()
                return data.withUnsafeBytes { bytes in
                    "https://127.0.0.1:1".withCString { server in
                        "anyconnect".withCString { proto in
                            password.withCString { pass in
                                "".withCString { empty in
                                    var config = oc_shim_config(server_url: server, protocol_name: proto, username: empty,
                                        vpn_password: empty, auth_group: empty, cert_path: nil,
                                        cert_data: bytes.bindMemory(to: UInt8.self).baseAddress, cert_data_len: data.count,
                                        cert_password: pass, otp: empty, vpnc_script: empty, mtu: 0, skip_vpnc_script: 0,
                                        system_cert_uri: nil, cert_store_local_machine: 0, impersonation_token: nil)
                                    return oc_shim_connect(session, &config, &result)
                                }
                            }
                        }
                    }
                }
            }
            XCTAssertEqual(try connect(password: "wrong-synthetic"), OC_SHIM_STATUS_CERT_ERROR)
            XCTAssertEqual(try connect(password: ""), OC_SHIM_STATUS_CERT_ERROR)
            XCTAssertNotEqual(try connect(password: fixturePassword), OC_SHIM_STATUS_CERT_ERROR)
        }
    }
    #endif

    func testRawCertificatePathIsRejected() {
        guard let session = oc_shim_create(nil, nil) else {
            return XCTFail("oc_shim_create() returned NULL")
        }
        defer { oc_shim_destroy(session) }

        var result = oc_shim_connect_result()
        let status: Int32 = "https://vpn.example.invalid".withCString { cServer in
            "anyconnect".withCString { cProto in
                "testuser".withCString { cUser in
                    "dummy-pass".withCString { cPass in
                        "".withCString { cEmpty in
                            "/nonexistent/test.p12".withCString { cCert in
                                var cfg = oc_shim_config(
                                    server_url: cServer,
                                    protocol_name: cProto,
                                    username: cUser,
                                    vpn_password: cPass,
                                    auth_group: cEmpty,
                                    cert_path: cCert,
                                    cert_data: nil,
                                    cert_data_len: 0,
                                    cert_password: cEmpty,
                                    otp: cEmpty,
                                    vpnc_script: cEmpty,
                                    mtu: 0,
                                    skip_vpnc_script: 0,
                                    system_cert_uri: nil,
                                    cert_store_local_machine: 0,
                                    impersonation_token: nil
                                )
                                return oc_shim_connect(session, &cfg, &result)
                            }
                        }
                    }
                }
            }
        }
        XCTAssertEqual(status, OC_SHIM_STATUS_CERT_ERROR)
    }

    func testOversizedCertificateDataIsRejected() {
        guard let session = oc_shim_create(nil, nil) else {
            return XCTFail("oc_shim_create() returned NULL")
        }
        defer { oc_shim_destroy(session) }

        var result = oc_shim_connect_result()
        let fakeByte: [UInt8] = [0x01]
        let status: Int32 = "https://vpn.example.invalid".withCString { cServer in
            "anyconnect".withCString { cProto in
                "".withCString { cEmpty in
                    fakeByte.withUnsafeBufferPointer { buf in
                        var cfg = oc_shim_config(
                            server_url: cServer,
                            protocol_name: cProto,
                            username: cEmpty,
                            vpn_password: cEmpty,
                            auth_group: cEmpty,
                            cert_path: nil,
                            cert_data: buf.baseAddress,
                            cert_data_len: Int(OC_SHIM_MAX_CERT_BYTES) + 1,
                            cert_password: cEmpty,
                            otp: cEmpty,
                            vpnc_script: cEmpty,
                            mtu: 0,
                            skip_vpnc_script: 0,
                            system_cert_uri: nil,
                            cert_store_local_machine: 0,
                            impersonation_token: nil
                        )
                        return oc_shim_connect(session, &cfg, &result)
                    }
                }
            }
        }
        XCTAssertEqual(status, OC_SHIM_STATUS_CERT_ERROR)
    }

    /// AUD-11: C shim rejects oversized UTF-8 inputs instead of truncating silently.
    func testShimRejectsOversizedInputsWithoutTruncation() {
        guard let session = oc_shim_create(nil, nil) else {
            return XCTFail("oc_shim_create() returned NULL")
        }
        defer { oc_shim_destroy(session) }

        func call(user: String = "", pass: String = "", group: String = "", certPass: String = "", otp: String = "") -> Int32 {
            var result = oc_shim_connect_result()
            return "https://vpn.example.invalid".withCString { cServer in
                "anyconnect".withCString { cProto in
                    user.withCString { cUser in
                        pass.withCString { cPass in
                            group.withCString { cGroup in
                                certPass.withCString { cCertPass in
                                    otp.withCString { cOtp in
                                        "".withCString { cEmpty in
                                            var cfg = oc_shim_config(
                                                server_url: cServer,
                                                protocol_name: cProto,
                                                username: cUser,
                                                vpn_password: cPass,
                                                auth_group: cGroup,
                                                cert_path: nil,
                                                cert_data: nil,
                                                cert_data_len: 0,
                                                cert_password: cCertPass,
                                                otp: cOtp,
                                                vpnc_script: cEmpty,
                                                mtu: 0,
                                                skip_vpnc_script: 0,
                                                system_cert_uri: nil,
                                                cert_store_local_machine: 0,
                                                impersonation_token: nil
                                            )
                                            return oc_shim_connect(session, &cfg, &result)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Multibyte Cyrillic 'я' is 2 bytes in UTF-8 -> 128 chars = 256 bytes > 255 limit
        XCTAssertEqual(call(user: String(repeating: "я", count: 128)), OC_SHIM_STATUS_VALIDATION)
        XCTAssertEqual(call(group: String(repeating: "a", count: 256)), OC_SHIM_STATUS_VALIDATION)
        XCTAssertEqual(call(pass: String(repeating: "p", count: 512)), OC_SHIM_STATUS_VALIDATION)
        XCTAssertEqual(call(certPass: String(repeating: "c", count: 512)), OC_SHIM_STATUS_VALIDATION)
        XCTAssertEqual(call(otp: String(repeating: "1", count: 128)), OC_SHIM_STATUS_VALIDATION)
    }

    /// AUD-05: Stale cert cleanup deletes dead-PID helper files, keeps live-PID, foreign, and symlinks.
    func testStaleCertCleanupOnlyDeletesDeadPIDOwnedRegularFiles() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("oc-stale-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: dir) }

        #if os(Windows)
        let currentPID = _getpid()
        #else
        let currentPID = getpid()
        #endif
        let deadFile = dir.appendingPathComponent("ocvpn-cert-pid999999-abc123")
        let liveFile = dir.appendingPathComponent("ocvpn-cert-pid\(currentPID)-abc123")
        let foreignFile = dir.appendingPathComponent("unrelated-file")
        let targetFile = dir.appendingPathComponent("target-do-not-delete")
        let symlinkFile = dir.appendingPathComponent("ocvpn-cert-pid999998-link")

        try Data("fake-cert-data".utf8).write(to: deadFile)
        try Data("active-cert".utf8).write(to: liveFile)
        try Data("foreign".utf8).write(to: foreignFile)
        try Data("keep".utf8).write(to: targetFile)
        #if canImport(Darwin) || canImport(Glibc)
        try FileManager.default.createSymbolicLink(at: symlinkFile, withDestinationURL: targetFile)
        #endif

        let removed = dir.path.withCString { oc_shim_cleanup_stale_certs_in_dir($0) }
        XCTAssertEqual(removed, 1)
        XCTAssertFalse(FileManager.default.fileExists(atPath: deadFile.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: liveFile.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: foreignFile.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: targetFile.path))
    }

    #if canImport(Darwin) || canImport(Glibc)
    func testStaleCertCleanupRejectsHardLinksAndUntrustedDirectories() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("oc-cert-trust-\(UUID().uuidString)")
        let directory = root.appendingPathComponent("certs")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }

        let original = root.appendingPathComponent("keep")
        let hardLink = directory.appendingPathComponent("ocvpn-cert-pid999999-hardlink")
        let stale = directory.appendingPathComponent("ocvpn-cert-pid999999-stale")
        let directoryLink = root.appendingPathComponent("symlink")
        let contents = Data("synthetic keep".utf8)
        try contents.write(to: original)
        try FileManager.default.linkItem(at: original, to: hardLink)
        try Data("synthetic cert".utf8).write(to: stale)
        try FileManager.default.createSymbolicLink(at: directoryLink, withDestinationURL: directory)

        var report = oc_shim_cleanup_report()
        XCTAssertLessThan(directoryLink.path.withCString { oc_shim_cleanup_stale_certs_in_dir_ex($0, &report) }, 0)
        XCTAssertEqual(report.failed_count, 1)
        XCTAssertTrue(FileManager.default.fileExists(atPath: stale.path))

        try FileManager.default.setAttributes([.posixPermissions: 0o770], ofItemAtPath: directory.path)
        XCTAssertEqual(directory.path.withCString { oc_shim_cleanup_stale_certs_in_dir_ex($0, &report) }, -Int32(EPERM))
        XCTAssertEqual(report.failed_count, 1)
        XCTAssertTrue(FileManager.default.fileExists(atPath: stale.path))

        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
        XCTAssertEqual(directory.path.withCString { oc_shim_cleanup_stale_certs_in_dir_ex($0, &report) }, 1)
        XCTAssertFalse(FileManager.default.fileExists(atPath: stale.path))
        XCTAssertEqual(try Data(contentsOf: original), contents)
        XCTAssertEqual(try Data(contentsOf: hardLink), contents)
    }
    #endif

    func testErrorClassificationOnlyRetriesConfirmedNetworkErrors() {
        XCTAssertEqual(oc_shim_classify_connect_error(-Int32(ETIMEDOUT), 0, 0, 0, 0), OC_SHIM_STATUS_NETWORK_ERROR)
        XCTAssertEqual(oc_shim_classify_connect_error(-Int32(ECONNREFUSED), 0, 0, 0, 0), OC_SHIM_STATUS_NETWORK_ERROR)
        XCTAssertEqual(oc_shim_classify_connect_error(-Int32(ENETUNREACH), 0, 0, 0, 0), OC_SHIM_STATUS_NETWORK_ERROR)
        XCTAssertEqual(oc_shim_classify_connect_error(-Int32(ECONNRESET), 0, 0, 0, 0), OC_SHIM_STATUS_NETWORK_ERROR)

        XCTAssertEqual(oc_shim_classify_connect_error(-1, 0, 0, 0, 0), OC_SHIM_STATUS_OTHER)
        XCTAssertEqual(oc_shim_classify_connect_error(-Int32(EINVAL), 0, 0, 0, 0), OC_SHIM_STATUS_OTHER)
        XCTAssertEqual(oc_shim_classify_connect_error(-Int32(EIO), 0, 0, 0, 0), OC_SHIM_STATUS_OTHER)

        XCTAssertEqual(oc_shim_classify_connect_error(-Int32(ETIMEDOUT), 1, 0, 0, 0), OC_SHIM_STATUS_CANCELLED)
        XCTAssertEqual(oc_shim_classify_connect_error(-Int32(EINVAL), 0, 1, 0, 0), OC_SHIM_STATUS_OTP_REQUIRED)
        XCTAssertEqual(oc_shim_classify_connect_error(-Int32(EINVAL), 0, 0, 1, 0), OC_SHIM_STATUS_CERT_ERROR)
        XCTAssertEqual(oc_shim_classify_connect_error(-Int32(EINVAL), 0, 0, 0, 1), OC_SHIM_STATUS_AUTH_FAILED)
        XCTAssertEqual(oc_shim_classify_connect_error(-Int32(EACCES), 0, 0, 0, 0), OC_SHIM_STATUS_AUTH_FAILED)
    }

    /// REV-09: Stale cert cleanup reports failures safely, handles PID reuse via epoch timestamp,
    /// defers active files, and leaves symlinks and foreign files untouched.
    func testRev09StaleCertCleanupHandlesFailurePIDReuseActiveFilesAndSymlinks() throws {
        // 1. Dead PID, active PID (deferred), reused PID (same PID with old timestamp), foreign, symlink
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("oc-rev09-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer {
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
            try? FileManager.default.removeItem(at: dir)
        }

        #if os(Windows)
        let myPID = _getpid()
        #else
        let myPID = getpid()
        #endif
        let futureTS = UInt64(Date().timeIntervalSince1970) + 60
        let deadFile = dir.appendingPathComponent("ocvpn-cert-pid999999-t1-dead")
        let activeFile = dir.appendingPathComponent("ocvpn-cert-pid\(myPID)-t\(futureTS)-live")
        let reusedPIDFile = dir.appendingPathComponent("ocvpn-cert-pid\(myPID)-t1-reused")
        let foreignFile = dir.appendingPathComponent("unrelated-file")
        let targetFile = dir.appendingPathComponent("target-keep")
        let symlinkFile = dir.appendingPathComponent("ocvpn-cert-pid999998-t1-link")

        try Data("secret-dead".utf8).write(to: deadFile)
        try Data("secret-live".utf8).write(to: activeFile)
        try Data("secret-reused".utf8).write(to: reusedPIDFile)
        try Data("foreign".utf8).write(to: foreignFile)
        try Data("keep".utf8).write(to: targetFile)
        #if canImport(Darwin) || canImport(Glibc)
        try FileManager.default.createSymbolicLink(at: symlinkFile, withDestinationURL: targetFile)
        #endif

        var report = oc_shim_cleanup_report()
        let rc = dir.path.withCString { oc_shim_cleanup_stale_certs_in_dir_ex($0, &report) }
        XCTAssertEqual(rc, 2)
        XCTAssertEqual(report.removed_count, 2)
        XCTAssertEqual(report.failed_count, 0)
        XCTAssertEqual(report.deferred_count, 1)
        XCTAssertFalse(FileManager.default.fileExists(atPath: deadFile.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: reusedPIDFile.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: activeFile.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: foreignFile.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: targetFile.path))

        #if canImport(Darwin) || canImport(Glibc)
        // 2. Unwritable directory causes observable failed_count > 0 without leaking contents.
        // Skip when running as root (CAP_DAC_OVERRIDE bypasses POSIX 0500 permissions in containers).
        if geteuid() != 0 {
            let roDir = FileManager.default.temporaryDirectory.appendingPathComponent("oc-rev09-ro-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: roDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            defer {
                try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: roDir.path)
                try? FileManager.default.removeItem(at: roDir)
            }
            let stuckFile = roDir.appendingPathComponent("ocvpn-cert-pid999997-t1-stuck")
            try Data("DO-NOT-LEAK-THIS-CONTENT".utf8).write(to: stuckFile)
            try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: roDir.path)

            var failReport = oc_shim_cleanup_report()
            let failRC = roDir.path.withCString { oc_shim_cleanup_stale_certs_in_dir_ex($0, &failReport) }
            XCTAssertLessThan(failRC, 0)
            XCTAssertEqual(failReport.failed_count, 1)
            XCTAssertGreaterThan(failReport.last_errno, 0)
            // Restore write permission so cleanup succeeds on retry
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: roDir.path)
            let retryRC = roDir.path.withCString { oc_shim_cleanup_stale_certs_in_dir_ex($0, &failReport) }
            XCTAssertEqual(retryRC, 1)
            XCTAssertEqual(failReport.failed_count, 0)
            XCTAssertFalse(FileManager.default.fileExists(atPath: stuckFile.path))
        }
        #endif
    }

    /// P0.1: Repeated session create/cancel/destroy cycles must succeed cleanly with no crashes or leaks.
    func testRepeatedCreateCancelDestroyCycles() throws {
        for i in 0..<20 {
            guard let session = oc_shim_create(nil, nil) else {
                XCTFail("oc_shim_create returned nil on cycle \(i)")
                return
            }
            XCTAssertEqual(oc_shim_cancel(session), 0, "oc_shim_cancel failed on cycle \(i)")
            // Double cancel must be safe (idempotent).
            XCTAssertEqual(oc_shim_cancel(session), 0, "second oc_shim_cancel failed on cycle \(i)")
            oc_shim_destroy(session)
        }
    }
}
