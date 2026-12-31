"""Regression checks for the binary distribution evidence gate."""

import check_binary_distribution as gate
import hashlib
import io
import json
import shutil
import tarfile
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from source_bundle import ROOT, read_sources, verify_windows, verify_notices
from check_binary_distribution import approved_review, verify_dependencies
from fetch_homebrew_source_candidates import candidates
from record_linux_dependency import record_dependency
from package_licenses import digest, inventory


class DistributionReviewTests(unittest.TestCase):
    def test_command_passes_checked_inputs_to_platform_assembler(self):
        def download(command, check):
            Path(command[command.index("--output") + 1]).write_bytes(b"input")

        with tempfile.TemporaryDirectory() as work:
            args = ["gate", "--platform", "windows-x64", "--inventory", "sbom",
                    "--provenance", "proof", "--output", work]
            review = {"source_url": "https://example.test", "source_sha256": hashlib.sha256(b"input").hexdigest()}
            with patch("sys.argv", args), patch.object(gate, "approved_review", return_value={"windows-x64": review}), \
                    patch.object(gate, "verify_dependencies"), patch.object(gate.subprocess, "run", download), \
                    patch.object(gate, "assemble") as assemble:
                gate.main()
                self.assertEqual(assemble.call_args.args[:3], ("windows-x64", review, Path("proof")))
                review["source_sha256"] = "0" * 64
                with self.assertRaises(SystemExit):
                    gate.main()
                assemble.assert_called_once()

    def test_source_bundle_rejects_missing_changed_duplicate_and_unsafe_files(self):
        for names in (["src"], ["src", "patch", "src"], ["src", "../patch"], ["src", "patch"]):
            with self.subTest(names=names), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                archive = root / "test.tar.xz"
                with tarfile.open(archive, "w:xz") as bundle:
                    for name in names:
                        member = tarfile.TarInfo("sources/" + name)
                        member.size = 1
                        bundle.addfile(member, io.BytesIO(b"x"))
                expected = dict.fromkeys(("src", "patch"), hashlib.sha256(b"x").hexdigest())
                if names == ["src", "patch"]:
                    expected["patch"] = "0" * 64
                with self.assertRaises(SystemExit):
                    read_sources(archive, "sources/", expected, root)

    def test_windows_rejects_provenance_from_another_build(self):
        manifest = {"built_from_source": {"example": {"version": "1", "dlls": ["a.dll"],
                    "spdx_license": "MIT", "source_sha256": "a"}},
                    "msys2_transitive_packages": {}, "prebuilt_verified": {}}
        reviewed = {"dependencies": {"a.dll": "b"}, "licenses": {"a.dll": "MIT"},
                    "source_files": {"source.tar": "a"}}
        dll = {"package": "example", "version": "1", "source_url": "https://example.test/source.tar",
               "sha256": "b", "spdx_license": "MIT"}
        with patch.object(Path, "read_text", return_value=json.dumps(manifest)):
            verify_windows({"dlls": {"a.dll": dll}}, reviewed)
            dll["sha256"] = "old"
            with self.assertRaises(SystemExit):
                verify_windows({"dlls": {"a.dll": dll}}, reviewed)

    def test_missing_or_changed_p11_notice_blocks_package(self):
        with tempfile.TemporaryDirectory() as work:
            legal = Path(work)
            shutil.copytree(ROOT / "licenses", legal / "licenses")
            for name in ("NOTICE", "LICENSE"):
                shutil.copy(ROOT / name, legal)
            verify_notices(legal)
            notice = legal / "licenses/p11-kit-0.26.6-COPYING.txt"
            notice.write_text("generic template")
            with self.assertRaises(SystemExit):
                verify_notices(legal)
            notice.unlink()
            with self.assertRaises(SystemExit):
                verify_notices(legal)

    def test_pending_review_blocks_release(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "docs").mkdir()
            (root / "VERSION").write_text("1.2.3\n")
            (root / "docs/binary-distribution-status.json").write_text(json.dumps({
                "approved_version": None, "unresolved": ["Missing corresponding source"], "platforms": {}
            }))
            with patch("check_binary_distribution.ROOT", root), self.assertRaises(SystemExit):
                approved_review()

    def test_changed_dependency_blocks_release(self):
        with tempfile.TemporaryDirectory() as work:
            inventory = Path(work) / "sbom.json"
            checksum = "1" * 64
            inventory.write_text(json.dumps({"files": [
                {"fileName": "./TunvireoVPNWindows.exe", "checksums": []},
                {"fileName": "./example.dll", "checksums": [{"algorithm": "SHA256", "checksumValue": checksum}]}
            ]}))
            verify_dependencies("windows-x64", {"dependencies": {"example.dll": checksum}}, inventory, None)
            with self.assertRaises(SystemExit):
                verify_dependencies("windows-x64", {"dependencies": {"example.dll": "2" * 64}}, inventory, None)

    def test_linux_input_must_match_verified_toolchain(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            library = root / "usr/lib/swift/linux/example.so"
            library.parent.mkdir(parents=True)
            library.write_bytes(b"original library")
            receipt = root / "tunvireo-swift-receipt.json"
            checksum = digest(library, "sha256")
            receipt.write_text(json.dumps({
                "runtime_files": {library.name: checksum}, "version": "6.4.3",
                "archive_sha256": "a" * 64
            }))
            destination = root / "provenance"
            record_dependency(library, library.name, destination, receipt)
            inventory = root / "sbom.json"
            inventory.write_text(json.dumps({"files": [{"fileName": "./usr/lib/example.so"}]}))
            verify_dependencies("linux-amd64", {"dependencies": {"usr/lib/example.so": checksum}}, inventory, destination)
            library.write_bytes(b"changed library")
            with self.assertRaises(SystemExit):
                record_dependency(library, library.name, destination, receipt)

    def test_linux_dependency_preserves_toolchain_notices(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            library = root / "usr/lib/swift/linux/example.so"
            library.parent.mkdir(parents=True)
            library.write_bytes(b"original library")
            notice = root / "tunvireo-toolchain-notices/usr/share/swift/LICENSE.txt"
            notice.parent.mkdir(parents=True)
            notice.write_text("Swift License\n", encoding="utf-8")
            receipt = root / "tunvireo-swift-receipt.json"
            checksum = digest(library, "sha256")
            receipt.write_text(json.dumps({
                "runtime_files": {library.name: checksum}, "version": "6.4.3",
                "archive_sha256": "a" * 64
            }))
            destination = root / "provenance"
            record_dependency(library, library.name, destination, receipt)
            copied = destination / "toolchain-notices/usr/share/swift/LICENSE.txt"
            self.assertTrue(copied.is_file())
            self.assertEqual(copied.read_text(encoding="utf-8"), "Swift License\n")

    def test_provenance_json_is_not_a_binary(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "example.so.1").write_bytes(b"library")
            (root / "example.so.json").write_text("{}")
            files = inventory(root, "linux")["files"]
            self.assertEqual([entry["fileName"] for entry in files], ["./example.so.1"])

    def test_linux_spdx_concludes_verified_swift_licenses_only(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            lib_dir = root / "usr/lib/tunvireo-vpn"
            lib_dir.mkdir(parents=True)
            (lib_dir / "libswiftCore.so").write_bytes(b"core")
            (lib_dir / "lib_FoundationICU.so").write_bytes(b"icu")
            (lib_dir / "libunknown.so").write_bytes(b"other")
            files_before = {e["fileName"]: e["licenseConcluded"] for e in inventory(root, "linux")["files"]}
            self.assertEqual(files_before["./usr/lib/tunvireo-vpn/libswiftCore.so"], "NOASSERTION")
            prov = root / "usr/share/doc/tunvireo-vpn/DependencyProvenance/files"
            prov.mkdir(parents=True)
            for name in ("libswiftCore.so", "lib_FoundationICU.so"):
                (prov / f"{name}.json").write_text(json.dumps({
                    "file": name, "original_sha256": "a" * 64,
                    "toolchain_version": "6.4.3", "archive_sha256": "b" * 64
                }))
            files_after = {e["fileName"]: e["licenseConcluded"] for e in inventory(root, "linux")["files"]}
            self.assertEqual(files_after["./usr/lib/tunvireo-vpn/libswiftCore.so"], "Apache-2.0 WITH Swift-exception")
            self.assertEqual(files_after["./usr/lib/tunvireo-vpn/lib_FoundationICU.so"], "Apache-2.0 WITH Swift-exception AND Unicode-3.0")
            self.assertEqual(files_after["./usr/lib/tunvireo-vpn/libunknown.so"], "NOASSERTION")

    def test_macos_spdx_concludes_homebrew_sbom_and_vpnc_script(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "Frameworks").mkdir()
            (root / "Resources").mkdir()
            (root / "Frameworks/libopenconnect.5.dylib").write_bytes(b"oc")
            (root / "Resources/vpnc-script").write_text("#!/bin/sh\n# GNU General Public License version 2\n")
            prov = root / "Resources/Legal/DependencyProvenance"
            (prov / "files").mkdir(parents=True)
            (prov / "files/libopenconnect.5.dylib.json").write_text(json.dumps({
                "file": "libopenconnect.5.dylib", "original_sha256": "a" * 64,
                "package": "openconnect", "version": "9.21"
            }))
            (prov / "files/vpnc-script.json").write_text(json.dumps({
                "file": "vpnc-script", "original_sha256": "b" * 64
            }))
            keg = prov / "homebrew/openconnect/9.21"
            keg.mkdir(parents=True)
            (keg / "sbom.spdx.json").write_text(json.dumps({
                "packages": [{"name": "openconnect", "licenseConcluded": "LGPL-2.1-only"}]
            }))
            files = {e["fileName"]: e["licenseConcluded"] for e in inventory(root, "macos")["files"]}
            self.assertEqual(files["./Frameworks/libopenconnect.5.dylib"], "LGPL-2.1-only")
            self.assertEqual(files["./Resources/vpnc-script"], "GPL-2.0-or-later")

    def test_windows_spdx_concludes_provenance_and_swift_644(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            oc_dll = root / "libopenconnect-5.dll"
            oc_dll.write_bytes(b"oc-9.21")
            tampered = root / "libbrotlicommon.dll"
            tampered.write_bytes(b"tampered")
            (root / "swiftCore.dll").write_bytes(b"swift")
            (root / "_FoundationICU.dll").write_bytes(b"icu")
            legal = root / "Legal"
            (legal / "DependencyProvenance").mkdir(parents=True)
            (legal / "swift-version.txt").write_text("Swift version 6.4.4 (swift-6.4.4-RELEASE)\n")
            (legal / "DependencyProvenance/windows-provenance.json").write_text(json.dumps({
                "dlls": {
                    "libopenconnect-5.dll": {
                        "sha256": digest(oc_dll, "sha256"),
                        "package": "openconnect", "version": "9.21",
                        "spdx_license": "LGPL-2.1-only",
                        "source_url": "https://www.infradead.org/openconnect/download/openconnect-9.21.tar.gz"
                    },
                    "libbrotlicommon.dll": {
                        "sha256": "0" * 64,
                        "package": "mingw-w64-x86_64-brotli", "version": "1.2.1-2",
                        "spdx_license": "MIT"
                    }
                }
            }))
            files = {e["fileName"]: e["licenseConcluded"] for e in inventory(root, "windows")["files"]}
            self.assertEqual(files["./libopenconnect-5.dll"], "LGPL-2.1-only")
            self.assertEqual(files["./libbrotlicommon.dll"], "NOASSERTION")
            self.assertEqual(files["./swiftCore.dll"], "Apache-2.0 WITH Swift-exception")
            self.assertEqual(files["./_FoundationICU.dll"], "Apache-2.0 WITH Swift-exception AND Unicode-3.0")

    def test_source_candidate_hash_and_mirror(self):
        checksum = "a" * 64
        recipe = f'  url "https://example.test/source.tar.gz"\n  mirror "https://mirror.example.test/source.tar.gz"\n  mirror "http://legacy.example.test/source.tar.gz"\n  sha256 "{checksum}"\n'
        self.assertEqual(list(candidates(recipe)), [(["https://example.test/source.tar.gz", "https://mirror.example.test/source.tar.gz"], checksum)])


if __name__ == "__main__":
    unittest.main()
