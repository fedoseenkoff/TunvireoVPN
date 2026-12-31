"""Regression checks for the binary distribution evidence gate."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from check_binary_distribution import approved_review, verify_dependencies
from fetch_homebrew_source_candidates import candidates
from record_linux_dependency import record_dependency
from package_licenses import digest, inventory


class DistributionReviewTests(unittest.TestCase):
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

    def test_source_candidate_hash_and_mirror(self):
        checksum = "a" * 64
        recipe = f'  url "https://example.test/source.tar.gz"\n  mirror "https://mirror.example.test/source.tar.gz"\n  mirror "http://legacy.example.test/source.tar.gz"\n  sha256 "{checksum}"\n'
        self.assertEqual(list(candidates(recipe)), [(["https://example.test/source.tar.gz", "https://mirror.example.test/source.tar.gz"], checksum)])


if __name__ == "__main__":
    unittest.main()
