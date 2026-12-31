"""Regression checks for the binary distribution evidence gate."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from check_binary_distribution import approved_review, verify_dependencies
from fetch_homebrew_source_candidates import candidates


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

    def test_source_candidate_hash_and_mirror(self):
        checksum = "a" * 64
        recipe = f'  url "https://example.test/source.tar.gz"\n  mirror "https://mirror.example.test/source.tar.gz"\n  mirror "http://legacy.example.test/source.tar.gz"\n  sha256 "{checksum}"\n'
        self.assertEqual(list(candidates(recipe)), [(["https://example.test/source.tar.gz", "https://mirror.example.test/source.tar.gz"], checksum)])


if __name__ == "__main__":
    unittest.main()
