"""Verify license documents and SHA-256 inventory of an extracted package."""
import argparse
import json
from pathlib import Path

from package_licenses import digest, inventory
from source_bundle import verify_notices


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", type=Path, required=True)
    parser.add_argument("--legal", type=Path, required=True)
    parser.add_argument("--platform", choices=("windows", "linux", "macos"), required=True)
    parser.add_argument("--inventory", type=Path, help="Final post-signing inventory")
    args = parser.parse_args()
    stage = args.stage.resolve(strict=True)
    legal = args.legal.resolve(strict=True)
    if not legal.is_relative_to(stage):
        parser.error("Legal directory must be inside the package")
    verify_notices(legal)
    for name in ("LICENSE", "NOTICE", "third-party-licenses.md",
                 "license-source-manifest.md", "artwork-provenance.md",
                 "licenses/LGPL-2.1-only.txt", "licenses/OpenConnect-notices.txt"):
        if not (legal / name).is_file():
            raise SystemExit(f"Missing legal file: {name}")
    document = json.loads((args.inventory or legal / "SBOM.spdx.json").read_text(encoding="utf-8"))
    if document.get("spdxVersion") != "SPDX-2.3":
        raise SystemExit("Unexpected SPDX version")
    expected = {}
    for file in document["files"]:
        name = file["fileName"]
        path = (stage / name).resolve(strict=True)
        if not path.is_relative_to(stage) or name in expected:
            raise SystemExit(f"Invalid inventory path: {name}")
        expected[name] = next(c["checksumValue"] for c in file["checksums"] if c["algorithm"] == "SHA256")
        if digest(path, "sha256") != expected[name]:
            raise SystemExit(f"Checksum mismatch: {name}")
    actual = {f["fileName"] for f in inventory(stage, args.platform)["files"]}
    if not expected or actual != set(expected):
        raise SystemExit("Binary inventory is empty or incomplete")
    print(f"Verified {len(expected)} binary files and required legal documents")


if __name__ == "__main__":
    main()
