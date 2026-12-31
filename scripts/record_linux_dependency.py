"""Record the original bytes of each bundled Linux runtime library."""

import argparse
import json
from pathlib import Path
import shutil

from package_licenses import digest


def record_dependency(source, packaged_name, destination, receipt=None):
    checksum = digest(source, "sha256")
    entry = {"file": packaged_name, "original_sha256": checksum}
    if receipt is not None:
        data = json.loads(receipt.read_text(encoding="utf-8"))
        expected = data["runtime_files"].get(packaged_name)
        library_root = receipt.parent / "usr/lib/swift/linux"
        if (not source.resolve().is_relative_to(library_root.resolve()) or expected != checksum):
            raise SystemExit(f"Runtime library differs from the verified Swift toolchain: {packaged_name}")
        entry.update(toolchain_version=data["version"], archive_sha256=data["archive_sha256"])
        destination.mkdir(parents=True, exist_ok=True)
        shutil.copy2(receipt, destination / "toolchain-receipt.json")
        notices = receipt.parent / "tunvireo-toolchain-notices"
        if notices.is_dir():
            target = destination / "toolchain-notices"
            if not target.exists():
                shutil.copytree(notices, target)
    else:
        entry["provenance"] = "unverified local toolchain"
    records = destination / "files"
    records.mkdir(parents=True, exist_ok=True)
    (records / (packaged_name + ".json")).write_text(json.dumps(entry, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("packaged_name")
    parser.add_argument("destination", type=Path)
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    record_dependency(args.source, args.packaged_name, args.destination, args.receipt)


if __name__ == "__main__":
    main()
