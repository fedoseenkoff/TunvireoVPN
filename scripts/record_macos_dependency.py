"""Preserve evidence from the exact Homebrew keg used by a package build."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil


def record_dependency(source: Path, packaged_name: str, destination: Path):
    source = source.resolve(strict=True)
    checksum = hashlib.sha256(source.read_bytes()).hexdigest()
    entry = {"file": packaged_name, "original_sha256": checksum}
    for parent in source.parents:
        receipt = parent / "INSTALL_RECEIPT.json"
        formula_dir = parent / ".brew"
        if receipt.is_file() and formula_dir.is_dir():
            name = parent.parent.name
            version = parent.name
            entry.update(package=name, version=version)
            target = destination / "homebrew" / name / version
            target.mkdir(parents=True, exist_ok=True)
            shutil.copy2(receipt, target / receipt.name)
            sbom = parent / "sbom.spdx.json"
            if sbom.is_file():
                shutil.copy2(sbom, target / sbom.name)
            for path in formula_dir.glob("*.rb"):
                shutil.copy2(path, target / path.name)
            for path in parent.iterdir():
                if path.is_file() and path.name.upper().startswith(
                    ("COPYING", "LICENSE", "LICENCE", "COPYRIGHT", "NOTICE", "AUTHORS")
                ):
                    shutil.copy2(path, target / path.name)
            break
    else:
        entry["provenance"] = "unverified custom prefix or resource"
    records = destination / "files"
    records.mkdir(parents=True, exist_ok=True)
    (records / (Path(packaged_name).name + ".json")).write_text(
        json.dumps(entry, indent=2) + "\n", encoding="utf-8"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("packaged_name")
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    record_dependency(args.source, args.packaged_name, args.destination)


if __name__ == "__main__":
    main()
