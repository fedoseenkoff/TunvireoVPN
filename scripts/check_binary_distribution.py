"""Require reviewed source bundles and exact dependency hashes before release."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

from source_bundle import assemble, require

from package_licenses import APPLICATION_FILES, digest

ROOT = Path(__file__).resolve().parents[1]
PLATFORMS = ("windows-x64", "macos-arm64", "linux-amd64", "linux-arm64")


def approved_review():
    status = json.loads((ROOT / "docs/binary-distribution-status.json").read_text(encoding="utf-8"))
    version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    if status["unresolved"] or status["approved_version"] != version:
        raise SystemExit(
            "Public binary distribution is suspended. See docs/license-source-manifest.md.\n"
            + "\n".join(status["unresolved"])
        )
    evidence = status["platforms"]
    if set(evidence) != set(PLATFORMS):
        raise SystemExit("Reviewed evidence required for all release platforms")
    for platform, item in evidence.items():
        if (not item["source_url"].startswith("https://")
                or not re.fullmatch(r"[0-9a-f]{64}", item["source_sha256"])
                or not item["dependencies"]
                or not item["source_files"]
                or set(item["licenses"]) != set(item["dependencies"])
                or not all(re.fullmatch(r"[0-9a-f]{64}", h) for h in item["source_files"].values())
                or not all(re.fullmatch(r"[0-9a-f]{64}", value) for value in item["dependencies"].values())):
            raise SystemExit(f"Invalid reviewed source evidence for {platform}")
    return evidence


def verify_dependencies(platform, reviewed, inventory_path, provenance_path):
    family = platform.split("-")[0]
    document = json.loads(inventory_path.read_text(encoding="utf-8"))
    actual = {}
    for entry in document["files"]:
        name = entry["fileName"].removeprefix("./")
        if name in APPLICATION_FILES[family]:
            continue
        if "licenses" in reviewed:
            require(entry.get("licenseConcluded") not in (None, "", "NONE", "NOASSERTION")
                    and entry["licenseConcluded"] == reviewed["licenses"].get(name),
                    f"Unexpected SPDX license: {name}")
        if name in actual:
            raise SystemExit(f"Duplicate inventory entry: {name}")
        if family in {"macos", "linux"}:
            # Relocation and signing change the staged hash. Match the exact
            # original library or script recorded before those operations.
            if provenance_path is None:
                raise SystemExit("Missing dependency provenance")
            record = json.loads((provenance_path / "files" / (Path(name).name + ".json")).read_text())
            if family == "linux" and not record.get("archive_sha256"):
                raise SystemExit(f"Unverified Linux runtime: {name}")
            checksum = record["original_sha256"]
        else:
            checksum = next(c["checksumValue"] for c in entry["checksums"] if c["algorithm"] == "SHA256")
        actual[name] = checksum
    if actual != reviewed["dependencies"]:
        raise SystemExit(f"Packaged dependencies differ from the approved source evidence ({platform})")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", choices=PLATFORMS)
    parser.add_argument("--inventory", type=Path)
    parser.add_argument("--provenance", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    evidence = approved_review()
    if not args.platform:
        return
    if not args.inventory or not args.output or not args.provenance:
        parser.error("--platform requires --inventory, --provenance and --output")
    reviewed = evidence[args.platform]
    verify_dependencies(args.platform, reviewed, args.inventory, args.provenance)
    args.output.mkdir(parents=True, exist_ok=True)
    target = args.output / f"third-party-sources-{args.platform}.tar.xz"
    with tempfile.TemporaryDirectory() as work:
        inputs = Path(work) / "inputs.tar.xz"
        subprocess.run(["curl", "--fail", "--location", "--proto", "=https", "--proto-redir", "=https",
                        "--retry", "3", "--max-time", "600", "--output", str(inputs), reviewed["source_url"]],
                       check=True)
        require(digest(inputs, "sha256") == reviewed["source_sha256"], f"Wrong source inputs: {args.platform}")
        assemble(args.platform, reviewed, args.provenance, inputs, target)
    print(f"Verified reviewed dependency hashes and source archive: {args.platform}")


if __name__ == "__main__":
    main()
