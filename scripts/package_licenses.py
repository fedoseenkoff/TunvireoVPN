"""Install attribution and generate a per-file SPDX 2.3 inventory for a staged package."""

import argparse
import datetime
import hashlib
import json
import re
from pathlib import Path
import shutil
import subprocess
import uuid


ROOT = Path(__file__).resolve().parents[1]
APPLICATION_FILES = {
    "windows": {"TunvireoVPNWindows.exe", "TunvireoVPNWindowsHelper.exe"},
    "linux": {"usr/bin/tunvireo-vpn", "usr/libexec/tunvireo-vpn/TunvireoVPNLinuxHelper"},
    "macos": {"MacOS/TunvireoVPN", "MacOS/TunvireoVPNHelper"},
}
WINTUN_SHA256 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"


def digest(path, algorithm):
    checksum = hashlib.new(algorithm)
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(block)
    return checksum.hexdigest()


def linux_source_comment(stage, relative):
    provenance = stage / "usr/share/doc/tunvireo-vpn/DependencyProvenance/files" / (Path(relative).name + ".json")
    if not provenance.is_file():
        return None
    record = json.loads(provenance.read_text(encoding="utf-8"))
    if record.get("toolchain_version") != "6.4.3":
        return None
    name = Path(relative).name
    if name == "lib_FoundationICU.so":
        sources = "swift-foundation-icu and ICU 76.1"
    elif name.startswith("libFoundation"):
        sources = "swift-corelibs-foundation, swift-foundation and their build dependencies"
    elif name == "libBlocksRuntime.so":
        sources = "swift-corelibs-blocksruntime"
    elif name in {"libdispatch.so", "libswiftDispatch.so"}:
        sources = "swift-corelibs-libdispatch and Swift"
    elif name in {"libswift_RegexParser.so", "libswift_StringProcessing.so"}:
        sources = "swift-experimental-string-processing and Swift"
    elif name.startswith("libswift"):
        sources = "Swift runtime"
    else:
        return None
    return (f"Input matched the signature-verified Swift 6.4.3 toolchain; original SHA-256 "
            f"{record['original_sha256']}. Candidate source components: {sources}. "
            "See included licenses/swift-6.4.3 and DependencyProvenance. "
            "Complete per-binary license conclusion remains under review.")


def inventory(stage, platform, final_signed=False):
    files = []
    wintun_verified = False
    for path in sorted(stage.rglob("*")):
        if not path.is_file():
            continue
        name = path.name.lower()
        if not (name.endswith((".dll", ".exe", ".dylib")) or re.search(r"\.so(?:\.\d+)*$", name)
                or name in {"vpnc-script", "tunvireo-vpn", "tunvireovpn",
                            "tunvireovpnhelper", "tunvireovpnlinuxhelper"}):
            continue
        relative = path.relative_to(stage).as_posix()
        sha256 = digest(path, "sha256")
        license_id = "NOASSERTION"
        copyright_text = "NOASSERTION"
        if relative in APPLICATION_FILES[platform]:
            license_id = "MIT"
            copyright_text = "Copyright (c) 2026-2027 fedoseenkoff"
        if name == "wintun.dll" and sha256 == WINTUN_SHA256:
            license_id = "LicenseRef-Wintun-Prebuilt-0.14.1"
            wintun_verified = True
        entry = {
            "SPDXID": f"SPDXRef-File-{len(files) + 1}",
            "fileName": "./" + relative,
            "checksums": [
                {"algorithm": "SHA1", "checksumValue": digest(path, "sha1")},
                {"algorithm": "SHA256", "checksumValue": sha256},
            ],
            "licenseConcluded": license_id,
            "licenseInfoInFiles": ["NOASSERTION"],
            "copyrightText": copyright_text,
        }
        if platform == "linux":
            comment = linux_source_comment(stage, relative)
            if comment:
                entry["comment"] = comment
        files.append(entry)
    document = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"TunvireoVPN-{platform}-binary-inventory",
        "documentNamespace": f"urn:uuid:{uuid.uuid4()}",
        "creationInfo": {
            "created": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "creators": ["Tool: TunvireoVPN package_licenses.py"],
        },
        "documentComment": ("macOS inventory is captured before final bundle signing; "
                            "final main executable signature may change its checksum."
                            if platform == "macos" and not final_signed else "Inventory of binary files."),
        "files": files,
        "relationships": [
            {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
             "relatedSpdxElement": file["SPDXID"]} for file in files
        ],
    }
    if wintun_verified:
        document["hasExtractedLicensingInfos"] = [{
            "licenseId": "LicenseRef-Wintun-Prebuilt-0.14.1",
            "name": "Wintun 0.14.1 Prebuilt Binaries License",
            "extractedText": (ROOT / "licenses/Wintun-Prebuilt.txt").read_text(encoding="utf-8"),
            "seeAlsos": ["https://www.wintun.net/"],
        }]
    return document


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", type=Path, required=True)
    outputs = parser.add_mutually_exclusive_group(required=True)
    outputs.add_argument("--destination", type=Path)
    outputs.add_argument("--inventory-output", type=Path,
                         help="Write a final inventory without changing the staged package")
    parser.add_argument("--platform", choices=("windows", "linux", "macos"), required=True)
    args = parser.parse_args()
    stage = args.stage.resolve(strict=True)
    if args.inventory_output:
        output = args.inventory_output.resolve()
        if output.is_relative_to(stage):
            parser.error("final inventory must be outside the signed package")
        output.write_text(json.dumps(inventory(stage, args.platform, final_signed=True),
                                    indent=2) + "\n", encoding="utf-8")
        print(f"Final binary inventory: {output}")
        return
    destination = args.destination.resolve()
    if not destination.is_relative_to(stage):
        parser.error("destination must be inside the staged package")
    destination.mkdir(parents=True, exist_ok=True)
    for filename in ("LICENSE", "NOTICE"):
        shutil.copy2(ROOT / filename, destination / filename)
    for filename in ("third-party-licenses.md", "license-source-manifest.md", "artwork-provenance.md"):
        shutil.copy2(ROOT / "docs" / filename, destination / filename)
    shutil.copytree(ROOT / "licenses", destination / "licenses", dirs_exist_ok=True)
    # Record build provenance for subsequent review. The version identifies the
    # toolchain, but does not establish a corresponding-source archive.
    (destination / "swift-version.txt").write_text(
        subprocess.check_output(["swift", "--version"], text=True), encoding="utf-8"
    )
    # Preserve the original distributor's notice, even though its title is GPLv2.
    if args.platform == "windows":
        shutil.copy2(ROOT / "Vendor/windows/openconnect/LICENSE.txt",
                     destination / "openconnect-distributor-original.txt")
        shutil.copy2(ROOT / "Packaging/windows/dependencies/SHA256SUMS.txt",
                     destination / "windows-dependency-inputs.txt")
    (destination / "SBOM.spdx.json").write_text(
        json.dumps(inventory(stage, args.platform), indent=2) + "\n", encoding="utf-8")
    if args.platform != "windows":
        for path in destination.rglob("*"):
            path.chmod(0o755 if path.is_dir() else 0o644)
        destination.chmod(0o755)
    print(f"License materials and binary inventory: {destination}")


if __name__ == "__main__":
    main()
