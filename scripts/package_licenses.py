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
SWIFT_RUNTIME_LICENSE = "Apache-2.0 WITH Swift-exception"
SWIFT_ICU_LICENSE = "Apache-2.0 WITH Swift-exception AND Unicode-3.0"


def digest(path, algorithm):
    checksum = hashlib.new(algorithm)
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(block)
    return checksum.hexdigest()


def linux_provenance_info(stage, relative):
    provenance = stage / "usr/share/doc/tunvireo-vpn/DependencyProvenance/files" / (Path(relative).name + ".json")
    if not provenance.is_file():
        return "NOASSERTION", None
    record = json.loads(provenance.read_text(encoding="utf-8"))
    if record.get("toolchain_version") != "6.4.3" or not record.get("archive_sha256"):
        return "NOASSERTION", None
    name = Path(relative).name
    if name == "lib_FoundationICU.so":
        sources = "swift-foundation-icu and ICU 76.1"
        license_id = SWIFT_ICU_LICENSE
    elif name.startswith("libFoundation"):
        sources = "swift-corelibs-foundation, swift-foundation and their build dependencies"
        license_id = SWIFT_RUNTIME_LICENSE
    elif name == "libBlocksRuntime.so":
        sources = "swift-corelibs-blocksruntime"
        license_id = SWIFT_RUNTIME_LICENSE
    elif name in {"libdispatch.so", "libswiftDispatch.so"}:
        sources = "swift-corelibs-libdispatch and Swift"
        license_id = SWIFT_RUNTIME_LICENSE
    elif name in {"libswift_RegexParser.so", "libswift_StringProcessing.so"}:
        sources = "swift-experimental-string-processing and Swift"
        license_id = SWIFT_RUNTIME_LICENSE
    elif name.startswith("libswift"):
        sources = "Swift runtime"
        license_id = SWIFT_RUNTIME_LICENSE
    else:
        return "NOASSERTION", None
    comment = (f"Input matched the GPG-verified Swift 6.4.3 toolchain (archive SHA-256 "
               f"{record['archive_sha256']}); original SHA-256 {record['original_sha256']}. "
               f"Source components: {sources}. See included licenses/swift-6.4.3 and DependencyProvenance.")
    return license_id, comment


def macos_provenance_info(stage, relative, path):
    provenance_root = stage / "Resources/Legal/DependencyProvenance"
    record_path = provenance_root / "files" / (Path(relative).name + ".json")
    if not record_path.is_file():
        return "NOASSERTION", None
    record = json.loads(record_path.read_text(encoding="utf-8"))
    original_sha = record.get("original_sha256")
    if Path(relative).name == "vpnc-script":
        header = path.read_text(encoding="utf-8", errors="replace")[:4096]
        if "GNU General Public License" in header and "version 2" in header:
            comment = (f"Packaged vpnc-script; original SHA-256 {original_sha}. "
                       "See included licenses/GPL-2.0-only.txt and DependencyProvenance.")
            return "GPL-2.0-or-later", comment
        return "NOASSERTION", None
    package = record.get("package")
    version = record.get("version")
    if not package or not version:
        return "NOASSERTION", None
    keg_sbom = provenance_root / "homebrew" / package / version / "sbom.spdx.json"
    if not keg_sbom.is_file():
        return "NOASSERTION", None
    sbom = json.loads(keg_sbom.read_text(encoding="utf-8"))
    packages = sbom.get("packages") or []
    concluded = packages[0].get("licenseConcluded") if packages else None
    if not concluded or concluded == "NOASSERTION":
        return "NOASSERTION", None
    comment = (f"Homebrew {package} {version}; original SHA-256 {original_sha}. "
               f"License concluded from keg SBOM under DependencyProvenance/homebrew/{package}/{version}/.")
    return concluded, comment


def windows_provenance_info(stage, relative, sha256):
    name = Path(relative).name
    legal = stage / "Legal"
    provenance_path = legal / "DependencyProvenance/windows-provenance.json"
    if provenance_path.is_file():
        data = json.loads(provenance_path.read_text(encoding="utf-8"))
        dll_entry = (data.get("dlls") or {}).get(name)
        if dll_entry and dll_entry.get("sha256", "").lower() == sha256.lower():
            spdx = dll_entry.get("spdx_license") or "NOASSERTION"
            pkg = dll_entry.get("package", "unknown")
            ver = dll_entry.get("version", "unknown")
            src = dll_entry.get("source_url", "")
            comment = (f"Controlled source-build provenance: {pkg} {ver}"
                       + (f" ({src})" if src else "")
                       + ". See Legal/DependencyProvenance/.")
            return spdx, comment
    swift_ver_path = legal / "swift-version.txt"
    if swift_ver_path.is_file():
        swift_ver = swift_ver_path.read_text(encoding="utf-8", errors="replace")
        if "Swift version 6.4.4 (swift-6.4.4-RELEASE)" in swift_ver:
            if name == "_FoundationICU.dll":
                return (SWIFT_ICU_LICENSE,
                        "Swift 6.4.4 runtime component; see licenses/swift-6.4.4/README.md and licenses/swift-6.4.3/ICU-76.1-LICENSE.txt.")
            if (name in {"BlocksRuntime.dll", "dispatch.dll"}
                    or name.startswith(("Foundation", "swift"))):
                return (SWIFT_RUNTIME_LICENSE,
                        "Swift 6.4.4 runtime component; see licenses/swift-6.4.4/README.md.")
    return "NOASSERTION", None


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
        comment = None
        if relative in APPLICATION_FILES[platform]:
            license_id = "MIT"
            copyright_text = "Copyright (c) 2026-2027 fedoseenkoff"
        elif name == "wintun.dll" and sha256 == WINTUN_SHA256:
            license_id = "LicenseRef-Wintun-Prebuilt-0.14.1"
            wintun_verified = True
            _, comment = windows_provenance_info(stage, relative, sha256)
        elif platform == "linux":
            license_id, comment = linux_provenance_info(stage, relative)
        elif platform == "macos":
            license_id, comment = macos_provenance_info(stage, relative, path)
        elif platform == "windows":
            license_id, comment = windows_provenance_info(stage, relative, sha256)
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
    (destination / "swift-version.txt").write_text(
        subprocess.check_output(["swift", "--version"], text=True), encoding="utf-8"
    )
    if args.platform == "windows":
        vendor_oc = ROOT / "Vendor/windows/openconnect"
        shutil.copy2(vendor_oc / "SHA256SUMS.txt", destination / "windows-dependency-inputs.txt")
        prov_dir = destination / "DependencyProvenance"
        prov_dir.mkdir(parents=True, exist_ok=True)
        for name, target_name in (
            ("provenance.json", "windows-provenance.json"),
            ("transitive-msys2-sources.txt", "transitive-msys2-sources.txt"),
            ("transitive-msys2-source-checks.txt", "transitive-msys2-source-checks.txt"),
        ):
            src = vendor_oc / name
            if src.is_file():
                shutil.copy2(src, prov_dir / target_name)
        vendor_licenses = vendor_oc / "licenses"
        if vendor_licenses.is_dir():
            shutil.copytree(vendor_licenses, prov_dir / "licenses", dirs_exist_ok=True)
    (destination / "SBOM.spdx.json").write_text(
        json.dumps(inventory(stage, args.platform), indent=2) + "\n", encoding="utf-8")
    if args.platform != "windows":
        for path in destination.rglob("*"):
            path.chmod(0o755 if path.is_dir() else 0o644)
        destination.chmod(0o755)
    print(f"License materials and binary inventory: {destination}")


if __name__ == "__main__":
    main()
