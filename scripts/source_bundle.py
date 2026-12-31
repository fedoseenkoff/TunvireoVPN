"""Combine pinned source inputs with the actual staged notices and provenance."""
import hashlib
import json
from pathlib import Path
import tarfile
import tempfile

from package_licenses import ROOT, digest


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def verify_notices(legal):
    notices = json.loads((ROOT / "docs/binary-distribution-status.json").read_text())["notices"]
    require(notices and set(notices) == {p.relative_to(ROOT / "licenses").as_posix()
                                        for p in (ROOT / "licenses").rglob("*") if p.is_file()},
            "Unreviewed notice list")
    for name, checksum in notices.items():
        staged = legal / "licenses" / name
        require(staged.is_file() and digest(staged, "sha256") == checksum,
                f"Missing or changed notice: {staged}")
    for name in ("NOTICE", "LICENSE"):
        require((legal / name).read_bytes() == (ROOT / name).read_bytes(), f"Changed {name}")


def verify_windows(data, reviewed):
    manifest = json.loads((ROOT / "Packaging/windows/dependencies/msys2-source-manifest.json").read_text())
    packages = {**manifest["built_from_source"], **manifest["prebuilt_verified"],
                **manifest["msys2_transitive_packages"]}
    dlls = data["dlls"]
    require(set(dlls) == {n for pkg in packages.values() for n in pkg["dlls"]},
            "Incomplete Windows provenance")
    for package, spec in packages.items():
        for name in spec["dlls"]:
            record = dlls[name]
            require(record["sha256"] == reviewed["dependencies"][name]
                    and record["package"] == package
                    and record["version"] == spec.get("version", spec.get("baseline_version"))
                    and record["spdx_license"] == spec["spdx_license"] == reviewed["licenses"][name],
                    f"Windows provenance mismatch: {name}")
            if package == "wintun":
                require(record["sha256"] == spec["dlls"][name], "Unexpected Wintun binary")
            else:
                source = record["source_url"].split("/")[-1]
                require(source in reviewed["source_files"] and
                        (package.startswith("mingw-") or
                         reviewed["source_files"][source] == spec["source_sha256"]),
                        f"Unreviewed source for {name}")


def verify_evidence(platform, reviewed, provenance):
    if platform == "windows-x64":
        verify_windows(json.loads((provenance / "windows-provenance.json").read_text()), reviewed)
    elif platform.startswith("linux"):
        receipt = json.loads((provenance / "toolchain-receipt.json").read_text())
        require(receipt["archive_sha256"] == reviewed["toolchain_sha256"], "Unexpected Swift archive")
        for path, checksum in reviewed["dependencies"].items():
            require(receipt["runtime_files"][Path(path).name] == checksum, f"Swift mismatch: {path}")
        require(receipt["notice_files"], "No Swift notices")
        for path, checksum in receipt["notice_files"].items():
            require(digest(provenance / "toolchain-notices" / path, "sha256") == checksum,
                    f"Swift notice mismatch: {path}")
    else:
        for path, checksum in reviewed["dependencies"].items():
            if path == "Resources/vpnc-script":
                require(reviewed["source_files"][checksum + "-vpnc-script"] == checksum, "vpnc-script mismatch")
                continue
            record = json.loads((provenance / "files" / (Path(path).name + ".json")).read_text())
            package = record["package"]
            recipe = provenance / "homebrew" / package / record["version"] / (package + ".rb")
            require(digest(recipe, "sha256") == reviewed["recipes"][package], f"Changed recipe: {package}")


def read_sources(archive, prefix, expected, destination):
    found = set()
    with tarfile.open(archive, "r|xz") as bundle:
        for member in bundle:
            if not member.name.startswith(prefix) or member.isdir():
                continue
            name = member.name[len(prefix):]
            # BSD tar may include AppleDouble sidecars. Never copy them.
            if name.startswith("._") and name[2:] in expected:
                continue
            require(member.isfile() and name in expected and name not in found
                    and "/" not in name and "\\" not in name and ":" not in name
                    and 0 < member.size <= 256 * 1024**2, f"Invalid source member: {name}")
            target = destination / name
            with bundle.extractfile(member) as src, target.open("xb") as out:
                while chunk := src.read(1024 * 1024):
                    out.write(chunk)
            require(digest(target, "sha256") == expected[name], f"Changed source: {name}")
            found.add(name)
    require(found and found == set(expected), f"Missing sources: {set(expected) - found}")


def assemble(platform, reviewed, provenance, inputs, output):
    legal = provenance.parent
    verify_notices(legal)
    verify_evidence(platform, reviewed, provenance)
    prefix = "third-party-sources-" + platform
    with tempfile.TemporaryDirectory() as work:
        sources = Path(work)
        read_sources(inputs, prefix + "/sources/", reviewed["source_files"], sources)
        files = {"sources/" + p.name: p for p in sources.iterdir()}
        for name in ("licenses", "DependencyProvenance"):
            for p in (legal / name).rglob("*"):
                if p.is_file():
                    files[p.relative_to(legal).as_posix()] = p
        for name in ("NOTICE", "LICENSE", "license-source-manifest.md", "third-party-licenses.md",
                     "artwork-provenance.md", "swift-version.txt"):
            files[name] = legal / name
        if platform == "windows-x64":
            base = ROOT / "Packaging/windows"
            for name, checksum in reviewed["build_files"].items():
                files["Packaging/windows/" + name] = base / name
                content = (base / name).read_bytes().replace(b"\r\n", b"\n")
                require(hashlib.sha256(content).hexdigest() == checksum, f"Changed Windows build input: {name}")
        with tarfile.open(output, "w:xz", preset=1) as bundle:
            for name, path in sorted(files.items()):
                require(path.is_file() and not path.is_symlink(), f"Missing or linked file: {path}")
                bundle.add(path, prefix + "/" + name, recursive=False)
        with tarfile.open(output, "r|xz") as bundle:
            for member in bundle:
                name = member.name.removeprefix(prefix + "/")
                path = files.pop(name)
                with bundle.extractfile(member) as stream:
                    checksum = hashlib.sha256()
                    while chunk := stream.read(1024 * 1024):
                        checksum.update(chunk)
                require(checksum.hexdigest() == digest(path, "sha256"), f"Bundle mismatch: {name}")
        require(not files, f"Missing bundle entries: {list(files)}")
