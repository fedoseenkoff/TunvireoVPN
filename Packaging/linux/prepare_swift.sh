#!/usr/bin/env bash
# Install a fresh, signature-verified Swift toolchain for Ubuntu 24.04 CI.
set -euo pipefail

version=6.4.3
fingerprint=52BB7E3DE28A71BE22EC05FFEF80A866B47A981F
case "$(dpkg --print-architecture)" in
    amd64) distro=ubuntu2404; suffix=ubuntu24.04 ;;
    arm64) distro=ubuntu2404-aarch64; suffix=ubuntu24.04-aarch64 ;;
    *) echo "Unsupported Swift architecture" >&2; exit 1 ;;
esac
. /etc/os-release
[[ "$ID" == ubuntu && "$VERSION_ID" == 24.04 ]]
install_dir="${1:?Provide a new toolchain directory}"
mkdir -p "$(dirname "$install_dir")"
mkdir "$install_dir"
install_dir="$(cd "$install_dir" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
archive="swift-${version}-RELEASE-${suffix}.tar.gz"
url="https://download.swift.org/swift-${version}-release/${distro}/swift-${version}-RELEASE/${archive}"
fetch() {
    curl --fail --location --silent --show-error --retry 3 --max-time 900 \
        --proto '=https' --proto-redir '=https' --output "$2" "$1"
}
# A CDN error page can arrive with HTTP 200. Retry only the download and
# parsing, never accept a different signing key or bypass verification.
for host in www.swift.org swift.org www.swift.org; do
    if fetch "https://$host/keys/release-key-swift-6.x.asc" "$work/key.asc" &&
       gpg --batch --show-keys "$work/key.asc" >/dev/null 2>&1; then
        break
    fi
    echo "Invalid Swift release key response from $host" >&2
    rm -f "$work/key.asc"
    sleep 3
done
[[ -s "$work/key.asc" ]] || { echo "No readable Swift release key" >&2; exit 1; }
gpg --batch --import "$work/key.asc"
# Check the primary key, not merely a user ID or short key ID.
actual="$(gpg --batch --with-colons --list-keys | awk -F: '$1 == "pub" {p=1; next} p && $1 == "fpr" {print $10; p=0}')"
[[ "$actual" == "$fingerprint" ]]
fetch "$url.sig" "$work/archive.sig"
fetch "$url" "$work/$archive"
gpg --batch --verify "$work/archive.sig" "$work/$archive"
sha256="$(sha256sum "$work/$archive" | cut -d ' ' -f1)"
tar -xzf "$work/$archive" --strip-components=1 -C "$install_dir"
python3 - "$install_dir" "$version" "$url" "$sha256" "$fingerprint" <<'PY'
import hashlib
import json
import shutil
from pathlib import Path
import sys

root = Path(sys.argv[1])
version, url, archive_sha256, signing_key = sys.argv[2:]
libraries = {}
for path in sorted((root / "usr/lib/swift/linux").glob("*.so*")):
    if path.is_file():
        with path.open("rb") as stream:
            libraries[path.name] = hashlib.file_digest(stream, "sha256").hexdigest()
if not libraries:
    raise SystemExit("No Swift runtime libraries found")
# Preserve notices shipped in the verified toolchain, including component-specific
# documents. Paths remain relative to the extracted distribution.
notices = root / "tunvireo-toolchain-notices"
notice_hashes = {}
for directory in (root, root / "usr", root / "usr/share", root / "usr/lib/swift"):
    if not directory.is_dir():
        continue
    candidates = directory.rglob("*") if directory.name in {"share", "swift"} else directory.iterdir()
    for path in candidates:
        if (not path.is_file() or path.is_symlink() or not path.name.upper().startswith(
            ("LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE", "THIRDPARTYNOTICE", "CONTRIBUTORS")
        )):
            continue
        relative = path.relative_to(root)
        target = notices / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
        with path.open("rb") as stream:
            notice_hashes[relative.as_posix()] = hashlib.file_digest(stream, "sha256").hexdigest()
(root / "tunvireo-swift-receipt.json").write_text(json.dumps({
    "version": version,
    "url": url,
    "archive_sha256": archive_sha256,
    "signing_key_fingerprint": signing_key,
    "runtime_files": libraries,
    "notice_files": notice_hashes,
}, indent=2) + "\n")
PY
if [[ -n "${GITHUB_PATH:-}" ]]; then
    printf '%s\n' "$install_dir/usr/bin" >> "$GITHUB_PATH"
    printf 'TUNVIREO_SWIFT_RECEIPT=%s\n' "$install_dir/tunvireo-swift-receipt.json" >> "$GITHUB_ENV"
else
    printf 'Toolchain installed in %s\n' "$install_dir"
fi
"$install_dir/usr/bin/swift" --version
