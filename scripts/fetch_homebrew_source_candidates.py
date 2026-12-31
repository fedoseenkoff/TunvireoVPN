"""Fetch hash-pinned source candidates from recorded Homebrew formulae.

This is an evidence collection tool. A reviewer must establish that all
corresponding sources, resources, patches and build instructions are present.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import urlparse


def candidates(recipe):
    # Match literal HTTPS URLs followed by a literal SHA-256, with optional
    # mirrors. Formula DSL, interpolated URLs and VCS resources need review.
    pattern = re.compile(
        r'^([ \t]*)url "(https://[^"\n]+)"[^\n]*\n'
        r'((?:\1mirror "https?://[^"\n]+"[^\n]*\n)*)'
        r'\1sha256 "([0-9a-f]{64})"', re.MULTILINE
    )
    for match in pattern.finditer(recipe):
        _, url, mirrors, expected = match.groups()
        urls = [url] + re.findall(r'mirror "(https://[^"\n]+)"', mirrors)
        yield urls, expected


def fetch(urls, expected, target):
    if target.is_file() and hashlib.sha256(target.read_bytes()).hexdigest() == expected:
        return True
    partial = target.with_suffix(target.suffix + ".part")
    try:
        for url in urls:
            if subprocess.run(["curl", "--fail", "--location", "--silent", "--show-error",
                               "--proto", "=https", "--proto-redir", "=https",
                               "--max-time", "120", "--output", str(partial), url]).returncode:
                continue
            if hashlib.sha256(partial.read_bytes()).hexdigest() == expected:
                partial.replace(target)
                return True
        return False
    finally:
        partial.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("provenance", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    records = []
    for recipe in sorted(args.provenance.glob("homebrew/*/*/*.rb")):
        entries = list(candidates(recipe.read_text(encoding="utf-8")))
        if not entries:
            records.append({"recipe": str(recipe.relative_to(args.provenance)), "status": "manual review required"})
        for urls, expected in entries:
            name = Path(urlparse(urls[0]).path).name or "source"
            filename = expected + "-" + name
            obtained = fetch(urls, expected, args.output / filename)
            records.append({"recipe": str(recipe.relative_to(args.provenance)), "urls": urls,
                            "sha256": expected, "file": filename,
                            "status": "downloaded candidate" if obtained else "unavailable"})
    (args.output / "source-candidates.json").write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    if not records or any(r["status"] != "downloaded candidate" for r in records):
        raise SystemExit("Source candidate collection incomplete; inspect source-candidates.json")
    print("Downloaded source candidates. Correspondence and completeness still require review.")


if __name__ == "__main__":
    main()
