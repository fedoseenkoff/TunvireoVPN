"""Validate the single source version used by every package."""
from pathlib import Path
import re

root = Path(__file__).resolve().parents[1]
version = (root / "VERSION").read_text(encoding="utf-8").strip()
if not re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", version):
    raise SystemExit("VERSION must contain three numeric components")
major, minor, patch = map(int, version.split("."))
if major > 255 or minor > 255 or patch > 65535:
    raise SystemExit("VERSION exceeds the Windows Installer version component limits")
print("Release metadata OK:", version)
