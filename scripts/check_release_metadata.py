"""Verify that the source version and SwiftPM About resource agree."""
from pathlib import Path
import re

root = Path(__file__).resolve().parents[1]
version = (root / "VERSION").read_text(encoding="utf-8").strip()
resource = (root / "Sources/OpenConnectCore/Resources/AppVersion.txt").read_text(
    encoding="utf-8"
).strip()
if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) or version != resource:
    raise SystemExit("VERSION and AppVersion.txt must contain the same numeric version")
print("Release metadata OK:", version)
