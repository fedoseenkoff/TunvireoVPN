#!/usr/bin/env python3
"""Allowlist-based hygiene checker for tests and bundled resources (PRIV-01..03, T49).

Prints ONLY (category, relative_path, line_number) — NEVER matched literals.
Contains zero real corporate values or replacement tables.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

ALLOWED_IPV4_PREFIXES = (
    "192.0.2.",
    "198.51.100.",
    "203.0.113.",
    "198.18.",
    "198.19.",
    "10.0.",
    "10.5.",
    "10.41.",
    "10.42.",
    "10.43.",
    "10.200.",
    "10.201.",
    "10.202.",
    "10.250.",
    "192.168.1.",
    "0.0.0.0",
    "127.0.0.1",
    "128.0.0.0",
    "255.",
)
ALLOWED_IPV4_EXACT = {
    "127.0.0.53",  # standard systemd-resolved local stub, never a real VPN endpoint
    "10",
    "10.0",
    "10.5",
    "10.42",
    "10.200",
    "10.201",
    "10.202",
    "10.250",
    "198.18",
    "198.19",
    "198.18.24",
    "192.0.2",
    "198.51.100",
    "203.0.113",
    "8.8.8.8",
    "1.1.1.1",
    "64.0.0.0",
    "192.0.0.0",
}
ALLOWED_DOMAINS_EXACT = {
    "example.test",
    "example.com",
    "example.org",
    "example.net",
    "example",
    "corp.example",
    "corp.example.test",
    "dept.corp.example",
    "dept.corp.example.test",
    "external.test",
    "vpn.example.test",
    "backup.example.test",
    "backup1.example.test",
    "backup2.example.test",
    "intranet.local",
    "local",
    "localhost",
    "unit01",
    "lab01.test",
    "apple.com",
    "developer.apple.com",
    "infradead.org",
}
ALLOWED_DOMAIN_SUFFIXES = (
    ".example.test",
    ".example.com",
    ".example.org",
    ".example.net",
    ".example",
    ".test",
)

RX_IPV4_FULL = re.compile(r"(?<![.\d])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![.\d])")
RX_IPV4_SHORT_CIDR = re.compile(r"(?<![.\d])(\d{1,3}\.\d{1,3}(?:\.\d{1,3})?)(?:/\d{1,2})(?![.\d])")
RX_IPV4_SHORT_QUOTED = re.compile(r'"(\d{1,3}\.\d{1,3}(?:\.\d{1,3})?)"')
RX_IPV6 = re.compile(r"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b")
RX_LOCAL_PATH = re.compile(r"/Users/[A-Za-z0-9._-]+")
RX_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
RX_PEM_KEY = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")
RX_DOMAIN = re.compile(r"(?<![A-Za-z0-9_.-])([A-Za-z0-9-]+\.(?:ru|su|local|corp|internal|lan|intra))(?![A-Za-z0-9_.-])", re.I)
RX_TEST_IDENT = re.compile(r"func\s+test[A-Za-z0-9_]*(?:Solar|Dept\d+|Tusken|Tc\d+)", re.I)


def is_allowed_ipv4(val: str) -> bool:
    return val in ALLOWED_IPV4_EXACT or val.startswith(ALLOWED_IPV4_PREFIXES)


def is_allowed_ipv6(val: str) -> bool:
    low = val.lower()
    return (
        low in ("::", "::1")
        or low.startswith("8000::")
        or low.startswith("2001:db8:")
        or low.startswith("fd00:")
        or low.startswith("fe80:")
    )


def is_allowed_domain(host: str) -> bool:
    low = host.lower()
    if low in ALLOWED_DOMAINS_EXACT:
        return True
    return any(low.endswith(suf) for suf in ALLOWED_DOMAIN_SUFFIXES)


def scan_text(text: str, rel_path: str) -> list[tuple[str, str, int]]:
    findings: list[tuple[str, str, int]] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        allow_invalid = "hygiene:allow-invalid" in line
        allow_dummy_secret = "hygiene:allow-dummy-secret" in line

        if RX_LOCAL_PATH.search(line):
            findings.append(("local_home_path", rel_path, line_no))
        if RX_EMAIL.search(line) and "@example." not in line:
            findings.append(("email_address", rel_path, line_no))
        if not allow_dummy_secret and RX_PEM_KEY.search(line):
            findings.append(("pem_private_key", rel_path, line_no))
        if RX_TEST_IDENT.search(line):
            findings.append(("non_synthetic_identifier", rel_path, line_no))

        if not allow_invalid:
            for m in RX_IPV4_FULL.finditer(line):
                octets = [int(g) for g in m.groups()]
                if all(o <= 255 for o in octets):
                    ip = m.group(0)
                    if not is_allowed_ipv4(ip):
                        findings.append(("unlisted_ipv4", rel_path, line_no))
            for m in RX_IPV4_SHORT_CIDR.finditer(line):
                if not is_allowed_ipv4(m.group(1)):
                    findings.append(("unlisted_ipv4_shorthand", rel_path, line_no))
            for m in RX_IPV4_SHORT_QUOTED.finditer(line):
                tok = m.group(1)
                low = line.lower()
                if not is_allowed_ipv4(tok) and not any(
                    k in low for k in ("version", "libopenconnect", "fake-", "macos")
                ):
                    findings.append(("unlisted_ipv4_shorthand", rel_path, line_no))
            for m in RX_IPV6.finditer(line):
                tok = m.group(0)
                if "::" in tok and not is_allowed_ipv6(tok):
                    findings.append(("unlisted_ipv6", rel_path, line_no))

        for m in RX_DOMAIN.finditer(line):
            if not is_allowed_domain(m.group(1)):
                findings.append(("unlisted_domain", rel_path, line_no))
    return findings


def main() -> int:
    repo = Path(__file__).resolve().parent.parent
    scan_roots = [
        repo / "Tests",
        repo / "Sources" / "TunvireoVPNCore" / "Resources",
    ]
    all_findings: list[tuple[str, str, int]] = []
    for root in scan_roots:
        if not root.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
            for fname in sorted(filenames):
                if not fname.endswith((".swift", ".strings", ".plist", ".json", ".txt", ".md")):
                    continue
                fpath = Path(dirpath) / fname
                rel = str(fpath.relative_to(repo))
                try:
                    content = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                all_findings.extend(scan_text(content, rel))

    if all_findings:
        print(f"Hygiene check FAILED: {len(all_findings)} finding(s)")
        for cat, rel, line_no in all_findings:
            print(f"  [{cat}] {rel}:{line_no}")
        return 1

    print("Hygiene check OK: 0 findings")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
