#!/usr/bin/env bash
set -euo pipefail

# Step 1 verification script for a clean Ubuntu 26.04 LTS VM (amd64).
# Checks system dependencies, Swift toolchain, libopenconnect API, build, and tests.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

echo "=== Host environment ==="
uname -a
cat /etc/os-release || true
swift --version

echo "=== Checking pkg-config packages ==="
for pkg in openconnect gtk4 gio-2.0 glib-2.0 libsecret-1 polkit-gobject-1; do
    printf "  %-20s " "${pkg}"
    pkg-config --modversion "${pkg}"
done

echo "=== Checking required libopenconnect symbols ==="
python3 - <<'PY'
import subprocess
cflags = subprocess.check_output(["pkg-config", "--cflags", "openconnect"], text=True).split()
src = """
#include <openconnect.h>
int main(void) {
    (void)openconnect_get_version();
    (void)openconnect_get_ip_info;
    (void)openconnect_setup_cmd_pipe;
    (void)openconnect_set_reconnected_handler;
    return 0;
}
"""
subprocess.run(["clang", "-x", "c", "-", "-fsyntax-only"] + cflags, input=src, text=True, check=True)
print("  libopenconnect API check OK")
PY

echo "=== Running hygiene check ==="
cd "${REPO_ROOT}"
python3 scripts/check_test_hygiene.py

echo "=== Building Linux targets ==="
swift build -Xswiftc -strict-concurrency=complete

echo "=== Running cross-platform tests ==="
swift test -Xswiftc -strict-concurrency=complete

echo "Ubuntu Step 1-2 verification completed OK."
