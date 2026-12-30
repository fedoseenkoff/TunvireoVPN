#!/usr/bin/env bash
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -r -- "$work"' EXIT

cc $(pkg-config --cflags gio-2.0 gdk-pixbuf-2.0) -I"$repo/Sources/CLinuxGTK" \
    "$repo/Tests/LinuxTraySmoke/tray_smoke.c" "$repo/Sources/CLinuxGTK/linux_tray.c" \
    $(pkg-config --libs gio-2.0 gdk-pixbuf-2.0) -o "$work/tray-smoke"

dbus-run-session -- bash -c '
    set -e
    "$1" watcher &
    watcher=$!
    trap "kill $watcher 2>/dev/null || true" EXIT
    gdbus wait --session --timeout=5 org.kde.StatusNotifierWatcher
    "$1" "$2"
    wait "$watcher"
' bash "$work/tray-smoke" "$repo/Packaging/linux/com.fedoseenkoff.TunvireoVPN.png"
