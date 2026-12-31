#!/usr/bin/env bash
# Test packaging in an isolated Ubuntu userland, without starting VPN services.
set -euo pipefail
package="$(realpath "${1:?Provide the DEB package}")"
[[ -f "$package" ]]
docker run --rm --mount "type=bind,source=${package},target=/tmp/tunvireo.deb,readonly" \
    ubuntu:24.04 bash -euo pipefail -c '
        export DEBIAN_FRONTEND=noninteractive
        printf "#!/bin/sh\nexit 101\n" > /usr/sbin/policy-rc.d
        chmod 755 /usr/sbin/policy-rc.d
        apt-get update -qq
        # Minimal container images can exclude /usr/share/doc during dpkg unpacking.
        apt-get install -y --no-install-recommends \
            -o Dpkg::Options::=--path-include=/usr/share/doc/tunvireo-vpn \
            -o "Dpkg::Options::=--path-include=/usr/share/doc/tunvireo-vpn/*" /tmp/tunvireo.deb
        dpkg-query -W -f="\${Status}\n" tunvireo-vpn | grep -Fx "install ok installed"
        for binary in /usr/bin/tunvireo-vpn /usr/libexec/tunvireo-vpn/TunvireoVPNLinuxHelper; do
            echo "Checking loader: $binary"
            dependencies="$(ldd "$binary")"
            if grep -F "not found" <<< "$dependencies"; then exit 1; fi
        done
        for file in SBOM.spdx.json DependencyProvenance/toolchain-receipt.json; do
            if [[ ! -f "/usr/share/doc/tunvireo-vpn/$file" ]]; then
                echo "Missing installed audit file: $file" >&2
                dpkg-deb -c /tmp/tunvireo.deb | grep -F "$file" || true
                exit 1
            fi
        done
        dpkg --remove tunvireo-vpn
        test ! -e /usr/bin/tunvireo-vpn
        echo "Clean Ubuntu package installation/removal and loader checks passed (services suppressed)"
    '
