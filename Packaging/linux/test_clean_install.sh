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
        apt-get install -y --no-install-recommends /tmp/tunvireo.deb
        dpkg-query -W -f="\${Status}\n" tunvireo-vpn | grep -Fx "install ok installed"
        for binary in /usr/bin/tunvireo-vpn /usr/libexec/tunvireo-vpn/TunvireoVPNLinuxHelper; do
            dependencies="$(ldd "$binary")"
            if grep -F "not found" <<< "$dependencies"; then exit 1; fi
        done
        test -f /usr/share/doc/tunvireo-vpn/SBOM.spdx.json
        test -f /usr/share/doc/tunvireo-vpn/DependencyProvenance/toolchain-receipt.json
        dpkg --remove tunvireo-vpn
        test ! -e /usr/bin/tunvireo-vpn
        echo "Clean Ubuntu package installation/removal and loader checks passed (services suppressed)"
    '
