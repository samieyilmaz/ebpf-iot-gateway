#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Turn a Raspberry Pi with a finished build (build/gateway) into the appliance:
# install iotgwd as a boot service, pin NTP and restrict SSH.
# Run on the Pi: sudo deploy/appliance/install_service.sh
# The service starts at the next boot (nothing is started now).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
[ -x "$ROOT/build/gateway/iotgwd" ] || { echo "build first (build/gateway)" >&2; exit 1; }
[ -n "$(find /home/"${SUDO_USER:-nobody}"/.ssh/authorized_keys -size +0 2>/dev/null)" ] || {
    echo "no SSH key installed for ${SUDO_USER:-?}; refusing to disable passwords" >&2; exit 1; }

cmake --install "$ROOT/build/gateway" --prefix /usr/local >/dev/null
install -m 644 "$ROOT/deploy/appliance/iotgwd.service" "$ROOT/deploy/appliance/iotgwd-bootlock.service" \
    "$ROOT/deploy/appliance/iotgwd-bootlock-release.service" "$ROOT/deploy/appliance/iotgwd-bootlock-release.timer" \
    /etc/systemd/system/
install -D -m 644 "$ROOT/deploy/appliance/bootlock.nft" /etc/iotgw/bootlock.nft
nft -c -f /etc/iotgw/bootlock.nft
install -D -m 644 "$ROOT/deploy/appliance/timesyncd-iotgw.conf" /etc/systemd/timesyncd.conf.d/iotgw.conf
install -m 644 "$ROOT/deploy/appliance/sshd-iotgw.conf" /etc/ssh/sshd_config.d/10-iotgw.conf
sshd -t || { rm /etc/ssh/sshd_config.d/10-iotgw.conf; echo "bad sshd config" >&2; exit 1; }
systemctl reload ssh
systemctl restart systemd-timesyncd
systemctl daemon-reload
systemctl enable iotgwd iotgwd-bootlock
echo "installed; iotgwd starts at the next boot"
