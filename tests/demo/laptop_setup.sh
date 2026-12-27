#!/usr/bin/env bash
# One-time setup of the laptop that plays the attacker in the demo.
# Same role as the attacker machine in the measurements: cabled to the
# Pi's eth0, address 192.168.100.1/24 on that cable.
#
#   ./laptop_setup.sh            install tools, configure the wired card
#   ./laptop_setup.sh <iface>    same, for a given wired interface
#
# Needs NetworkManager (default on Fedora and Ubuntu desktops) and sudo.
set -euo pipefail

if command -v dnf >/dev/null; then
    sudo dnf install -y nmap hping3 nmap-ncat jq tmux
elif command -v apt-get >/dev/null; then
    sudo apt-get update && sudo apt-get install -y nmap hping3 netcat-openbsd jq tmux
else
    echo "install nmap, hping3, netcat, jq and tmux with your package manager" >&2; exit 1
fi

IF=${1:-$(nmcli -t -f DEVICE,TYPE device | awk -F: '$2=="ethernet"{print $1; exit}')}
[ -n "$IF" ] || { echo "no wired interface found; pass its name" >&2; exit 1; }

# Static address on the cable only: no gateway, no DNS, so internet traffic
# keeps using Wi-Fi.
sudo nmcli connection delete iotgw-cable >/dev/null 2>&1 || true
sudo nmcli connection add type ethernet ifname "$IF" con-name iotgw-cable \
    ipv4.method manual ipv4.addresses 192.168.100.1/24 ipv4.never-default yes \
    ipv6.method disabled
sudo nmcli connection up iotgw-cable || echo "plug the cable in, then: nmcli connection up iotgw-cable"

chmod +x "$(dirname "$0")"/*.sh "$(dirname "$0")/dashboard.py"
cat <<EOF

Done: $IF = 192.168.100.1/24 (connection "iotgw-cable").
Check with the Pi powered on:   ping -c 2 192.168.100.3
The Pi accepts SSH keys only, so this laptop's key must be added to the Pi
from a machine that already has access (see tests/demo/README.md).
EOF
