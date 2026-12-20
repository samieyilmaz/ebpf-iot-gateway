#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Emulated test network on one machine (used by killchain.sh):
#
#   [ns iotgw-atk]  veth-atk --- veth-gw  [gateway, root ns]  veth-lan --- veth-iot  [ns iotgw-iot]
#    10.99.0.2..9                10.99.0.1                    10.98.0.1          10.98.0.2
#
# iotgwd is attached to veth-gw (the "WAN" side). The gateway routes between
# both sides, so traffic to the IoT namespace crosses the XDP filter.
#
# Usage: sudo tests/eval/testbed_netns.sh up|down|status
set -euo pipefail

ATK_NS=iotgw-atk
IOT_NS=iotgw-iot

up() {
    down 2>/dev/null || true
    ip netns add "$ATK_NS"
    ip netns add "$IOT_NS"

    ip link add veth-gw type veth peer name veth-atk
    ip link set veth-atk netns "$ATK_NS"
    ip addr add 10.99.0.1/24 dev veth-gw
    ip link set veth-gw up
    for i in 2 3 4 5 6 7 8 9; do
        ip -n "$ATK_NS" addr add "10.99.0.$i/24" dev veth-atk
    done
    ip -n "$ATK_NS" addr add 10.99.0.66/24 dev veth-atk  # inside example blocklists
    ip -n "$ATK_NS" link set veth-atk up
    ip -n "$ATK_NS" link set lo up
    ip -n "$ATK_NS" route add 10.98.0.0/24 via 10.99.0.1

    ip link add veth-lan type veth peer name veth-iot
    ip link set veth-iot netns "$IOT_NS"
    ip addr add 10.98.0.1/24 dev veth-lan
    ip link set veth-lan up
    ip -n "$IOT_NS" addr add 10.98.0.2/24 dev veth-iot
    ip -n "$IOT_NS" link set veth-iot up
    ip -n "$IOT_NS" link set lo up
    ip -n "$IOT_NS" route add default via 10.98.0.1

    # use xdp_mode: generic on veth-gw
    sysctl -qw net.ipv4.ip_forward=1
    echo "testbed up: attacker ns $ATK_NS (10.99.0.2-9), gateway veth-gw 10.99.0.1, iot ns $IOT_NS (10.98.0.2)"
}

down() {
    ip netns del "$ATK_NS" 2>/dev/null || true
    ip netns del "$IOT_NS" 2>/dev/null || true
    ip link del veth-gw 2>/dev/null || true
    ip link del veth-lan 2>/dev/null || true
}

status() {
    ip netns list | grep -E "$ATK_NS|$IOT_NS" || echo "testbed down"
}

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
case "${1:-}" in
    up) up ;;
    down) down; echo "testbed down" ;;
    status) status ;;
    *) echo "usage: $0 up|down|status" >&2; exit 2 ;;
esac
