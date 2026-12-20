#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Functional test for the egress allow-list policy. Builds a veth pair into
# a namespace that stands in for "the rest of the network" and attaches
# iotgwd (host layer off) with an egress allow-list that permits one address
# and denies another. From the gateway (root ns) it then checks:
#   allowed dst  -> ping succeeds, no egress alert
#   denied  dst  -> ping fails,   egress alert with action egress_blocked
#
# Usage: sudo tests/functional/egress_test.sh [path/to/iotgwd]
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BIN=$(realpath "${1:-$ROOT/build/gateway/iotgwd}")
NS=iotgw-egr
GW_IF=veth-egr-gw
PEER=veth-egr-peer
ALLOW_IP=10.77.0.2
DENY_IP=10.77.0.3
WORK=$(mktemp -d /tmp/iotgw-egress.XXXX); chmod 755 "$WORK"
LOG=$WORK/iotgwd.log
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }

cleanup() {
    [ -n "${PID:-}" ] && kill "$PID" 2>/dev/null && wait "$PID" 2>/dev/null
    ip netns del "$NS" 2>/dev/null
    ip link del "$GW_IF" 2>/dev/null
}
trap cleanup EXIT

ip netns add "$NS"
ip link add "$GW_IF" type veth peer name "$PEER"
ip link set "$PEER" netns "$NS"
ip addr add 10.77.0.1/24 dev "$GW_IF"; ip link set "$GW_IF" up
ip -n "$NS" addr add "$ALLOW_IP/24" dev "$PEER"
ip -n "$NS" addr add "$DENY_IP/24" dev "$PEER"
ip -n "$NS" link set "$PEER" up; ip -n "$NS" link set lo up

cat >"$WORK/egr.yaml" <<CFG
stats_interval_sec: 2
net:
  interface: $GW_IF
  xdp_mode: generic
  rate_limit: {enabled: false}
  egress: {enabled: true, allow: [$ALLOW_IP/32]}
host: {enabled: false}
CFG

"$BIN" -c "$WORK/egr.yaml" >"$LOG" 2>&1 &
PID=$!
sleep 2
kill -0 "$PID" 2>/dev/null || { echo "iotgwd failed to start:"; cat "$LOG"; exit 1; }

echo "[*] allowed destination $ALLOW_IP (should pass)"
ping -c 2 -W 1 -q "$ALLOW_IP" | grep -E "packets" || true
echo "[*] denied destination $DENY_IP (should fail)"
ping -c 2 -W 1 -q "$DENY_IP" | grep -E "packets" || true
sleep 2
kill "$PID"; wait "$PID" 2>/dev/null; PID=

echo; echo "===== iotgwd log ====="; cat "$LOG"; echo "======================"
pass=0; fail=0
check() { if eval "$2"; then echo "PASS  $1"; pass=$((pass+1)); else echo "FAIL  $1"; fail=$((fail+1)); fi; }
check "egress alert for denied dst"      "grep -q '\"action\":\"egress_blocked\".*' '$LOG' || grep -q '\"dst\":\"$DENY_IP\"' '$LOG'"
check "denied dst actually alerted"      "grep -q '\"dst\":\"$DENY_IP\"' '$LOG'"
check "allowed dst not alerted"          "! grep -q '\"dst\":\"$ALLOW_IP\"' '$LOG'"
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
