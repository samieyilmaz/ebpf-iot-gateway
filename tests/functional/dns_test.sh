#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Functional test for the DNS blocklist (TC egress). iotgwd runs with a DNS
# blocklist; from the gateway we send a DNS query for a blocklisted domain
# (must be dropped and alerted) and for an allowed domain (must pass, no
# alert). The resolver need not exist: a blocked query is dropped on egress.
#
# Usage: sudo tests/functional/dns_test.sh [path/to/iotgwd]
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BIN=$(realpath "${1:-$ROOT/build/gateway/iotgwd}")
NS=iotgw-dns
GW_IF=veth-dns-gw
PEER=veth-dns-peer
RESOLVER=10.66.0.2
BAD=malware.example
GOOD=cdn.example
WORK=$(mktemp -d /tmp/iotgw-dns.XXXX); chmod 755 "$WORK"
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
ip addr add 10.66.0.1/24 dev "$GW_IF"; ip link set "$GW_IF" up
ip -n "$NS" addr add "$RESOLVER/24" dev "$PEER"; ip -n "$NS" link set "$PEER" up

cat >"$WORK/dns.yaml" <<CFG
stats_interval_sec: 2
net:
  interface: $GW_IF
  xdp_mode: generic
  rate_limit: {enabled: false}
  dns: {enabled: true, blocklist: [$BAD]}
host: {enabled: false}
CFG

send_query() {  # resolver name
    python3 -I -c '
import socket, sys
name = sys.argv[2]
qn = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".") if l) + b"\x00"
pkt = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qn + b"\x00\x01\x00\x01"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(pkt, (sys.argv[1], 53))
' "$1" "$2"
}

"$BIN" -c "$WORK/dns.yaml" >"$LOG" 2>&1 &
PID=$!
sleep 2
kill -0 "$PID" 2>/dev/null || { echo "iotgwd failed to start:"; cat "$LOG"; exit 1; }

echo "[*] DNS query for blocklisted $BAD (should be dropped + alerted)"
send_query "$RESOLVER" "$BAD"; sleep 0.5
echo "[*] DNS query for allowed $GOOD (should pass, no alert)"
send_query "$RESOLVER" "$GOOD"; sleep 0.5
sleep 1
kill "$PID"; wait "$PID" 2>/dev/null; PID=

echo; echo "===== iotgwd log ====="; cat "$LOG"; echo "======================"
pass=0; fail=0
check() { if eval "$2"; then echo "PASS  $1"; pass=$((pass+1)); else echo "FAIL  $1"; fail=$((fail+1)); fi; }
check "blocklisted domain alerted"  "grep -q '\"rule\":\"dns_query_blocked\"' '$LOG'"
check "correct domain named"        "grep -q '\"domain\":\"$BAD\"' '$LOG'"
check "allowed domain not alerted"  "! grep -q '\"domain\":\"$GOOD\"' '$LOG'"
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
