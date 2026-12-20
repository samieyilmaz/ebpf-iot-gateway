#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Functional self-test, no extra hardware needed.
#
# Builds a veth pair into a network namespace that plays the attacker,
# attaches iotgwd to the host side (generic XDP) and then triggers:
#   net : ICMP flood, SYN flood, static blocklist hit, port scan,
#         login brute force
#   host: exec from /tmp, read of a watched file, "C2" connect from the
#         /tmp process (must be auto-blocked in XDP by correlation)
#
# Usage: sudo [GW_MODE=generic|tc] tests/functional/selftest.sh [path/to/iotgwd]
#        (default binary: build/gateway/iotgwd; GW_MODE=tc runs the same filter at TC ingress)
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BIN=$(realpath "${1:-$ROOT/build/gateway/iotgwd}")
NS=iotgw-atk
GW_MODE=${GW_MODE:-generic}
GW_IF=veth-gw
ATK_IF=veth-atk
GW_IP=10.99.0.1
ATK_IP=10.99.0.2
WORK=$(mktemp -d /tmp/iotgw-selftest.XXXX)
LOG=$WORK/iotgwd.log
chmod 755 "$WORK"   # readable without root; holds only test output

[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }

cleanup() {
    [ -n "${PID:-}" ] && kill "$PID" 2>/dev/null && wait "$PID" 2>/dev/null
    ip netns del "$NS" 2>/dev/null
    ip link del "$GW_IF" 2>/dev/null
    rm -f /tmp/iotgw-c2.sh
}
trap cleanup EXIT

ip netns add "$NS"
ip link add "$GW_IF" type veth peer name "$ATK_IF"
ip link set "$ATK_IF" netns "$NS"
ip addr add "$GW_IP/24" dev "$GW_IF"; ip link set "$GW_IF" up
ip -n "$NS" addr add "$ATK_IP/24" dev "$ATK_IF"; ip -n "$NS" link set "$ATK_IF" up
ip -n "$NS" link set lo up
# a second "attacker" address inside the static blocklist
ip -n "$NS" addr add 10.99.0.66/24 dev "$ATK_IF"
# separate sources for the scan and brute-force tests (no waiting for blocks)
SCAN_IP=10.99.0.3
BRUTE_IP=10.99.0.4
ip -n "$NS" addr add "$SCAN_IP/24" dev "$ATK_IF"
ip -n "$NS" addr add "$BRUTE_IP/24" dev "$ATK_IF"

cat >"$WORK/test.yaml" <<EOF
stats_interval_sec: 2
net:
  interface: $GW_IF
  xdp_mode: $GW_MODE
  allowlist: []
  blocklist: [10.99.0.64/28]
  rate_limit: {enabled: true, total_pps: 0, syn_pps: 100, udp_pps: 0, icmp_pps: 20}
  port_scan: {ports: 20, window_sec: 10}
  auth_bruteforce: {connections: 10, window_sec: 30, ports: [22, 23]}
  block_duration_sec: 5
host:
  watched_files: [/etc/shadow]
policy: {auto_block_c2: true, c2_block_duration_sec: 0}
EOF

"$BIN" -c "$WORK/test.yaml" >"$LOG" 2>&1 &
PID=$!
sleep 2
kill -0 "$PID" 2>/dev/null || { echo "iotgwd failed to start:"; cat "$LOG"; exit 1; }

echo "[*] normal ping (should pass)"
ip netns exec "$NS" ping -c 3 -i 0.2 -q "$GW_IP" | tail -1

echo "[*] ICMP flood (limit 20 pps)"
ip netns exec "$NS" ping -f -c 2000 -q "$GW_IP" 2>&1 | grep -E "packets" || true

echo "[*] blocklisted source 10.99.0.66 (should be dropped)"
ip netns exec "$NS" ping -c 3 -W 1 -q -I 10.99.0.66 "$GW_IP" | grep -E "packets" || true

echo "[*] SYN flood (limit 100 pps) - waiting for ICMP block to expire"
sleep 6
if command -v hping3 >/dev/null; then
    ip netns exec "$NS" timeout 3 hping3 -S -p 1883 --faster -q "$GW_IP" >/dev/null 2>&1
else
    ip netns exec "$NS" bash -c "for i in \$(seq 1 800); do (timeout 0.2 bash -c 'exec 3<>/dev/tcp/$GW_IP/1883' 2>/dev/null &) ; done; wait" 2>/dev/null
fi

# Non-blocking connect() sends the SYN immediately; no need to wait for replies.
syn_burst() {  # src dst port_from port_to count_per_port delay_sec
    ip netns exec "$NS" python3 -c '
import socket, sys, time
src, dst, p0, p1, n, d = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), float(sys.argv[6])
for p in range(p0, p1 + 1):
    for _ in range(n):
        s = socket.socket(); s.setblocking(False); s.bind((src, 0))
        s.connect_ex((dst, p)); time.sleep(d); s.close()
' "$@"
}

echo "[*] port scan from $SCAN_IP: ports 1-100 (limit 20 distinct ports / 10 s)"
syn_burst "$SCAN_IP" "$GW_IP" 1 100 1 0.005
echo "[*] login brute force from $BRUTE_IP: 15 connections to :22 (limit 10 / 30 s)"
syn_burst "$BRUTE_IP" "$GW_IP" 22 22 15 0.05

echo "[*] host: exec from /tmp + watched file + C2 connect"
cat >/tmp/iotgw-c2.sh <<EOF
#!/bin/bash
cat /etc/shadow >/dev/null
timeout 1 bash -c 'exec 3<>/dev/tcp/$ATK_IP/4444' 2>/dev/null
exit 0
EOF
chmod +x /tmp/iotgw-c2.sh
sleep 6   # let the SYN-flood block on $ATK_IP expire first
/tmp/iotgw-c2.sh
sleep 1
echo "[*] after C2 block, attacker ping must fail:"
ip netns exec "$NS" ping -c 2 -W 1 -q "$GW_IP" | grep -E "packets" || true

sleep 2
kill "$PID"; wait "$PID" 2>/dev/null; PID=

echo
echo "================ iotgwd log ================"
cat "$LOG"
echo "============================================"
pass=0; fail=0
RES=$WORK/results.txt
check() {
    local r=FAIL
    if grep -qE "$2" "$LOG"; then r=PASS; pass=$((pass+1)); else fail=$((fail+1)); fi
    echo "$r  $1" | tee -a "$RES"
}
check "startup"                     '"event":"startup"'
check "ICMP flood detected"         '"rule":"drop_icmp_flood"'
check "SYN flood detected"          '"rule":"drop_syn_flood"'
check "blocklist drops counted"     '"drop_blocklist":([1-9]|0\.[0-9]*[1-9])'
check "port scan detected"          '"rule":"drop_port_scan"'
check "login brute force detected"  '"rule":"drop_auth_bruteforce"'
check "exec from /tmp"              '"rule":"exec_from_writable_dir"'
check "watched file access"         '"rule":"sensitive_file_access"'
check "C2 connect auto-blocked"     '"actions":"xdp_block_remote"'
echo "$pass passed, $fail failed  (log: $LOG)" | tee -a "$RES"
chmod 644 "$LOG" "$RES"
[ "$fail" = 0 ]
