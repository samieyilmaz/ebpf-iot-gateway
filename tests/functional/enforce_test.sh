#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# BPF LSM enforcement test. Needs a kernel with BPF LSM active ("bpf" in
# /sys/kernel/security/lsm), e.g. the Pi kernel from kernel/build_rpi_kernel.sh.
#
# A veth pair into an "attacker" namespace stands in for the WAN. A sniffer
# in that namespace counts the packets that actually leave the gateway.
#
# Phase A  (enforce: network, ptrace, watched_files)
#   baseline  a normal process connects to the attacker  -> SYN seen on the wire
#             root reads /etc/shadow                     -> works
#   bot       a script run from /tmp (suspicious), as root, tries:
#             read /etc/shadow, TCP connect, UDP sendto, AF_PACKET socket,
#             ptrace-attach another process              -> all denied
#             and the sniffer sees 0 packets from it
#   evasion   the same /tmp payload started via a symlink outside /tmp,
#             via /usr/../tmp/..., and as ./x from /tmp must still be marked
#             (judged on the kernel-resolved binary) -> its child is denied
#   fileless  a memfd payload (never on disk) is marked; a root-owned copy
#             outside /tmp is not
# Phase B  (opt-in: exec_from_writable_dir, self_protect)
#   exec of a file in /tmp, kill -TERM iotgwd, bpftool link detach,
#   bpftool map delete on dyn_block                      -> all denied
#   iotgwd runs with --duration and exits by itself.
#
# Usage: sudo tests/functional/enforce_test.sh [path/to/iotgwd]
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BIN=$(realpath "${1:-$ROOT/build/gateway/iotgwd}")
NS=iotgw-atk
GW_IF=veth-gw
ATK_IF=veth-atk
GW_IP=10.99.0.1
ATK_IP=10.99.0.2
WORK=$(mktemp -d /tmp/iotgw-enforce.XXXX)
chmod 755 "$WORK"
BOT=/tmp/iotgw-enf-bot.sh
EXE=/tmp/iotgw-enf-exe.sh
PROBE=/tmp/iotgw-enf-probe.sh
LINK=/run/iotgw-enf-link
RUNDIR=/run/iotgw-enf
OWNER=$(stat -c %u "$ROOT")

[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
grep -qw bpf /sys/kernel/security/lsm || {
    echo "BPF LSM not active (/sys/kernel/security/lsm: $(cat /sys/kernel/security/lsm))"
    exit 1
}
command -v bpftool >/dev/null || { echo "bpftool not found"; exit 1; }

cleanup() {
    [ -n "${PID:-}" ] && kill "$PID" 2>/dev/null && wait "$PID" 2>/dev/null
    [ -n "${SNIFF:-}" ] && kill "$SNIFF" 2>/dev/null
    [ -n "${VICTIM:-}" ] && kill "$VICTIM" 2>/dev/null
    ip netns del "$NS" 2>/dev/null
    ip link del "$GW_IF" 2>/dev/null
    rm -f "$BOT" "$EXE" "$PROBE" "$LINK" "$ROOT/build/iotgw-enf-trusted.sh"
    rm -rf "$RUNDIR"
}
trap cleanup EXIT

pass=0; fail=0
RES=$WORK/results.txt
ok()  { echo "PASS  $1" | tee -a "$RES"; pass=$((pass+1)); }
bad() { echo "FAIL  $1" | tee -a "$RES"; fail=$((fail+1)); }
expect() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }  # name, condition

ip netns add "$NS"
ip link add "$GW_IF" type veth peer name "$ATK_IF"
ip link set "$ATK_IF" netns "$NS"
ip addr add "$GW_IP/24" dev "$GW_IF"; ip link set "$GW_IF" up
ip -n "$NS" addr add "$ATK_IP/24" dev "$ATK_IF"; ip -n "$NS" link set "$ATK_IF" up
ip -n "$NS" link set lo up

# sniff SECONDS OUTFILE: count frames to the attacker address (TCP->4444,
# UDP->9999); other traffic on the link (mDNS, IPv6 ND) is ignored
sniff() {
    ip netns exec "$NS" python3 -I -c '
import socket, struct, sys, time
iface, dur, out, dst = sys.argv[1], float(sys.argv[2]), sys.argv[3], socket.inet_aton(sys.argv[4])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
s.bind((iface, 0)); s.settimeout(0.2)
tcp = udp = 0
end = time.time() + dur
while time.time() < end:
    try:
        f = s.recv(2048)
    except socket.timeout:
        continue
    if len(f) < 38 or f[12:14] != b"\x08\x00" or f[30:34] != dst:
        continue
    ihl = (f[14] & 15) * 4
    proto = f[23]
    dport = struct.unpack("!H", f[14 + ihl + 2:16 + ihl + 2])[0]
    tcp += proto == 6 and dport == 4444
    udp += proto == 17 and dport == 9999
open(out, "w").write("%d %d\n" % (tcp, udp))
' "$ATK_IF" "$1" "$2" "$ATK_IP" &
    SNIFF=$!
    sleep 0.5
}
sniff_wait() { wait "$SNIFF" 2>/dev/null; SNIFF=; }  # then read the OUTFILE

# --------------------------------------------------------------- phase A --
cat >"$WORK/a.yaml" <<EOF
stats_interval_sec: 60
net:
  interface: $GW_IF
  xdp_mode: generic
  rate_limit: {enabled: false}
host:
  watched_files: [/etc/shadow]
  mark_untrusted_binaries: true
  trusted_exec_dirs: [$ROOT/]
  network_services: [$RUNDIR/fake-broker]
  enforce: {enabled: true, network: true, ptrace: true, watched_files: true}
policy: {auto_block_c2: true, c2_block_duration_sec: 0}
EOF
LOG_A=$WORK/phaseA.log
mkdir -p "$RUNDIR"; chmod 755 "$RUNDIR"
cp /bin/bash "$RUNDIR/fake-broker"
"$BIN" -c "$WORK/a.yaml" >"$LOG_A" 2>&1 &
PID=$!
sleep 2
kill -0 "$PID" 2>/dev/null || { echo "iotgwd failed to start:"; cat "$LOG_A"; exit 1; }
expect "A: enforcement active (network,ptrace,watched_files)" \
    "grep -q '\"enforce\":\"on\",\"enforced\":\"network,ptrace,watched_files\"' '$LOG_A'"

echo "[*] A baseline: normal process connects to $ATK_IP:4444 and sends UDP to :9999"
sniff 3 "$WORK/sniff_base"
base_err=$(timeout 2 bash -c "exec 3<>/dev/tcp/$ATK_IP/4444" 2>&1)
python3 -I -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('$ATK_IP', 9999))"
sniff_wait
read -r base_tcp base_udp <"$WORK/sniff_base"
echo "    error: ${base_err:-none}   on wire: tcp->4444 $base_tcp, udp->9999 $base_udp"
expect "A: normal connect not denied by LSM" "! grep -q 'not permitted' <<<\"\$base_err\""
expect "A: sniffer sees the normal SYN and UDP (>=1 each)" "[ '$base_tcp' -ge 1 ] && [ '$base_udp' -ge 1 ]"
expect "A: root (not suspicious) reads /etc/shadow" "cat /etc/shadow >/dev/null 2>&1"

echo "[*] A bot: suspicious process from /tmp, running as root"
sleep 300 & VICTIM=$!
cat >"$BOT" <<EOF
#!/bin/bash
r() { echo "\$1:\$2" >>"$WORK/bot.out"; }
cat /etc/shadow >/dev/null 2>&1 && r shadow allowed || r shadow denied
err=\$(timeout 2 bash -c 'exec 3<>/dev/tcp/$ATK_IP/4444' 2>&1)
case "\$err" in *"not permitted"*) r connect denied ;; *) r connect "allowed(\$err)" ;; esac
python3 -I - <<'PY' >>"$WORK/bot.out" 2>&1
import ctypes, socket
def t(name, fn):
    try:
        fn(); print(name + ":allowed")
    except PermissionError:
        print(name + ":denied")
    except OSError as e:
        print("%s:other(%s)" % (name, e))
t("sendto", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("$ATK_IP", 9999)))
t("rawsock", lambda: socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0))
libc = ctypes.CDLL(None, use_errno=True)
rc = libc.ptrace(16, $VICTIM, None, None)  # PTRACE_ATTACH
print("ptrace:" + ("allowed" if rc == 0 else "denied" if ctypes.get_errno() == 1 else "other(%d)" % ctypes.get_errno()))
if rc == 0:
    libc.ptrace(17, $VICTIM, None, None)   # PTRACE_DETACH
PY
EOF
chmod +x "$BOT"
: >"$WORK/bot.out"
sniff 5 "$WORK/sniff_bot"
"$BOT"
sniff_wait
read -r bot_tcp bot_udp <"$WORK/sniff_bot"
kill "$VICTIM" 2>/dev/null; VICTIM=
sed 's/^/    /' "$WORK/bot.out"
echo "    packets on wire from the bot: tcp->4444 $bot_tcp, udp->9999 $bot_udp"
for t in shadow connect sendto rawsock ptrace; do
    expect "A: bot $t denied" "grep -qx '$t:denied' '$WORK/bot.out'"
done
expect "A: no packet from the bot reached the wire" "[ '$bot_tcp' = 0 ] && [ '$bot_udp' = 0 ]"
sleep 1
expect "A: lsm_deny network/connect logged"  "grep '\"rule\":\"lsm_deny\"' '$LOG_A' | grep -q '\"via\":\"connect\"'"
expect "A: lsm_deny network/sendto logged"   "grep '\"rule\":\"lsm_deny\"' '$LOG_A' | grep -q '\"via\":\"sendto\"'"
expect "A: lsm_deny raw socket logged"       "grep '\"rule\":\"lsm_deny\"' '$LOG_A' | grep -q '\"via\":\"raw_socket\"'"
expect "A: lsm_deny watched_files logged"    "grep '\"rule\":\"lsm_deny\"' '$LOG_A' | grep -q '\"hook\":\"watched_files\"'"
expect "A: lsm_deny ptrace logged"           "grep '\"rule\":\"lsm_deny\"' '$LOG_A' | grep -q '\"hook\":\"ptrace\"'"
expect "A: C2 alert shows lsm_deny + XDP block" "grep -q '\"actions\":\"lsm_deny,xdp_block_remote\"' '$LOG_A'"

echo "[*] A evasion: start a /tmp payload via symlink, '..' and a relative path"
expect "A: exec paths judged on the resolved file" "grep -q '\"exec_path_check\":\"lsm_resolved\"' '$LOG_A'"
cat >"$PROBE" <<PROBE_EOF
#!/bin/bash
cat /etc/shadow >/dev/null 2>&1 && echo "\$1:allowed" >>"$WORK/evade.out" || echo "\$1:denied" >>"$WORK/evade.out"
PROBE_EOF
chmod +x "$PROBE"
ln -sf "$PROBE" "$LINK"
: >"$WORK/evade.out"
"$LINK" symlink
/usr/../tmp/"$(basename "$PROBE")" dotdot
(cd /tmp && ./"$(basename "$PROBE")" relative)
sed 's/^/    /' "$WORK/evade.out"
for t in symlink dotdot relative; do
    expect "A: evasion via $t still marked (child denied)" "grep -qx '$t:denied' '$WORK/evade.out'"
done
sleep 1
n_alerts=$(grep '"rule":"exec_from_writable_dir"' "$LOG_A" | grep -c "\"path\":\"$PROBE\"")
expect "A: alerts name the resolved /tmp path (3 runs)" "[ '$n_alerts' -ge 3 ]"

echo "[*] A fileless: memfd payload (and a normal copy outside /tmp as control)"
mkdir -p "$RUNDIR"; chmod 755 "$RUNDIR"
cp "$PROBE" "$RUNDIR/rootok.sh"; chown 0:0 "$RUNDIR/rootok.sh"; chmod 755 "$RUNDIR/rootok.sh"
: >"$WORK/evade.out"
"$RUNDIR/rootok.sh" root_owned
cp "$PROBE" "$RUNDIR/nobody.sh"; chown 65534:65534 "$RUNDIR/nobody.sh"; chmod 755 "$RUNDIR/nobody.sh"
cp "$PROBE" "$RUNDIR/worldw.sh"; chown 0:0 "$RUNDIR/worldw.sh";         chmod 777 "$RUNDIR/worldw.sh"
mkdir -p "$ROOT/build"
cp "$PROBE" "$ROOT/build/iotgw-enf-trusted.sh"
chown "$OWNER" "$ROOT/build/iotgw-enf-trusted.sh"; chmod 755 "$ROOT/build/iotgw-enf-trusted.sh"
"$RUNDIR/nobody.sh" untrusted_owner
"$RUNDIR/worldw.sh" untrusted_mode
"$ROOT/build/iotgw-enf-trusted.sh" trusted_dir
# a "broker" that runs a program, as after a remote code execution
"$RUNDIR/fake-broker" -c "$RUNDIR/rootok.sh by_service; true"
python3 -I -c '
import os, sys
fd = os.memfd_create("payload", 0)  # no MFD_CLOEXEC: bash re-opens the script via /proc/self/fd
os.write(fd, open(sys.argv[1], "rb").read())
os.execv("/proc/self/fd/%d" % fd, ["payload", "fileless"])
' "$PROBE"
sed 's/^/    /' "$WORK/evade.out"
expect "A: memfd (fileless) payload is marked"      "grep -qx 'fileless:denied' '$WORK/evade.out'"
expect "A: normal binary outside /tmp is not marked" "grep -qx 'root_owned:allowed' '$WORK/evade.out'"
expect "A: binary owned by nobody is marked"  "grep -qx 'untrusted_owner:denied' '$WORK/evade.out'"
expect "A: world-writable binary is marked"   "grep -qx 'untrusted_mode:denied' '$WORK/evade.out'"
expect "A: trusted_exec_dirs is exempt"       "grep -qx 'trusted_dir:allowed' '$WORK/evade.out'"
expect "A: program run by a network service is marked" "grep -qx 'by_service:denied' '$WORK/evade.out'"
sleep 1
expect "A: exec_untrusted_binary logged" "grep -q '\"rule\":\"exec_untrusted_binary\"' '$LOG_A'"
expect "A: exec_by_network_service logged" "grep -q '\"rule\":\"exec_by_network_service\"' '$LOG_A'"
expect "A: exec_fileless logged (memfd path)" "grep '\"rule\":\"exec_fileless\"' '$LOG_A' | grep -q 'memfd:payload'"

kill "$PID"; wait "$PID" 2>/dev/null; PID=

# --------------------------------------------------------------- phase B --
cat >"$WORK/b.yaml" <<EOF
stats_interval_sec: 60
net:
  interface: $GW_IF
  xdp_mode: generic
  rate_limit: {enabled: false}
host:
  watched_files: [/etc/shadow]
  enforce:
    enabled: true
    exec_from_writable_dir: true
    self_protect: true
EOF
LOG_B=$WORK/phaseB.log
DUR=12
"$BIN" -c "$WORK/b.yaml" --duration "$DUR" >"$LOG_B" 2>&1 &
PID=$!
T0=$(date +%s)
sleep 2
kill -0 "$PID" 2>/dev/null || { echo "iotgwd failed to start:"; cat "$LOG_B"; exit 1; }

echo "[*] B: exec from /tmp"
printf '#!/bin/sh\necho ran\n' >"$EXE"; chmod +x "$EXE"
out=$("$EXE" 2>&1)
echo "    $out"
expect "B: exec of /tmp file denied" "[ \"\$out\" != ran ]"

echo "[*] B: kill -TERM iotgwd (as root)"
out=$(kill -TERM "$PID" 2>&1); rc=$?
sleep 0.5
echo "    rc=$rc $out"
expect "B: SIGTERM to iotgwd denied, daemon alive" "[ $rc != 0 ] && kill -0 $PID 2>/dev/null"

echo "[*] B: bpftool link detach (XDP link of iotgwd)"
LINK=$(bpftool link show 2>/dev/null | awk '/^[0-9]+: xdp/ {sub(":","",$1); print $1; exit}')
out=$(bpftool link detach id "$LINK" 2>&1); rc=$?
echo "    link=$LINK rc=$rc $out"
# (bpftool itself cannot re-check: it loads a helper program, also denied)
expect "B: XDP link detach denied, XDP still attached" \
    "[ -n '$LINK' ] && [ $rc != 0 ] && ip link show $GW_IF | grep -q 'xdpgeneric'"

echo "[*] B: bpftool map delete on dyn_block"
out=$(bpftool map delete name dyn_block key 1 2 3 4 2>&1); rc=$?
echo "    rc=$rc $out"
expect "B: dyn_block map write denied" "[ $rc != 0 ] && grep -qi 'not permitted' <<<\"\$out\""

echo "[*] B: waiting for iotgwd to exit by itself (--duration $DUR)"
GW_SAVED=$PID
wait "$PID" 2>/dev/null; PID=
echo "    exited after $(( $(date +%s) - T0 )) s"
elapsed=$(( $(date +%s) - T0 ))
expect "B: iotgwd exited by itself after --duration" "[ $elapsed -ge $DUR ] && ! kill -0 '$GW_SAVED' 2>/dev/null"

expect "B: lsm_deny exec logged"     "grep '\"rule\":\"lsm_deny\"' '$LOG_B' | grep -q '\"hook\":\"exec_from_writable_dir\"'"
expect "B: lsm_deny signal logged"   "grep '\"rule\":\"lsm_deny\"' '$LOG_B' | grep -q '\"target\":\"iotgwd\"'"
expect "B: lsm_deny bpf logged"      "grep '\"rule\":\"lsm_deny\"' '$LOG_B' | grep -q '\"target\":\"bpf\"'"

echo
echo "================ phase A log (alerts) ================"
grep '"event":"alert"' "$LOG_A" | grep -E 'lsm_deny|suspicious_outbound' || true
echo "================ phase B log (alerts) ================"
grep '"event":"alert"' "$LOG_B" | grep lsm_deny || true
echo "======================================================"
echo "$pass passed, $fail failed  (work dir: $WORK)" | tee -a "$RES"
chmod 644 "$WORK"/*
[ "$fail" = 0 ]
