#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Host-layer detection experiment. Every attack step is harmless (it only
# makes the syscall the detector looks for), and benign controls check for
# false positives. Runs on the gateway itself; no testbed needed.
#
#   exec_tmp      run a binary copied to /tmp            exec_from_writable_dir
#   shadow_read   read /etc/shadow                       sensitive_file_access
#   shadow_write  open /etc/shadow for append (no write)  sensitive_file_access
#   privesc       non-root process calls setuid(0)       privilege_change_to_root
#   ptrace        attach to another process and detach   ptrace_attach
#   module_load   load and unload the "dummy" module     kernel_module_load
#   c2_connect    /tmp program connects out (TEST-NET-1) suspicious_outbound_connect
#   benign_*      the same kinds of syscalls, done normally -> no alert expected
#                 from those commands; benign_sudo: the invoking user (SUDO_UID)
#                 runs sudo, which must be on host.trusted_exe
#
# Usage: sudo tests/eval/host_attacks.sh [-n RUNS] [-o OUT.csv]
# Output CSV: run,scenario,expected,rule,severity,e2e_ms,pipeline_us,outcome
#   outcome: TP (expected alert seen), FN (missed), TN (benign, quiet), FP
set -uo pipefail
. "$(dirname "$0")/lib/lib.sh"

RUNS=5
OUT=$RESULTS/host_attacks/host_attacks_$(date +%Y%m%d_%H%M%S).csv
while getopts "n:o:" o; do
    case $o in n) RUNS=$OPTARG ;; o) OUT=$OPTARG ;; *) exit 2 ;; esac
done
need_root

WORK=$(mktemp -d /tmp/iotgw-host.XXXX); chmod 755 "$WORK"
LOG=$WORK/iotgwd.log
C2_IP=192.0.2.10   # TEST-NET-1, never routed: the connect attempt is enough
BENIGN_UID=${SUDO_UID:-65534}
BENIGN_GID=${SUDO_GID:-65534}

cat >"$WORK/cfg.yaml" <<EOF
stats_interval_sec: 60
net: {enabled: false}
host:
  watched_files: [/etc/shadow, /etc/sudoers]
policy: {auto_block_c2: false}
EOF

PAYLOAD=/tmp/iotgw-payload
C2=/tmp/iotgw-c2-test.sh
cleanup() { stop_gw; rm -f "$PAYLOAD" "$C2"; [ -n "${SLEEPER:-}" ] && kill "$SLEEPER" 2>/dev/null; }
trap cleanup EXIT

PTRACE_PY='
import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
pid = int(sys.argv[1])
if libc.ptrace(16, pid, 0, 0) == 0:      # PTRACE_ATTACH
    import os; os.waitpid(pid, 0)
    libc.ptrace(17, pid, 0, 0)           # PTRACE_DETACH
'

# ---- attack steps ----
do_exec_tmp()     { cp /bin/true "$PAYLOAD"; "$PAYLOAD"; }
do_shadow_read()  { cat /etc/shadow >/dev/null; }
do_shadow_write() { python3 -I -c 'open("/etc/shadow", "a").close()'; }
do_privesc()      { setpriv --reuid=65534 --regid=65534 --clear-groups \
                        python3 -I -c 'import os
try: os.setuid(0)
except PermissionError: pass'; }
do_ptrace()       { sleep 30 & SLEEPER=$!; python3 -I -c "$PTRACE_PY" "$SLEEPER"
                    kill "$SLEEPER"; wait "$SLEEPER" 2>/dev/null; SLEEPER=; }
do_module_load()  { modprobe dummy numdummies=0 && modprobe -r dummy; }
do_c2_connect()   { printf '#!/bin/bash\ntimeout 1 bash -c "exec 3<>/dev/tcp/%s/4444" 2>/dev/null\nexit 0\n' "$C2_IP" >"$C2"
                    chmod +x "$C2"; "$C2"; }
# ---- benign controls ----
do_benign_exec()    { /bin/true; /usr/bin/env true; }
do_benign_open()    { cat /etc/hostname /etc/passwd >/dev/null; }
do_benign_connect() { timeout 1 bash -c "exec 3<>/dev/tcp/$C2_IP/4444" 2>/dev/null; true; }
# a normal user runs sudo (setuid root binary -> setresuid(0) by a non-root user)
do_benign_sudo()    { setpriv --reuid="$BENIGN_UID" --regid="$BENIGN_GID" --init-groups \
                          sudo -n true; }

SCENARIOS=(
    "exec_tmp        exec_from_writable_dir"
    "shadow_read     sensitive_file_access"
    "shadow_write    sensitive_file_access"
    "privesc         privilege_change_to_root"
    "ptrace          ptrace_attach"
    "module_load     kernel_module_load"
    "c2_connect      suspicious_outbound_connect"
    "benign_exec     -  ^(true|env)$"
    "benign_open     -  ^cat$"
    "benign_connect  -  ^(bash|timeout)$"
    "benign_sudo     -  ^sudo$"
)

if lsmod | grep -q '^dummy '; then
    echo "note: dummy module already loaded, module_load is skipped"
    SKIP_MODULE=1
fi

mkdir -p "$(dirname "$OUT")"
echo "run,scenario,expected,rule,severity,e2e_ms,pipeline_us,outcome" >"$OUT"
start_gw "$WORK/cfg.yaml" "$LOG" --no-net
sleep 1

for run in $(seq 1 "$RUNS"); do
    for entry in "${SCENARIOS[@]}"; do
        read -r name expect comm_re <<<"$entry"
        [ "$name" = module_load ] && [ -n "${SKIP_MODULE:-}" ] && continue
        off=$(log_size "$LOG"); t0=$(now_ms)
        "do_$name" >/dev/null 2>&1
        if [ "$expect" = - ]; then
            # any alert from the control's own commands within 1 s is a
            # false positive (other system activity, e.g. ssh logins, is not
            # part of this control; the false-positive experiment covers it)
            res=$(wait_alert "$LOG" "$off" "$t0" 1 '.*' comm="$comm_re")
            [ "${res%%,*}" = none ] && outcome=TN || outcome=FP
        else
            res=$(wait_alert "$LOG" "$off" "$t0" 2 "$expect")
            [ "${res%%,*}" = none ] && outcome=FN || outcome=TP
        fi
        echo "$run,$name,$expect,$res,$outcome" | tee -a "$OUT"
        sleep 0.5
    done
done

stop_gw
cp "$LOG" "${OUT%.csv}.log"
chmod 644 "$OUT" "${OUT%.csv}.log"
echo
echo "results: $OUT"
awk -F, 'NR>1 {n[$8]++} END {for (k in n) printf "%s=%d ", k, n[k]; print ""}' "$OUT"
