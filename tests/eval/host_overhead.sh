#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Cost of host monitoring on ordinary syscalls.
#
# For each setup the gateway runs host-only (--no-net) and syscall_bench
# times each operation. The benchmark runs as an unprivileged user so that
# the setuid probe takes its normal (filtered) path.
#
#   setup "off"         no iotgwd
#   setup "all"         every probe loaded
#   setup "<probe>"     only that probe (exec, open, connect, privesc, ptrace, module)
#   setup "enforce"     every probe + BPF LSM enforcement (network, ptrace,
#                       watched_files); needs a kernel with BPF LSM active
#   setup "enforce_full" as "enforce" + exec_from_writable_dir
#                       (self_protect is left out: it would block stopping iotgwd)
#
# Also records the daemon's CPU time during each measurement (utime+stime).
# To reduce noise the CPU governor is set to "performance" for the run (and
# restored afterwards) and the benchmark is pinned to one core (BENCH_CPU).
#
# Usage: sudo tests/eval/host_overhead.sh [-n RUNS] [-o OUT.csv] [-s "SETUPS"]
#        default setups: off all <each probe>
# Output CSV: setup,op,run,iterations,ns_per_op,daemon_cpu_ms
set -uo pipefail
. "$(dirname "$0")/lib/lib.sh"

RUNS=5
OUT=$RESULTS/host_overhead/host_overhead_$(date +%Y%m%d_%H%M%S).csv
SETUP_ARG=
while getopts "n:o:s:" o; do
    case $o in n) RUNS=$OPTARG ;; o) OUT=$OPTARG ;; s) SETUP_ARG=$OPTARG ;; *) exit 2 ;; esac
done
need_root

BENCH=$ROOT/build/bench/syscall_bench
mkdir -p "$(dirname "$BENCH")"
cc -O2 -Wall -o "$BENCH" "$EXP_DIR/lib/syscall_bench.c" || die "cannot build syscall_bench"

WORK=$(mktemp -d /tmp/iotgw-ovh.XXXX); chmod 755 "$WORK"
LOG=$WORK/iotgwd.log
# The benchmark runs as nobody, which may not be able to enter $HOME. It
# must not live under /tmp either: iotgwd would (correctly) treat it as a
# suspicious process and the run would measure the alert path instead.
BENCH_DIR=/run/iotgw-bench
mkdir -p "$BENCH_DIR"; chmod 755 "$BENCH_DIR"
cp "$BENCH" "$BENCH_DIR/syscall_bench"; BENCH=$BENCH_DIR/syscall_bench; chmod 755 "$BENCH"
BENCH_CPU=${BENCH_CPU:-2}
GOV_FILES=(/sys/devices/system/cpu/cpu*/cpufreq/scaling_governor)
OLD_GOV=$(cat "${GOV_FILES[0]}" 2>/dev/null || true)
set_gov() { local f; for f in "${GOV_FILES[@]}"; do [ -w "$f" ] && echo "$1" >"$f"; done; }
[ -n "$OLD_GOV" ] && set_gov performance
finish() { stop_gw; [ -n "$OLD_GOV" ] && set_gov "$OLD_GOV"; rm -rf "$BENCH_DIR"; }
trap finish EXIT

declare -A ITER=([open]=200000 [connect]=200000 [setuid]=200000 [exec]=5000)
OPS=(open connect setuid exec)
PROBES=(exec open connect privesc ptrace module)
SETUPS=(off all "${PROBES[@]}")
[ -n "$SETUP_ARG" ] && read -ra SETUPS <<<"$SETUP_ARG"

write_cfg() {  # $1 = all | probe name | enforce | enforce_full
    local p sel=$1
    case $1 in enforce|enforce_full) sel=all ;; esac
    {
        echo "stats_interval_sec: 60"
        echo "net: {enabled: false}"
        echo "host:"
        echo "  watched_files: [/etc/shadow, /etc/sudoers, /etc/passwd]"
        echo "  probes:"
        for p in "${PROBES[@]}"; do
            if [ "$sel" = all ] || [ "$sel" = "$p" ]; then echo "    $p: true"; else echo "    $p: false"; fi
        done
        case $1 in
        enforce)      echo "  enforce: {enabled: true}" ;;
        enforce_full) echo "  enforce: {enabled: true, exec_from_writable_dir: true}" ;;
        esac
    } >"$WORK/cfg.yaml"
}

cpu_ms() {  # utime+stime of a pid in ms
    [ -n "${GW_PID:-}" ] || { echo 0; return; }
    awk -v hz="$(getconf CLK_TCK)" '{print ($14+$15)*1000/hz}' "/proc/$GW_PID/stat"
}

mkdir -p "$(dirname "$OUT")"
echo "setup,op,run,iterations,ns_per_op,daemon_cpu_ms" >"$OUT"

for run in $(seq 1 "$RUNS"); do
    for setup in "${SETUPS[@]}"; do
        if [ "$setup" != off ]; then
            write_cfg "$setup"
            start_gw "$WORK/cfg.yaml" "$LOG" --no-net
            case $setup in enforce*)
                grep -q '"enforce":"on"' "$LOG" || die "BPF LSM enforcement not active (see $LOG)" ;;
            esac
            sleep 0.5
        fi
        for op in "${OPS[@]}"; do
            c0=$(cpu_ms)
            ns=$(taskset -c "$BENCH_CPU" setpriv --reuid=65534 --regid=65534 --clear-groups \
                "$BENCH" "$op" "${ITER[$op]}")
            c1=$(cpu_ms)
            echo "$setup,$op,$run,${ITER[$op]},$ns,$(awk -v a="$c0" -v b="$c1" 'BEGIN{print b-a}')" | tee -a "$OUT"
        done
        stop_gw
    done
done

chmod 644 "$OUT"
echo
echo "results: $OUT"
# mean ns/op per setup and op
awk -F, 'NR>1 {k=$1","$2; s[k]+=$5; n[k]++} END {for (k in s) printf "%-16s %10.1f ns\n", k, s[k]/n[k]}' "$OUT" | sort
