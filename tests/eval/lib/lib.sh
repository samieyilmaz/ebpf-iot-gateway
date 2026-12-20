# SPDX-License-Identifier: GPL-2.0
# Shared helpers for the experiment scripts. Source it, do not run it.

EXP_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ROOT=$(cd "$EXP_DIR/../.." && pwd)
RESULTS=$ROOT/tests/results
IOTGWD=${IOTGWD:-$ROOT/build/gateway/iotgwd}
WAIT_ALERT="$EXP_DIR/lib/wait_alert.py"

die() { echo "error: $*" >&2; exit 1; }
need_root() { [ "$(id -u)" = 0 ] || die "run as root"; }
now_ms() { date +%s%3N; }

# start_gw CONFIG LOG [extra iotgwd args...]; sets GW_PID
start_gw() {
    local cfg=$1 log=$2; shift 2
    : >"$log"
    "$IOTGWD" -c "$cfg" "$@" >>"$log" 2>&1 &
    GW_PID=$!
    for _ in $(seq 1 50); do
        grep -q '"event":"startup"' "$log" 2>/dev/null && return 0
        kill -0 "$GW_PID" 2>/dev/null || break
        sleep 0.1
    done
    cat "$log" >&2
    die "iotgwd did not start"
}

stop_gw() {
    if [ -n "${GW_PID:-}" ]; then
        kill "$GW_PID" 2>/dev/null
        wait "$GW_PID" 2>/dev/null
        GW_PID=
    fi
}

# log_size LOG -> current byte offset (alerts after this offset are "new")
log_size() { stat -c %s "$1"; }

# wait_alert LOG OFFSET T0_MS TIMEOUT_S RULE_REGEX [FIELD=REGEX ...]
# prints: rule,severity,e2e_ms,pipeline_us   or   none,,,
wait_alert() { python3 -I "$WAIT_ALERT" "$@"; }

# Testbed (testbed_netns.sh) names
ATK_NS=iotgw-atk
IOT_NS=iotgw-iot
GW_WAN_IF=veth-gw
GW_WAN_IP=10.99.0.1

testbed_up() { ip netns list | grep -q "^$ATK_NS" ; }

# syn_burst NS SRC DST PORT_FROM PORT_TO COUNT_PER_PORT DELAY_S
# Non-blocking connect() sends the SYN at once; replies are not awaited.
syn_burst() {
    local ns=$1; shift
    ip netns exec "$ns" python3 -I -c '
import socket, sys, time
src, dst, p0, p1, n, d = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), float(sys.argv[6])
for p in range(p0, p1 + 1):
    for _ in range(n):
        s = socket.socket(); s.setblocking(False); s.bind((src, 0))
        s.connect_ex((dst, p)); time.sleep(d); s.close()
' "$@"
}
