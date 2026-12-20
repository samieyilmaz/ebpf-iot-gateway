#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Network-layer comparison: how well each protection keeps the gateway
# usable under a flood, on the real cable (attacker laptop -> Pi eth0).
#
# Runs on the ATTACKER machine (needs: trafgen via passwordless sudo, iperf3,
# ssh with passwordless sudo to the gateway). The gateway itself is the
# target: iperf3 server and the MQTT broker run there.
#
# Setups (same thresholds everywhere, excess dropped, no source blocking):
#   none       no filtering
#   iptables   iptables-nft, raw PREROUTING, hashlimit per source (the Pi
#              kernel has no legacy xtables; iptables-nft turns hashlimit
#              into an nft meter)
#   nftables   nft, prerouting hook at raw priority, dynamic set limits
#   tc         this project's filter at TC ingress (tcx)
#   xdp        this project's filter as XDP in generic/SKB mode
#   xdpnative  this project's filter as XDP in native/driver mode (needs the
#              patched bcmgenet from kernel/patches/)
#
# Attacks (trafgen, spoofed sources in 10.200.0.0/16, which the gateway
# blackholes during the run so that no reply leaves the lab):
#   udp1       UDP flood from one source
#   udpN       UDP flood from 65k sources (per-source limits cannot help)
#   syn1       TCP SYN flood from one source
# Under "none" the gateway answers the spoofed packets (ICMP unreachable,
# SYN-ACK); the blackhole route keeps those replies inside the gateway.
#
# Per (setup, attack, rate, run): legitimate TCP throughput (iperf3 from the
# laptop's real address), gateway CPU (mpstat: %soft, %sys, idle), packets
# that reached the gateway's IP layer (Ip InReceives delta), attack rate
# actually sent.
#
# Usage: tests/eval/net_bench.sh -t user@gw -i LOCAL_IF [-g GW_IF]
#            [-s "none iptables nftables tc xdp"] [-a "udp1 udpN syn1"]
#            [-r "50000 100000 200000"] [-n RUNS] [-d SECONDS] [-o OUT.csv]
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)

GW=; LIF=; GW_IF=eth0
SETUPS="none iptables nftables tc xdp"
ATTACKS="udp1 udpN syn1"
RATES="50000 100000 200000"
RUNS=5; DUR=10
OUT=$ROOT/tests/results/net_bench/net_bench_$(date +%Y%m%d_%H%M%S).csv
while getopts "t:i:g:s:a:r:n:d:o:" o; do
    case $o in
        t) GW=$OPTARG ;; i) LIF=$OPTARG ;; g) GW_IF=$OPTARG ;;
        s) SETUPS=$OPTARG ;; a) ATTACKS=$OPTARG ;; r) RATES=$OPTARG ;;
        n) RUNS=$OPTARG ;; d) DUR=$OPTARG ;; o) OUT=$OPTARG ;; *) exit 2 ;;
    esac
done
[ -n "$GW" ] && [ -n "$LIF" ] || { echo "usage: $0 -t user@gw -i LOCAL_IF [...]" >&2; exit 2; }

die() { echo "error: $*" >&2; exit 1; }
gw() { ssh -o BatchMode=yes "$GW" "$@"; }
gws() { ssh -o BatchMode=yes "$GW" sudo -n "$@"; }

SPOOF_NET=10.200.0.0/16
GW_IP=$(gw "ip -4 -o addr show dev $GW_IF" | awk '{split($4,a,"/"); print a[1]; exit}')
[ -n "$GW_IP" ] || die "no IPv4 address on $GW:$GW_IF"
ping -c 1 -W 1 -q "$GW_IP" >/dev/null || die "gateway $GW_IP not reachable"
GW_MAC=$(ip neigh show "$GW_IP" dev "$LIF" | awk '{print $3; exit}')
MY_MAC=$(cat "/sys/class/net/$LIF/address")
[ -n "$GW_MAC" ] || die "no ARP entry for $GW_IP on $LIF"
TRAFGEN=$(command -v trafgen) || die "trafgen not installed"
sudo -n -l "$TRAFGEN" >/dev/null 2>&1 || die "trafgen needs passwordless sudo"
command -v iperf3 >/dev/null || die "iperf3 not installed"

WORK=$(mktemp -d)
GW_DIR=$(gw 'echo $HOME')/iotgw   # project directory on the gateway (deploy_pi.sh)
GW_WORK=/tmp/iotgw-netbench

# ---------------------------------------------------------------- gateway --

gw_prepare() {
    gws bash -s <<EOF
set -e
mkdir -p $GW_WORK; chmod 755 $GW_WORK
ip route replace blackhole $SPOOF_NET
pkill -x iperf3 || true
iperf3 -s -D -p 5201 --logfile $GW_WORK/iperf3.log
EOF
}

gw_cleanup() {
    gws bash -s <<EOF
ip route del blackhole $SPOOF_NET 2>/dev/null
pkill -x iperf3 2>/dev/null
pkill -x iotgwd 2>/dev/null
iptables-nft -t raw -F PREROUTING 2>/dev/null
nft delete table inet iotgwbench 2>/dev/null
true
EOF
}

# thresholds shared by every setup
SYN_PPS=200; UDP_PPS=5000; ICMP_PPS=50

setup_on() {  # $1 = setup
    case $1 in
    none) ;;
    iptables)
        gws bash -s <<EOF || die "iptables setup failed"
set -e
R="iptables-nft -t raw -A PREROUTING -i $GW_IF"
\$R -p tcp --syn -m hashlimit --hashlimit-above $SYN_PPS/sec --hashlimit-burst $SYN_PPS --hashlimit-mode srcip --hashlimit-htable-size 131072 --hashlimit-htable-max 131072 --hashlimit-name syn -j DROP
\$R -p udp -m hashlimit --hashlimit-above $UDP_PPS/sec --hashlimit-burst $UDP_PPS --hashlimit-mode srcip --hashlimit-htable-size 131072 --hashlimit-htable-max 131072 --hashlimit-name udp -j DROP
\$R -p icmp -m hashlimit --hashlimit-above $ICMP_PPS/sec --hashlimit-burst $ICMP_PPS --hashlimit-mode srcip --hashlimit-htable-size 131072 --hashlimit-htable-max 131072 --hashlimit-name icmp -j DROP
EOF
        ;;
    nftables)
        gws nft -f - <<EOF || die "nftables setup failed"
table inet iotgwbench {
    set s_syn { type ipv4_addr; size 131072; flags dynamic, timeout; timeout 10s; }
    set s_udp  { type ipv4_addr; size 131072; flags dynamic, timeout; timeout 10s; }
    set s_icmp { type ipv4_addr; size 131072; flags dynamic, timeout; timeout 10s; }
    chain pre {
        type filter hook prerouting priority raw; policy accept;
        iifname "$GW_IF" tcp flags & (syn | ack) == syn update @s_syn { ip saddr limit rate over $SYN_PPS/second burst $SYN_PPS packets } counter drop
        iifname "$GW_IF" meta l4proto udp update @s_udp { ip saddr limit rate over $UDP_PPS/second burst $UDP_PPS packets } counter drop
        iifname "$GW_IF" meta l4proto icmp update @s_icmp { ip saddr limit rate over $ICMP_PPS/second burst $ICMP_PPS packets } counter drop
    }
}
EOF
        ;;
    tc|xdp|xdpnative)
        local mode=generic
        case $1 in tc) mode=tc ;; xdpnative) mode=native ;; esac
        gws bash -s <<EOF || die "iotgwd setup failed"
cat >$GW_WORK/gw.yaml <<CFG
stats_interval_sec: 60
net:
  interface: $GW_IF
  xdp_mode: $mode
  allowlist: []
  blocklist: []
  rate_limit: {enabled: true, total_pps: 0, syn_pps: $SYN_PPS, udp_pps: $UDP_PPS, icmp_pps: $ICMP_PPS}
  block_duration_sec: 0
host: {enabled: false}
CFG
cd $GW_DIR
nohup build/gateway/iotgwd -c $GW_WORK/gw.yaml --no-host >$GW_WORK/iotgwd.log 2>&1 </dev/null &
for i in \$(seq 1 50); do grep -q '"event":"startup"' $GW_WORK/iotgwd.log && exit 0; sleep 0.1; done
cat $GW_WORK/iotgwd.log; exit 1
EOF
        ;;
    *) die "unknown setup $1" ;;
    esac
}

setup_off() {
    case $1 in
    iptables) gws iptables-nft -t raw -F PREROUTING ;;
    nftables) gws nft delete table inet iotgwbench ;;
    tc|xdp|xdpnative) gws pkill -x iotgwd; sleep 1 ;;
    esac
}

# --------------------------------------------------------------- attacker --

hex_bytes() { echo "$1" | sed 's/:/, 0x/g; s/^/0x/'; }

# trafgen packet config for an attack; 60-byte frames (minimum size)
write_attack() {  # $1 = attack  $2 = file
    local ip_dst src3 src4 l4
    ip_dst=$(echo "$GW_IP" | tr . ,)
    case $1 in
        udp1|syn1) src3='c8(0)'; src4='c8(1)' ;;   # 10.200.0.1
        udpN)      src3='drnd(1)'; src4='drnd(1)' ;;
    esac
    case $1 in
        udp1|udpN) l4="c8(17), csumip(14, 33), c8(10), c8(200), $src3, $src4, $ip_dst,
  drnd(2), c16(9), c16(26), c16(0), fill(0x00, 18)" ;;
        syn1)      l4="c8(6), csumip(14, 33), c8(10), c8(200), $src3, $src4, $ip_dst,
  drnd(2), c16(1883), drnd(4), c32(0), c8(0x50), c8(0x02), c16(64240), csumtcp(14, 34), c16(0)" ;;
    esac
    local tot=46; [ "$1" = syn1 ] && tot=40
    cat >"$2" <<EOF
{
  $(hex_bytes "$GW_MAC"), $(hex_bytes "$MY_MAC"), c16(0x0800),
  c8(0x45), c8(0), c16($tot), drnd(2), c16(0), c8(64),
  $l4
}
EOF
}

# Cumulative packets the filter itself dropped. netfilter (iptables/nft)
# drops are counted here because they are invisible in Ip InReceives (that
# is incremented before the PREROUTING hook). For tc/xdp the function prints
# NA and the caller derives blocked = sent - reached-IP instead.
filter_blocked() {  # $1 = setup
    case $1 in
    iptables) gw "sudo -n iptables-nft -t raw -nvxL PREROUTING 2>/dev/null | awk '\$3==\"DROP\"{s+=\$1} END{print s+0}'" ;;
    nftables) gw "sudo -n nft list table inet iotgwbench 2>/dev/null | grep -oE 'counter packets [0-9]+' | awk '{s+=\$3} END{print s+0}'" ;;
    *) echo NA ;;
    esac
}

mpstat_gw() {  # seconds -> "soft sys idle" averaged over all CPUs
    gw "LC_ALL=C mpstat -u $1 1" | awk '/^Average/ && $2=="all" {print $8, $5, $NF}'
}

# packets that reached the gateway's IP layer (Ip InReceives). XDP and TC
# drops happen before it; iptables/nftables (netfilter) drops after it.
in_receives() {
    gw "awk '/^Ip:/ { if (!h) { for (i = 1; i <= NF; i++) k[i] = \$i; h = 1 }
                     else { for (i = 1; i <= NF; i++) if (k[i] == \"InReceives\") print \$i } }' /proc/net/snmp"
}

# ------------------------------------------------------------------- main --

trap 'gw_cleanup; rm -rf "$WORK"' EXIT  # trafgen is bounded; nothing to kill
gw_prepare
mkdir -p "$(dirname "$OUT")"
echo "setup,attack,rate_pps,run,sent_pps,legit_mbps,gw_soft_pct,gw_sys_pct,gw_idle_pct,gw_ip_rx_pps,blocked_pps" >"$OUT"

for run in $(seq 1 "$RUNS"); do
  for setup in $SETUPS; do
    setup_on "$setup"
    for attack in $ATTACKS; do
      write_attack "$attack" "$WORK/$attack.cfg"
      for rate in $RATES; do
        r0=$(in_receives); b0=$(filter_blocked "$setup")
        # Bounded packet count so trafgen stops on its own: a non-root user
        # cannot kill a root-owned trafgen (sudo is limited to trafgen), so
        # the run must never depend on killing it. count = rate * (1 s warm
        # up + DUR measured + 2 s tail).
        count=$(( rate * (DUR + 3) ))
        sudo -n "$TRAFGEN" -i "$WORK/$attack.cfg" -o "$LIF" -b "${rate}pps" -n "$count" \
            >"$WORK/trafgen.out" 2>&1 &
        TG=$!
        sleep 1
        mpstat_gw "$DUR" >"$WORK/mpstat.out" &
        MP=$!
        legit=$(iperf3 -c "$GW_IP" -t "$DUR" -J 2>/dev/null |
                python3 -I -c 'import json,sys
try: print("%.1f" % (json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"] / 1e6))
except Exception: print("0")')
        wait "$MP"
        wait "$TG" 2>/dev/null   # trafgen stops by itself (bounded -n)
        r1=$(in_receives); b1=$(filter_blocked "$setup")
        sent=$(tr -d '\r' <"$WORK/trafgen.out" | awk '/packets outgoing/ {print $1; exit}')
        read -r soft sys idle <"$WORK/mpstat.out"
        sent_pps=$(awk -v s="${sent:-0}" -v d="$((DUR + 1))" 'BEGIN{printf "%.0f", s/d}')
        rx_pps=$(awk -v a="${r0:-0}" -v b="${r1:-0}" -v d="$((DUR + 1))" 'BEGIN{printf "%.0f", (b-a)/d}')
        if [ "$b0" = NA ]; then
            # tc/xdp drop before the IP layer: blocked = sent - reached-IP
            blocked_pps=$(awk -v s="${sent_pps:-0}" -v r="${rx_pps:-0}" 'BEGIN{d=s-r; print (d>0?d:0)}')
        else
            blocked_pps=$(awk -v a="${b0:-0}" -v b="${b1:-0}" -v d="$((DUR + 1))" 'BEGIN{printf "%.0f", (b-a)/d}')
        fi
        echo "$setup,$attack,$rate,$run,$sent_pps,$legit,$soft,$sys,$idle,$rx_pps,$blocked_pps" | tee -a "$OUT"
        sleep 2
      done
    done
    setup_off "$setup"
  done
done

echo "results: $OUT"
