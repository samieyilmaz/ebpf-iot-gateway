#!/usr/bin/env bash
# Single attack steps for the demo, run on the laptop that is cabled to the
# Pi's eth0. Each step is one short command so it reads well on screen.
#
#   ./attacker.sh scan      port scan of ports 1-200         -> drop_port_scan
#   ./attacker.sh brute     15 SSH connection attempts         -> drop_auth_bruteforce
#   ./attacker.sh flood     10 s TCP SYN flood (needs hping3)  -> drop_syn_flood
#   ./attacker.sh c2        fake C2 server listening on :4444
#   ./attacker.sh ping      can the laptop still reach the Pi?
#
# Each network step gets the laptop blocked for 30 s (block_duration_sec):
# wait 30 s between steps, or the next one is dropped before it is counted.
set -uo pipefail
PI=${PI:-192.168.100.3}   # the Pi's eth0 address

case ${1:-} in
scan)
    if command -v nmap >/dev/null; then nmap -Pn -p 1-200 "$PI"; else
        for p in $(seq 1 40); do timeout 0.3 bash -c "echo > /dev/tcp/$PI/$p" 2>/dev/null && echo "port $p open"; done
        echo "scanned ports 1-40"; fi ;;
brute)
    for i in $(seq 15); do
        if timeout 1 bash -c "echo > /dev/tcp/$PI/22" 2>/dev/null; then r=open; else r=dropped; fi
        echo "attempt $i: $r"
    done ;;
flood) timeout -s INT 10 sudo hping3 -S -p 80 --flood "$PI" ;;
c2)    echo "C2 server waiting on :4444"; nc -l 4444 ;;
ping)  ping -c 3 -W 1 "$PI" ;;
*)     sed -n '2,13p' "$0"; exit 2 ;;
esac
