#!/usr/bin/env python3
"""Live demo dashboard for iotgwd, shown on the laptop.

Reads the gateway's JSON log and the Pi's CPU load over SSH and draws one
full-screen view: incoming traffic (passed vs dropped), Pi CPU, blocked
attackers, and the events as short sentences. Python standard library only.

    PI_SSH=user@<Pi management IP> ./dashboard.py
Quit with Ctrl-C.
"""
import json
import math
import os
import shutil
import subprocess
import sys
import threading
import time

PI_SSH = os.environ.get("PI_SSH") or sys.exit("set PI_SSH=user@<Pi management IP>")
SSH = ["ssh", "-o", "BatchMode=yes", "-o", "ServerAliveInterval=5", PI_SSH]
TEST_SECONDS = float(os.environ.get("DASH_TEST_SECONDS", "0"))  # >0: print one frame and exit

R, G, Y, C, B, DIM, RST = "\033[31m", "\033[32m", "\033[33m", "\033[36m", "\033[1m", "\033[2m", "\033[0m"

lock = threading.Lock()
state = {
    "xdp_mode": "?", "rx": 0.0, "passed": 0.0, "dropped": 0.0, "cpu": 0.0,
    "suspicious": 0, "refused": 0, "blocked": {}, "events": [], "connected": False,
}

NET_RULES = {
    "drop_port_scan": "Port scan",
    "drop_auth_bruteforce": "Password guessing",
    "drop_syn_flood": "SYN flood",
    "drop_udp_flood": "UDP flood",
    "drop_icmp_flood": "Ping flood",
    "drop_rate_limit": "Packet flood",
    "drop_blocklist": "Blocklisted address",
}


def add_event(kind, text):
    colour, label = {"block": (R, "BLOCKED "), "refuse": (R, "REFUSED "),
                     "mark": (Y, "MARKED  "), "alert": (Y, "ALERT   ")}[kind]
    with lock:
        ev = state["events"]
        if ev and ev[-1][3] == text and ev[-1][2] == label:  # same event again: count it
            t, c, l, x, n = ev[-1]
            ev[-1] = (time.strftime("%H:%M:%S"), c, l, x, n + 1)
        else:
            ev.append((time.strftime("%H:%M:%S"), colour, label, text, 1))
        del ev[:-200]


def describe(a):
    """Turn one alert into (kind, sentence), or None to skip it."""
    rule, comm = a.get("rule", ""), a.get("comm", "?")
    if rule in NET_RULES:
        src = a.get("src", "?")
        if a.get("action") == "blocked":
            sec = a.get("block_sec", 0)
            with lock:
                state["blocked"][src] = (NET_RULES[rule], time.time() + sec if sec else None)
            return "block", f"{NET_RULES[rule]} from {src}: source blocked"
        return "block", f"{NET_RULES[rule]} from {src}: excess dropped"
    if rule == "dns_query_blocked":
        return "block", f"DNS query for {a.get('domain')} dropped"
    if a.get("action") == "egress_blocked":
        return "block", f"Outgoing packet to {a.get('dst')}:{a.get('dport')} not allowed"
    if rule == "lsm_deny":
        hook = a.get("hook")
        if hook == "exec_from_writable_dir":
            return "refuse", f"{a.get('path')} is not allowed to run"
        if hook == "watched_files":
            return "refuse", f"{comm} may not {a.get('access', 'open')} {a.get('path')}"
        if hook == "network":
            return "refuse", f"{comm} may not connect to {a.get('dst')}:{a.get('dport')}"
        if hook == "ptrace":
            return "refuse", f"{comm} may not trace another process"
        if hook == "self_protect" and a.get("target") == "iotgwd":
            return "refuse", f"{comm} tried to kill the gateway (signal {a.get('signal')})"
        if hook == "self_protect":
            return "refuse", f"{comm} tried to change the gateway's eBPF programs"
        return "refuse", f"{comm}: action refused"
    if rule == "suspicious_outbound_connect":
        dst = a.get("dst", "?")
        if "xdp_block_remote" in a.get("actions", ""):
            with lock:
                state["blocked"][dst] = ("C2 server", None)
            return "block", f"{comm} called {dst}:{a.get('dport')}; that address is now blocked"
        return "alert", f"{comm} called {dst}:{a.get('dport')}"
    if rule == "exec_untrusted_binary":
        return "mark", f"Untrusted program started: {a.get('path')}"
    if rule == "exec_from_writable_dir":
        return "mark", f"Program started from a temporary folder: {a.get('path')}"
    if rule == "exec_fileless":
        return "mark", f"{comm} runs with no file on disk"
    if rule == "exec_by_network_service":
        return "mark", f"Network service {a.get('parent_comm')} started {a.get('path', comm)}"
    if rule == "exec_by_suspicious_parent":
        return "mark", f"{comm} started by a suspicious process"
    if rule == "sensitive_file_access":
        return "alert", f"{comm} wants to {a.get('access', 'open')} {a.get('path')}"
    if rule == "privilege_change_to_root":
        return "alert", f"{comm} became root"
    if rule == "ptrace_attach":
        return "alert", f"{comm} attaches to process {a.get('target_pid')}"
    if rule == "kernel_module_load":
        return "alert", f"{comm} loads a kernel module"
    return None  # info-level events (ordinary exec, connect) are not shown


def read_log():
    cmd = SSH + ["journalctl", "-u", "iotgwd", "-f", "-n", "0", "-o", "cat"]
    while True:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        for line in p.stdout:
            try:
                a = json.loads(line)
            except ValueError:
                continue
            with lock:
                state["connected"] = True
            if a.get("event") == "stats":
                with lock:
                    state.update(xdp_mode=a.get("xdp_mode", "?"), rx=a.get("rx_pps", 0.0),
                                 passed=a.get("pass_pps", 0.0), dropped=a.get("drop_pps", 0.0),
                                 suspicious=a.get("suspicious_pids", 0), refused=a.get("lsm_denies_total", 0))
            elif a.get("event") == "alert":
                d = describe(a)
                if d:
                    add_event(*d)
        with lock:
            state["connected"] = False
        time.sleep(2)


def read_cpu():
    cmd = SSH + ["while sleep 1; do head -1 /proc/stat; done"]
    while True:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        prev = None
        for line in p.stdout:
            v = [int(x) for x in line.split()[1:]]
            idle, total = v[3] + v[4], sum(v)
            if prev:
                dt = total - prev[1]
                if dt > 0:
                    with lock:
                        state["cpu"] = 100.0 * (1 - (idle - prev[0]) / dt)
            prev = (idle, total)
        time.sleep(2)


def bar(value, full, width, colour):
    n = 0 if value <= 0 else max(1, round(width * min(1.0, value / full)))
    return colour + "█" * n + RST + DIM + "░" * (width - n) + RST


def log_bar(pps, width, colour):
    # log scale: 10 packets/s .. 2 million packets/s
    frac = 0.0 if pps < 10 else min(1.0, math.log10(pps / 10) / math.log10(2e5))
    return bar(frac, 1.0, width, colour)


def rate(pps):
    if pps >= 1e6:
        return f"{pps / 1e6:.1f} million packets/s"
    if pps >= 1e3:
        return f"{pps / 1e3:.0f} thousand packets/s"
    return f"{pps:.0f} packets/s"


def frame():
    cols, rows = shutil.get_terminal_size((100, 32))
    w = max(20, min(cols - 34, 60))
    with lock:
        s = dict(state)
        blocked = dict(state["blocked"])
        events = list(state["events"])
    now = time.time()
    out = []
    link = f"{G}connected{RST}" if s["connected"] else f"{R}connecting…{RST}"
    out.append(f"{B} iotgwd · live view of the gateway{RST}   Pi {PI_SSH.split('@')[-1]} ({link})"
               f"   XDP: {s['xdp_mode']}   {time.strftime('%H:%M:%S')}")
    out.append(DIM + "─" * min(cols, 100) + RST)
    out.append(f"{B} INCOMING TRAFFIC{RST} {DIM}(updated every few seconds){RST}")
    out.append(f"   passed   {log_bar(s['passed'], w, G)}  {rate(s['passed'])}")
    out.append(f"   dropped  {log_bar(s['dropped'], w, R)}  {rate(s['dropped'])}")
    out.append("")
    cpu_col = G if s["cpu"] < 50 else Y if s["cpu"] < 80 else R
    out.append(f"{B} PI CPU{RST}    {bar(s['cpu'], 100, w, cpu_col)}  {s['cpu']:.0f}% busy")
    out.append("")
    out.append(f"{B} BLOCKED ATTACKERS{RST}")
    live = [(ip, why, exp) for ip, (why, exp) in blocked.items() if exp is None or exp > now]
    if not live:
        out.append(f"   {DIM}none{RST}")
    for ip, why, exp in live[:4]:
        left = "until restart" if exp is None else f"released in {exp - now:.0f} s"
        out.append(f"   {R}⛔ {ip:<16}{RST} {why:<20} {DIM}{left}{RST}")
    out.append("")
    out.append(f"{B} HOST{RST}   suspicious processes: {Y}{s['suspicious']}{RST}"
               f"    actions refused since boot: {R}{s['refused']}{RST}")
    out.append(DIM + "─" * min(cols, 100) + RST)
    out.append(f"{B} EVENTS{RST}")
    room = max(3, rows - len(out) - 1)
    for t, colour, label, text, n in events[-room:]:
        times = f" {DIM}×{n}{RST}" if n > 1 else ""
        out.append(f" {DIM}{t}{RST}  {colour}{B}{label}{RST} {text}{times}")
    return "\n".join(out)


def main():
    for target in (read_log, read_cpu):
        threading.Thread(target=target, daemon=True).start()
    if TEST_SECONDS:
        time.sleep(TEST_SECONDS)
        print(frame())
        return
    sys.stdout.write("\033[?1049h\033[?25l")
    try:
        while True:
            sys.stdout.write("\033[H\033[2J" + frame())
            sys.stdout.flush()
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        sys.stdout.write("\033[?25h\033[?1049l")


if __name__ == "__main__":
    main()
