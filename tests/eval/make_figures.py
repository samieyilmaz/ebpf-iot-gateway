#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Generate the evaluation figures for the eBPF IoT edge-gateway report.

Reads the final-run CSVs under tests/results/ and writes PNG figures.
Style: a small colourblind-safe palette (validated with the dataviz skill's
validate_palette.js), single-hue bars with a status highlight where identity
is already carried by axis position + labels, so colour is never the sole
encoding. One axis per plot, recessive grid, direct value labels.

Usage: make_figures.py [--results DIR] [--out DIR]
"""
import argparse
import csv
import os
import statistics as st
from collections import defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter

# ---- palette (dataviz skill, light surface) --------------------------------
INK        = "#191919"   # text-primary
INK2       = "#666666"   # text-secondary
GRID       = "#e6e6e6"
SURFACE    = "#ffffff"
NEUTRAL    = "#b9c2cc"   # ordinary bar (desaturated)
NEUTRAL_D  = "#8a97a3"   # ordinary bar, slightly stronger
BLUE       = "#257de0"   # categorical slot 1
ORANGE     = "#f47230"   # categorical slot 2
GOOD       = "#008a17"   # status good  -> the recommended option (tc)
BAD        = "#ec4647"   # status bad   -> the costly option (xdp)
WARN       = "#f2a600"

plt.rcParams.update({
    "figure.dpi": 130,
    "savefig.dpi": 200,
    "font.size": 11,
    "font.family": "DejaVu Sans",
    "axes.edgecolor": INK2,
    "axes.linewidth": 0.8,
    "axes.titlesize": 12,
    "axes.titleweight": "bold",
    "axes.labelcolor": INK,
    "axes.labelsize": 10.5,
    "xtick.color": INK,
    "ytick.color": INK,
    "text.color": INK,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "figure.facecolor": SURFACE,
    "axes.facecolor": SURFACE,
})

SETUP_ORDER = ["none", "iptables", "nftables", "tc", "xdp", "xdpnative"]
SETUP_LABEL = {"none": "none", "iptables": "iptables", "nftables": "nftables",
               "tc": "TC/tcx", "xdp": "XDP\n(generic)", "xdpnative": "XDP\n(native)"}
# colour carries a status hint only; position+label carry identity
SETUP_COLOR = {"none": NEUTRAL, "iptables": NEUTRAL_D, "nftables": NEUTRAL_D,
               "tc": BLUE, "xdp": BAD, "xdpnative": GOOD}


def grid(ax):
    ax.yaxis.grid(True, color=GRID, linewidth=1.0, zorder=0)
    ax.set_axisbelow(True)
    ax.tick_params(length=0)


def human(n):
    n = float(n)
    if n >= 1e6:
        return f"{n/1e6:.2f}M"
    if n >= 1e3:
        return f"{n/1e3:.0f}k"
    return f"{n:.0f}"


def read(path):
    with open(path) as f:
        return list(csv.DictReader(f))


# ---------------------------------------------------------------------------
def load_net(path):
    """(attack,rate,setup) -> {metric: (mean, sd)}"""
    rows = read(path)
    acc = defaultdict(lambda: defaultdict(list))
    for r in rows:
        k = (r["attack"], int(r["rate_pps"]), r["setup"])
        for m in ("legit_mbps", "gw_idle_pct", "gw_soft_pct",
                  "gw_ip_rx_pps", "blocked_pps"):
            acc[k][m].append(float(r[m]))

    def ms(v):
        return (st.mean(v), st.stdev(v) if len(v) > 1 else 0.0)
    return {k: {m: ms(v) for m, v in d.items()} for k, d in acc.items()}


def fig_net_ipstack(net, out):
    rates = [100000, 500000, 1000000]
    fig, axes = plt.subplots(1, 3, figsize=(11, 3.9), sharey=True)
    for ax, rate in zip(axes, rates):
        xs, hs, es, cs = [], [], [], []
        for s in SETUP_ORDER:
            m = net[("udp1", rate, s)]["gw_ip_rx_pps"]
            xs.append(SETUP_LABEL[s]); hs.append(m[0]); es.append(m[1])
            cs.append(SETUP_COLOR[s])
        b = ax.bar(xs, hs, yerr=es, color=cs, width=0.74, zorder=3,
                   edgecolor=SURFACE, linewidth=1.2,
                   error_kw=dict(ecolor=INK2, lw=1, capsize=2))
        ax.set_yscale("log")
        ax.set_ylim(1e3, 3e6)
        grid(ax)
        ax.set_title(f"{human(rate)} pps", fontsize=11)
        for rect, h in zip(b, hs):
            ax.text(rect.get_x() + rect.get_width()/2, h*1.15, human(h),
                    ha="center", va="bottom", fontsize=8.5, color=INK)
        ax.tick_params(axis="x", labelsize=9)
    axes[0].set_ylabel("Packets reaching host IP stack  (pps, log)")
    fig.suptitle("Only XDP/TC keep the flood off the host IP stack  (single-source UDP flood)",
                 fontsize=12.5, fontweight="bold", y=1.03)
    fig.text(0.5, -0.04,
             "Lower is better. netfilter (iptables/nftables) drops after ip_rcv, so every packet still traverses the stack; "
             "TC/XDP drop before it.",
             ha="center", fontsize=8.8, color=INK2)
    fig.tight_layout()
    save(fig, out, "fig1_net_ipstack")


def fig_net_cpu(net, out):
    rates = [100000, 500000, 1000000]
    fig, axes = plt.subplots(1, 3, figsize=(11, 3.9), sharey=True)
    for ax, rate in zip(axes, rates):
        xs, hs, es, cs = [], [], [], []
        for s in SETUP_ORDER:
            m = net[("udp1", rate, s)]["gw_idle_pct"]
            xs.append(SETUP_LABEL[s]); hs.append(m[0]); es.append(m[1])
            cs.append(SETUP_COLOR[s])
        b = ax.bar(xs, hs, yerr=es, color=cs, width=0.74, zorder=3,
                   edgecolor=SURFACE, linewidth=1.2,
                   error_kw=dict(ecolor=INK2, lw=1, capsize=2))
        ax.set_ylim(0, 100)
        grid(ax)
        ax.set_title(f"{human(rate)} pps", fontsize=11)
        for rect, h in zip(b, hs):
            ax.text(rect.get_x()+rect.get_width()/2, h+1.5, f"{h:.0f}",
                    ha="center", va="bottom", fontsize=8.5, color=INK)
        ax.tick_params(axis="x", labelsize=9)
    axes[0].set_ylabel("Gateway CPU idle  (%)")
    fig.suptitle("Native XDP filters at near-zero CPU; generic XDP is the most expensive",
                 fontsize=12.5, fontweight="bold", y=1.03)
    fig.text(0.5, -0.04,
             "Higher idle = less CPU spent. Generic XDP drops early but at a steep softirq cost; "
             "native XDP (our patched bcmgenet) and TC drop early and stay cheap.",
             ha="center", fontsize=8.8, color=INK2)
    fig.tight_layout()
    save(fig, out, "fig2_net_cpu")


def fig_net_blocked(net, out):
    fig, axes = plt.subplots(1, 2, figsize=(9, 4.0), sharey=True)
    for ax, (atk, title) in zip(axes, [("udp1", "Single source"),
                                        ("udpN", "65k spoofed sources")]):
        xs, hs, es, cs = [], [], [], []
        for s in SETUP_ORDER:
            m = net[(atk, 500000, s)]["blocked_pps"]
            xs.append(SETUP_LABEL[s]); hs.append(m[0]); es.append(m[1])
            cs.append(SETUP_COLOR[s] if m[0] > 1000 else NEUTRAL)
        b = ax.bar(xs, hs, yerr=es, color=cs, width=0.74, zorder=3,
                   edgecolor=SURFACE, linewidth=1.2,
                   error_kw=dict(ecolor=INK2, lw=1, capsize=2))
        ax.set_ylim(0, 7.2e5)
        grid(ax)
        ax.set_title(title, fontsize=11)
        for rect, h in zip(b, hs):
            ax.text(rect.get_x()+rect.get_width()/2, h+1.2e4,
                    human(h) if h > 1000 else "0",
                    ha="center", va="bottom", fontsize=8.5, color=INK)
        ax.tick_params(axis="x", labelsize=9)
        ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: human(v)))
    axes[0].set_ylabel("Attack packets dropped by the filter  (pps)")
    fig.suptitle("Per-source rate limiting stops a single flood, not a distributed one  (500k pps)",
                 fontsize=12.0, fontweight="bold", y=1.02)
    fig.text(0.5, -0.03,
             "Against 65k spoofed sources every setup drops ~0: per-source limits never trip. A documented limitation.",
             ha="center", fontsize=8.8, color=INK2)
    fig.tight_layout()
    save(fig, out, "fig3_net_blocked")


# ---------------------------------------------------------------------------
def load_host(path):
    rows = read(path)
    acc = defaultdict(lambda: defaultdict(list))
    for r in rows:
        if r["pipeline_us"]:
            acc[r["scenario"]]["pipe"].append(float(r["pipeline_us"]))
        if r["e2e_ms"]:
            acc[r["scenario"]]["e2e"].append(float(r["e2e_ms"]))
        acc[r["scenario"]]["outcome"] = r["outcome"]
    return acc


ATTACK_ORDER = ["exec_tmp", "shadow_read", "shadow_write", "privesc",
                "ptrace", "module_load", "c2_connect"]
ATTACK_LABEL = {"exec_tmp": "exec /tmp", "shadow_read": "shadow read",
                "shadow_write": "shadow write", "privesc": "setuid root",
                "ptrace": "ptrace inject", "module_load": "kmod load",
                "c2_connect": "C2 connect"}


def fig_host_latency(host, out):
    fig, ax = plt.subplots(figsize=(9.2, 4.2))
    xs = [ATTACK_LABEL[s] for s in ATTACK_ORDER]
    hs = [st.mean(host[s]["pipe"]) for s in ATTACK_ORDER]
    es = [st.stdev(host[s]["pipe"]) for s in ATTACK_ORDER]
    b = ax.bar(xs, hs, yerr=es, color=BLUE, width=0.66, zorder=3,
               edgecolor=SURFACE, linewidth=1.2,
               error_kw=dict(ecolor=INK2, lw=1, capsize=2))
    grid(ax)
    for rect, h in zip(b, hs):
        ax.text(rect.get_x()+rect.get_width()/2, h+2, f"{h:.0f}",
                ha="center", va="bottom", fontsize=9, color=INK)
    ax.set_ylabel("Detection pipeline latency  (µs)")
    ax.set_ylim(0, max(hs)*1.25)
    ax.tick_params(axis="x", labelsize=9.5)
    ax.set_title("Host-layer detection latency, kernel event → alert  (35/35 detected, 0 false positives)",
                 fontsize=11.5)
    fig.text(0.5, -0.02,
             "Mean ± sd over 5 runs. In-kernel filtering means only real threats reach user space; benign controls raised 0 alerts.",
             ha="center", fontsize=8.8, color=INK2)
    fig.tight_layout()
    save(fig, out, "fig4_host_latency")


# ---------------------------------------------------------------------------
KC_ORDER = ["recon", "bruteforce", "dropper_exec", "cred_access",
            "c2_connect", "containment"]
KC_LABEL = {"recon": "1. Recon (port scan)", "bruteforce": "2. SSH brute force",
            "dropper_exec": "3. Dropper exec (/tmp)", "cred_access": "4. Credential access",
            "c2_connect": "5. C2 connect", "containment": "6. Containment (IP blocked)"}
KC_LAYER = {"recon": "network", "bruteforce": "network", "dropper_exec": "host",
            "cred_access": "host", "c2_connect": "host", "containment": "cross-layer"}
LAYER_COLOR = {"network": BLUE, "host": ORANGE, "cross-layer": GOOD}


def fig_killchain(path, out):
    rows = read(path)
    acc = defaultdict(list)
    for r in rows:
        if r["e2e_ms"]:
            acc[r["stage"]].append(float(r["e2e_ms"]))
    stages = [s for s in KC_ORDER]  # include containment (no latency metric)
    fig, ax = plt.subplots(figsize=(9.8, 4.4))
    ys = list(range(len(stages)))[::-1]
    for y, s in zip(ys, stages):
        color = LAYER_COLOR[KC_LAYER[s]]
        if s in acc:
            mean = st.mean(acc[s]); sd = st.stdev(acc[s]) if len(acc[s]) > 1 else 0
            ax.barh(y, mean, xerr=sd, height=0.58, color=color,
                    edgecolor=SURFACE, linewidth=1.2, zorder=3,
                    error_kw=dict(ecolor=INK2, lw=1, capsize=2))
            ax.text(mean*1.12, y, f"{mean:.0f} ms",
                    va="center", ha="left", fontsize=9, color=INK)
        else:
            # containment: cross-layer response, no stage-stop latency metric
            ax.scatter([0.65], [y], s=120, color=color, zorder=4,
                       edgecolor=SURFACE, linewidth=1.2)
            ax.text(0.9, y, "✓ C2 IP auto-blocked in XDP",
                    va="center", ha="left", fontsize=9, color=INK)
    ax.set_yticks(ys)
    ax.set_yticklabels([KC_LABEL[s] for s in stages], fontsize=9.5)
    ax.set_xlabel("End-to-end time to stop the stage  (ms, log)")
    ax.set_xscale("log")
    ax.set_xlim(0.5, 1400)
    ax.set_ylim(-0.6, len(stages)-0.4)
    ax.xaxis.grid(True, color=GRID, linewidth=1.0, zorder=0)
    ax.set_axisbelow(True); ax.tick_params(length=0)
    handles = [plt.Rectangle((0, 0), 1, 1, color=LAYER_COLOR[l]) for l in
               ["network", "host", "cross-layer"]]
    ax.legend(handles, ["network layer", "host layer", "cross-layer"],
              loc="lower right", frameon=False, fontsize=9)
    ax.set_title("Mirai-style kill chain: every stage caught  (30/30 across 5 runs)",
                 fontsize=11.5)
    fig.text(0.5, -0.02,
             "Each stage stopped at the layer that owns it; the host-observed C2 connect is auto-contained by an XDP IP block.",
             ha="center", fontsize=8.8, color=INK2)
    fig.tight_layout()
    save(fig, out, "fig5_killchain")


# ---------------------------------------------------------------------------
def load_overhead(path):
    rows = read(path)
    acc = defaultdict(list)   # (setup, op) -> [ns]
    for r in rows:
        acc[(r["setup"], r["op"])].append(float(r["ns_per_op"]))
    return acc


def fig_overhead(cur, out):
    setups = ["off", "open", "connect", "all", "enforce"]
    slabel = {"off": "no probes", "open": "open probe",
              "connect": "connect probe", "all": "all probes",
              "enforce": "all + enforcement"}
    ops = [("open", BLUE, "openat()"), ("connect", ORANGE, "connect()")]
    fig, ax = plt.subplots(figsize=(8.6, 4.2))
    n = len(ops); w = 0.38
    import numpy as np
    x = np.arange(len(setups))
    for i, (op, color, lab) in enumerate(ops):
        hs = [st.mean(cur[(s, op)]) for s in setups]
        es = [st.stdev(cur[(s, op)]) for s in setups]
        off = (i - (n-1)/2) * w
        b = ax.bar(x+off, hs, w, yerr=es, color=color, label=lab, zorder=3,
                   edgecolor=SURFACE, linewidth=1.0,
                   error_kw=dict(ecolor=INK2, lw=1, capsize=2))
        for rect, h in zip(b, hs):
            ax.text(rect.get_x()+rect.get_width()/2, h+40, f"{h:.0f}",
                    ha="center", va="bottom", fontsize=8, color=INK)
    ax.set_xticks(x); ax.set_xticklabels([slabel[s] for s in setups], fontsize=9.5)
    grid(ax)
    ax.set_ylabel("Syscall cost  (ns per call)")
    ax.legend(frameon=False, fontsize=9.5, loc="upper left")
    ax.set_title("Host-monitoring cost falls mainly on the syscalls a probe watches",
                 fontsize=11.5)
    fig.text(0.5, -0.02,
             "A probe adds cost mainly to its own syscall. In-kernel filtering keeps the connect probe cheap.",
             ha="center", fontsize=8.8, color=INK2)
    fig.tight_layout()
    save(fig, out, "fig6_overhead")


def fig_connect_opt(baseline, cur, out):
    off_b = st.mean(baseline[("off", "connect")])
    naive = st.mean(baseline[("connect", "connect")])
    off_c = st.mean(cur[("off", "connect")])
    filt = st.mean(cur[("connect", "connect")])
    vals = [(naive/off_b - 1)*100, (filt/off_c - 1)*100]
    labels = ["naive\n(event per connect)", "in-kernel filter\n(suspicious only)"]
    fig, ax = plt.subplots(figsize=(5.6, 4.2))
    b = ax.bar(labels, vals, color=[BAD, GOOD], width=0.6, zorder=3,
               edgecolor=SURFACE, linewidth=1.2)
    grid(ax)
    for rect, v in zip(b, vals):
        ax.text(rect.get_x()+rect.get_width()/2, v+3, f"+{v:.0f}%",
                ha="center", va="bottom", fontsize=11, fontweight="bold", color=INK)
    ax.set_ylabel("connect() overhead vs no probe")
    ax.set_ylim(0, max(vals)*1.25)
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:.0f}%"))
    ax.tick_params(axis="x", labelsize=9.5)
    ax.set_title("Moving the connect filter into the kernel", fontsize=11.5)
    fig.text(0.5, -0.03,
             "Reporting every connect is expensive; filtering to suspicious PIDs in-kernel cuts the cost 4×.",
             ha="center", fontsize=8.8, color=INK2)
    fig.tight_layout()
    save(fig, out, "fig7_connect_opt")


# ---------------------------------------------------------------------------
def save(fig, out, name):
    for ext in ("png",):
        p = os.path.join(out, f"{name}.{ext}")
        fig.savefig(p, bbox_inches="tight", facecolor=SURFACE)
    plt.close(fig)
    print("wrote", os.path.join(out, name + ".png"))


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    repo = os.path.abspath(os.path.join(here, "..", ".."))
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=os.path.join(repo, "tests", "results"))
    ap.add_argument("--out", default=os.path.join(
        repo, "..", "docs", "report", "figures"))
    a = ap.parse_args()
    R = a.results
    out = os.path.abspath(a.out)
    os.makedirs(out, exist_ok=True)

    net = load_net(os.path.join(R, "net_bench", "net_bench_full_20261219_184627.csv"))
    fig_net_ipstack(net, out)
    fig_net_cpu(net, out)
    fig_net_blocked(net, out)

    host = load_host(os.path.join(R, "host_attacks", "host_attacks_20261219_230955.csv"))
    fig_host_latency(host, out)

    fig_killchain(os.path.join(R, "killchain", "killchain_20261219_231102.csv"), out)

    cur = load_overhead(os.path.join(R, "host_overhead", "host_overhead_20261219_231157.csv"))
    # the connect-filter optimisation was measured on the earlier kernel
    opt = load_overhead(os.path.join(R, "host_overhead", "host_overhead_20261203_185110.csv"))
    base = load_overhead(os.path.join(R, "host_overhead", "host_overhead_20261203_162657.csv"))
    fig_overhead(cur, out)
    fig_connect_opt(base, opt, out)


if __name__ == "__main__":
    main()
