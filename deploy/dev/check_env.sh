#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Verify that the running kernel / NIC can host the gateway.
# Usage: deploy/dev/check_env.sh [iface]
IFACE=${1:-eth0}
ok()   { printf '  \e[32m[ OK ]\e[0m %s\n' "$*"; }
warn() { printf '  \e[33m[WARN]\e[0m %s\n' "$*"; }
fail() { printf '  \e[31m[FAIL]\e[0m %s\n' "$*"; }

echo "Kernel: $(uname -r) ($(uname -m))"
[ -f /proc/device-tree/model ] && echo "Board : $(tr -d '\0' </proc/device-tree/model)"

echo "== BPF support"
[ -r /sys/kernel/btf/vmlinux ] && ok "BTF available (/sys/kernel/btf/vmlinux)" \
    || fail "no kernel BTF: CO-RE will not work (need CONFIG_DEBUG_INFO_BTF=y)"

cfg=""
for f in /proc/config.gz "/boot/config-$(uname -r)"; do [ -r "$f" ] && cfg=$f && break; done
if [ -z "$cfg" ] && [ -e /sys/kernel/btf ]; then sudo modprobe configs 2>/dev/null; [ -r /proc/config.gz ] && cfg=/proc/config.gz; fi
if [ -n "$cfg" ]; then
    rd() { if [[ $cfg == *.gz ]]; then zcat "$cfg"; else cat "$cfg"; fi; }
    for opt in CONFIG_BPF_SYSCALL CONFIG_BPF_JIT CONFIG_DEBUG_INFO_BTF CONFIG_XDP_SOCKETS \
               CONFIG_BPF_EVENTS CONFIG_FTRACE_SYSCALLS CONFIG_NET_CLS_BPF CONFIG_PREEMPT_RT; do
        v=$(rd | grep -E "^$opt=" | cut -d= -f2)
        if [ "$v" = y ] || [ "$v" = m ]; then ok "$opt=$v"
        elif [ "$opt" = CONFIG_PREEMPT_RT ]; then echo "  [info] $opt not set"
        else warn "$opt not set"; fi
    done
else
    warn "kernel config not found (/proc/config.gz or /boot/config-*)"
fi
[ "$(cat /proc/sys/net/core/bpf_jit_enable 2>/dev/null)" = 1 ] && ok "BPF JIT enabled" \
    || warn "BPF JIT disabled (echo 1 > /proc/sys/net/core/bpf_jit_enable)"

echo "== Interface $IFACE"
if ip link show "$IFACE" >/dev/null 2>&1; then
    drv=$(ethtool -i "$IFACE" 2>/dev/null | awk '/^driver:/{print $2}')
    ok "present, driver: ${drv:-unknown}"
    echo "  queues: $(ls -d /sys/class/net/$IFACE/queues/rx-* 2>/dev/null | wc -l) rx"
    echo "  (native XDP support is tested at runtime: iotgwd -m native)"
else
    fail "interface $IFACE not found"
fi

echo "== Tools"
for t in clang bpftool cmake pkg-config; do
    command -v $t >/dev/null || [ -x /usr/sbin/$t ] && ok "$t" || fail "$t missing"
done
pkg-config --exists libbpf && ok "libbpf $(pkg-config --modversion libbpf)" || fail "libbpf-dev missing"
