#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Install build dependencies (Raspberry Pi OS / Debian / Ubuntu / Fedora).
set -euo pipefail

if command -v apt-get >/dev/null; then
    sudo apt-get update
    # bpftool lives in "bpftool" on Debian 12+/RPi OS, "linux-tools-*" on Ubuntu
    sudo apt-get install -y clang llvm cmake make g++ pkg-config \
        libbpf-dev libelf-dev zlib1g-dev libyaml-cpp-dev \
        bpftool || sudo apt-get install -y linux-tools-common "linux-tools-$(uname -r)"
    # evaluation / attack-simulation tools
    sudo apt-get install -y iperf3 hping3 nmap sysstat mosquitto mosquitto-clients ethtool
elif command -v dnf >/dev/null; then
    sudo dnf install -y clang llvm cmake make gcc-c++ pkgconf-pkg-config \
        libbpf-devel elfutils-libelf-devel zlib-devel yaml-cpp-devel bpftool \
        iperf3 hping3 nmap sysstat mosquitto ethtool
else
    echo "unsupported distribution" >&2
    exit 1
fi
