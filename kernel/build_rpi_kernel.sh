#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Cross-compile the Raspberry Pi 4 (bcm2711, arm64) kernel with BTF and BPF LSM,
# starting from the config of the stock Raspberry Pi OS kernel.
#
# Usage: kernel/build_rpi_kernel.sh [base-config]
#   base-config : stock kernel config (default: kernel/stock-6.18.34-rpt-rpi-v8.config,
#                 obtained with: ssh <user>@<pi> 'zcat /proc/config.gz')
#
# Layout (relative to the repository root):
#   kernel/linux/  git submodule, pinned kernel source (patched in-tree)
#   kernel/patches/     local patches applied onto the submodule before build
#   build/kernel/       out-of-tree build directory      (gitignored)
#   build/kernel-out/   staged Image, modules and DTBs    (gitignored)
#
# Host requirements: aarch64-linux-gnu-gcc, pahole (dwarves) >= 1.16, bc,
# bison, flex, openssl-devel, elfutils-libelf-devel.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC=${SRC:-$ROOT/kernel/linux}
BUILD=${KBUILD_DIR:-$ROOT/build/kernel}
OUT=${OUT:-$ROOT/build/kernel-out}
BASE_CFG=$(realpath "${1:-$ROOT/kernel/stock-6.18.34-rpt-rpi-v8.config}")
LOCALVERSION=${LOCALVERSION:--v8-lsm}
# Kbuild also appends a LOCALVERSION *environment* variable to the release
# (6.18.65-v8-lsm-v8-lsm); keep the value in a shell variable only.
export -n LOCALVERSION
# Image name follows the version suffix (-v8-btf -> kernel8-btf.img,
# -v8-lsm -> kernel8-lsm.img), so differently named builds can sit side by
# side on the boot partition, each with its own /lib/modules/<release>.
KIMG=kernel8${LOCALVERSION#-v8}.img
JOBS=${JOBS:-$(nproc)}

export ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu-

command -v pahole >/dev/null || { echo "pahole not found (install dwarves)" >&2; exit 1; }

# Fetch the pinned kernel source on first use (only the recorded commit).
if [ ! -f "$SRC/Makefile" ]; then
    echo "Fetching kernel source submodule (shallow) ..."
    git -C "$ROOT" submodule update --init --depth 1 kernel/linux
fi

# Apply local kernel patches onto the pinned submodule (native XDP for
# bcmgenet). Idempotent: an already-applied patch is detected and skipped.
# Changes live only in the submodule working tree, never committed upstream.
PATCH_DIR="$ROOT/kernel/patches"
if [ -d "$PATCH_DIR" ]; then
    for p in "$PATCH_DIR"/*.patch; do
        [ -e "$p" ] || continue
        if git -C "$SRC" apply --reverse --check "$p" 2>/dev/null; then
            echo "Patch already applied: $(basename "$p")"
        elif git -C "$SRC" apply --check "$p" 2>/dev/null; then
            echo "Applying patch: $(basename "$p")"
            git -C "$SRC" apply "$p"
        else
            echo "ERROR: cannot apply $(basename "$p") cleanly" >&2
            exit 1
        fi
    done
fi

mkdir -p "$BUILD"
MAKE=(make -C "$SRC" O="$BUILD" -j"$JOBS")

cp "$BASE_CFG" "$BUILD/.config"
cfg() { "$SRC/scripts/config" --file "$BUILD/.config" "$@"; }

# --- changes relative to the stock Raspberry Pi OS config ---
cfg --set-str LOCALVERSION "$LOCALVERSION"
cfg --disable LOCALVERSION_AUTO
cfg --disable DEBUG_INFO_NONE
cfg --enable  DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT
cfg --disable DEBUG_INFO_REDUCED
cfg --disable DEBUG_INFO_SPLIT
cfg --enable  DEBUG_INFO_BTF
cfg --enable  DEBUG_INFO_BTF_MODULES
cfg --enable  BPF_JIT_ALWAYS_ON
# Build the on-board Ethernet driver as a module so native-XDP work on it
# can be iterated with rmmod/insmod instead of a full kernel rebuild + reboot.
cfg --module  BCMGENET
# BPF LSM: lets iotgwd attach eBPF programs to LSM hooks and *deny*
# operations (connect, ptrace, file open, exec, signals to itself)
# instead of only observing them. The stock config has CONFIG_LSM="" (only
# the always-on capability LSM is active), so putting "bpf" in the default
# list activates it at boot without touching cmdline.txt.
cfg --enable  BPF_LSM
cfg --set-str LSM "bpf"

"${MAKE[@]}" olddefconfig

for opt in DEBUG_INFO_BTF DEBUG_INFO_BTF_MODULES BPF_SYSCALL BPF_JIT FTRACE_SYSCALLS BPF_LSM; do
    grep -q "^CONFIG_$opt=y" "$BUILD/.config" || { echo "CONFIG_$opt not enabled after olddefconfig" >&2; exit 1; }
done

"${MAKE[@]}" Image modules dtbs

KREL=$("${MAKE[@]}" -s kernelrelease)
rm -rf "$OUT" && mkdir -p "$OUT/boot/overlays"
cp "$BUILD/arch/arm64/boot/Image" "$OUT/boot/$KIMG"
cp "$BUILD"/arch/arm64/boot/dts/broadcom/bcm2711-*.dtb "$OUT/boot/"
cp "$BUILD"/arch/arm64/boot/dts/overlays/*.dtbo "$OUT/boot/overlays/" 2>/dev/null || true
"${MAKE[@]}" INSTALL_MOD_PATH="$OUT" INSTALL_MOD_STRIP=1 modules_install
cp "$BUILD/.config" "$OUT/config-$KREL"
echo "$KREL" > "$OUT/kernelrelease"
echo "$KIMG" > "$OUT/kernelimage"

echo
echo "Built $KREL -> $OUT"
du -sh "$OUT/boot/$KIMG" "$OUT/lib/modules/$KREL"
