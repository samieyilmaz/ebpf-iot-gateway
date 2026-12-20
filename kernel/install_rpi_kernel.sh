#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Install a kernel staged by build_rpi_kernel.sh onto the Pi over SSH,
# side by side with the stock kernel. Use it for the first install on a stock
# Pi; later kernels can be tried safely with deploy_tryboot.sh.
# Prompts for the Pi's sudo password.
#
# Usage: kernel/install_rpi_kernel.sh <user@pi> [out-dir]
#   out-dir defaults to build/kernel-out (as produced by build_rpi_kernel.sh)
#
# Rollback: remove the "[pi4] kernel=kernel8-... .img" block from
# /boot/firmware/config.txt (on the Pi, or with the SD card in another PC);
# stock DTBs are kept in /boot/firmware/stock-dtb-backup/.
set -euo pipefail

HOST=$1
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=$(realpath "${2:-$ROOT/build/kernel-out}")
KREL=$(cat "$OUT/kernelrelease")
KIMG=$(cat "$OUT/kernelimage")

echo "Copying $KREL to $HOST ..."
tar -C "$OUT" --no-same-owner -czf - lib boot | \
    ssh "$HOST" "rm -rf /tmp/kinst && mkdir -p /tmp/kinst && tar -C /tmp/kinst -xzf - --warning=no-timestamp"

ssh "$HOST" "cat > /tmp/kinst/install.sh" <<'EOF'
#!/bin/bash
set -euo pipefail
KREL=$1
NOW=$2
KIMG=$3
FW=/boot/firmware
# the Pi has no RTC; sync the clock from the build host if it is off
date -s "@$NOW" >/dev/null
cp -a /tmp/kinst/lib/modules/"$KREL" /lib/modules/
chown -R root:root /lib/modules/"$KREL"
depmod -a "$KREL"
cp "/tmp/kinst/boot/$KIMG" "$FW/"
mkdir -p "$FW/stock-dtb-backup"
[ -e "$FW/stock-dtb-backup/.done" ] || { cp "$FW"/bcm2711-*.dtb "$FW/stock-dtb-backup/"; touch "$FW/stock-dtb-backup/.done"; }
cp /tmp/kinst/boot/bcm2711-*.dtb "$FW/"
# no initramfs for the custom kernel: root fs drivers are built in
if ! grep -q "^kernel=$KIMG" "$FW/config.txt"; then
    cp "$FW/config.txt" "$FW/config.txt.bak-stock"
    printf '\n[pi4]\nkernel=%s\nauto_initramfs=0\n[all]\n' "$KIMG" >> "$FW/config.txt"
fi
apt-mark hold linux-image-rpi-v8 linux-image-rpi-2712 >/dev/null || true
rm -rf /tmp/kinst
echo "installed $KREL; reboot to activate"
EOF

ssh -t "$HOST" "sudo bash /tmp/kinst/install.sh '$KREL' '$(date +%s)' '$KIMG'"
