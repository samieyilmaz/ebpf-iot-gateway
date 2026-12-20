#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Install a kernel built by build_rpi_kernel.sh *next to* the running one and
# arm it for a one-shot "tryboot", over SSH (no SD card handling).
#
# The new kernel needs its own release name (e.g. LOCALVERSION=-v8-lsm), so
# it gets its own /lib/modules/<release>: a module built against one vmlinux
# BTF does not load on another, so sharing the directory would leave a
# rolled-back kernel without network drivers.
#
#   kernel/deploy_tryboot.sh <user>@<pi>            copy + write tryboot.txt
#   ssh <user>@<pi> "sudo reboot '0 tryboot'"        boot it once
#     - boots fine: kernel/deploy_tryboot.sh --commit <user>@<pi>
#       (makes it the default in config.txt; old kernel stays installed)
#     - hangs: power-cycle the Pi; it boots config.txt (the old kernel) again
#
# The Pi user needs passwordless sudo.
set -euo pipefail

COMMIT=0
if [ "${1:-}" = "--commit" ]; then COMMIT=1; shift; fi
HOST=${1:?usage: kernel/deploy_tryboot.sh [--commit] <user>@<pi>}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=${OUT:-$ROOT/build/kernel-out}
KREL=$(cat "$OUT/kernelrelease")
KIMG=$(cat "$OUT/kernelimage")
FW=/boot/firmware

if [ "$COMMIT" = 1 ]; then
    ssh "$HOST" "set -e
        [ \"\$(uname -r)\" = '$KREL' ] || { echo 'running '\$(uname -r)', not $KREL: tryboot it first'; exit 1; }
        sudo cp $FW/config.txt $FW/config.txt.pre-$KREL
        sudo sed -i 's/^kernel=.*/kernel=$KIMG/' $FW/config.txt
        grep -n '^kernel=' $FW/config.txt"
    echo "committed: $KIMG is now the default (backup: $FW/config.txt.pre-$KREL)"
    exit 0
fi

[ -f "$OUT/boot/$KIMG" ] && [ -d "$OUT/lib/modules/$KREL" ] || {
    echo "no build in $OUT" >&2; exit 1; }
RUNNING=$(ssh "$HOST" uname -r)
[ "$RUNNING" != "$KREL" ] || {
    echo "the Pi already runs $KREL; build with another LOCALVERSION" >&2; exit 1; }

echo "copying $KIMG + modules $KREL to $HOST (running: $RUNNING)"
rsync -a --delete "$OUT/lib/modules/$KREL/" "$HOST:/tmp/kinst-mods/"
rsync -a "$OUT/boot/$KIMG" "$HOST:/tmp/kinst-$KIMG"

ssh "$HOST" "set -e
    sudo rm -rf /lib/modules/$KREL.new
    sudo cp -a /tmp/kinst-mods /lib/modules/$KREL.new
    sudo chown -R root:root /lib/modules/$KREL.new
    sudo rm -rf /lib/modules/$KREL
    sudo mv /lib/modules/$KREL.new /lib/modules/$KREL
    sudo cp /tmp/kinst-$KIMG $FW/$KIMG
    sudo sed 's/^kernel=.*/kernel=$KIMG/' $FW/config.txt | sudo tee $FW/tryboot.txt >/dev/null
    grep -q '^kernel=$KIMG' $FW/tryboot.txt || { echo 'no kernel= line in config.txt' >&2; exit 1; }
    rm -rf /tmp/kinst-mods /tmp/kinst-$KIMG
    sync
    echo; echo 'tryboot.txt kernel line:'; grep -n '^kernel=' $FW/tryboot.txt
    echo 'config.txt kernel line (unchanged):'; grep -n '^kernel=' $FW/config.txt"

cat <<EOF

Installed $KREL next to $RUNNING. Next:
  ssh $HOST "sudo reboot '0 tryboot'"          # one-shot boot of $KIMG
  ssh $HOST uname -r                           # expect $KREL
  kernel/deploy_tryboot.sh --commit $HOST      # keep it as the default
If it does not come back, power-cycle the Pi: it boots $RUNNING again.
EOF
