#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Copy the project sources to the Raspberry Pi for a native build.
# Third-party sources (kernel tree) and build outputs are never copied.
#
# Usage: deploy/dev/deploy_pi.sh [--build] <user@pi> [remote-dir]
#   --build     also configure and build on the Pi
#   remote-dir  default: iotgw (relative to the remote home directory)
set -euo pipefail

BUILD=0
if [ "${1:-}" = "--build" ]; then BUILD=1; shift; fi
HOST=${1:?usage: deploy/dev/deploy_pi.sh [--build] <user@pi> [remote-dir]}
DEST=${2:-iotgw}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)

# Patterns are anchored to the repository root.
EXCLUDES=(
    /.git /.gitmodules /.vscode/ /.cache/
    /build/ /build-*/
    /kernel/linux/
)

# Results are produced on the Pi and only flow back (deploy/dev/fetch_results.sh);
# excluded paths are also safe from --delete.
EXCLUDES+=(/tests/results/)
rsync -az --delete "${EXCLUDES[@]/#/--exclude=}" "$ROOT/" "$HOST:$DEST/"
echo "synced $ROOT -> $HOST:$DEST"

if [ "$BUILD" = 1 ]; then
    ssh "$HOST" "cd '$DEST' && cmake -S . -B build/gateway -DCMAKE_BUILD_TYPE=Release >/dev/null && cmake --build build/gateway -j4"
fi
