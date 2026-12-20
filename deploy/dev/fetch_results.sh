#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Copy experiment results from the Pi into tests/results/ (never deletes).
#
# Usage: deploy/dev/fetch_results.sh <user@pi> [remote-dir]
set -euo pipefail
HOST=${1:?usage: deploy/dev/fetch_results.sh <user@pi> [remote-dir]}
DEST=${2:-iotgw}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
rsync -av "$HOST:$DEST/tests/results/" "$ROOT/tests/results/"
