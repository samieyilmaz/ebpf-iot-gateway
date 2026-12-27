#!/usr/bin/env bash
# Opens the live-demo screen in one terminal (tmux):
#   left:  dashboard.py  (the gateway's live view)
#   right: scenario.sh   (the attack, one step per Enter)
#   PI_SSH=user@<Pi management IP> ./demo_layout.sh
set -euo pipefail
cd "$(dirname "$0")"
PI_SSH=${PI_SSH:?set PI_SSH=user@<Pi management IP>}
S=iotgw-demo
tmux kill-session -t "$S" 2>/dev/null || true
tmux new-session -d -s "$S" -x "$(tput cols)" -y "$(tput lines)" "PI_SSH=$PI_SSH ./dashboard.py"
tmux split-window -h -t "$S" -l 42% "PI_SSH=$PI_SSH ./scenario.sh; exec bash"
tmux set -t "$S" mouse on
exec tmux attach -t "$S"
