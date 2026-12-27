# Live demo

A short, visual demo of the gateway: one laptop attacks the Pi over the cable
while a dashboard shows what the gateway does.

| File | Purpose |
|---|---|
| `laptop_setup.sh` | One-time laptop setup: installs `nmap`, `hping3`, `nc`, `jq`, `tmux` and gives the wired card `192.168.100.1/24` |
| `demo_layout.sh` | Opens the demo screen in tmux: dashboard on the left, scenario on the right |
| `dashboard.py` | Live view over SSH: traffic passed/dropped, Pi CPU, blocked attackers, events as plain sentences (Python standard library only) |
| `scenario.sh` | The attack, one step per Enter: SYN flood, a payload on the Pi, port scan, C2 call-home, root trying to stop the gateway |
| `attacker.sh` | The same network attacks as single commands (`scan`, `brute`, `flood`, `c2`, `ping`) |

## Setup

- Pi running `iotgwd` as installed by `deploy/appliance/install_service.sh`,
  with `deploy/gateway.yaml`; its `eth0` is `192.168.100.3/24`.
- A cable from the laptop to the Pi's `eth0`.
- A second, management link from the laptop to the Pi (Wi-Fi in our setup). The
  dashboard and the on-device steps use it, because the cable side gets blocked
  during the demo.
- The laptop's SSH key in the Pi's `~/.ssh/authorized_keys`.

## Run

```bash
./laptop_setup.sh                                   # once
PI_SSH=user@<Pi management IP> ./demo_layout.sh     # the demo
```

`scenario.sh` asks for the laptop's sudo password at the start (for `hping3`).
Its C2 step blocks the laptop until the gateway restarts, so reboot the Pi before
running the demo again. Options: `BRUTE=1` adds a password-guessing step,
`ONLY="flood host"` runs some steps only, `AUTO=1` runs without pauses.
