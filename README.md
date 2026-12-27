# eBPF-Based Edge Security Gateway for IoT Devices

A lightweight security gateway for resource-constrained IoT edge nodes
(Raspberry Pi 4). It combines in-kernel network filtering (XDP / TC) with
host monitoring and enforcement (tracepoints and BPF LSM), driven by a single
C++ daemon (`iotgwd`, libbpf). The two layers are **correlated**: when a
suspicious process opens an outbound connection, the remote address is blocked
in the data path.

## Features

**Network, ingress** (XDP, or `tcx` for comparison; same policy):
- per-source rate limiting (flood mitigation), with optional timed blocks
- static and dynamic IP blocklists (`LPM_TRIE`, CIDR)
- port-scan and SSH/auth brute-force detection

**Network, egress** (`tcx/egress`, IPv4):
- destination allow-list (`net.egress`)
- DNS domain blocklist (`net.dns`)

**Host, observation** (syscall tracepoints):
- execution from writable directories, sensitive-file access, outbound
  connections, privilege escalation, `ptrace`, kernel-module load
- a `trusted_exe` list suppresses benign administration (sudo, SSH)

**Host, enforcement** (`host.enforce`, BPF LSM). A process is *suspicious* when
its program

- lies under `/tmp`, `/dev/shm` or `/var/tmp` (resolved path: symlinks, `..` and
  `./x` included),
- is fileless (`memfd` or deleted file),
- was started by a listed network service (`host.network_services`), or
- is not root-owned or is writable by others (`host.mark_untrusted_binaries`),

and so are its descendants. A suspicious process cannot reach the network
(`connect()`, `sendto()`, raw and `AF_PACKET` sockets), `ptrace` other
processes or open watched files, even as root. Two options apply to every
process: no execution from the writable directories, and self-protection (no
signals or `ptrace` to `iotgwd`, no eBPF state changes by others).

This needs `CONFIG_BPF_LSM=y` with `bpf` in the active LSM list; without it the
daemon warns and only observes.

## Repository layout

| Path | Contents |
|---|---|
| `src/` | `bpf/`: eBPF programs; `daemon/`: the user-space daemon `iotgwd` |
| `deploy/` | `gateway.yaml`; `appliance/`: boot service, firewall, SSH and NTP; `dev/`: set up a machine, deploy to the Pi |
| `kernel/` | build and install the Pi kernel; `patches/`: native XDP; `linux/`: kernel source (submodule) |
| `tests/` | `functional/`: pass/fail tests; `eval/`: attacks and benchmarks; `results/`: measurement data; `demo/`: live demo |

Build outputs go to `build/` (gitignored). The code of this project is
everything outside `kernel/linux/`, except the stock kernel config taken from
Raspberry Pi OS.

## Requirements

- Linux with BPF, BPF JIT, syscall tracepoints and **BTF**
  (`/sys/kernel/btf/vmlinux`). The stock Raspberry Pi OS kernel has no BTF; see
  [Kernel](#raspberry-pi-kernel).
- clang, bpftool, libbpf (>= 1.0), yaml-cpp, CMake (>= 3.18), a C++ compiler.

## Quick start

```bash
deploy/dev/setup_deps.sh           # build and test dependencies (apt or dnf)
deploy/dev/check_env.sh eth0       # BTF / kernel config / NIC check
cmake -S . -B build/gateway && cmake --build build/gateway -j4
sudo tests/functional/selftest.sh  # self-test in a veth pair and network namespace
sudo build/gateway/iotgwd -c deploy/gateway.yaml -i eth0 --duration 60
```

`deploy/gateway.yaml` is the appliance profile: it limits outbound traffic on
`eth0` and `wlan0` to two local networks and NTP, and protects the daemon from
being stopped. Adjust it first; `--duration` makes a trial run end by itself.

## Raspberry Pi kernel

The source is the submodule `kernel/linux` (raspberrypi/linux
`rpi-6.18.y`, 6.18.65, `16ae2649d`); the build script fetches that commit on
first use. The build adds BTF and BPF LSM (`CONFIG_LSM="bpf"`, so `cmdline.txt`
is untouched), builds `bcmgenet` as a module and applies the native XDP patch
(`kernel/patches/`).

```bash
# on an x86_64 host with aarch64-linux-gnu-gcc and pahole
kernel/build_rpi_kernel.sh                # result in build/kernel-out/
kernel/install_rpi_kernel.sh <user>@<pi>  # first install on a stock Pi, then reboot
```

To try a later build safely, with a new `LOCALVERSION`:
`kernel/deploy_tryboot.sh <user>@<pi>` boots it once, and `--commit` makes it the
default. To go back to the stock kernel, remove the `kernel=kernel8-...` lines
from `/boot/firmware/config.txt`.

## Deploying to the Pi

```bash
deploy/dev/deploy_pi.sh --build <user>@<pi>  # rsync the sources and build natively
```

## Appliance install

On the Pi, after building into `build/gateway`:

```bash
sudo deploy/appliance/install_service.sh && sudo reboot
```

This installs `iotgwd` as a boot service with `deploy/gateway.yaml`, pins NTP to
the allowed addresses and restricts SSH to keys from the local networks. All
traffic is blocked from early boot until `iotgwd` reports ready; after 90 s the
block is lifted anyway (fail-open, so a broken daemon cannot lock you out).

To change or update it, or to run the tests below:
`sudo systemctl disable iotgwd iotgwd-bootlock && sudo reboot`. With the egress
list active, `apt` cannot reach the internet.

## Tests and evaluation

```bash
sudo tests/functional/selftest.sh      # 9 functional checks
sudo tests/functional/enforce_test.sh  # BPF LSM enforcement (LSM kernel)
sudo tests/eval/host_attacks.sh -n 5   # attacks and benign controls
sudo tests/eval/testbed_netns.sh up    # test network for the kill chain
sudo tests/eval/killchain.sh -n 5      # Mirai-style kill chain
sudo tests/eval/host_overhead.sh -n 5  # syscall cost
sudo tests/functional/egress_test.sh   # egress allow-list
sudo tests/functional/dns_test.sh      # DNS blocklist

# network comparison, run on the attacker machine (-t gateway, -i local interface)
tests/eval/net_bench.sh -t <user>@<pi> -i <iface> \
    -s "none iptables nftables tc xdp xdpnative" -r "100000 500000 1000000"

python3 tests/eval/make_figures.py     # report figures from the CSVs
```

Results are in `tests/results/` (see its README).
No external dataset is used: all traffic and attacks are generated by the
scripts above, and the raw CSVs and logs behind every table and figure of the
report are kept in `tests/results/`.

## Demo

`tests/demo/` holds the live demo: a laptop attacks the Pi over the cable while
a terminal dashboard shows the traffic, the Pi's CPU, blocked attackers and the
gateway's events. See `tests/demo/README.md`.

## Limits

- Ingress filtering is configured for one interface (`eth0`); the egress list
  covers IPv4 only.
- Location-based suspicion is a tripwire: `sh /tmp/x.sh` runs a trusted
  interpreter, and a root attacker can install a root-owned binary.
- Root can still disable self-protection by disabling the service and rebooting.
- A crashed daemon's filters are detached until systemd restarts it.

## License

GPL-2.0, see `LICENSE`. `kernel/linux` is the Raspberry Pi Linux kernel
(GPL-2.0), included as a git submodule.
