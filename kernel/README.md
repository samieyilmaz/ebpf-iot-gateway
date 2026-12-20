# Raspberry Pi kernel

`build_rpi_kernel.sh` builds it from the stock config kept here,
`install_rpi_kernel.sh` installs it on a stock Pi and `deploy_tryboot.sh` tries
a later build safely. Usage is in each script's header.

## Patches

The files in `patches/` are applied onto the pinned `kernel/linux` submodule by
`kernel/build_rpi_kernel.sh` before building. They are **not** committed to the
kernel submodule; the build script applies them to the working tree
idempotently (an already-applied patch is detected and skipped).

### `0001-bcmgenet-native-xdp.patch` — native XDP for the Raspberry Pi 4 NIC

The on-board Raspberry Pi 4 Ethernet controller (Broadcom GENET, `bcmgenet`)
ships upstream **without** native (driver-level) XDP support, so the gateway's
XDP program runs in the slower *generic/SKB* mode. This patch adds a minimal
native XDP data path to the driver.

#### What it does

* Adds `.ndo_bpf` (`XDP_SETUP_PROG`) so a program can be attached in driver
  mode. The program is stored in `priv->xdp_prog` and swapped live with
  `xchg()` + `bpf_prog_put()` — the RX buffer layout is identical with and
  without a program, so no buffer reallocation is needed.
* Registers `xdp_rxq_info` per RX ring and binds it to the existing
  `page_pool` memory model (`MEM_TYPE_PAGE_POOL`), enabling page recycling and
  `XDP_REDIRECT`.
* Runs the program in the RX hot path (`bcmgenet_desc_rx`) before building the
  skb. The 66-byte receive-status area (RSB + pad) ahead of the frame is reused
  as XDP headroom; the status block is read into locals first.
* Handles verdicts: **PASS** (builds the skb, honouring any
  `xdp_adjust_head/tail`), **DROP** (recycles the page), **REDIRECT** (via
  `xdp_do_redirect` + `xdp_do_flush`), **ABORTED** (`trace_xdp_exception`).
* Advertises `NETDEV_XDP_ACT_BASIC | NETDEV_XDP_ACT_REDIRECT`.

**Not implemented:** `XDP_TX` and `ndo_xdp_xmit` (a frame
returning `XDP_TX` is currently dropped with a trace event). XDP headroom is
limited to 66 bytes, so programs needing large `xdp_adjust_head` growth will be
bounded by the helper.

#### Why a module

`build_rpi_kernel.sh` sets `CONFIG_BCMGENET=m`, so the driver builds as
`genet.ko` and can be rebuilt and reloaded without rebuilding the kernel image.
Reloading it bounces the Ethernet link: keep the SSH session on Wi-Fi.

#### Build + test

```sh
kernel/build_rpi_kernel.sh                  # applies this patch, ships genet.ko
kernel/install_rpi_kernel.sh <user>@<pi>    # then reboot the Pi
```

With the patched driver loaded, the gateway's XDP attach binds in native mode
instead of generic; confirm with `ip link show eth0` or `bpftool net show`.

#### Status

Runs on the Raspberry Pi 4: the gateway attaches in native mode (`ip link show
eth0` reports `xdp`, not `xdpgeneric`) and was benchmarked against generic XDP,
TC and netfilter (see `tests/results/`). Without the patch the gateway
still works in generic mode.
