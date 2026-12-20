# Raw results

Raspberry Pi 4 (2 GB). CSV columns are described in each script's header.
Times in file names are UTC.

## Used in the report (kernel 6.18.65-v8-lsm+, final code)

| File | Script | Result |
|---|---|---|
| `host_attacks/host_attacks_20261219_230955.*` | `host_attacks.sh -n 5` | 35 TP, 20 TN, 0 FP, 0 FN |
| `killchain/killchain_20261219_231102*` | `killchain.sh -n 5` | 30/30 stages stopped |
| `host_overhead/host_overhead_20261219_231157.csv` | `host_overhead.sh -n 5 -s "off all <probes> enforce enforce_full"` | syscall cost |

Same session, not stored as CSV: `selftest.sh` 9/9, `enforce_test.sh` 38/38,
`egress_test.sh` 3/3, `dns_test.sh` 3/3.

## Used in the report (kernel 6.18.65-v8-btf+)

| File | Script | Notes |
|---|---|---|
| `net_bench/net_bench_full_20261219_184627.csv` | `net_bench.sh` | Network comparison, figures 1-3: none, iptables, nftables, tc, generic and native XDP |
| `host_overhead/host_overhead_20261203_162657.csv`, `..._185110.csv` | `host_overhead.sh -n 5` | connect() cost before and after filtering in the kernel (+158% -> +36%) |

Attacker: a laptop on a gigabit cable to the gateway's `eth0`.
