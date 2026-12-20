/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Shared definitions between the eBPF kernel programs and the C++ daemon.
 * Every struct here crosses the kernel/user boundary, so layouts use
 * fixed-width types and explicit padding.
 */
#ifndef IOTGW_COMMON_H
#define IOTGW_COMMON_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#define TASK_COMM_LEN     16
#define MAX_PATH_LEN      128
#define MAX_CIDR_RULES    4096
#define MAX_TRACKED_SRC   65536
#define MAX_DYN_BLOCKS    16384
#define MAX_WATCHED_FILES 64
#define MAX_SCAN_TRACK    65536
#define MAX_AUTH_PORTS    32
#define MAX_SUSP_PIDS     4096
#define MAX_SUSP_PREFIX   4
#define SUSP_PREFIX_LEN   16
#define MAX_TRUSTED_PREFIX 4
#define TRUSTED_PREFIX_LEN 64
#define MAX_NET_SERVICES   8

/* ------------------------------------------------------------------ */
/* Network layer (XDP)                                                 */
/* ------------------------------------------------------------------ */

/* Index into the per-CPU stats array. Also used as the drop "reason". */
enum gw_stat {
	STAT_RX = 0,          /* every packet seen by the program */
	STAT_PASS,            /* passed after all checks */
	STAT_PASS_ALLOW,      /* passed via allowlist (no rate limiting) */
	STAT_NON_IPV4,        /* passed, not IPv4 (not inspected) */
	STAT_DROP_BLOCKLIST,  /* static CIDR blocklist */
	STAT_DROP_DYNBLOCK,   /* source is temporarily/dynamically blocked */
	STAT_DROP_SYN,        /* per-source TCP SYN rate exceeded */
	STAT_DROP_UDP,        /* per-source UDP rate exceeded */
	STAT_DROP_ICMP,       /* per-source ICMP rate exceeded */
	STAT_DROP_RATE,       /* per-source total packet rate exceeded */
	STAT_DROP_SCAN,       /* per-source distinct destination ports exceeded */
	STAT_DROP_AUTH,       /* per-source new connections to login ports exceeded */
	STAT_DROP_EGRESS,     /* egress: destination not on the allow-list */
	STAT_DROP_DNS,        /* egress: DNS query for a blocklisted domain */
	STAT_MAX,
};

struct stat_rec {
	__u64 packets;
	__u64 bytes;
};

/* Runtime configuration, written by the daemon into a 1-entry array map.
 * A limit of 0 disables that particular check. */
struct xdp_config {
	__u32 rate_limit_enabled;
	__u32 total_pps;
	__u32 syn_pps;
	__u32 udp_pps;
	__u32 icmp_pps;
	__u32 block_duration_sec; /* 0: only drop the excess, do not block */
	/* Port scan: more than scan_ports distinct destination ports (TCP SYN,
	 * or UDP below 32768) from one source within scan_window_sec. */
	__u32 scan_ports;
	__u32 scan_window_sec;
	/* Login brute force: more than auth_conn new TCP connections (SYN) to
	 * ports in the auth_ports map from one source within auth_window_sec. */
	__u32 auth_conn;
	__u32 auth_window_sec;
};

struct lpm_v4_key {
	__u32 prefixlen;
	__u32 addr; /* network byte order */
};

/* Egress policy, written by the daemon into a 1-entry array. */
struct egress_config {
	__u32 enabled;     /* 0: destination allow-list off */
	__u32 dns_enabled; /* 0: DNS blocklist off */
};

/* DNS query parsing bounds (wire-format QNAME). */
#define MAX_DNS_QLEN 128

/* Fixed one-second window counters per source address. */
struct src_state {
	__u64 win_start_ns;
	__u32 total;
	__u32 syn;
	__u32 udp;
	__u32 icmp;
	__u32 notified;
	__u32 _pad;
};

/* Longer-window counters per source (port scan, login brute force). */
struct src_slow {
	__u64 scan_start_ns;
	__u64 auth_start_ns;
	__u32 ports;      /* distinct destination ports in the scan window */
	__u32 auth;       /* new login connections in the auth window */
	__u32 notified;   /* bit 0: scan, bit 1: auth (event already sent) */
	__u32 _pad;
};

/* (source, destination port, protocol) already counted in a scan window. */
struct scan_key {
	__u32 saddr;
	__u16 dport;
	__u8  proto;
	__u8  _pad;
};

enum net_action {
	NET_ACT_DROP_EXCESS  = 1, /* packets over the limit dropped */
	NET_ACT_BLOCKED      = 2, /* source put on the dynamic blocklist */
	NET_ACT_EGRESS_BLOCK = 3, /* outbound packet to a non-allowed destination
				   * (net_event.saddr carries the destination) */
	NET_ACT_DNS_BLOCK    = 4, /* DNS query for a blocklisted domain dropped
				   * (saddr = resolver, rate = low 32 bits of the
				   * domain hash, for the daemon to name it) */
};

struct net_event {
	__u64 ts_ns;   /* bpf_ktime_get_ns() (CLOCK_MONOTONIC) */
	__u32 saddr;   /* network byte order */
	__u32 reason;  /* enum gw_stat */
	__u32 rate;    /* packets counted in the current window */
	__u16 dport;   /* host byte order, 0 if not TCP/UDP */
	__u8  proto;
	__u8  action;  /* enum net_action */
};

/* ------------------------------------------------------------------ */
/* Host layer (syscall / tracepoint monitoring)                        */
/* ------------------------------------------------------------------ */

enum sys_event_type {
	SYS_EV_EXEC = 1,     /* successful execve */
	SYS_EV_OPEN,         /* openat() on a watched file */
	SYS_EV_CONNECT,      /* outbound IPv4 connect() (non-loopback) */
	SYS_EV_PRIVESC,      /* setuid/setresuid to root by non-root */
	SYS_EV_PTRACE,       /* ptrace attach/seize */
	SYS_EV_MODULE,       /* kernel module load */
	SYS_EV_DENY,         /* operation denied by a BPF LSM hook (aux = guard_hook) */
};

/* BPF LSM enforcement hooks (sys_event.aux of a SYS_EV_DENY event). */
enum guard_hook {
	GUARD_CONNECT = 1,   /* network: connect/send/raw socket  daddr/dport/family */
	GUARD_PTRACE,        /* ptrace by suspicious / of iotgwd  arg = target tgid  */
	GUARD_FILE_OPEN,     /* suspicious process opens watched  path, arg = f_flags */
	GUARD_EXEC,          /* exec from a writable directory    path               */
	GUARD_SIGNAL,        /* signal to iotgwd                  arg = signal no.  */
	GUARD_BPF,           /* bpf() state change by others      arg = bpf cmd      */
};

/* susp_pids values. The BPF LSM exec hook judges the binary itself (resolved
 * path, owner, link count, who execs it) and stores a PEND_* reason; the exec
 * tracepoint reports it and turns it into MARKED. */
#define SUSP_MARKED          1
#define SUSP_PEND_WRITABLE   2  /* resolved path under a suspicious directory */
#define SUSP_PEND_FILELESS   3  /* no link on disk: memfd or deleted file */
#define SUSP_PEND_SERVICE    4  /* exec'd by a listed network service */
#define SUSP_PEND_UNTRUSTED  5  /* binary not owned by root, or group/world writable */

/* sys_event.aux of a SYS_EV_EXEC event = the reason above minus 1; path then
 * holds the kernel-resolved path. 0 = no kernel verdict. */
#define EXEC_AUX_WRITABLE    1
#define EXEC_AUX_FILELESS    2
#define EXEC_AUX_SERVICE     3
#define EXEC_AUX_UNTRUSTED   4

/* Identity of a network service binary (net_services map). dev is the
 * kernel's s_dev encoding: major << 20 | minor. */
struct file_id {
	__u64 ino;
	__u32 dev;
	__u32 pad;
};

struct path_key {
	char path[MAX_PATH_LEN];
};

struct sys_event {
	__u64 ts_ns;
	__s64 arg;        /* open flags / target uid / ptrace target pid */
	__u32 type;       /* enum sys_event_type */
	__u32 pid;        /* tgid */
	__u32 tid;
	__u32 ppid;
	__u32 uid;
	__u32 daddr;      /* network byte order (connect) */
	__u16 dport;      /* host byte order (connect) */
	__u16 family;
	__u32 aux;        /* SYS_EV_DENY: enum guard_hook; SYS_EV_EXEC: EXEC_AUX_* */
	char  comm[TASK_COMM_LEN];
	char  pcomm[TASK_COMM_LEN];
	char  path[MAX_PATH_LEN];
};

#endif /* IOTGW_COMMON_H */
