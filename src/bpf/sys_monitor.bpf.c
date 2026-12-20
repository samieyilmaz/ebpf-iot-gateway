// SPDX-License-Identifier: GPL-2.0
/*
 * Host-level threat observation and enforcement for the IoT edge gateway.
 *
 * Observation uses tracepoints only (stable ABI, no kprobes) so the same
 * object runs on x86_64 development machines and on the Raspberry Pi 4
 * (arm64). Filtering is done in-kernel where cheap (watched-file lookup,
 * loopback connects, privilege changes) so the ring buffer only carries
 * events the policy engine actually cares about.
 *
 * The BPF LSM hooks (second half of the file) run before the kernel performs
 * an operation: they judge a binary at exec time and, when enforcement is
 * enabled, deny operations. They need a kernel with BPF LSM active.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "common.h"

#define EPERM          1
#define AF_INET        2
#define AF_INET6       10
#define AF_PACKET      17
#define SOCK_RAW       3
#define SOCK_TYPE_MASK 0xf
#define PTRACE_ATTACH  16
#define PTRACE_SEIZE   0x4206
#define PTRACE_MODE_ATTACH 0x02

char LICENSE[] SEC("license") = "GPL";

/* Set by the daemon before load so it does not observe itself. */
const volatile __u32 self_tgid = 0;

/* 1: only report connect() of suspicious processes (or their children);
 * 0: report every outbound connect (log_all_connect). */
const volatile __u32 filter_connect = 0;

/* Directory prefixes that make an exec suspicious (absolute paths only).
 * Without BPF LSM, relative paths are resolved and checked by the daemon. */
const volatile __u32 n_susp_prefix = 0;
const volatile char susp_prefix[MAX_SUSP_PREFIX][SUSP_PREFIX_LEN] = {};

/* Suspicious processes (tgid -> SUSP_*). Filled here at exec and fork time, so
 * a fast payload cannot act before the daemon has seen it, and by the daemon.
 * Removed when the process exits. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, MAX_SUSP_PIDS);
	__type(key, __u32);
	__type(value, __u8);
} susp_pids SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 512 * 1024);
} sys_events SEC(".maps");

/* FNV-1a 64-bit hash of each watched absolute path (computed the same way
 * by the daemon). Hashing lets the hot path key on 8 bytes and skip the
 * 128-byte memset + 128-byte key lookup that every openat() used to pay. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_WATCHED_FILES);
	__type(key, __u64);
	__type(value, __u32);
} watched_files SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct path_key);
} path_scratch SEC(".maps");

/* Resolved binary path (tgid -> path) handed from the LSM exec hook, which
 * can resolve it, to the exec tracepoint, which reports it. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, struct path_key);
} exec_paths SEC(".maps");

static __always_inline int is_self(void)
{
	return (bpf_get_current_pid_tgid() >> 32) == self_tgid;
}

static __always_inline struct sys_event *new_event(__u32 type)
{
	struct sys_event *e;
	struct task_struct *task, *parent;
	__u64 id = bpf_get_current_pid_tgid();

	e = bpf_ringbuf_reserve(&sys_events, sizeof(*e), 0);
	if (!e)
		return NULL;

	task   = (struct task_struct *)bpf_get_current_task();
	parent = BPF_CORE_READ(task, real_parent);

	e->ts_ns  = bpf_ktime_get_ns();
	e->arg    = 0;
	e->type   = type;
	e->pid    = id >> 32;
	e->tid    = (__u32)id;
	e->ppid   = BPF_CORE_READ(parent, tgid);
	e->uid    = (__u32)bpf_get_current_uid_gid();
	e->daddr  = 0;
	e->dport  = 0;
	e->family = 0;
	e->aux    = 0;
	e->path[0] = '\0';
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	BPF_CORE_READ_STR_INTO(&e->pcomm, parent, comm);
	return e;
}

static __always_inline int has_susp_prefix(const char *path)
{
	for (int i = 0; i < MAX_SUSP_PREFIX; i++) {
		int match = 1;

		if (i >= n_susp_prefix)
			break;
		for (int j = 0; j < SUSP_PREFIX_LEN; j++) {
			char c = susp_prefix[i][j];

			if (!c)
				break;
			if (path[j] != c) {
				match = 0;
				break;
			}
		}
		if (match)
			return 1;
	}
	return 0;
}

static __always_inline int pid_suspicious(__u32 pid)
{
	return bpf_map_lookup_elem(&susp_pids, &pid) != NULL;
}

static __always_inline __u32 current_ppid(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();

	return BPF_CORE_READ(task, real_parent, tgid);
}

SEC("tp/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
{
	struct sys_event *e;
	unsigned int off;
	__u8 *v;

	if (is_self())
		return 0;
	e = new_event(SYS_EV_EXEC);
	if (!e)
		return 0;
	/* With BPF LSM, exec_check has already judged the binary (resolved path,
	 * link count) and marked the process; report its verdict and
	 * the resolved path, and keep the process marked. */
	v = bpf_map_lookup_elem(&susp_pids, &e->pid);
	if (v && *v >= SUSP_PEND_WRITABLE && *v <= SUSP_PEND_UNTRUSTED) {
		struct path_key *rp = bpf_map_lookup_elem(&exec_paths, &e->pid);

		if (rp) {
			__builtin_memcpy(e->path, rp->path, sizeof(e->path));
			bpf_map_delete_elem(&exec_paths, &e->pid);
		}
		e->aux = *v - 1; /* EXEC_AUX_* */
		*v = SUSP_MARKED;
		bpf_ringbuf_submit(e, 0);
		return 0;
	}
	/* Without it: the path as passed to execve(). */
	off = ctx->__data_loc_filename & 0xFFFF;
	bpf_probe_read_kernel_str(e->path, sizeof(e->path), (void *)ctx + off);
	if (has_susp_prefix(e->path) || pid_suspicious(e->ppid)) {
		__u8 one = SUSP_MARKED;

		bpf_map_update_elem(&susp_pids, &e->pid, &one, BPF_ANY);
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* The mark is inherited at fork too, so a process cannot shed it by forking
 * without exec (subshells, daemonizing); enforcement relies on this. */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(handle_fork, struct task_struct *parent, struct task_struct *child)
{
	__u32 ptgid = parent->tgid, ctgid = child->tgid;
	__u8 one = SUSP_MARKED;

	if (ctgid == ptgid || !pid_suspicious(ptgid)) /* new thread / not marked */
		return 0;
	bpf_map_update_elem(&susp_pids, &ctgid, &one, BPF_ANY);
	return 0;
}

/* Drop the mark as soon as the whole thread group is gone, so a reused PID
 * never inherits a dead process's restrictions. */
SEC("tp_btf/sched_process_exit")
int BPF_PROG(handle_exit, struct task_struct *p, bool group_dead)
{
	__u32 tgid = p->tgid;

	if (group_dead)
		bpf_map_delete_elem(&susp_pids, &tgid);
	return 0;
}

/* FNV-1a over the first len bytes (len excludes the NUL terminator). */
static __always_inline __u64 fnv1a(const char *s, int len)
{
	__u64 h = 0xcbf29ce484222325ULL;

	for (int i = 0; i < MAX_PATH_LEN; i++) {
		if (i >= len)
			break;
		h ^= (unsigned char)s[i];
		h *= 0x100000001b3ULL;
	}
	return h;
}

SEC("tp/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx)
{
	struct path_key *k;
	struct sys_event *e;
	__u32 zero = 0;
	__u64 hash;
	int len;

	if (is_self())
		return 0;
	k = bpf_map_lookup_elem(&path_scratch, &zero);
	if (!k)
		return 0;
	/* probe_read_user_str returns the byte count including the NUL. */
	len = bpf_probe_read_user_str(k->path, sizeof(k->path),
				      (const char *)ctx->args[1]);
	if (len <= 1)
		return 0;
	hash = fnv1a(k->path, len - 1);
	if (!bpf_map_lookup_elem(&watched_files, &hash))
		return 0;

	e = new_event(SYS_EV_OPEN);
	if (!e)
		return 0;
	__builtin_memcpy(e->path, k->path, sizeof(e->path));
	e->arg = (__s64)ctx->args[2];
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp/syscalls/sys_enter_connect")
int handle_connect(struct trace_event_raw_sys_enter *ctx)
{
	struct sockaddr_in sin = {};
	struct sys_event *e;

	if (is_self())
		return 0;
	if (filter_connect &&
	    !pid_suspicious(bpf_get_current_pid_tgid() >> 32) &&
	    !pid_suspicious(current_ppid()))
		return 0;
	if (bpf_probe_read_user(&sin, sizeof(sin), (void *)ctx->args[1]))
		return 0;
	if (sin.sin_family != AF_INET)
		return 0;
	/* ignore 127.0.0.0/8 */
	if ((sin.sin_addr.s_addr & bpf_htonl(0xff000000)) == bpf_htonl(0x7f000000))
		return 0;

	e = new_event(SYS_EV_CONNECT);
	if (!e)
		return 0;
	e->family = AF_INET;
	e->daddr  = sin.sin_addr.s_addr;
	e->dport  = bpf_ntohs(sin.sin_port);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

static __always_inline int emit_privesc(__s64 target_uid)
{
	struct sys_event *e;

	if ((__u32)bpf_get_current_uid_gid() == 0)
		return 0; /* already root */
	e = new_event(SYS_EV_PRIVESC);
	if (!e)
		return 0;
	e->arg = target_uid;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp/syscalls/sys_enter_setuid")
int handle_setuid(struct trace_event_raw_sys_enter *ctx)
{
	if (is_self() || (__u32)ctx->args[0] != 0)
		return 0;
	return emit_privesc(0);
}

SEC("tp/syscalls/sys_enter_setresuid")
int handle_setresuid(struct trace_event_raw_sys_enter *ctx)
{
	if (is_self())
		return 0;
	if ((__u32)ctx->args[0] == 0 || (__u32)ctx->args[1] == 0 ||
	    (__u32)ctx->args[2] == 0)
		return emit_privesc(0);
	return 0;
}

SEC("tp/syscalls/sys_enter_ptrace")
int handle_ptrace(struct trace_event_raw_sys_enter *ctx)
{
	struct sys_event *e;
	long req = (long)ctx->args[0];

	if (is_self() || (req != PTRACE_ATTACH && req != PTRACE_SEIZE))
		return 0;
	e = new_event(SYS_EV_PTRACE);
	if (!e)
		return 0;
	e->arg = (__s64)ctx->args[1];
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp/syscalls/sys_enter_finit_module")
int handle_finit_module(struct trace_event_raw_sys_enter *ctx)
{
	struct sys_event *e;

	if (is_self())
		return 0;
	e = new_event(SYS_EV_MODULE);
	if (!e)
		return 0;
	e->arg = (__s64)ctx->args[0]; /* fd */
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* modprobe may decompress a .ko.xz itself and pass the image in memory */
SEC("tp/syscalls/sys_enter_init_module")
int handle_init_module(struct trace_event_raw_sys_enter *ctx)
{
	struct sys_event *e;

	if (is_self())
		return 0;
	e = new_event(SYS_EV_MODULE);
	if (!e)
		return 0;
	e->arg = -1; /* no fd: image passed from user memory */
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ------------------------------------------------------------------ */
/* BPF LSM: enforcement and the exec-time verdict                       */
/* ------------------------------------------------------------------ */
/*
 * The tracepoints above can only observe. The programs below attach to LSM
 * hooks, which the kernel calls *before* it performs the operation; a
 * negative return (-EPERM) denies it. They need CONFIG_BPF_LSM=y with "bpf"
 * in the active LSM list. The daemon loads each group only when it is
 * switched on in the config and the kernel supports it.
 *
 * Restrictions apply only to processes already marked suspicious (see
 * exec_check, and inheritance at fork), so ordinary processes are unaffected.
 * exec_from_writable_dir and self_protect are separate options because they
 * apply to every process.
 */

/* ptrace_access_check is shared: deny ptrace by suspicious processes
 * (enforce.ptrace) and/or ptrace of iotgwd itself (enforce.self_protect). */
const volatile __u32 guard_ptrace_susp = 0;
const volatile __u32 guard_self = 0;

static __always_inline int current_suspicious(void)
{
	return pid_suspicious(bpf_get_current_pid_tgid() >> 32) ||
	       pid_suspicious(current_ppid());
}

static __always_inline void emit_deny(__u32 hook, __s64 arg)
{
	struct sys_event *e = new_event(SYS_EV_DENY);

	if (!e)
		return;
	e->aux = hook;
	e->arg = arg;
	bpf_ringbuf_submit(e, 0);
}

/* Network destination check for a suspicious process. Loopback (127/8,
 * ::1) and non-IP families (AF_UNIX etc.) stay allowed: local IPC is not
 * egress. via: 0 = connect(), 1 = sendto()/sendmsg() with an address. */
static __always_inline int deny_inet_dest(const void *addr, int addrlen, __s64 via)
{
	struct sys_event *e;
	__u16 family = 0;
	__u32 daddr = 0;
	__u16 dport = 0;

	if (!addr || addrlen < (int)sizeof(family))
		return 0;
	bpf_probe_read_kernel(&family, sizeof(family), addr);
	if (family == AF_INET) {
		struct sockaddr_in sin = {};

		if (addrlen < (int)sizeof(sin))
			return 0; /* the kernel rejects it with -EINVAL anyway */
		bpf_probe_read_kernel(&sin, sizeof(sin), addr);
		if ((sin.sin_addr.s_addr & bpf_htonl(0xff000000)) == bpf_htonl(0x7f000000))
			return 0;
		daddr = sin.sin_addr.s_addr;
		dport = bpf_ntohs(sin.sin_port);
	} else if (family == AF_INET6) {
		struct sockaddr_in6 sin6 = {};
		__u32 *a;

		if (addrlen < (int)sizeof(sin6))
			return 0;
		bpf_probe_read_kernel(&sin6, sizeof(sin6), addr);
		a = sin6.sin6_addr.in6_u.u6_addr32;
		if (!a[0] && !a[1] && !a[2] && a[3] == bpf_htonl(1))
			return 0;
		dport = bpf_ntohs(sin6.sin6_port);
	} else {
		return 0;
	}

	e = new_event(SYS_EV_DENY);
	if (e) {
		e->aux    = GUARD_CONNECT;
		e->arg    = via;
		e->family = family;
		e->daddr  = daddr;
		e->dport  = dport;
		bpf_ringbuf_submit(e, 0);
	}
	return -EPERM;
}

/* enforce.network: a suspicious process gets no network egress. connect()
 * is denied before the SYN is built, so no packet ever reaches the NIC. */
SEC("lsm/socket_connect")
int BPF_PROG(guard_connect, struct socket *sock, struct sockaddr *address, int addrlen,
	     int ret)
{
	if (ret)
		return ret;
	if (is_self() || !current_suspicious())
		return 0;
	return deny_inet_dest(address, addrlen, 0);
}

/* Unconnected UDP (sendto) and TCP Fast Open (sendto + MSG_FASTOPEN) carry
 * the destination in msg_name and never call connect(). */
SEC("lsm/socket_sendmsg")
int BPF_PROG(guard_sendmsg, struct socket *sock, struct msghdr *msg, int size, int ret)
{
	void *name;

	if (ret)
		return ret;
	name = BPF_CORE_READ(msg, msg_name);
	if (!name) /* connected socket: already checked at connect() */
		return 0;
	if (is_self() || !current_suspicious())
		return 0;
	return deny_inet_dest(name, BPF_CORE_READ(msg, msg_namelen), 1);
}

/* Raw IP and AF_PACKET sockets build their own headers and, with
 * PACKET_QDISC_BYPASS, skip the TC egress hook entirely. */
SEC("lsm/socket_create")
int BPF_PROG(guard_socket_create, int family, int type, int protocol, int kern, int ret)
{
	struct sys_event *e;

	if (ret)
		return ret;
	if (kern || (family != AF_PACKET && (type & SOCK_TYPE_MASK) != SOCK_RAW))
		return 0;
	if (is_self() || !current_suspicious())
		return 0;
	e = new_event(SYS_EV_DENY);
	if (e) {
		e->aux    = GUARD_CONNECT;
		e->arg    = 2; /* raw / packet socket */
		e->family = family;
		bpf_ringbuf_submit(e, 0);
	}
	return -EPERM;
}

/* enforce.ptrace / enforce.self_protect. Only attach-mode checks
 * (PTRACE_ATTACH/SEIZE, writes to /proc/PID/mem) are denied; read-mode
 * checks used by ps and /proc readers are left alone. */
SEC("lsm/ptrace_access_check")
int BPF_PROG(guard_ptrace, struct task_struct *child, unsigned int mode, int ret)
{
	__u32 target;

	if (ret)
		return ret;
	if (!(mode & PTRACE_MODE_ATTACH) || is_self())
		return 0;
	target = BPF_CORE_READ(child, tgid);
	if ((guard_self && target == self_tgid) ||
	    (guard_ptrace_susp && current_suspicious())) {
		emit_deny(GUARD_PTRACE, target);
		return -EPERM;
	}
	return 0;
}

/* enforce.watched_files: a suspicious process cannot open a watched file
 * (read or write). Sleepable hook, so bpf_d_path gives the full path. Only
 * suspicious processes pay for the path walk. */
SEC("lsm.s/file_open")
int BPF_PROG(guard_file_open, struct file *file, int ret)
{
	char buf[MAX_PATH_LEN] = {};
	struct sys_event *e;
	long len;
	__u64 hash;

	if (ret)
		return ret;
	if (is_self() || !current_suspicious())
		return 0;
	len = bpf_d_path((struct path *)&file->f_path, buf, sizeof(buf));
	if (len <= 1)
		return 0;
	hash = fnv1a(buf, len - 1);
	if (!bpf_map_lookup_elem(&watched_files, &hash))
		return 0;
	e = new_event(SYS_EV_DENY);
	if (e) {
		e->aux = GUARD_FILE_OPEN;
		e->arg = BPF_CORE_READ(file, f_flags);
		__builtin_memcpy(e->path, buf, sizeof(e->path));
		bpf_ringbuf_submit(e, 0);
	}
	return -EPERM;
}

/* Exec-time verdict on the binary itself (bprm->file), before the new
 * program runs, so the process is marked before its first instruction.
 * Sleepable hook, so bpf_d_path resolves symlinks, ".." and relative paths.
 * A script is checked once as itself, then again as its interpreter.
 *   fileless   no link on disk (memfd_create, or a deleted file): payloads
 *              that never touch the file system
 *   writable   resolved path under a suspicious directory
 *   service    exec'd by a listed network service (host.network_services):
 *              e.g. a broker starting a shell after a remote exploit
 *   untrusted  (host.mark_untrusted_binaries) not owned by root, or group/
 *              world writable, i.e. not installed by the package manager,
 *              unless under a trusted_exec_dirs prefix
 * enforce.exec_from_writable_dir (opt-in) refuses "writable" execs instead. */
const volatile __u32 guard_exec_deny = 0;
const volatile __u32 mark_untrusted = 0;
const volatile __u32 n_trusted_prefix = 0;
const volatile char trusted_prefix[MAX_TRUSTED_PREFIX][TRUSTED_PREFIX_LEN] = {};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_NET_SERVICES);
	__type(key, struct file_id);
	__type(value, __u8);
} net_services SEC(".maps");

static __always_inline int has_trusted_prefix(const char *path)
{
	for (int i = 0; i < MAX_TRUSTED_PREFIX; i++) {
		int match = 1;

		if (i >= n_trusted_prefix)
			break;
		for (int j = 0; j < TRUSTED_PREFIX_LEN; j++) {
			char c = trusted_prefix[i][j];

			if (!c)
				break;
			if (j >= MAX_PATH_LEN || path[j] != c) {
				match = 0;
				break;
			}
		}
		if (match)
			return 1;
	}
	return 0;
}

/* Is the program doing this execve() (still the old image at this point) a
 * listed network service? */
static __always_inline int exec_by_service(void)
{
	struct task_struct *task = (void *)bpf_get_current_task();
	struct file_id id = {};

	id.ino = BPF_CORE_READ(task, mm, exe_file, f_inode, i_ino);
	id.dev = BPF_CORE_READ(task, mm, exe_file, f_inode, i_sb, s_dev);
	return bpf_map_lookup_elem(&net_services, &id) != NULL;
}

#define S_IWGRP 0020
#define S_IWOTH 0002

SEC("lsm.s/bprm_check_security")
int BPF_PROG(exec_check, struct linux_binprm *bprm, int ret)
{
	struct path_key rp = {};
	struct sys_event *e;
	struct inode *inode;
	__u8 reason = 0;
	__u32 tgid;
	long len;

	if (ret)
		return ret;
	if (is_self())
		return 0;
	inode = BPF_CORE_READ(bprm, file, f_inode);
	len = bpf_d_path((struct path *)&bprm->file->f_path, rp.path, sizeof(rp.path));

	if (BPF_CORE_READ(inode, __i_nlink) == 0) {
		reason = SUSP_PEND_FILELESS;
	} else if (len > 1 && has_susp_prefix(rp.path)) {
		reason = SUSP_PEND_WRITABLE;
	} else if (exec_by_service()) {
		reason = SUSP_PEND_SERVICE;
	} else if (mark_untrusted &&
		   (BPF_CORE_READ(inode, i_uid.val) != 0 ||
		    (BPF_CORE_READ(inode, i_mode) & (S_IWGRP | S_IWOTH))) &&
		   !(len > 1 && has_trusted_prefix(rp.path))) {
		/* a path too long to resolve cannot prove it is trusted */
		reason = SUSP_PEND_UNTRUSTED;
	}
	if (!reason)
		return 0;

	if (guard_exec_deny && reason == SUSP_PEND_WRITABLE) {
		e = new_event(SYS_EV_DENY);
		if (e) {
			e->aux = GUARD_EXEC;
			__builtin_memcpy(e->path, rp.path, sizeof(e->path));
			bpf_ringbuf_submit(e, 0);
		}
		return -EPERM;
	}
	tgid = bpf_get_current_pid_tgid() >> 32;
	bpf_map_update_elem(&exec_paths, &tgid, &rp, BPF_ANY);
	bpf_map_update_elem(&susp_pids, &tgid, &reason, BPF_ANY);
	return 0;
}

/* enforce.self_protect (opt-in): nobody else may signal iotgwd. Signals
 * the kernel itself sends (Ctrl-C on its terminal, OOM) do not pass this
 * hook, so the daemon can still be stopped from its own terminal or by a
 * reboot. Signal 0 (existence check) is allowed, and so is PID 1: systemd
 * must be able to stop the service at shutdown (the unit refuses a manual
 * "systemctl stop"). */
SEC("lsm/task_kill")
int BPF_PROG(guard_signal, struct task_struct *p, struct kernel_siginfo *info, int sig,
	     const struct cred *cred, int ret)
{
	if (ret)
		return ret;
	if (!sig || is_self() || BPF_CORE_READ(p, tgid) != self_tgid)
		return 0;
	if (bpf_get_current_pid_tgid() >> 32 == 1)
		return 0;
	emit_deny(GUARD_SIGNAL, sig);
	return -EPERM;
}

/* enforce.self_protect: while iotgwd runs, no other process (PID 1 aside,
 * as systemd manages cgroup programs) may change eBPF state: load or
 * attach programs, detach links, or write maps. This keeps an attacker
 * from detaching the XDP/TC links, editing dyn_block or the egress policy,
 * or loading an eBPF rootkit. Read-only commands (bpftool prog/map show)
 * stay allowed. */
SEC("lsm/bpf")
int BPF_PROG(guard_bpf, int cmd, union bpf_attr *attr, unsigned int size, bool kernel,
	     int ret)
{
	__u32 pid;

	if (ret)
		return ret;
	if (kernel || is_self())
		return 0;
	switch (cmd) {
	case BPF_MAP_UPDATE_ELEM:
	case BPF_MAP_DELETE_ELEM:
	case BPF_MAP_LOOKUP_AND_DELETE_ELEM:
	case BPF_MAP_UPDATE_BATCH:
	case BPF_MAP_DELETE_BATCH:
	case BPF_MAP_LOOKUP_AND_DELETE_BATCH:
	case BPF_MAP_FREEZE:
	case BPF_PROG_LOAD:
	case BPF_PROG_ATTACH:
	case BPF_PROG_DETACH:
	case BPF_RAW_TRACEPOINT_OPEN:
	case BPF_LINK_CREATE:
	case BPF_LINK_UPDATE:
	case BPF_LINK_DETACH:
		break;
	default:
		return 0;
	}
	pid = bpf_get_current_pid_tgid() >> 32;
	if (pid == 1)
		return 0;
	/* Unprivileged callers (every login's "systemd --user" probes bpf())
	 * could not touch our objects anyway: refuse without an alert. */
	if ((__u32)bpf_get_current_uid_gid() == 0)
		emit_deny(GUARD_BPF, cmd);
	return -EPERM;
}
