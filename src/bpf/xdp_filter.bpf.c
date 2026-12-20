// SPDX-License-Identifier: GPL-2.0
/*
 * Packet filter of the IoT edge gateway: ingress (XDP) and egress (tcx).
 *
 * The same filter runs either as XDP (xdp_gateway) or, for comparison, at
 * the TC ingress hook through tcx (tc_gateway). The logic is shared; only
 * the entry point and the return codes differ.
 *
 * Pipeline per packet:
 *   1. parse Ethernet (+ up to two VLAN tags) and IPv4
 *   2. allowlist (LPM)      -> PASS, skip rate limiting
 *   3. static blocklist (LPM) -> DROP
 *   4. dynamic blocklist (set by this program or by the daemon) -> DROP
 *   5. per-source fixed-window rate limiting for SYN / UDP / ICMP / total
 *   6. per-source port-scan and login brute-force detection (longer window)
 *      -> on violation (5, 6) DROP and optionally block the source for N s
 *
 * Egress (tc_egress): DNS query blocklist and destination allow-list.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "common.h"

#define ETH_P_IP      0x0800
#define ETH_P_8021Q   0x8100
#define ETH_P_8021AD  0x88A8
#define IP_FRAG_MASK  0x1FFF
#define NSEC_PER_SEC  1000000000ULL

char LICENSE[] SEC("license") = "GPL";

struct vlan_hdr_s {
	__be16 tci;
	__be16 encap_proto;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct xdp_config);
} cfg_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, MAX_CIDR_RULES);
	__type(key, struct lpm_v4_key);
	__type(value, __u32);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} allowlist SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, MAX_CIDR_RULES);
	__type(key, struct lpm_v4_key);
	__type(value, __u32);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} blocklist SEC(".maps");

/* source IPv4 (be) -> expiry in ns (CLOCK_MONOTONIC); 0 means permanent */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, MAX_DYN_BLOCKS);
	__type(key, __u32);
	__type(value, __u64);
} dyn_block SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, MAX_TRACKED_SRC);
	__type(key, __u32);
	__type(value, struct src_state);
} src_track SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, MAX_TRACKED_SRC);
	__type(key, __u32);
	__type(value, struct src_slow);
} slow_track SEC(".maps");

/* (src, dport, proto) -> scan window start in which it was last counted */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, MAX_SCAN_TRACK);
	__type(key, struct scan_key);
	__type(value, __u64);
} scan_seen SEC(".maps");

/* login service ports (host byte order) watched for brute force */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_AUTH_PORTS);
	__type(key, __u16);
	__type(value, __u8);
} auth_ports SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_MAX);
	__type(key, __u32);
	__type(value, struct stat_rec);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} net_events SEC(".maps");

/* Egress policy: destinations a protected host is allowed to reach. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct egress_config);
} egress_cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, MAX_CIDR_RULES);
	__type(key, struct lpm_v4_key);
	__type(value, __u32);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} egress_allow SEC(".maps");

/* Dedup egress events: destination -> last-notified time (ns). */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, MAX_DYN_BLOCKS);
	__type(key, __u32);
	__type(value, __u64);
} egress_seen SEC(".maps");

/* FNV-1a 64-bit hash of each blocklisted domain in DNS wire form
 * (length-prefixed labels, lowercased, no trailing root), computed the
 * same way by the daemon. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_CIDR_RULES);
	__type(key, __u64);
	__type(value, __u32);
} dns_blocklist SEC(".maps");

static __always_inline void stat_add(__u32 idx, __u64 bytes)
{
	struct stat_rec *r = bpf_map_lookup_elem(&stats, &idx);

	if (r) {
		r->packets++;
		r->bytes += bytes;
	}
}

static __always_inline int verdict(int action, __u32 stat, __u64 bytes)
{
	stat_add(stat, bytes);
	return action;
}

static __always_inline void emit_event(__u64 now, __u32 saddr, __u32 reason,
				       __u32 rate, __u8 proto, __u16 dport,
				       __u8 action)
{
	struct net_event *e = bpf_ringbuf_reserve(&net_events, sizeof(*e), 0);

	if (!e)
		return;
	e->ts_ns  = now;
	e->saddr  = saddr;
	e->reason = reason;
	e->rate   = rate;
	e->dport  = dport;
	e->proto  = proto;
	e->action = action;
	bpf_ringbuf_submit(e, 0);
}

static __always_inline __u32 bump(__u32 *ctr)
{
	return __sync_fetch_and_add(ctr, 1) + 1;
}

/*
 * Port scan and login brute force. Both need a window of several seconds,
 * so they use their own per-source state. Only connection attempts are
 * counted: TCP SYN without ACK, and UDP to ports below 32768 (replies to
 * the gateway's own UDP clients arrive on ephemeral ports and are skipped).
 * Returns the drop reason or 0; *first is set when no event was sent yet
 * in the current window.
 */
static __always_inline __u32 slow_checks(struct xdp_config *cfg, __u32 saddr,
					 __u8 proto, __u16 dport, int is_syn,
					 __u64 now, __u32 *rate, int *first)
{
	struct src_slow *sl = bpf_map_lookup_elem(&slow_track, &saddr);

	if (!sl) {
		struct src_slow init = { .scan_start_ns = now,
					 .auth_start_ns = now };
		bpf_map_update_elem(&slow_track, &saddr, &init, BPF_NOEXIST);
		sl = bpf_map_lookup_elem(&slow_track, &saddr);
		if (!sl)
			return 0;
	}

	if (cfg->auth_conn && is_syn && bpf_map_lookup_elem(&auth_ports, &dport)) {
		if (now - sl->auth_start_ns >=
		    (__u64)cfg->auth_window_sec * NSEC_PER_SEC) {
			sl->auth_start_ns = now;
			sl->auth = 0;
			sl->notified &= ~2u;
		}
		__u32 c = bump(&sl->auth);
		if (c > cfg->auth_conn) {
			*rate = c;
			*first = !(sl->notified & 2);
			sl->notified |= 2;
			return STAT_DROP_AUTH;
		}
	}

	if (cfg->scan_ports && (is_syn || (proto == IPPROTO_UDP && dport < 32768))) {
		if (now - sl->scan_start_ns >=
		    (__u64)cfg->scan_window_sec * NSEC_PER_SEC) {
			sl->scan_start_ns = now;
			sl->ports = 0;
			sl->notified &= ~1u;
		}
		__u64 win = sl->scan_start_ns;
		struct scan_key k = { .saddr = saddr, .dport = dport,
				      .proto = proto };
		__u64 *seen = bpf_map_lookup_elem(&scan_seen, &k);

		if (!seen || *seen != win) {
			bpf_map_update_elem(&scan_seen, &k, &win, BPF_ANY);
			__u32 c = bump(&sl->ports);
			if (c > cfg->scan_ports) {
				*rate = c;
				*first = !(sl->notified & 1);
				sl->notified |= 1;
				return STAT_DROP_SCAN;
			}
		}
	}
	return 0;
}

/* Returns XDP_PASS or XDP_DROP; the TC entry point translates. */
static __always_inline int gw_filter(void *data, void *data_end, __u64 bytes)
{
	__u64 now = bpf_ktime_get_ns();

	stat_add(STAT_RX, bytes);

	/* ---- L2 ---- */
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return verdict(XDP_PASS, STAT_PASS, bytes);

	__u16 h_proto = eth->h_proto;
	void *cursor = eth + 1;

#pragma unroll
	for (int i = 0; i < 2; i++) {
		if (h_proto == bpf_htons(ETH_P_8021Q) ||
		    h_proto == bpf_htons(ETH_P_8021AD)) {
			struct vlan_hdr_s *vh = cursor;
			if ((void *)(vh + 1) > data_end)
				return verdict(XDP_PASS, STAT_PASS, bytes);
			h_proto = vh->encap_proto;
			cursor = vh + 1;
		}
	}

	if (h_proto != bpf_htons(ETH_P_IP))
		return verdict(XDP_PASS, STAT_NON_IPV4, bytes);

	/* ---- L3 ---- */
	struct iphdr *iph = cursor;
	if ((void *)(iph + 1) > data_end)
		return verdict(XDP_PASS, STAT_PASS, bytes);

	__u32 ihl = iph->ihl * 4;
	if (ihl < sizeof(*iph))
		return verdict(XDP_PASS, STAT_PASS, bytes); /* kernel drops it */

	__u32 saddr = iph->saddr;
	struct lpm_v4_key key = { .prefixlen = 32, .addr = saddr };

	if (bpf_map_lookup_elem(&allowlist, &key))
		return verdict(XDP_PASS, STAT_PASS_ALLOW, bytes);

	if (bpf_map_lookup_elem(&blocklist, &key))
		return verdict(XDP_DROP, STAT_DROP_BLOCKLIST, bytes);

	__u64 *expiry = bpf_map_lookup_elem(&dyn_block, &saddr);
	if (expiry) {
		if (*expiry == 0 || *expiry > now)
			return verdict(XDP_DROP, STAT_DROP_DYNBLOCK, bytes);
		bpf_map_delete_elem(&dyn_block, &saddr);
	}

	/* ---- L4 classification ---- */
	__u8 proto = iph->protocol;
	__u16 dport = 0;
	int is_syn = 0;
	int first_frag = (iph->frag_off & bpf_htons(IP_FRAG_MASK)) == 0;
	void *l4 = (void *)iph + ihl;

	if (first_frag && proto == IPPROTO_TCP) {
		struct tcphdr *th = l4;
		if ((void *)(th + 1) <= data_end) {
			is_syn = th->syn && !th->ack;
			dport = bpf_ntohs(th->dest);
		}
	} else if (first_frag && proto == IPPROTO_UDP) {
		struct udphdr *uh = l4;
		if ((void *)(uh + 1) <= data_end)
			dport = bpf_ntohs(uh->dest);
	}

	/* ---- rate limiting ---- */
	__u32 zero = 0;
	struct xdp_config *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
	if (!cfg || !cfg->rate_limit_enabled)
		return verdict(XDP_PASS, STAT_PASS, bytes);

	struct src_state *st = bpf_map_lookup_elem(&src_track, &saddr);
	if (!st) {
		struct src_state init = { .win_start_ns = now };
		bpf_map_update_elem(&src_track, &saddr, &init, BPF_NOEXIST);
		st = bpf_map_lookup_elem(&src_track, &saddr);
		if (!st)
			return verdict(XDP_PASS, STAT_PASS, bytes);
	}

	/* Window reset is not atomic across CPUs; a few packets may be
	 * miscounted at the boundary, which is acceptable for flood control. */
	if (now - st->win_start_ns >= NSEC_PER_SEC) {
		st->win_start_ns = now;
		st->total = 0;
		st->syn = 0;
		st->udp = 0;
		st->icmp = 0;
		st->notified = 0;
	}

	__u32 total = bump(&st->total);
	__u32 reason = 0, rate = 0, c;

	if (is_syn) {
		c = bump(&st->syn);
		if (cfg->syn_pps && c > cfg->syn_pps) {
			reason = STAT_DROP_SYN;
			rate = c;
		}
	} else if (proto == IPPROTO_UDP) {
		c = bump(&st->udp);
		if (cfg->udp_pps && c > cfg->udp_pps) {
			reason = STAT_DROP_UDP;
			rate = c;
		}
	} else if (proto == IPPROTO_ICMP) {
		c = bump(&st->icmp);
		if (cfg->icmp_pps && c > cfg->icmp_pps) {
			reason = STAT_DROP_ICMP;
			rate = c;
		}
	}

	if (!reason && cfg->total_pps && total > cfg->total_pps) {
		reason = STAT_DROP_RATE;
		rate = total;
	}

	int slow_first = 0;
	if (!reason && first_frag && (is_syn || proto == IPPROTO_UDP) &&
	    (cfg->scan_ports || cfg->auth_conn))
		reason = slow_checks(cfg, saddr, proto, dport, is_syn, now,
				     &rate, &slow_first);

	if (!reason)
		return verdict(XDP_PASS, STAT_PASS, bytes);

	if (cfg->block_duration_sec) {
		__u64 until = now + (__u64)cfg->block_duration_sec * NSEC_PER_SEC;
		bpf_map_update_elem(&dyn_block, &saddr, &until, BPF_ANY);
		emit_event(now, saddr, reason, rate, proto, dport, NET_ACT_BLOCKED);
	} else if (reason == STAT_DROP_SCAN || reason == STAT_DROP_AUTH) {
		if (slow_first)
			emit_event(now, saddr, reason, rate, proto, dport,
				   NET_ACT_DROP_EXCESS);
	} else if (__sync_fetch_and_add(&st->notified, 1) == 0) {
		emit_event(now, saddr, reason, rate, proto, dport, NET_ACT_DROP_EXCESS);
	}

	return verdict(XDP_DROP, reason, bytes);
}

SEC("xdp")
int xdp_gateway(struct xdp_md *ctx)
{
	void *data     = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	return gw_filter(data, data_end, data_end - data);
}

#define TC_HDR_PULL 64 /* Ethernet + 2 VLAN + IPv4 + TCP fit */

/* Separate subprogram on purpose: if this check is inlined, clang reuses
 * the computed ctx field addresses after the helper call, which the
 * verifier rejects ("dereference of modified ctx ptr"). */
static __noinline int linear_len(struct __sk_buff *skb)
{
	return (long)skb->data_end - (long)skb->data;
}

SEC("tcx/ingress")
int tc_gateway(struct __sk_buff *skb)
{
	/* headers may sit in paged data; make the first bytes linear */
	if (linear_len(skb) < TC_HDR_PULL)
		bpf_skb_pull_data(skb, skb->len < TC_HDR_PULL ? skb->len : TC_HDR_PULL);

	void *data     = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	return gw_filter(data, data_end, skb->len) == XDP_DROP ? TCX_DROP : TCX_PASS;
}

/* ------------------------------------------------------------------ */
/* Egress policy (TC egress): drop outbound IPv4 whose destination is   */
/* not on the allow-list. Proactive complement to the reactive C2 block.*/
/* ------------------------------------------------------------------ */
/* Hash the wire-format QNAME of a DNS query (payload points at the DNS
 * header). Lowercases A-Z so the match is case-insensitive. Returns 1 and
 * sets *out on success, 0 if the packet is too short or malformed. */
static __always_inline int dns_qname_hash(void *payload, void *data_end, __u64 *out)
{
	unsigned char *p = payload + 12; /* skip the 12-byte DNS header */
	__u64 h = 0xcbf29ce484222325ULL;
	int seen = 0;

	for (int i = 0; i < MAX_DNS_QLEN; i++) {
		if ((void *)(p + 1) > data_end)
			return 0;
		unsigned char c = *p;
		if (c == 0)
			break;          /* end of QNAME */
		if (c >= 'A' && c <= 'Z')
			c += 32;        /* lowercase */
		h ^= c;
		h *= 0x100000001b3ULL;
		p++;
		seen = 1;
	}
	if (!seen)
		return 0;
	*out = h;
	return 1;
}

static __always_inline int egress_filter(void *data, void *data_end, __u64 bytes)
{
	__u64 now = bpf_ktime_get_ns();
	struct ethhdr *eth = data;

	if ((void *)(eth + 1) > data_end)
		return XDP_PASS;
	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return XDP_PASS; /* only IPv4 is policed on egress */

	struct iphdr *iph = (void *)(eth + 1);
	if ((void *)(iph + 1) > data_end)
		return XDP_PASS;
	__u32 ihl = iph->ihl * 4;
	if (ihl < sizeof(*iph))
		return XDP_PASS;

	__u32 zero = 0;
	struct egress_config *ec = bpf_map_lookup_elem(&egress_cfg, &zero);
	if (!ec || (!ec->enabled && !ec->dns_enabled))
		return XDP_PASS;

	/* DNS blocklist: drop queries for blocklisted domains (independent of
	 * the destination allow-list, so a query to an allowed resolver is
	 * still checked). */
	if (ec->dns_enabled && iph->protocol == IPPROTO_UDP) {
		struct udphdr *uh = (void *)iph + ihl;
		if ((void *)(uh + 1) <= data_end &&
		    uh->dest == bpf_htons(53)) {
			__u64 qh;
			void *payload = (void *)uh + sizeof(*uh);
			if (dns_qname_hash(payload, data_end, &qh) &&
			    bpf_map_lookup_elem(&dns_blocklist, &qh)) {
				emit_event(now, iph->daddr, STAT_DROP_DNS,
					   (__u32)qh, IPPROTO_UDP, 53,
					   NET_ACT_DNS_BLOCK);
				stat_add(STAT_DROP_DNS, bytes);
				return XDP_DROP;
			}
		}
	}

	if (!ec->enabled)
		return XDP_PASS;

	__u32 daddr = iph->daddr;
	__u32 h = bpf_ntohl(daddr);
	/* never police loopback, any-local 0.0.0.0, multicast or broadcast */
	if ((h >> 24) == 127 || h == 0 || h == 0xFFFFFFFF || (h >> 28) == 0xE)
		return XDP_PASS;

	struct lpm_v4_key key = { .prefixlen = 32, .addr = daddr };
	if (bpf_map_lookup_elem(&egress_allow, &key))
		return XDP_PASS; /* destination is allowed */

	__u16 dport = 0;
	__u8 proto = iph->protocol;
	void *l4 = (void *)iph + ihl;
	if (proto == IPPROTO_TCP) {
		struct tcphdr *th = l4;
		if ((void *)(th + 1) <= data_end)
			dport = bpf_ntohs(th->dest);
	} else if (proto == IPPROTO_UDP) {
		struct udphdr *uh = l4;
		if ((void *)(uh + 1) <= data_end)
			dport = bpf_ntohs(uh->dest);
	}

	/* one event per destination per second, to bound the ring buffer */
	__u64 *seen = bpf_map_lookup_elem(&egress_seen, &daddr);
	if (!seen || now - *seen >= NSEC_PER_SEC) {
		bpf_map_update_elem(&egress_seen, &daddr, &now, BPF_ANY);
		emit_event(now, daddr, STAT_DROP_EGRESS, 0, proto, dport,
			   NET_ACT_EGRESS_BLOCK);
	}
	stat_add(STAT_DROP_EGRESS, bytes);
	return XDP_DROP;
}

SEC("tcx/egress")
int tc_egress(struct __sk_buff *skb)
{
	if (linear_len(skb) < TC_HDR_PULL)
		bpf_skb_pull_data(skb, skb->len < TC_HDR_PULL ? skb->len : TC_HDR_PULL);

	void *data     = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	return egress_filter(data, data_end, skb->len) == XDP_DROP ? TCX_DROP : TCX_PASS;
}
