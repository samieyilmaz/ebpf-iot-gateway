// SPDX-License-Identifier: GPL-2.0
#include "net_filter.h"
#include "util.h"

#include <linux/if_link.h>
#include <net/if.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <vector>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "xdp_filter.skel.h"

namespace iotgw {

const char *stat_name(uint32_t idx)
{
    switch (idx) {
    case STAT_RX:             return "rx";
    case STAT_PASS:           return "pass";
    case STAT_PASS_ALLOW:     return "pass_allowlist";
    case STAT_NON_IPV4:       return "pass_non_ipv4";
    case STAT_DROP_BLOCKLIST: return "drop_blocklist";
    case STAT_DROP_DYNBLOCK:  return "drop_dynblock";
    case STAT_DROP_SYN:       return "drop_syn_flood";
    case STAT_DROP_UDP:       return "drop_udp_flood";
    case STAT_DROP_ICMP:      return "drop_icmp_flood";
    case STAT_DROP_RATE:      return "drop_rate_limit";
    case STAT_DROP_SCAN:      return "drop_port_scan";
    case STAT_DROP_AUTH:      return "drop_auth_bruteforce";
    case STAT_DROP_EGRESS:    return "drop_egress";
    case STAT_DROP_DNS:       return "drop_dns";
    }
    return "unknown";
}

NetFilter::NetFilter(const NetConfig &cfg)
    : ifname_(cfg.interface)
{
    if (ifname_.empty())
        throw std::runtime_error("net.interface is not set");
    ifindex_ = if_nametoindex(ifname_.c_str());
    if (ifindex_ == 0)
        throw std::runtime_error("unknown interface '" + ifname_ + "'");

    ncpus_ = libbpf_num_possible_cpus();
    if (ncpus_ <= 0)
        throw std::runtime_error("cannot determine number of CPUs");

    skel_ = xdp_filter__open_and_load();
    if (!skel_)
        throw std::runtime_error(std::string("failed to load XDP program: ") + strerror(errno));

    apply_config(cfg);
    attach(cfg.xdp_mode);
    if (cfg.egress_enabled || cfg.dns_enabled)
        attach_egress(cfg);
}

NetFilter::~NetFilter()
{
    if (link_fd_ >= 0)
        close(link_fd_);  // detaches XDP program
    bpf_link__destroy(tc_link_);
    for (bpf_link *link : egress_links_)
        bpf_link__destroy(link);
    xdp_filter__destroy(skel_);
}

void NetFilter::attach(const std::string &requested)
{
    if (requested == "tc") {
        tc_link_ = bpf_program__attach_tcx(skel_->progs.tc_gateway, ifindex_, nullptr);
        if (!tc_link_)
            throw std::runtime_error("failed to attach tcx ingress to " + ifname_ + ": " +
                                     strerror(errno));
        mode_ = "tc";
        return;
    }

    int prog_fd = bpf_program__fd(skel_->progs.xdp_gateway);

    auto try_attach = [&](uint32_t flags) {
        LIBBPF_OPTS(bpf_link_create_opts, opts, .flags = flags);
        return bpf_link_create(prog_fd, ifindex_, BPF_XDP, &opts);
    };

    std::vector<std::pair<uint32_t, const char *>> order;
    if (requested == "native")
        order = {{XDP_FLAGS_DRV_MODE, "native"}};
    else if (requested == "generic")
        order = {{XDP_FLAGS_SKB_MODE, "generic"}};
    else
        order = {{XDP_FLAGS_DRV_MODE, "native"}, {XDP_FLAGS_SKB_MODE, "generic"}};

    int last_err = 0;
    for (auto [flags, name] : order) {
        int fd = try_attach(flags);
        if (fd >= 0) {
            link_fd_ = fd;
            mode_ = name;
            return;
        }
        last_err = -fd;
    }
    throw std::runtime_error("failed to attach XDP to " + ifname_ + " (mode " + requested +
                             "): " + strerror(last_err));
}

// The egress policy goes on every uplink: a host that reaches the internet
// over another interface than the filtered one would otherwise bypass it.
void NetFilter::attach_egress(const NetConfig &cfg)
{
    std::vector<std::string> names = cfg.egress_interfaces;
    if (names.empty())
        names.push_back(ifname_);
    for (const auto &name : names) {
        int idx = if_nametoindex(name.c_str());
        if (idx == 0)
            throw std::runtime_error("unknown egress interface '" + name + "'");
        bpf_link *link = bpf_program__attach_tcx(skel_->progs.tc_egress, idx, nullptr);
        if (!link)
            throw std::runtime_error("failed to attach tcx egress to " + name + ": " +
                                     strerror(errno));
        egress_links_.push_back(link);
    }
}

void NetFilter::apply_config(const NetConfig &cfg)
{
    xdp_config kc{};
    kc.rate_limit_enabled = cfg.rate_limit_enabled ? 1 : 0;
    kc.total_pps = cfg.total_pps;
    kc.syn_pps = cfg.syn_pps;
    kc.udp_pps = cfg.udp_pps;
    kc.icmp_pps = cfg.icmp_pps;
    kc.block_duration_sec = cfg.block_duration_sec;
    kc.scan_ports = cfg.scan_ports;
    kc.scan_window_sec = cfg.scan_window_sec;
    kc.auth_conn = cfg.auth_conn;
    kc.auth_window_sec = cfg.auth_window_sec;

    uint32_t zero = 0;
    if (bpf_map__update_elem(skel_->maps.cfg_map, &zero, sizeof(zero), &kc, sizeof(kc), BPF_ANY))
        throw std::runtime_error("failed to write XDP config map");

    egress_config ec{};
    ec.enabled = cfg.egress_enabled ? 1 : 0;
    ec.dns_enabled = cfg.dns_enabled ? 1 : 0;
    if (bpf_map__update_elem(skel_->maps.egress_cfg, &zero, sizeof(zero), &ec, sizeof(ec), BPF_ANY))
        throw std::runtime_error("failed to write egress config map");
    for (const auto &dom : cfg.dns_blocklist) {
        uint64_t h = dns_wire_hash(dom);
        uint32_t val = 1;
        if (bpf_map__update_elem(skel_->maps.dns_blocklist, &h, sizeof(h), &val, sizeof(val),
                                 BPF_ANY))
            throw std::runtime_error("failed to add DNS blocklist domain: " + dom);
    }
    for (const auto &c : cfg.egress_allow) {
        auto cidr = parse_cidr(c);
        if (!cidr)
            throw std::runtime_error("invalid egress allow entry: " + c);
        lpm_v4_key key{cidr->prefixlen, cidr->addr_be};
        uint32_t val = 1;
        if (bpf_map__update_elem(skel_->maps.egress_allow, &key, sizeof(key), &val, sizeof(val),
                                 BPF_ANY))
            throw std::runtime_error("failed to add egress allow entry: " + c);
    }

    uint8_t one = 1;
    for (uint16_t port : cfg.auth_ports)
        if (bpf_map__update_elem(skel_->maps.auth_ports, &port, sizeof(port), &one, sizeof(one),
                                 BPF_ANY))
            throw std::runtime_error("failed to write auth_ports map");

    for (const auto &c : cfg.allowlist)
        if (!add_cidr(true, c))
            throw std::runtime_error("invalid allowlist entry: " + c);
    for (const auto &c : cfg.blocklist)
        if (!add_cidr(false, c))
            throw std::runtime_error("invalid blocklist entry: " + c);
}

bool NetFilter::add_cidr(bool allow, const std::string &text)
{
    auto c = parse_cidr(text);
    if (!c)
        return false;
    lpm_v4_key key{c->prefixlen, c->addr_be};
    uint32_t val = 1;
    bpf_map *m = allow ? skel_->maps.allowlist : skel_->maps.blocklist;
    return bpf_map__update_elem(m, &key, sizeof(key), &val, sizeof(val), BPF_ANY) == 0;
}

bool NetFilter::block_ip(uint32_t addr_be, uint32_t duration_sec)
{
    uint64_t until = duration_sec ? monotonic_ns() + uint64_t(duration_sec) * 1'000'000'000ULL : 0;
    return bpf_map__update_elem(skel_->maps.dyn_block, &addr_be, sizeof(addr_be), &until,
                                sizeof(until), BPF_ANY) == 0;
}

bool NetFilter::unblock_ip(uint32_t addr_be)
{
    return bpf_map__delete_elem(skel_->maps.dyn_block, &addr_be, sizeof(addr_be), 0) == 0;
}

StatsSnapshot NetFilter::read_stats() const
{
    StatsSnapshot out{};
    std::vector<stat_rec> percpu(ncpus_);
    for (uint32_t i = 0; i < STAT_MAX; i++) {
        if (bpf_map__lookup_elem(skel_->maps.stats, &i, sizeof(i), percpu.data(),
                                 sizeof(stat_rec) * percpu.size(), 0))
            continue;
        for (const auto &r : percpu) {
            out[i].packets += r.packets;
            out[i].bytes += r.bytes;
        }
    }
    return out;
}

int NetFilter::events_fd() const
{
    return bpf_map__fd(skel_->maps.net_events);
}

}  // namespace iotgw
