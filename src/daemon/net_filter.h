// SPDX-License-Identifier: GPL-2.0
#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include "common.h"
#include "config.h"

struct xdp_filter;  // libbpf skeleton
struct bpf_link;

namespace iotgw {

using StatsSnapshot = std::array<stat_rec, STAT_MAX>;

const char *stat_name(uint32_t idx);

// Owns the packet filter: load, attach as XDP (native/generic) or, for
// comparison, at TC ingress via tcx (both through bpf_link, auto-detached
// when the process exits), runtime configuration and statistics.
class NetFilter {
public:
    explicit NetFilter(const NetConfig &cfg);
    ~NetFilter();
    NetFilter(const NetFilter &) = delete;
    NetFilter &operator=(const NetFilter &) = delete;

    void apply_config(const NetConfig &cfg);
    bool add_cidr(bool allow, const std::string &cidr);
    // Put a source on the dynamic blocklist. duration_sec == 0 -> permanent.
    bool block_ip(uint32_t addr_be, uint32_t duration_sec);
    bool unblock_ip(uint32_t addr_be);

    StatsSnapshot read_stats() const;
    int events_fd() const;
    const std::string &attach_mode() const { return mode_; }
    const std::string &interface() const { return ifname_; }

private:
    void attach(const std::string &requested_mode);
    void attach_egress(const NetConfig &cfg);

    xdp_filter *skel_ = nullptr;
    int link_fd_ = -1;            // XDP link
    bpf_link *tc_link_ = nullptr;      // tcx ingress link (mode "tc")
    std::vector<bpf_link *> egress_links_;  // tcx egress links (egress policy)
    int ifindex_ = 0;
    int ncpus_ = 1;
    std::string ifname_;
    std::string mode_;
};

}  // namespace iotgw
