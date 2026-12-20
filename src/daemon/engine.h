// SPDX-License-Identifier: GPL-2.0
#pragma once

#include <cstdint>
#include <cstdio>
#include <string>
#include <unordered_map>

#include "common.h"
#include "config.h"
#include "logger.h"
#include "net_filter.h"
#include "sys_monitor.h"

namespace iotgw {

// Policy engine: turns raw kernel events into alerts and actions, and
// correlates the host layer with the network layer (e.g. a process started
// from /tmp opening an outbound connection -> block that remote IP in XDP).
class Engine {
public:
    Engine(const Config &cfg, Logger &log, NetFilter *net, SysMonitor *host);
    ~Engine();

    void on_net_event(const net_event &e);
    void on_sys_event(const sys_event &e);
    void report_stats();

    // libbpf ring_buffer callbacks
    static int net_cb(void *ctx, void *data, size_t size);
    static int sys_cb(void *ctx, void *data, size_t size);

private:
    void handle_exec(const sys_event &e);
    void handle_open(const sys_event &e);
    void handle_connect(const sys_event &e);
    void handle_privesc(const sys_event &e);
    void handle_deny(const sys_event &e);
    bool trusted(const sys_event &e) const;
    bool is_suspicious(uint32_t pid) const;
    void mark_suspicious(uint32_t pid);
    void gc_suspicious();
    JsonLine base_alert(const sys_event &e, const char *rule, Severity sev) const;

    const Config &cfg_;
    Logger &log_;
    NetFilter *net_;    // may be null when the network layer is disabled
    SysMonitor *host_;  // may be null when the host layer is disabled

    std::unordered_map<uint32_t, uint64_t> suspicious_;  // marked pids -> time (mono ns)
    std::unordered_map<uint32_t, std::string> dns_names_;  // low32 hash -> domain

    StatsSnapshot prev_stats_{};
    uint64_t prev_stats_ns_ = 0;
    FILE *csv_ = nullptr;

    uint64_t net_events_ = 0;
    uint64_t sys_events_ = 0;
    uint64_t trusted_suppressed_ = 0;
    uint64_t lsm_denies_ = 0;
};

}  // namespace iotgw
