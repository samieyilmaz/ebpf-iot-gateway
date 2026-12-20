// SPDX-License-Identifier: GPL-2.0
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "config.h"

struct sys_monitor;  // libbpf skeleton

namespace iotgw {

// Owns the tracepoint programs for host-level observation and the BPF LSM
// programs for enforcement.
class SysMonitor {
public:
    explicit SysMonitor(const HostConfig &cfg);
    ~SysMonitor();
    SysMonitor(const SysMonitor &) = delete;
    SysMonitor &operator=(const SysMonitor &) = delete;

    int events_fd() const;
    // Keep the in-kernel suspicious-process map in step with the engine.
    void mark_suspicious(uint32_t pid);
    void unmark_suspicious(uint32_t pid);
    const std::vector<std::string> &enabled_probes() const { return enabled_; }
    // Enforcement groups actually attached (empty when off or unsupported).
    const std::vector<std::string> &enforced() const { return enforced_; }
    // "off", "unavailable" (requested, kernel lacks BPF LSM) or "on".
    const std::string &enforce_status() const { return enforce_status_; }
    bool enforces(const std::string &group) const;
    // Exec paths judged on the kernel-resolved file (BPF LSM) rather than
    // the string passed to execve().
    bool exec_lsm() const { return exec_lsm_; }

    // True when the running kernel has the BPF LSM active.
    static bool bpf_lsm_active();

private:
    sys_monitor *skel_ = nullptr;
    std::vector<std::string> enabled_;
    std::vector<std::string> enforced_;
    std::string enforce_status_ = "off";
    bool exec_lsm_ = false;
};

}  // namespace iotgw
