// SPDX-License-Identifier: GPL-2.0
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace iotgw {

struct NetConfig {
    bool enabled = true;
    std::string interface;
    std::string xdp_mode = "auto";  // auto | native | generic | tc (TC ingress via tcx)
    std::vector<std::string> allowlist;
    std::vector<std::string> blocklist;
    bool rate_limit_enabled = true;
    uint32_t total_pps = 0;  // 0 = unlimited
    uint32_t syn_pps = 0;
    uint32_t udp_pps = 0;
    uint32_t icmp_pps = 0;
    uint32_t block_duration_sec = 30;
    // Egress policy: when enabled, outbound IPv4 to a destination not on
    // egress_allow is dropped at TC egress (loopback/multicast/broadcast
    // are never policed).
    bool egress_enabled = false;
    std::vector<std::string> egress_allow;  // CIDRs the host may reach
    std::vector<std::string> egress_interfaces;  // empty: net.interface
    // DNS blocklist: drop outbound DNS queries for these domains.
    bool dns_enabled = false;
    std::vector<std::string> dns_blocklist;
    // port scan: > scan_ports distinct ports in scan_window_sec (0 = off)
    uint32_t scan_ports = 0;
    uint32_t scan_window_sec = 10;
    // login brute force: > auth_conn new connections to auth_ports in
    // auth_window_sec (0 = off)
    uint32_t auth_conn = 0;
    uint32_t auth_window_sec = 60;
    std::vector<uint16_t> auth_ports{22, 23, 2323};
};

// BPF LSM enforcement: deny operations instead of only observing them.
// Needs a kernel with BPF LSM active ("bpf" in /sys/kernel/security/lsm);
// without it the daemon logs a warning and keeps observing.
struct EnforceConfig {
    bool enabled = false;
    // Restrictions on processes marked suspicious (need probes.exec):
    bool network = true;        // no connect / sendto / raw or packet sockets
    bool ptrace = true;         // cannot ptrace-attach other processes
    bool watched_files = true;  // cannot open watched_files
    // Opt-in, apply to every process:
    bool exec_from_writable_dir = false;  // nobody may exec from suspicious_exec_dirs
    bool self_protect = false;  // no signals/ptrace to iotgwd, no bpf() changes by others
};

struct HostConfig {
    bool enabled = true;
    bool exec = true;
    bool open = true;
    bool connect = true;
    bool privesc = true;
    bool ptrace = true;
    bool module = true;
    std::vector<std::string> watched_files;
    std::vector<std::string> suspicious_exec_dirs{"/tmp/", "/dev/shm/", "/var/tmp/"};
    // Also mark processes whose binary (or script) is not owned by root or is
    // group/world writable, i.e. not installed by the package manager.
    bool mark_untrusted_binaries = false;
    std::vector<std::string> trusted_exec_dirs;  // prefixes exempt from it
    // Network-facing programs that never need to start another program; what
    // they exec (a shell after a remote exploit) is marked.
    std::vector<std::string> network_services;
    bool log_all_exec = false;
    bool log_all_connect = false;  // false: connect() filtered in kernel (suspicious only)
    // Trusted programs (by executable path, not by name, which any process
    // can set): their change to root and their reads of watched files are
    // expected, e.g. sudo reading /etc/sudoers. Writes still alert, and the
    // list never applies to suspicious processes.
    std::vector<std::string> trusted_exe{
        "/usr/bin/sudo", "/usr/bin/su", "/usr/bin/newgrp", "/usr/bin/pkexec",
        "/usr/sbin/unix_chkpwd",
        "/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth",
        "/usr/libexec/openssh/sshd-session", "/usr/libexec/openssh/sshd-auth"};
    EnforceConfig enforce;
};

struct PolicyConfig {
    bool auto_block_c2 = true;       // block remote IP of suspicious outbound connect
    uint32_t c2_block_duration_sec = 0;  // 0 = permanent (until daemon restart)
};

struct Config {
    NetConfig net;
    HostConfig host;
    PolicyConfig policy;
    uint32_t stats_interval_sec = 5;
    std::string log_file;   // empty -> stdout
    std::string stats_csv;  // empty -> disabled

    static Config load(const std::string &path);
};

}  // namespace iotgw
