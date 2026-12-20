// SPDX-License-Identifier: GPL-2.0
#include "config.h"

#include <stdexcept>

#include <yaml-cpp/yaml.h>

namespace iotgw {

namespace {

template <typename T>
void get(const YAML::Node &n, const char *key, T &out)
{
    if (n && n[key])
        out = n[key].as<T>();
}

}  // namespace

Config Config::load(const std::string &path)
{
    Config c;
    YAML::Node root;
    try {
        root = YAML::LoadFile(path);
    } catch (const YAML::Exception &e) {
        throw std::runtime_error("failed to parse config " + path + ": " + e.what());
    }

    get(root, "stats_interval_sec", c.stats_interval_sec);
    get(root, "log_file", c.log_file);
    get(root, "stats_csv", c.stats_csv);

    if (auto n = root["net"]) {
        get(n, "enabled", c.net.enabled);
        get(n, "interface", c.net.interface);
        get(n, "xdp_mode", c.net.xdp_mode);
        get(n, "allowlist", c.net.allowlist);
        get(n, "blocklist", c.net.blocklist);
        get(n, "block_duration_sec", c.net.block_duration_sec);
        if (auto rl = n["rate_limit"]) {
            get(rl, "enabled", c.net.rate_limit_enabled);
            get(rl, "total_pps", c.net.total_pps);
            get(rl, "syn_pps", c.net.syn_pps);
            get(rl, "udp_pps", c.net.udp_pps);
            get(rl, "icmp_pps", c.net.icmp_pps);
        }
        if (auto eg = n["egress"]) {
            get(eg, "enabled", c.net.egress_enabled);
            get(eg, "allow", c.net.egress_allow);
            get(eg, "interfaces", c.net.egress_interfaces);
        }
        if (auto dn = n["dns"]) {
            get(dn, "enabled", c.net.dns_enabled);
            get(dn, "blocklist", c.net.dns_blocklist);
        }
        if (auto ps = n["port_scan"]) {
            get(ps, "ports", c.net.scan_ports);
            get(ps, "window_sec", c.net.scan_window_sec);
        }
        if (auto bf = n["auth_bruteforce"]) {
            get(bf, "connections", c.net.auth_conn);
            get(bf, "window_sec", c.net.auth_window_sec);
            get(bf, "ports", c.net.auth_ports);
        }
    }

    if (auto n = root["host"]) {
        get(n, "enabled", c.host.enabled);
        get(n, "watched_files", c.host.watched_files);
        get(n, "suspicious_exec_dirs", c.host.suspicious_exec_dirs);
        get(n, "mark_untrusted_binaries", c.host.mark_untrusted_binaries);
        get(n, "trusted_exec_dirs", c.host.trusted_exec_dirs);
        get(n, "network_services", c.host.network_services);
        get(n, "log_all_exec", c.host.log_all_exec);
        get(n, "log_all_connect", c.host.log_all_connect);
        get(n, "trusted_exe", c.host.trusted_exe);
        if (auto p = n["probes"]) {
            get(p, "exec", c.host.exec);
            get(p, "open", c.host.open);
            get(p, "connect", c.host.connect);
            get(p, "privesc", c.host.privesc);
            get(p, "ptrace", c.host.ptrace);
            get(p, "module", c.host.module);
        }
        if (auto en = n["enforce"]) {
            auto &f = c.host.enforce;
            get(en, "enabled", f.enabled);
            get(en, "network", f.network);
            get(en, "ptrace", f.ptrace);
            get(en, "watched_files", f.watched_files);
            get(en, "exec_from_writable_dir", f.exec_from_writable_dir);
            get(en, "self_protect", f.self_protect);
        }
    }

    if (auto n = root["policy"]) {
        get(n, "auto_block_c2", c.policy.auto_block_c2);
        get(n, "c2_block_duration_sec", c.policy.c2_block_duration_sec);
    }

    if (c.net.xdp_mode != "auto" && c.net.xdp_mode != "native" && c.net.xdp_mode != "generic" &&
        c.net.xdp_mode != "tc")
        throw std::runtime_error("net.xdp_mode must be auto, native, generic or tc");
    if (c.net.scan_window_sec == 0 || c.net.auth_window_sec == 0)
        throw std::runtime_error("net.port_scan/auth_bruteforce window_sec must be > 0");
    if (c.net.auth_ports.size() > 32)
        throw std::runtime_error("net.auth_bruteforce.ports: at most 32 ports");
    {
        const auto &f = c.host.enforce;
        // Suspicious processes are marked by the exec probe; without it the
        // per-process restrictions would never trigger.
        if (c.host.enabled && f.enabled && (f.network || f.ptrace || f.watched_files) &&
            !c.host.exec)
            throw std::runtime_error(
                "host.enforce network/ptrace/watched_files need host.probes.exec: true");
    }
    if (c.stats_interval_sec == 0)
        c.stats_interval_sec = 5;

    return c;
}

}  // namespace iotgw
