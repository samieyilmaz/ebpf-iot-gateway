// SPDX-License-Identifier: GPL-2.0
#include "engine.h"
#include "util.h"

#include <algorithm>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/stat.h>
#include <sys/stat.h>
#include <signal.h>
#include <unistd.h>

#include <cerrno>
#include <climits>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <string>

namespace iotgw {

namespace {

const char *proto_name(uint8_t p)
{
    switch (p) {
    case IPPROTO_TCP:  return "tcp";
    case IPPROTO_UDP:  return "udp";
    case IPPROTO_ICMP: return "icmp";
    }
    return "other";
}

// /proc/PID/exe: the binary actually running, symlinks resolved (for a
// script it is the interpreter).
std::string exe_path(uint32_t pid)
{
    char buf[PATH_MAX];
    std::string link = "/proc/" + std::to_string(pid) + "/exe";
    ssize_t n = readlink(link.c_str(), buf, sizeof(buf) - 1);
    if (n <= 0)
        return {};
    return std::string(buf, static_cast<size_t>(n));
}

// Without BPF LSM, sched_process_exec reports the path as passed to
// execve(), which may be relative or contain "..". Normalize it (relative
// ones against the process cwd while it is still alive).
std::string resolve_exec_path(uint32_t pid, const char *raw)
{
    std::string path(raw);
    if (!path.empty() && path[0] == '/')
        return std::filesystem::path(path).lexically_normal().string();
    char cwd[PATH_MAX];
    std::string link = "/proc/" + std::to_string(pid) + "/cwd";
    ssize_t n = readlink(link.c_str(), cwd, sizeof(cwd) - 1);
    if (n <= 0)
        return path;
    cwd[n] = '\0';
    return (std::filesystem::path(cwd) / path).lexically_normal().string();
}

}  // namespace

Engine::Engine(const Config &cfg, Logger &log, NetFilter *net, SysMonitor *host)
    : cfg_(cfg), log_(log), net_(net), host_(host)
{
    for (const auto &dom : cfg_.net.dns_blocklist)
        dns_names_[static_cast<uint32_t>(dns_wire_hash(dom))] = dom;

    if (net_ && !cfg_.stats_csv.empty()) {
        csv_ = fopen(cfg_.stats_csv.c_str(), "w");
        if (!csv_)
            throw std::runtime_error("cannot open stats csv " + cfg_.stats_csv + ": " +
                                     strerror(errno));
        fprintf(csv_, "mono_ns");
        for (uint32_t i = 0; i < STAT_MAX; i++)
            fprintf(csv_, ",%s_pkts,%s_bytes", stat_name(i), stat_name(i));
        fprintf(csv_, "\n");
        fflush(csv_);
    }
    if (net_) {
        prev_stats_ = net_->read_stats();
        prev_stats_ns_ = monotonic_ns();
    }
}

Engine::~Engine()
{
    if (csv_)
        fclose(csv_);
}

int Engine::net_cb(void *ctx, void *data, size_t size)
{
    if (size >= sizeof(net_event))
        static_cast<Engine *>(ctx)->on_net_event(*static_cast<const net_event *>(data));
    return 0;
}

int Engine::sys_cb(void *ctx, void *data, size_t size)
{
    if (size >= sizeof(sys_event))
        static_cast<Engine *>(ctx)->on_sys_event(*static_cast<const sys_event *>(data));
    return 0;
}

// ------------------------------------------------------------------ net --

void Engine::on_net_event(const net_event &e)
{
    net_events_++;
    JsonLine j("alert");
    j.kv("layer", "net").kv("rule", stat_name(e.reason));

    if (e.action == NET_ACT_DNS_BLOCK) {
        auto it = dns_names_.find(e.rate);
        JsonLine d("alert");
        d.kv("layer", "net")
            .kv("rule", "dns_query_blocked")
            .kv("severity", Severity::High)
            .kv("domain", it != dns_names_.end() ? it->second.c_str() : "?")
            .kv("resolver", ipv4_to_string(e.saddr))
            .kv("action", "dns_blocked")
            .kv("pipeline_latency_us", (monotonic_ns() - e.ts_ns) / 1000);
        log_.write(d);
        return;
    }

    if (e.action == NET_ACT_EGRESS_BLOCK) {
        // saddr carries the blocked destination for egress events.
        j.kv("severity", Severity::High)
            .kv("dst", ipv4_to_string(e.saddr))
            .kv("proto", proto_name(e.proto))
            .kv("dport", e.dport)
            .kv("action", "egress_blocked")
            .kv("pipeline_latency_us", (monotonic_ns() - e.ts_ns) / 1000);
        log_.write(j);
        return;
    }

    j.kv("severity", Severity::High)
        .kv("src", ipv4_to_string(e.saddr))
        .kv("proto", proto_name(e.proto))
        .kv("dport", e.dport)
        .kv("rate_in_window", e.rate)
        .kv("action", e.action == NET_ACT_BLOCKED ? "blocked" : "drop_excess")
        .kv("pipeline_latency_us", (monotonic_ns() - e.ts_ns) / 1000);
    if (e.action == NET_ACT_BLOCKED)
        j.kv("block_sec", cfg_.net.block_duration_sec);
    log_.write(j);
}

// ------------------------------------------------------------------ sys --

JsonLine Engine::base_alert(const sys_event &e, const char *rule, Severity sev) const
{
    JsonLine j("alert");
    j.kv("layer", "host")
        .kv("rule", rule)
        .kv("severity", sev)
        .kv("pid", e.pid)
        .kv("ppid", e.ppid)
        .kv("uid", e.uid)
        .kv("comm", e.comm)
        .kv("parent_comm", e.pcomm)
        .kv("pipeline_latency_us", (monotonic_ns() - e.ts_ns) / 1000);
    return j;
}

bool Engine::is_suspicious(uint32_t pid) const
{
    return suspicious_.count(pid) != 0;
}

void Engine::mark_suspicious(uint32_t pid)
{
    if (host_ && !suspicious_.count(pid))
        host_->mark_suspicious(pid);
    suspicious_[pid] = monotonic_ns();
}

// A mark is kept for the whole life of the process: dropping it after a
// timeout would let a payload escape enforcement simply by waiting. The
// kernel also removes the entry itself when the thread group exits.
void Engine::gc_suspicious()
{
    for (auto it = suspicious_.begin(); it != suspicious_.end();) {
        bool dead = kill(static_cast<pid_t>(it->first), 0) != 0 && errno == ESRCH;
        if (dead) {
            if (host_)
                host_->unmark_suspicious(it->first);
            it = suspicious_.erase(it);
        }
        else
            ++it;
    }
}

void Engine::on_sys_event(const sys_event &e)
{
    sys_events_++;
    switch (e.type) {
    case SYS_EV_EXEC:
        handle_exec(e);
        break;
    case SYS_EV_OPEN:
        handle_open(e);
        break;
    case SYS_EV_CONNECT:
        handle_connect(e);
        break;
    case SYS_EV_PRIVESC:
        handle_privesc(e);
        break;
    case SYS_EV_PTRACE: {
        Severity sev = is_suspicious(e.pid) ? Severity::Critical : Severity::High;
        log_.write(base_alert(e, "ptrace_attach", sev).kv("target_pid", e.arg));
        break;
    }
    case SYS_EV_MODULE:
        log_.write(base_alert(e, "kernel_module_load", Severity::High));
        break;
    case SYS_EV_DENY:
        handle_deny(e);
        break;
    default:
        break;
    }
}

void Engine::handle_exec(const sys_event &e)
{
    const char *rule = nullptr;
    std::string path;

    auto in_susp_dir = [&](const std::string &p) {
        for (const auto &dir : cfg_.host.suspicious_exec_dirs)
            if (starts_with(p, dir))
                return true;
        return false;
    };

    auto listed = [](const std::vector<std::string> &prefixes, const std::string &p) {
        for (const auto &dir : prefixes)
            if (starts_with(p, dir))
                return true;
        return false;
    };

    if (e.aux >= EXEC_AUX_WRITABLE && e.aux <= EXEC_AUX_UNTRUSTED) {
        // The kernel judged the binary itself (BPF LSM) and already marked it.
        path = e.path;
        rule = e.aux == EXEC_AUX_WRITABLE   ? "exec_from_writable_dir"
               : e.aux == EXEC_AUX_FILELESS ? "exec_fileless"
               : e.aux == EXEC_AUX_SERVICE  ? "exec_by_network_service"
                                            : "exec_untrusted_binary";
    } else {
        // No kernel verdict (no BPF LSM): the execve() string, normalized,
        // then the binary actually running (/proc/PID/exe; for a script
        // that is the interpreter).
        path = resolve_exec_path(e.pid, e.path);
        std::string exe = exe_path(e.pid);
        struct stat st{};
        bool have_st = !exe.empty() && stat(("/proc/" + std::to_string(e.pid) + "/exe").c_str(), &st) == 0;
        if (in_susp_dir(path)) {
            rule = "exec_from_writable_dir";
        } else if (!exe.empty() && in_susp_dir(exe)) {
            path = exe;
            rule = "exec_from_writable_dir";
        } else if (have_st && st.st_nlink == 0) {
            path = exe;
            rule = "exec_fileless";
        } else if (std::string parent = exe_path(e.ppid);
                   !parent.empty() && std::find(cfg_.host.network_services.begin(),
                                                cfg_.host.network_services.end(),
                                                parent) != cfg_.host.network_services.end()) {
            rule = "exec_by_network_service";
        } else if (cfg_.host.mark_untrusted_binaries && have_st &&
                   (st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH))) &&
                   !listed(cfg_.host.trusted_exec_dirs, exe)) {
            path = exe;
            rule = "exec_untrusted_binary";
        }
    }
    if (!rule && is_suspicious(e.ppid))
        rule = "exec_by_suspicious_parent";

    if (rule) {
        mark_suspicious(e.pid);
        log_.write(base_alert(e, rule, Severity::High).kv("path", path));
    } else if (cfg_.host.log_all_exec) {
        log_.write(base_alert(e, "exec", Severity::Info).kv("path", path));
    }
}

void Engine::handle_open(const sys_event &e)
{
    bool write = (e.arg & O_ACCMODE) != O_RDONLY;
    if (!write && trusted(e)) {
        trusted_suppressed_++;
        return;
    }
    Severity sev = write ? Severity::High : Severity::Medium;
    if (is_suspicious(e.pid) || is_suspicious(e.ppid))
        sev = Severity::Critical;
    log_.write(base_alert(e, "sensitive_file_access", sev)
                   .kv("path", e.path)
                   .kv("access", write ? "write" : "read"));
}

// A non-suspicious process running a trusted executable. The program is
// identified by /proc/PID/exe, not by comm (which any process can set); if
// the exe cannot be read the event is not trusted.
bool Engine::trusted(const sys_event &e) const
{
    if (is_suspicious(e.pid) || is_suspicious(e.ppid))
        return false;
    std::string exe = exe_path(e.pid);
    if (exe.empty())
        return false;
    for (const auto &t : cfg_.host.trusted_exe)
        if (exe == t)
            return true;
    return false;
}

void Engine::handle_privesc(const sys_event &e)
{
    if (trusted(e)) {
        trusted_suppressed_++;
        return;
    }
    bool susp = is_suspicious(e.pid) || is_suspicious(e.ppid);
    Severity sev = susp ? Severity::Critical : Severity::Medium;
    log_.write(base_alert(e, "privilege_change_to_root", sev).kv("target_uid", e.arg));
}

void Engine::handle_connect(const sys_event &e)
{
    // A forked child (e.g. a shell redirecting to /dev/tcp) connects before
    // it execs anything, so the parent is checked as well. With the kernel
    // filter on, only connects of processes the kernel already considers
    // suspicious arrive here.
    bool susp = is_suspicious(e.pid) || is_suspicious(e.ppid) || !cfg_.host.log_all_connect;
    std::string dst = ipv4_to_string(e.daddr);

    if (!susp) {
        if (cfg_.host.log_all_connect)
            log_.write(base_alert(e, "outbound_connect", Severity::Info)
                           .kv("dst", dst)
                           .kv("dport", e.dport));
        return;
    }

    mark_suspicious(e.pid);
    JsonLine j = base_alert(e, "suspicious_outbound_connect", Severity::Critical);
    j.kv("dst", dst).kv("dport", e.dport);

    std::string actions;
    // The connect tracepoint fires on syscall entry, before the LSM hook;
    // with network enforcement on, the kernel refuses this connect() (a
    // separate lsm_deny alert confirms it).
    if (host_ && host_->enforces("network"))
        actions += "lsm_deny";
    if (cfg_.policy.auto_block_c2 && net_) {
        if (!actions.empty())
            actions += ',';
        bool ok = net_->block_ip(e.daddr, cfg_.policy.c2_block_duration_sec);
        actions += ok ? "xdp_block_remote" : "xdp_block_failed";
    }
    j.kv("actions", actions.empty() ? "none" : actions);
    log_.write(j);
}

// An operation the kernel refused through a BPF LSM hook. The decision has
// already been taken in the kernel; this only reports it.
void Engine::handle_deny(const sys_event &e)
{
    lsm_denies_++;
    JsonLine j = base_alert(e, "lsm_deny", Severity::Critical);
    j.kv("action", "denied");

    switch (e.aux) {
    case GUARD_CONNECT: {
        static const char *via[] = {"connect", "sendto", "raw_socket"};
        j.kv("hook", "network").kv("via", e.arg >= 0 && e.arg <= 2 ? via[e.arg] : "?");
        if (e.arg == 2)
            j.kv("family", e.family);
        else if (e.family == AF_INET)
            j.kv("dst", ipv4_to_string(e.daddr)).kv("dport", e.dport);
        else
            j.kv("dst", "ipv6").kv("dport", e.dport);
        break;
    }
    case GUARD_PTRACE:
        j.kv("hook", "ptrace").kv("target_pid", e.arg);
        break;
    case GUARD_FILE_OPEN:
        j.kv("hook", "watched_files")
            .kv("path", e.path)
            .kv("access", (e.arg & O_ACCMODE) != O_RDONLY ? "write" : "read");
        break;
    case GUARD_EXEC:
        j.kv("hook", "exec_from_writable_dir").kv("path", e.path);
        break;
    case GUARD_SIGNAL:
        j.kv("hook", "self_protect").kv("target", "iotgwd").kv("signal", e.arg);
        break;
    case GUARD_BPF:
        j.kv("hook", "self_protect").kv("target", "bpf").kv("bpf_cmd", e.arg);
        break;
    default:
        j.kv("hook", "?");
        break;
    }
    log_.write(j);
}

// ---------------------------------------------------------------- stats --

void Engine::report_stats()
{
    gc_suspicious();

    if (!net_)
        return;

    uint64_t now = monotonic_ns();
    StatsSnapshot cur = net_->read_stats();
    double dt = double(now - prev_stats_ns_) / 1e9;
    if (dt <= 0)
        dt = 1;

    auto pps = [&](uint32_t i) { return double(cur[i].packets - prev_stats_[i].packets) / dt; };

    std::string drops = "{";
    double drop_total = 0;
    for (uint32_t i = STAT_DROP_BLOCKLIST; i < STAT_MAX; i++) {
        double r = pps(i);
        drop_total += r;
        char buf[64];
        snprintf(buf, sizeof(buf), "%s\"%s\":%.1f", i == STAT_DROP_BLOCKLIST ? "" : ",",
                 stat_name(i), r);
        drops += buf;
    }
    drops += "}";

    double rx_mbps = double(cur[STAT_RX].bytes - prev_stats_[STAT_RX].bytes) * 8 / dt / 1e6;

    JsonLine j("stats");
    j.kv("iface", net_->interface())
        .kv("xdp_mode", net_->attach_mode())
        .kv("rx_pps", pps(STAT_RX))
        .kv("rx_mbps", rx_mbps)
        .kv("pass_pps", pps(STAT_PASS) + pps(STAT_PASS_ALLOW) + pps(STAT_NON_IPV4))
        .kv("drop_pps", drop_total)
        .raw("drop_by_reason_pps", drops)
        .kv("net_alerts_total", net_events_)
        .kv("host_events_total", sys_events_)
        .kv("trusted_suppressed_total", trusted_suppressed_)
        .kv("lsm_denies_total", lsm_denies_)
        .kv("suspicious_pids", suspicious_.size());
    log_.write(j);

    if (csv_) {
        fprintf(csv_, "%llu", static_cast<unsigned long long>(now));
        for (uint32_t i = 0; i < STAT_MAX; i++)
            fprintf(csv_, ",%llu,%llu", static_cast<unsigned long long>(cur[i].packets),
                    static_cast<unsigned long long>(cur[i].bytes));
        fprintf(csv_, "\n");
        fflush(csv_);
    }

    prev_stats_ = cur;
    prev_stats_ns_ = now;
}

}  // namespace iotgw
