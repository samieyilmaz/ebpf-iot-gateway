// SPDX-License-Identifier: GPL-2.0
#include "sys_monitor.h"

#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <fstream>
#include <stdexcept>
#include <utility>

#include <bpf/libbpf.h>

#include "common.h"
#include "sys_monitor.skel.h"

namespace iotgw {

SysMonitor::SysMonitor(const HostConfig &cfg)
{
    skel_ = sys_monitor__open();
    if (!skel_)
        throw std::runtime_error(std::string("failed to open sys_monitor: ") + strerror(errno));

    skel_->rodata->self_tgid = static_cast<__u32>(getpid());
    skel_->rodata->filter_connect = cfg.log_all_connect ? 0 : 1;

    // Short absolute prefixes are also checked in the kernel at exec time.
    uint32_t n = 0;
    for (const auto &dir : cfg.suspicious_exec_dirs) {
        if (n == MAX_SUSP_PREFIX || dir.empty() || dir[0] != '/' || dir.size() >= SUSP_PREFIX_LEN)
            continue;  // still checked by the daemon
        std::memcpy(const_cast<char *>(skel_->rodata->susp_prefix[n]), dir.data(), dir.size());
        n++;
    }
    skel_->rodata->n_susp_prefix = n;

    skel_->rodata->mark_untrusted = cfg.mark_untrusted_binaries ? 1 : 0;
    uint32_t t = 0;
    for (const auto &dir : cfg.trusted_exec_dirs) {
        if (dir.empty() || dir[0] != '/' || dir.size() >= TRUSTED_PREFIX_LEN)
            throw std::runtime_error("trusted_exec_dirs: need an absolute path shorter than " +
                                     std::to_string(TRUSTED_PREFIX_LEN) + " chars: " + dir);
        if (t == MAX_TRUSTED_PREFIX)
            throw std::runtime_error("trusted_exec_dirs: at most " +
                                     std::to_string(MAX_TRUSTED_PREFIX) + " entries");
        std::memcpy(const_cast<char *>(skel_->rodata->trusted_prefix[t]), dir.data(), dir.size());
        t++;
    }
    skel_->rodata->n_trusted_prefix = t;
    if (cfg.network_services.size() > MAX_NET_SERVICES)
        throw std::runtime_error("network_services: at most " + std::to_string(MAX_NET_SERVICES) +
                                 " entries");

    // Disabled probes are not loaded at all, so they cost nothing.
    // This also lets the evaluation measure the overhead of each probe.
    struct Probe {
        bpf_program *prog;
        bool on;
        const char *name;
    } probes[] = {
        {skel_->progs.handle_exec, cfg.exec, "exec"},
        // fork/exit keep the suspicious mark on descendants and drop it at
        // exit; part of exec tracking, not reported as separate probes
        {skel_->progs.handle_fork, cfg.exec, nullptr},
        {skel_->progs.handle_exit, cfg.exec, nullptr},
        {skel_->progs.handle_openat, cfg.open && !cfg.watched_files.empty(), "open"},
        {skel_->progs.handle_connect, cfg.connect, "connect"},
        {skel_->progs.handle_setuid, cfg.privesc, "setuid"},
        {skel_->progs.handle_setresuid, cfg.privesc, "setresuid"},
        {skel_->progs.handle_ptrace, cfg.ptrace, "ptrace"},
        {skel_->progs.handle_finit_module, cfg.module, "finit_module"},
        {skel_->progs.handle_init_module, cfg.module, "init_module"},
    };
    for (auto &p : probes) {
        bpf_program__set_autoload(p.prog, p.on);
        if (p.on && p.name)
            enabled_.emplace_back(p.name);
    }

    // BPF LSM enforcement. Each group's programs are loaded only when it is
    // switched on; with BPF LSM unavailable none are loaded and the daemon
    // keeps observing.
    const EnforceConfig &f = cfg.enforce;
    bool lsm_avail = bpf_lsm_active();
    bool lsm = f.enabled && lsm_avail;
    if (f.enabled && !lsm)
        enforce_status_ = "unavailable";
    else if (lsm)
        enforce_status_ = "on";

    bool want_files = lsm && f.watched_files && !cfg.watched_files.empty();
    bool want_ptrace = lsm && (f.ptrace || f.self_protect);
    skel_->rodata->guard_ptrace_susp = (lsm && f.ptrace) ? 1 : 0;
    skel_->rodata->guard_self = (lsm && f.self_protect) ? 1 : 0;
    skel_->rodata->guard_exec_deny = (lsm && f.exec_from_writable_dir) ? 1 : 0;
    // The LSM exec hook also marks suspicious processes by the *resolved*
    // binary path (symlinks, "..", relative paths), before the program runs.
    // It is observation, so it is used whenever the kernel has BPF LSM.
    exec_lsm_ = lsm_avail && cfg.exec;

    struct Guard {
        bpf_program *prog;
        bool on;
    } guards[] = {
        {skel_->progs.guard_connect, lsm && f.network},
        {skel_->progs.guard_sendmsg, lsm && f.network},
        {skel_->progs.guard_socket_create, lsm && f.network},
        {skel_->progs.guard_ptrace, want_ptrace},
        {skel_->progs.guard_file_open, want_files},
        {skel_->progs.exec_check, exec_lsm_ || (lsm && f.exec_from_writable_dir)},
        {skel_->progs.guard_signal, lsm && f.self_protect},
        {skel_->progs.guard_bpf, lsm && f.self_protect},
    };
    for (auto &g : guards)
        bpf_program__set_autoload(g.prog, g.on);

    if (lsm) {
        const std::pair<const char *, bool> groups[] = {
            {"network", f.network},
            {"ptrace", f.ptrace},
            {"watched_files", want_files},
            {"exec_from_writable_dir", f.exec_from_writable_dir},
            {"self_protect", f.self_protect},
        };
        for (const auto &[name, on] : groups)
            if (on)
                enforced_.emplace_back(name);
    }

    if (int err = sys_monitor__load(skel_)) {
        sys_monitor__destroy(skel_);
        throw std::runtime_error(std::string("failed to load sys_monitor: ") + strerror(-err));
    }

    // Same FNV-1a 64-bit hash the eBPF program computes over the path bytes
    // (no NUL). The kernel reads at most MAX_PATH_LEN-1 path bytes, so a
    // longer watched path could never match; reject it instead.
    for (const auto &f : cfg.watched_files) {
        if (f.size() >= MAX_PATH_LEN)
            throw std::runtime_error("watched file path too long: " + f);
        uint64_t h = 0xcbf29ce484222325ULL;
        for (unsigned char c : f) {
            h ^= c;
            h *= 0x100000001b3ULL;
        }
        uint32_t val = 1;
        if (bpf_map__update_elem(skel_->maps.watched_files, &h, sizeof(h), &val, sizeof(val),
                                 BPF_ANY))
            throw std::runtime_error("failed to add watched file " + f);
    }

    // Services are matched by the inode of their binary, so a renamed copy or
    // a process calling itself "mosquitto" is not affected.
    for (const auto &path : cfg.network_services) {
        struct stat st{};
        if (stat(path.c_str(), &st) != 0)
            continue;  // not installed on this host
        file_id id{};
        id.ino = st.st_ino;
        id.dev = (major(st.st_dev) << 20) | minor(st.st_dev);
        uint8_t one = 1;
        if (bpf_map__update_elem(skel_->maps.net_services, &id, sizeof(id), &one, sizeof(one),
                                 BPF_ANY))
            throw std::runtime_error("failed to add network service " + path);
    }

    if (int err = sys_monitor__attach(skel_)) {
        sys_monitor__destroy(skel_);
        throw std::runtime_error(std::string("failed to attach sys_monitor: ") + strerror(-err));
    }
}

SysMonitor::~SysMonitor()
{
    sys_monitor__destroy(skel_);
}

int SysMonitor::events_fd() const
{
    return bpf_map__fd(skel_->maps.sys_events);
}

void SysMonitor::mark_suspicious(uint32_t pid)
{
    uint8_t one = 1;
    bpf_map__update_elem(skel_->maps.susp_pids, &pid, sizeof(pid), &one, sizeof(one), BPF_ANY);
}

void SysMonitor::unmark_suspicious(uint32_t pid)
{
    bpf_map__delete_elem(skel_->maps.susp_pids, &pid, sizeof(pid), 0);
}

bool SysMonitor::enforces(const std::string &group) const
{
    for (const auto &g : enforced_)
        if (g == group)
            return true;
    return false;
}

// /sys/kernel/security/lsm lists the active LSMs, comma separated.
bool SysMonitor::bpf_lsm_active()
{
    std::ifstream in("/sys/kernel/security/lsm");
    std::string tok;
    while (std::getline(in, tok, ','))
        if (tok == "bpf" || tok == "bpf\n")
            return true;
    return false;
}

}  // namespace iotgw
