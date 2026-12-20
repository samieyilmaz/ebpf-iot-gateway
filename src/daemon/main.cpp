// SPDX-License-Identifier: GPL-2.0
// iotgwd - eBPF-based edge security gateway daemon for IoT devices.

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <cstddef>
#include <getopt.h>
#include <signal.h>
#include <unistd.h>

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>

#include <bpf/libbpf.h>

#include "config.h"
#include "engine.h"
#include "logger.h"
#include "net_filter.h"
#include "sys_monitor.h"
#include "util.h"

using namespace iotgw;

namespace {

volatile sig_atomic_t g_stop = 0;
bool g_verbose = false;

void on_signal(int) { g_stop = 1; }

int libbpf_print(enum libbpf_print_level level, const char *fmt, va_list args)
{
    if (level == LIBBPF_DEBUG && !g_verbose)
        return 0;
    return vfprintf(stderr, fmt, args);
}

void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [options]\n"
            "  -c, --config FILE     YAML configuration (default: deploy/gateway.yaml)\n"
            "  -i, --iface IFACE     network interface (overrides config)\n"
            "  -m, --xdp-mode MODE   auto | native | generic (overrides config)\n"
            "      --no-net          disable the XDP network layer\n"
            "      --no-host         disable the host syscall monitor\n"
            "  -d, --duration SEC    exit by itself after SEC seconds (needed to stop\n"
            "                        it under host.enforce.self_protect)\n"
            "  -v, --verbose         libbpf debug output\n"
            "  -h, --help\n",
            prog);
}

}  // namespace

// sd_notify(READY=1) without libsystemd: one datagram to $NOTIFY_SOCKET.
static void notify_ready()
{
    const char *path = getenv("NOTIFY_SOCKET");
    sockaddr_un addr{};
    if (!path || !*path || strlen(path) >= sizeof(addr.sun_path))
        return;
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, strlen(path));
    if (addr.sun_path[0] == '@')
        addr.sun_path[0] = '\0';  // abstract namespace
    const int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return;
    const socklen_t len = offsetof(sockaddr_un, sun_path) + strlen(path);
    static const char msg[] = "READY=1";
    if (sendto(fd, msg, sizeof(msg) - 1, 0, reinterpret_cast<sockaddr *>(&addr), len) < 0)
        fprintf(stderr, "iotgwd: systemd notify failed: %s\n", strerror(errno));
    close(fd);
}

int main(int argc, char **argv)
{
    std::string config_path = "deploy/gateway.yaml";
    std::string iface_override, mode_override;
    bool no_net = false, no_host = false;
    unsigned long duration_sec = 0;

    enum { OPT_NO_NET = 1000, OPT_NO_HOST };
    static const option opts[] = {
        {"config", required_argument, nullptr, 'c'},
        {"iface", required_argument, nullptr, 'i'},
        {"xdp-mode", required_argument, nullptr, 'm'},
        {"no-net", no_argument, nullptr, OPT_NO_NET},
        {"no-host", no_argument, nullptr, OPT_NO_HOST},
        {"duration", required_argument, nullptr, 'd'},
        {"verbose", no_argument, nullptr, 'v'},
        {"help", no_argument, nullptr, 'h'},
        {nullptr, 0, nullptr, 0},
    };

    for (int c; (c = getopt_long(argc, argv, "c:i:m:d:vh", opts, nullptr)) != -1;) {
        switch (c) {
        case 'c': config_path = optarg; break;
        case 'i': iface_override = optarg; break;
        case 'm': mode_override = optarg; break;
        case 'd': duration_sec = strtoul(optarg, nullptr, 10); break;
        case 'v': g_verbose = true; break;
        case OPT_NO_NET: no_net = true; break;
        case OPT_NO_HOST: no_host = true; break;
        case 'h': usage(argv[0]); return 0;
        default: usage(argv[0]); return 2;
        }
    }

    if (geteuid() != 0) {
        fprintf(stderr, "iotgwd must run as root (CAP_BPF, CAP_NET_ADMIN, CAP_PERFMON)\n");
        return 1;
    }

    libbpf_set_print(libbpf_print);

    try {
        Config cfg = Config::load(config_path);
        if (!iface_override.empty())
            cfg.net.interface = iface_override;
        if (!mode_override.empty())
            cfg.net.xdp_mode = mode_override;
        if (no_net)
            cfg.net.enabled = false;
        if (no_host)
            cfg.host.enabled = false;

        Logger log(cfg.log_file);

        std::unique_ptr<NetFilter> net;
        std::unique_ptr<SysMonitor> host;

        if (cfg.net.enabled)
            net = std::make_unique<NetFilter>(cfg.net);
        if (cfg.host.enabled)
            host = std::make_unique<SysMonitor>(cfg.host);
        if (!net && !host)
            throw std::runtime_error("both layers are disabled; nothing to do");

        Engine engine(cfg, log, net.get(), host.get());

        ring_buffer *rb = nullptr;
        auto add_rb = [&](int fd, ring_buffer_sample_fn fn) {
            if (!rb)
                rb = ring_buffer__new(fd, fn, &engine, nullptr);
            else if (ring_buffer__add(rb, fd, fn, &engine))
                throw std::runtime_error("ring_buffer__add failed");
            if (!rb)
                throw std::runtime_error("ring_buffer__new failed");
        };
        if (net)
            add_rb(net->events_fd(), &Engine::net_cb);
        if (host)
            add_rb(host->events_fd(), &Engine::sys_cb);

        JsonLine start("startup");
        start.kv("net_layer", bool(net)).kv("host_layer", bool(host));
        if (net)
            start.kv("iface", net->interface()).kv("xdp_mode", net->attach_mode());
        if (host) {
            std::string probes;
            for (const auto &p : host->enabled_probes())
                probes += (probes.empty() ? "" : ",") + p;
            start.kv("probes", probes);
            start.kv("exec_path_check", host->exec_lsm() ? "lsm_resolved" : "execve_string");
            std::string enforced;
            for (const auto &g : host->enforced())
                enforced += (enforced.empty() ? "" : ",") + g;
            start.kv("enforce", host->enforce_status()).kv("enforced", enforced);
            if (host->enforce_status() == "unavailable")
                fprintf(stderr,
                        "iotgwd: host.enforce requested but BPF LSM is not active "
                        "(no \"bpf\" in /sys/kernel/security/lsm); observing only\n");
        }
        log.write(start);

        struct sigaction sa{};
        sa.sa_handler = on_signal;
        sigaction(SIGINT, &sa, nullptr);
        sigaction(SIGTERM, &sa, nullptr);

        // Everything is attached: tell systemd (Type=notify), which then lifts
        // the boot firewall.
        notify_ready();

        const uint64_t interval_ns = uint64_t(cfg.stats_interval_sec) * 1'000'000'000ULL;
        uint64_t next_stats = monotonic_ns() + interval_ns;
        const uint64_t deadline =
            duration_sec ? monotonic_ns() + uint64_t(duration_sec) * 1'000'000'000ULL : 0;

        while (!g_stop && (!deadline || monotonic_ns() < deadline)) {
            int n = ring_buffer__poll(rb, 200 /* ms */);
            if (n < 0 && n != -EINTR) {
                fprintf(stderr, "ring_buffer__poll: %s\n", strerror(-n));
                break;
            }
            if (monotonic_ns() >= next_stats) {
                engine.report_stats();
                next_stats += interval_ns;
            }
        }

        ring_buffer__free(rb);
        log.write(JsonLine("shutdown"));
    } catch (const std::exception &e) {
        fprintf(stderr, "iotgwd: %s\n", e.what());
        return 1;
    }
    return 0;
}
