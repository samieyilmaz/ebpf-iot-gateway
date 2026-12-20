// SPDX-License-Identifier: GPL-2.0
#include "util.h"

#include <arpa/inet.h>
#include <ctime>

#include <charconv>

namespace iotgw {

std::optional<Cidr> parse_cidr(std::string_view text)
{
    std::string_view ip = text;
    uint32_t prefix = 32;

    if (auto slash = text.find('/'); slash != std::string_view::npos) {
        ip = text.substr(0, slash);
        auto p = text.substr(slash + 1);
        auto [ptr, ec] = std::from_chars(p.data(), p.data() + p.size(), prefix);
        if (ec != std::errc{} || ptr != p.data() + p.size() || prefix > 32)
            return std::nullopt;
    }

    in_addr a{};
    std::string ip_str(ip);
    if (inet_pton(AF_INET, ip_str.c_str(), &a) != 1)
        return std::nullopt;

    uint32_t mask = prefix == 0 ? 0 : htonl(~uint32_t{0} << (32 - prefix));
    return Cidr{a.s_addr & mask, prefix};
}

std::string ipv4_to_string(uint32_t addr_be)
{
    char buf[INET_ADDRSTRLEN] = {};
    in_addr a{addr_be};
    inet_ntop(AF_INET, &a, buf, sizeof(buf));
    return buf;
}

uint64_t monotonic_ns()
{
    timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return uint64_t(ts.tv_sec) * 1'000'000'000ULL + uint64_t(ts.tv_nsec);
}

std::string wallclock_iso8601()
{
    timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    tm t{};
    localtime_r(&ts.tv_sec, &t);
    char base[32];
    strftime(base, sizeof(base), "%Y-%m-%dT%H:%M:%S", &t);
    char out[48];
    snprintf(out, sizeof(out), "%s.%03ld", base, ts.tv_nsec / 1'000'000);
    return out;
}

bool starts_with(std::string_view s, std::string_view prefix)
{
    return s.substr(0, prefix.size()) == prefix;
}

uint64_t dns_wire_hash(std::string_view domain)
{
    uint64_t h = 0xcbf29ce484222325ULL;
    size_t i = 0;
    while (i < domain.size()) {
        size_t dot = domain.find('.', i);
        size_t end = (dot == std::string_view::npos) ? domain.size() : dot;
        size_t len = end - i;
        if (len >= 1 && len <= 63) {
            unsigned char lb = static_cast<unsigned char>(len);
            h ^= lb;
            h *= 0x100000001b3ULL;
            for (size_t j = i; j < end; j++) {
                unsigned char c = static_cast<unsigned char>(domain[j]);
                if (c >= 'A' && c <= 'Z')
                    c += 32;
                h ^= c;
                h *= 0x100000001b3ULL;
            }
        }
        i = end + 1;
    }
    return h;
}

}  // namespace iotgw
