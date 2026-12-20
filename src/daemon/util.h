// SPDX-License-Identifier: GPL-2.0
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace iotgw {

struct Cidr {
    uint32_t addr_be;   // network byte order, host bits cleared
    uint32_t prefixlen; // 0..32
};

std::optional<Cidr> parse_cidr(std::string_view text);
std::string ipv4_to_string(uint32_t addr_be);

uint64_t monotonic_ns();          // same clock as bpf_ktime_get_ns()
std::string wallclock_iso8601();  // local time with milliseconds

bool starts_with(std::string_view s, std::string_view prefix);

// FNV-1a 64-bit over a domain in DNS wire form (length-prefixed labels,
// lowercased, no trailing root), matching the eBPF DNS parser.
uint64_t dns_wire_hash(std::string_view domain);

}  // namespace iotgw
