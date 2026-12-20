// SPDX-License-Identifier: GPL-2.0
#include "logger.h"
#include "util.h"

#include <cstring>
#include <stdexcept>

namespace iotgw {

const char *to_string(Severity s)
{
    switch (s) {
    case Severity::Info:     return "info";
    case Severity::Low:      return "low";
    case Severity::Medium:   return "medium";
    case Severity::High:     return "high";
    case Severity::Critical: return "critical";
    }
    return "unknown";
}

JsonLine::JsonLine(std::string_view event)
{
    kv("time", wallclock_iso8601());
    kv("event", event);
}

void JsonLine::key(std::string_view k)
{
    if (!body_.empty())
        body_ += ',';
    escape_into(body_, k);
    body_ += ':';
}

void JsonLine::escape_into(std::string &out, std::string_view s)
{
    out += '"';
    for (unsigned char c : s) {
        switch (c) {
        case '"':  out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                char buf[8];
                snprintf(buf, sizeof(buf), "\\u%04x", c);
                out += buf;
            } else {
                out += static_cast<char>(c);
            }
        }
    }
    out += '"';
}

JsonLine &JsonLine::kv(std::string_view k, std::string_view v)
{
    key(k);
    escape_into(body_, v);
    return *this;
}

JsonLine &JsonLine::kv(std::string_view k, bool v)
{
    key(k);
    body_ += v ? "true" : "false";
    return *this;
}

JsonLine &JsonLine::kv(std::string_view k, double v)
{
    key(k);
    char buf[32];
    snprintf(buf, sizeof(buf), "%.2f", v);
    body_ += buf;
    return *this;
}

JsonLine &JsonLine::raw(std::string_view k, std::string_view json)
{
    key(k);
    body_ += json;
    return *this;
}

Logger::Logger(const std::string &path)
    : f_(stdout), owned_(false)
{
    if (!path.empty()) {
        f_ = fopen(path.c_str(), "a");
        if (!f_)
            throw std::runtime_error("cannot open log file " + path + ": " + strerror(errno));
        owned_ = true;
    }
}

Logger::~Logger()
{
    if (owned_)
        fclose(f_);
}

void Logger::write(const JsonLine &line)
{
    std::lock_guard lk(mu_);
    std::string s = line.str();
    s += '\n';
    fwrite(s.data(), 1, s.size(), f_);
    fflush(f_);
}

}  // namespace iotgw
