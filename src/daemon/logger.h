// SPDX-License-Identifier: GPL-2.0
#pragma once

#include <concepts>
#include <cstdio>
#include <mutex>
#include <string>
#include <string_view>

namespace iotgw {

enum class Severity { Info, Low, Medium, High, Critical };
const char *to_string(Severity s);

// Minimal builder for one flat JSON object (one log line).
class JsonLine {
public:
    explicit JsonLine(std::string_view event);

    JsonLine &kv(std::string_view k, std::string_view v);
    JsonLine &kv(std::string_view k, const char *v) { return kv(k, std::string_view(v)); }
    JsonLine &kv(std::string_view k, const std::string &v) { return kv(k, std::string_view(v)); }
    JsonLine &kv(std::string_view k, bool v);
    JsonLine &kv(std::string_view k, double v);
    template <std::integral T>
        requires(!std::same_as<T, bool>)
    JsonLine &kv(std::string_view k, T v)
    {
        key(k);
        body_ += std::to_string(v);
        return *this;
    }
    JsonLine &kv(std::string_view k, Severity s) { return kv(k, to_string(s)); }
    // Insert pre-rendered JSON (object/array) as the value.
    JsonLine &raw(std::string_view k, std::string_view json);

    std::string str() const { return "{" + body_ + "}"; }

private:
    void key(std::string_view k);
    static void escape_into(std::string &out, std::string_view s);
    std::string body_;
};

class Logger {
public:
    explicit Logger(const std::string &path);  // empty -> stdout
    ~Logger();
    Logger(const Logger &) = delete;
    Logger &operator=(const Logger &) = delete;

    void write(const JsonLine &line);

private:
    FILE *f_;
    bool owned_;
    std::mutex mu_;
};

}  // namespace iotgw
