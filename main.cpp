// Thin CLI wrapper around sandbox.cpp.
//
// Protocol (one JSON job per invocation):
//   stdin  : {"language":"python","code":"...","stdin":"...",
//             "cpu_seconds":5,"wall_seconds":8,"mem_mb":128,"max_procs":16}
//   stdout : {"compiled":true,"exit_code":0,"timed_out":false,
//             "oom_killed":false,"proc_bombed":false,"wall_ms":42,
//             "stdout":"...","stderr":"...","compile_stderr":""}
//
// Hand-rolled JSON (no external dependency) so the engine builds with
// nothing but g++ and libc — exactly what a locked-down build host offers.
#include "sandbox.hpp"
#include <iostream>
#include <sstream>
#include <string>
#include <unistd.h>
#include <cstdlib>
#include <cstdio>

static std::string json_escape(const std::string& s) {
    std::string o; o.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if (c < 0x20) { char buf[8]; snprintf(buf, sizeof(buf), "\\u%04x", c); o += buf; }
                else o += (char)c;
        }
    }
    return o;
}

// Minimal flat-schema extractor — not a general JSON parser. A real
// deployment would swap this for nlohmann::json; kept dependency-free here.
static std::string extract_string(const std::string& json, const std::string& key, const std::string& def = "") {
    std::string needle = "\"" + key + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return def;
    pos = json.find(':', pos);
    if (pos == std::string::npos) return def;
    pos = json.find('"', pos);
    if (pos == std::string::npos) return def;
    std::string out;
    for (size_t i = pos + 1; i < json.size(); i++) {
        char c = json[i];
        if (c == '\\' && i + 1 < json.size()) {
            char n = json[++i];
            if (n == 'n') out += '\n';
            else if (n == 't') out += '\t';
            else if (n == 'r') out += '\r';
            else out += n;
        } else if (c == '"') {
            break;
        } else {
            out += c;
        }
    }
    return out;
}

static long extract_int(const std::string& json, const std::string& key, long def) {
    std::string needle = "\"" + key + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return def;
    pos = json.find(':', pos);
    if (pos == std::string::npos) return def;
    return strtol(json.c_str() + pos + 1, nullptr, 10);
}

int main() {
    std::stringstream ss;
    ss << std::cin.rdbuf();
    std::string input = ss.str();

    RunRequest req;
    req.language   = extract_string(input, "language", "python");
    req.code       = extract_string(input, "code");
    req.stdin_data = extract_string(input, "stdin");
    req.limits.cpu_seconds  = (int)extract_int(input, "cpu_seconds", 5);
    req.limits.wall_seconds = (int)extract_int(input, "wall_seconds", 8);
    req.limits.mem_bytes    = (uint64_t)extract_int(input, "mem_mb", 128) * 1024 * 1024;
    req.limits.max_procs    = (int)extract_int(input, "max_procs", 16);

    std::string work_dir = "/tmp/sandbox_job_" + std::to_string(getpid());
    RunResult r = run_sandboxed(req, work_dir);

    std::cout << "{"
              << "\"compiled\":" << (r.compiled ? "true" : "false") << ","
              << "\"exit_code\":" << r.exit_code << ","
              << "\"timed_out\":" << (r.timed_out ? "true" : "false") << ","
              << "\"oom_killed\":" << (r.oom_killed ? "true" : "false") << ","
              << "\"proc_bombed\":" << (r.proc_bombed ? "true" : "false") << ","
              << "\"wall_ms\":" << r.wall_ms << ","
              << "\"stdout\":\"" << json_escape(r.stdout_data) << "\","
              << "\"stderr\":\"" << json_escape(r.stderr_data) << "\","
              << "\"compile_stderr\":\"" << json_escape(r.compile_stderr) << "\""
              << "}" << std::endl;
    return 0;
}
