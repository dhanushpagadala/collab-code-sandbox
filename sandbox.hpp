#pragma once
#include <string>
#include <cstdint>

// Resource ceilings applied to every untrusted job before exec().
// These are the knobs an interviewer will ask about first.
struct SandboxLimits {
    int      cpu_seconds   = 5;          // RLIMIT_CPU
    int      wall_seconds  = 8;          // hard timeout via poll deadline
    uint64_t mem_bytes     = 128ULL * 1024 * 1024;  // RLIMIT_AS + cgroup memory.max
    uint64_t output_bytes  = 1  * 1024 * 1024;      // stdout+stderr cap
    int      max_procs     = 16;         // RLIMIT_NPROC + cgroup pids.max
    uint64_t max_file_size = 1  * 1024 * 1024;      // RLIMIT_FSIZE
    bool     allow_network = false;      // network namespace unshared away
};

struct RunRequest {
    std::string language;   // "cpp" | "python" | "c"
    std::string code;
    std::string stdin_data;
    SandboxLimits limits;
};

struct RunResult {
    bool        compiled       = true;
    std::string compile_stderr;
    std::string stdout_data;
    std::string stderr_data;
    int         exit_code      = 0;
    bool        timed_out      = false;
    bool        oom_killed     = false;
    bool        proc_bombed    = false; // cgroup pids.max tripped
    long        wall_ms        = 0;
};

// Runs one job to completion inside an isolated child process (own
// session/process-group + cgroup) and returns the captured result.
// Never throws; all failures land in RunResult.
RunResult run_sandboxed(const RunRequest& req, const std::string& work_dir);
