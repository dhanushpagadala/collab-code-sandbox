#include "sandbox.hpp"
#include <sys/resource.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <linux/audit.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <cstring>
#include <chrono>
#include <fstream>
#include <sstream>
#include <vector>
#include <cerrno>

using Clock = std::chrono::steady_clock;

// ---------------------------------------------------------------------
// cgroups v2: the real backstop against fork bombs and memory blowups.
//
// RLIMIT_NPROC and RLIMIT_AS are *per-user* limits, not per-job — on a
// host where the orchestrator and every sandboxed job run as the same
// uid, a fork bomb can burn through the whole user's process quota
// before our RLIMIT_NPROC value is even reached, taking the host down.
// (This was found the hard way: an early rlimit-only build of this
// engine let `while True: os.fork()` escape and crash the dev host.)
//
// A per-job cgroup with pids.max / memory.max scopes the limit to
// exactly this job's process tree, regardless of what else the uid is
// running. If cgroup delegation isn't available (e.g. this process
// itself lacks the privilege), we fall back to rlimits + process-group
// teardown alone and this function returns false — callers should
// treat that as reduced containment, not silent success.
// ---------------------------------------------------------------------
static bool cgroup_create(const std::string& name, const SandboxLimits& lim, std::string& path_out) {
    std::string base = "/sys/fs/cgroup/sandbox_" + name;
    if (mkdir(base.c_str(), 0755) != 0) return false;

    auto write_file = [&](const std::string& file, const std::string& val) {
        std::ofstream f(base + "/" + file);
        if (!f) return false;
        f << val;
        return (bool)f;
    };
    bool ok = true;
    ok &= write_file("pids.max", std::to_string(lim.max_procs));
    ok &= write_file("memory.max", std::to_string(lim.mem_bytes));
    ok &= write_file("memory.swap.max", "0");
    path_out = base;
    return ok;
}

static void cgroup_join_self(const std::string& path) {
    std::ofstream f(path + "/cgroup.procs");
    if (f) f << getpid();
}

static bool cgroup_hit_pids_limit(const std::string& path) {
    std::ifstream f(path + "/pids.events");
    if (!f) return false;
    std::string line;
    while (std::getline(f, line)) {
        if (line.rfind("max ", 0) == 0 && line != "max 0") return true;
    }
    return false;
}

static void cgroup_destroy(const std::string& path) {
    if (path.empty()) return;
    // Best-effort teardown: kill anything left, then remove the cgroup dir.
    std::ofstream kill_f(path + "/cgroup.kill");
    if (kill_f) kill_f << "1";
    rmdir(path.c_str());
}

// ---------------------------------------------------------------------
// seccomp-bpf: default-deny syscall filter. Only what a compiled C/C++
// binary or the Python interpreter actually needs is allowed; ptrace,
// mount, socket, reboot, module loading, etc. return EPERM instead of
// executing. Fail-closed: if installing the filter fails, the child
// refuses to exec anything rather than running unsandboxed.
// ---------------------------------------------------------------------
static int install_seccomp_filter() {
    static const int allow[] = {
        SYS_read, SYS_write, SYS_open, SYS_openat, SYS_close, SYS_fstat,
        SYS_stat, SYS_lstat, SYS_lseek, SYS_mmap, SYS_mprotect, SYS_munmap,
        SYS_brk, SYS_rt_sigaction, SYS_rt_sigprocmask, SYS_rt_sigreturn,
        SYS_ioctl, SYS_access, SYS_pipe, SYS_dup, SYS_dup2, SYS_getpid,
        SYS_clone, SYS_fork, SYS_vfork, SYS_execve, SYS_exit, SYS_exit_group,
        SYS_wait4, SYS_uname, SYS_fcntl, SYS_getcwd, SYS_readlink,
        SYS_getrlimit, SYS_arch_prctl, SYS_futex, SYS_set_tid_address,
        SYS_set_robust_list, SYS_prlimit64, SYS_getrandom, SYS_madvise,
        SYS_sysinfo, SYS_clock_gettime, SYS_gettimeofday, SYS_nanosleep,
        SYS_pread64, SYS_pwrite64, SYS_getdents64, SYS_getdents, SYS_unlinkat,
        SYS_mkdir, SYS_newfstatat, SYS_rseq, SYS_sched_getaffinity,
        SYS_sched_yield, SYS_getuid, SYS_geteuid, SYS_getgid, SYS_getegid,
        SYS_faccessat, SYS_faccessat2, SYS_readlinkat, SYS_getpgrp,
        SYS_umask, SYS_chmod, SYS_epoll_create1, SYS_eventfd2,
        SYS_signalfd4, SYS_timerfd_create, SYS_openat2, SYS_clone3,
        SYS_statx, SYS_membarrier, SYS_restart_syscall, SYS_tgkill,
        SYS_setrlimit, SYS_gettid, SYS_kill, SYS_utimensat, SYS_setsid,
    };

    // One comparison + conditional jump-to-ALLOW per whitelisted syscall;
    // falling through every comparison means default DENY (EPERM).
    std::vector<sock_filter> f;
    f.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                          offsetof(struct seccomp_data, arch)));
    f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0));
    f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL));
    f.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                          offsetof(struct seccomp_data, nr)));
    int n = (int)(sizeof(allow) / sizeof(allow[0]));
    for (int i = 0; i < n; i++) {
        unsigned char jt = (unsigned char)(n - i); // jump to ALLOW if match
        f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                              (__u32)allow[i], jt, 0));
    }
    f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM));
    f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    struct sock_fprog prog{};
    prog.len = (unsigned short)f.size();
    prog.filter = f.data();

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0) {
        return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
    }
    return 0;
}

static void apply_rlimits(const SandboxLimits& lim) {
    rlimit cpu{(rlim_t)lim.cpu_seconds, (rlim_t)lim.cpu_seconds + 1};
    setrlimit(RLIMIT_CPU, &cpu);
    rlimit as{lim.mem_bytes, lim.mem_bytes};
    setrlimit(RLIMIT_AS, &as);
    rlimit nproc{(rlim_t)lim.max_procs, (rlim_t)lim.max_procs};
    setrlimit(RLIMIT_NPROC, &nproc); // secondary guard; cgroup pids.max is primary
    rlimit fsize{lim.max_file_size, lim.max_file_size};
    setrlimit(RLIMIT_FSIZE, &fsize);
    rlimit core{0, 0};
    setrlimit(RLIMIT_CORE, &core); // no core dumps leaking memory contents
}

// Best-effort: drop network + mount/PID/IPC visibility for the child.
// Requires CAP_SYS_ADMIN / unprivileged user namespaces; if the host
// disallows it (common on shared CI/eval boxes — including the box this
// engine was developed on), unshare() fails silently and we continue.
// seccomp + rlimits + the per-job cgroup remain the containment layers
// that do NOT depend on namespace privilege, which is why they're not
// optional the way this step is.
static void isolate_namespaces(bool allow_network) {
    int flags = CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS;
    if (!allow_network) flags |= CLONE_NEWNET;
    unshare(flags);
}

static pid_t spawn_child(const std::string& exe,
                          const std::vector<std::string>& args,
                          const std::string& work_dir,
                          const SandboxLimits& lim,
                          const std::string& cgroup_path,
                          int in_fd, int out_fd, int err_fd) {
    pid_t pid = fork();
    if (pid != 0) return pid; // parent or error

    // ---- child ----
    setsid(); // own session + process group -> killpg() reaches the whole tree
    dup2(in_fd, STDIN_FILENO);
    dup2(out_fd, STDOUT_FILENO);
    dup2(err_fd, STDERR_FILENO);
    close(in_fd); close(out_fd); close(err_fd);

    if (!cgroup_path.empty()) cgroup_join_self(cgroup_path);
    if (chdir(work_dir.c_str()) != 0) _exit(126);
    isolate_namespaces(lim.allow_network);
    apply_rlimits(lim);

    std::vector<char*> argv;
    argv.push_back(const_cast<char*>(exe.c_str()));
    for (auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);

    if (install_seccomp_filter() != 0) {
        _exit(125); // fail closed: no filter, no exec
    }
    execv(exe.c_str(), argv.data());
    _exit(127); // execve failed
}

static std::string drain_pipe_with_deadline(int fd, uint64_t cap_bytes,
                                             Clock::time_point deadline,
                                             bool& hit_cap) {
    std::string out;
    hit_cap = false;
    char buf[4096];
    fcntl(fd, F_SETFL, O_NONBLOCK);
    while (true) {
        auto now = Clock::now();
        if (now >= deadline) break;
        int ms = (int)std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        pollfd pfd{fd, POLLIN, 0};
        int rv = poll(&pfd, 1, ms > 0 ? ms : 0);
        if (rv <= 0) { if (rv == 0) break; if (errno == EINTR) continue; break; }
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n <= 0) break;
        if (out.size() < cap_bytes) {
            out.append(buf, (size_t)n);
            if (out.size() >= cap_bytes) { out.resize(cap_bytes); hit_cap = true; }
        } else {
            hit_cap = true;
        }
    }
    return out;
}

RunResult run_sandboxed(const RunRequest& req, const std::string& work_dir) {
    RunResult result;
    mkdir(work_dir.c_str(), 0700);

    std::string exe;
    std::vector<std::string> args;
    std::string src_path;

    if (req.language == "python") {
        src_path = work_dir + "/main.py";
        std::ofstream(src_path) << req.code;
        exe = "/usr/bin/python3";
        args = {src_path};
    } else if (req.language == "cpp" || req.language == "c") {
        src_path = work_dir + (req.language == "cpp" ? "/main.cpp" : "/main.c");
        std::string bin_path = work_dir + "/a.out";
        std::ofstream(src_path) << req.code;

        std::string compiler = req.language == "cpp" ? "/usr/bin/g++" : "/usr/bin/gcc";
        std::string cmd = compiler + " -O2 -std=" +
            (req.language == "cpp" ? std::string("c++17") : std::string("c11")) +
            " -o " + bin_path + " " + src_path + " 2> " + work_dir + "/compile.err";
        int rc = system(cmd.c_str());
        std::ifstream cerr_f(work_dir + "/compile.err");
        std::stringstream ss; ss << cerr_f.rdbuf();
        result.compile_stderr = ss.str();
        if (rc != 0) { result.compiled = false; return result; }
        exe = bin_path;
    } else {
        result.compiled = false;
        result.compile_stderr = "unsupported language: " + req.language;
        return result;
    }

    std::string job_id = std::to_string(getpid()) + "_" + std::to_string(Clock::now().time_since_epoch().count());
    std::string cgroup_path;
    bool have_cgroup = cgroup_create(job_id, req.limits, cgroup_path);

    int in_pipe[2], out_pipe[2], err_pipe[2];
    if (pipe(in_pipe) || pipe(out_pipe) || pipe(err_pipe)) {
        result.compiled = false;
        result.compile_stderr = "pipe() failed";
        if (have_cgroup) cgroup_destroy(cgroup_path);
        return result;
    }

    ssize_t written = write(in_pipe[1], req.stdin_data.data(), req.stdin_data.size());
    (void)written; // best-effort; short writes on stdin surface via child stderr
    close(in_pipe[1]);

    auto start = Clock::now();
    pid_t pid = spawn_child(exe, args, work_dir, req.limits,
                             have_cgroup ? cgroup_path : std::string(),
                             in_pipe[0], out_pipe[1], err_pipe[1]);
    close(in_pipe[0]); close(out_pipe[1]); close(err_pipe[1]);

    auto deadline = start + std::chrono::seconds(req.limits.wall_seconds);
    bool cap_hit_out = false, cap_hit_err = false;
    result.stdout_data = drain_pipe_with_deadline(out_pipe[0], req.limits.output_bytes, deadline, cap_hit_out);
    result.stderr_data = drain_pipe_with_deadline(err_pipe[0], req.limits.output_bytes, deadline, cap_hit_err);
    close(out_pipe[0]); close(err_pipe[0]);

    int status = 0;
    // killpg (not kill) so any descendants sharing the sandbox's own
    // process group die together, not just the direct child.
    if (Clock::now() >= deadline) {
        killpg(pid, SIGKILL);
        waitpid(pid, &status, 0);
        result.timed_out = true;
    } else {
        int rv = 0, tries = 0;
        while ((rv = waitpid(pid, &status, WNOHANG)) == 0 && tries++ < 200) {
            usleep(10 * 1000);
            if (Clock::now() >= deadline) { killpg(pid, SIGKILL); waitpid(pid, &status, 0);
                                             result.timed_out = true; break; }
        }
        if (rv == 0 && !result.timed_out) { killpg(pid, SIGKILL); waitpid(pid, &status, 0); }
    }

    result.wall_ms = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count();
    if (WIFEXITED(status)) result.exit_code = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) {
        int sig = WTERMSIG(status);
        result.exit_code = 128 + sig;
        if (sig == SIGKILL) result.oom_killed = !result.timed_out;
    }
    if (have_cgroup) {
        result.proc_bombed = cgroup_hit_pids_limit(cgroup_path);
        cgroup_destroy(cgroup_path); // kills any leftover process-tree members too
    }
    return result;
}
