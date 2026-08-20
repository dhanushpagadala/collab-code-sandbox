# Real-Time Collaborative Code Execution Sandbox

Multiple users edit and run code together live, backed by a sandboxed
execution engine — the shape of infra behind Replit/CodeSandbox, split
into two layers on purpose:

- **`engine/` (C++)** — the *only* part of the system allowed to touch
  untrusted code. Takes one job (language + source + stdin) over a
  tiny JSON protocol on stdin/stdout, runs it in an isolated child
  process, returns the result. Knows nothing about rooms, users, or
  websockets.
- **`server/` (Python)** — everything else: websocket fan-out per
  room, collaborative editing state, rate limiting, and spawning the
  C++ engine as a subprocess per execution request.

The split is the point: the orchestration layer is where you *want*
iteration speed (FastAPI, easy to extend), and the execution layer is
where you *want* a small, auditable, dependency-free surface — one
binary whose only inputs are `{language, code, stdin, limits}` and
whose only privilege is what a locked-down child process gets.

## Running it

```
cd engine  && make                          # builds ./sandbox_engine
cd server  && pip install -r requirements.txt
             uvicorn server:app --host 0.0.0.0 --port 8000
```

Open `http://localhost:8000`, join the same room id from two browser
tabs, type in one, watch it sync in the other, hit Run.

## Security model — layered, not single-point

| Layer | Stops | Scope |
|---|---|---|
| `seccomp-bpf` syscall whitelist | ptrace, mount, socket, module load, reboot, etc. | per-process, fail-closed (refuses to exec if the filter can't install) |
| `RLIMIT_CPU` / `RLIMIT_AS` / `RLIMIT_FSIZE` | runaway CPU, unbounded memory, disk-filling writes | per-process |
| `RLIMIT_NPROC` + cgroups v2 `pids.max` | fork bombs | per-user (rlimit) **and** per-job (cgroup) |
| cgroups v2 `memory.max` | OOM beyond the job's own address space (shared libs, etc.) | per-job |
| namespaces (`CLONE_NEWNET/PID/NS/IPC/UTS`) | network access, host PID/mount visibility | per-process, best-effort |
| `setsid()` + `killpg()` | orphaned descendants surviving the parent's death | per-job process group |
| orchestrator-side semaphore + rate limit | many *well-behaved* jobs exhausting the host together | per-server |
| orchestrator-side `asyncio.wait_for` timeout | the engine itself hanging | per-request |

No single layer is trusted alone. That's deliberate, and the reason
is a real thing that happened while building this.

## The fork-bomb finding

An early version of the engine used **only** `RLIMIT_NPROC` plus
`kill(child_pid, SIGKILL)` on timeout as its fork-bomb defense. Testing
it against `while True: os.fork()` **crashed the entire dev container**
the engine was being built in — not just the sandboxed job.

Two independent bugs compounded:

1. `RLIMIT_NPROC` is a **per-user** limit, not per-job. On a host where
   the orchestrator and every sandboxed job share a uid (the common
   case unless you provision one uid per job), a fork bomb can exhaust
   the *user's* process quota — which the whole system depends on —
   before the per-job rlimit value is ever individually reached.
2. `kill(child_pid, ...)` only signals the one process it names.
   Forked descendants that have already detached from the parent's
   direct wait-tree are not reached by killing just that pid.

The fix applied here:

- **`cgroups v2 pids.max`** scopes the process-count ceiling to
  exactly this job's cgroup, independent of what else the shared uid
  is doing — this is the layer meant to actually hold the line.
- **`setsid()` in the child + `killpg()` in the parent** ensures
  teardown reaches every process sharing the job's process group, not
  just the immediate child.
- **`RLIMIT_NPROC` stays** as a secondary guard for hosts where cgroup
  delegation isn't available.

Worth being explicit about a limitation: the dev container this was
built in does **not** have cgroups v2 delegated (`/sys/fs/cgroup` has
no `cgroup.controllers`), so `cgroup_create()` fails there and the
engine silently falls back to rlimits + process-group teardown alone —
exactly the weaker configuration that crashed the host the first time.
Because of that, the fork-bomb case is deliberately **not** re-run
against this dev environment; it's a real, load-bearing gap, not a
disclaimer, and any deployment needs verified cgroup delegation before
that column in the table above can be trusted.

## What's simplified (and why)

- **Collaborative editing is last-write-wins**, not a real CRDT/OT
  engine. Building Yjs/Automerge-grade merge semantics correctly is
  its own project; `session_manager.py` isolates room state behind a
  small interface so a real CRDT can be swapped in without touching
  the websocket or execution layers.
- **JSON parsing in the C++ engine is hand-rolled** for the one flat
  schema it needs, not a general parser — keeps the engine buildable
  with nothing but g++ and libc, which matters more than convenience
  on a binary meant to be the minimal trusted surface.
- **Namespace isolation is best-effort.** `unshare()` needs privilege
  this dev host doesn't grant; seccomp + rlimits + cgroups don't
  depend on that privilege, which is why they're the layers actually
  carrying the security guarantee here, not the namespaces.

## Talking points for interviews

- Why the C++/Python split, and why the boundary is a subprocess with
  a tiny JSON contract rather than, say, linking the engine into the
  Python process.
- The fork-bomb incident above, end to end: what broke, why the fix
  needed two changes not one, and why a rlimit-only design looked
  correct until it wasn't.
- Fail-closed vs fail-open: the seccomp install path refuses to exec
  anything if the filter can't be installed, rather than running
  unsandboxed — walk through why that's the right default for this
  specific binary.
- Where the design still has real gaps (no cgroup delegation in this
  dev environment, LWW instead of CRDT) and what you'd need to close
  each one in a production deployment.
