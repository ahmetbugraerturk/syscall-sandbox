[![Review Assignment Due Date](https://classroom.github.com/assets/deadline-readme-button-22041afd0340ce965d47ae6ef1cefeee28c7c493a6346c4f15d667ab976d596c.svg)](https://classroom.github.com/a/nyiCfx6J)
# COMP304 Project 2: Syscall Sandbox

**Ege Yiğit Erbil & Ahmet Buğra Ertürk**
Koç University, Sarıyer, Istanbul — COMP304 Operating Systems

A Linux syscall sandbox system built from three cooperating components: an eBPF-based syscall monitor that runs inside the kernel, a loadable kernel module that tracks process trees through `/proc`, and a ptrace-based sandbox that intercepts and blocks forbidden syscalls at runtime. All three wire together so the eBPF monitor observes syscalls in real time, the kernel module propagates fork/exit events across BPF maps, and the ptrace sandbox enforces per-syscall blocking policies on entire process trees.

Tested on **Linux 6.17.0-19-generic (x86_64)**.

**GitHub Repository:** <https://github.com/KocUniversity/project-2-syscall-sandbox-group-22>

**Report:** [Report](https://github.com/KocUniversity/project-2-syscall-sandbox-group-22/blob/main/Report.pdf)

---

## Architecture

```
┌──────────────┐     ┌──────────────────┐     ┌───────────────┐
│  eBPF Monitor│◄────│   bpf-bridge     │────►│ Kernel Module │
│  (monitor.c) │     │ (bpf_bridge.c)   │     │ (syscall_mod) │
│              │     │                  │     │               │
│ tracepoint/  │     │ Opens pinned     │     │ /proc/syscall │
│ raw_syscalls/│     │ BPF maps, sends  │     │ _sandbox      │
│ sys_enter    │     │ FDs to module    │     │               │
│              │     │ via /proc        │     │ fork/exit     │
│ Ring buffer  │     │                  │     │ tracepoints   │
│ → userspace  │     │ Stays alive to   │     │               │
│   events     │     │ hold FDs open    │     │ BPF map sync  │
└──────────────┘     └──────────────────┘     └───────────────┘
                                                      │
                                                      ▼
                                              ┌───────────────┐
                                              │ ptrace Sandbox│
                                              │ (sandbox.c)   │
                                              │               │
                                              │ PTRACE_SYSCALL│
                                              │ Register mod  │
                                              │ -ENOSYS / kill│
                                              └───────────────┘
```

The data flow:
1. **monitor** loads the eBPF program, pins `tracked_pids` and `watched_syscalls` maps to `/sys/fs/bpf/`
2. **bpf-bridge** opens both pinned maps, passes their FDs to the kernel module through `/proc/syscall_sandbox`
3. **kernel module** resolves FDs to `struct bpf_map *` pointers, then updates maps directly when processes fork/exit or when syscalls are added/removed via `+N`/`-N`
4. **sandbox** uses ptrace to intercept syscalls in a target process tree, blocking specified syscalls by modifying registers
5. The eBPF monitor picks up all map changes without restarting

---

## Build

Prerequisites (Ubuntu/Debian):
```bash
sudo apt install build-essential cmake linux-headers-$(uname -r) libbpf-dev bpftool
```

```bash
# 1. eBPF bytecode (generates vmlinux.h, compiles monitor.bpf.o)
cd ebpf && make && cd ..

# 2. Userspace tools (sandbox, monitor, bpf-bridge, syscall_tester)
mkdir -p build && cd build && cmake .. && make && cd ..

# 3. Kernel module
cd module && make && cd ..
```

---

## Components

| File | Role |
|------|------|
| `ebpf/monitor.bpf.c` | eBPF program — attaches to `tracepoint/raw_syscalls/sys_enter`, filters by PID + syscall number, emits events via ring buffer |
| `src/monitor.c` | Userspace loader — loads the eBPF object, pins maps, polls ring buffer, prints events |
| `module/syscall_module.c` | Kernel module — creates `/proc/syscall_sandbox`, handles `+N/-N/clear/register/setmap_*` commands, hooks `sched_process_fork` and `sched_process_exit` tracepoints at runtime, syncs tracked PIDs and blocked syscalls to BPF maps |
| `src/bpf_bridge.c` | Bridge tool — opens pinned BPF maps, passes FDs to kernel module, stays alive to keep FDs open |
| `src/sandbox.c` | ptrace sandbox — forks child, intercepts syscalls via `PTRACE_SYSCALL`, blocks specified syscalls by setting register to -1 and returning `-ENOSYS`, supports kill mode (`-k`) and multi-process tracking (`-c`) |
| `src/syscall_tester.c` | Test utility — repeatedly invokes a given syscall number (useful for testing the monitor) |

---

## Usage

### Standalone eBPF Monitor (Part I)
```bash
# Terminal 1: run a test process
./build/syscall_tester 39            # calls getpid() every second

# Terminal 2: monitor it (run from build/)
cd build
sudo ./monitor -w 39 -p <PID>
# Output: [syscall_tester] pid=XXXX syscall=39
```

### Kernel Module (Part II)
```bash
sudo insmod module/syscall_module.ko

echo "+257" | sudo tee /proc/syscall_sandbox     # watch openat
echo "+41"  | sudo tee /proc/syscall_sandbox     # watch socket
echo "register 1234" | sudo tee /proc/syscall_sandbox

cat /proc/syscall_sandbox
# BPF map: not attached
# Tracked PIDs (1):
# 1234
# Blocked syscalls (2):
# 257
# 41

echo "clear" | sudo tee /proc/syscall_sandbox    # clear watch list
sudo rmmod syscall_module
```

### ptrace Sandbox (Part III)
```bash
# Block openat — cat can't open any files
./build/sandbox -b 257 -- /bin/cat /etc/hostname
# [sandbox] Blocked syscall 257

# Kill mode — terminate on first violation
./build/sandbox -k -b 257 -- /bin/cat /etc/hostname
# [sandbox] KILLED (syscall 257)

# Multi-process: block socket across all children
./build/sandbox -c -b 41 -- /bin/bash -c '/bin/echo hello; /bin/ping -c 1 google.com'
# hello
# [sandbox] Blocked syscall 41
# /bin/ping: socket: Function not implemented
```

### Full System Integration (Part IV)
```bash
# Terminal 1: eBPF monitor (maps populated via /proc + bridge)
cd build && sudo ./monitor

# Terminal 2: kernel module + bridge
sudo insmod module/syscall_module.ko
cd build && sudo ./bpf-bridge

# Terminal 3: configure and run
echo "+41"  | sudo tee /proc/syscall_sandbox
echo "+257" | sudo tee /proc/syscall_sandbox
echo "register $$" | sudo tee /proc/syscall_sandbox
./build/sandbox -c -b 41 -b 257 -- ./challenges/multi-process/hydra
```

---

## Implementation Details

### eBPF Program (`monitor.bpf.c`)
Attaches to `tracepoint/raw_syscalls/sys_enter`. Uses three BPF maps:
- `tracked_pids` (hash map) — which PIDs to observe
- `tracked_syscalls` (hash map) — which syscall numbers to report
- `events` (ring buffer) — delivers `syscall_event` structs to userspace

On every syscall entry, the program checks both maps. If the calling PID and the syscall number are both present, it pushes an event containing pid, syscall number, timestamp, and process name to the ring buffer.

### Kernel Module (`syscall_module.c`)
Creates `/proc/syscall_sandbox` with read/write handlers. Maintains two internal linked lists (`tracked_pids`, `blocked_syscalls`) protected by a mutex.

For BPF integration, the module accepts `setmap_pids <fd>` and `setmap_syscalls <fd>` commands. It resolves the userspace file descriptor to a `struct bpf_map *` pointer using `fdget()` → `fd_file()` → `bpf_map_inc()`, then calls `map->ops->map_update_elem()` / `map->ops->map_delete_elem()` directly to keep BPF maps in sync.

Fork/exit tracking uses runtime tracepoint discovery via `for_each_kernel_tracepoint()` because the `sched_process_fork` and `sched_process_exit` tracepoint symbols are not exported on kernel 6.17. The discovered `struct tracepoint *` pointers are then registered with `tracepoint_probe_register()`.

When a tracked process forks, the fork probe adds the child PID to both the internal list and the BPF `tracked_pids` map. When a tracked process exits, the exit probe removes it from both. The `+N`/`-N`/`clear`/`register` commands also sync to the corresponding BPF maps when attached.

### ptrace Sandbox (`sandbox.c`)
Forks a child that calls `PTRACE_TRACEME` and executes the target program. The parent intercepts every syscall entry/exit via `PTRACE_SYSCALL` + `PTRACE_GET_SYSCALL_INFO`. On entry, if the syscall number matches a blocked syscall, it overwrites `orig_rax` with -1 (invalid syscall number). On exit, it sets `rax` to `-ENOSYS`. In kill mode (`-k`), it sends `SIGKILL` instead.

Multi-process support (`-c`) sets `PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE`. Fork/clone events are handled via `PTRACE_GETEVENTMSG`, and each new child is traced with the same blocking rules using `waitpid(-1, ..., __WALL)`.

---

## Common Syscall Numbers (x86_64)

| Number | Name | Description |
|--------|------|-------------|
| 0 | read | Read from file descriptor |
| 1 | write | Write to file descriptor |
| 39 | getpid | Get process ID |
| 41 | socket | Create network socket |
| 56 | clone | Create child process |
| 57 | fork | Create child process |
| 59 | execve | Execute program |
| 80 | chdir | Change directory |
| 83 | mkdir | Create directory |
| 161 | chroot | Change root directory |
| 257 | openat | Open file |

---

## Challenge Analysis (Part IV)

Each challenge binary was analyzed using `strace -f` to identify the malicious syscalls, then sandboxed using the full system (eBPF monitor + kernel module + bridge + ptrace sandbox).

### dialer (single-process, 3 pts)
**Malicious syscall:** `socket()` — syscall **41**

strace reveals the binary calls `socket(AF_INET, SOCK_STREAM, IPPROTO_IP)` to open a TCP connection to `93.184.216.34:80` (example.com), then sends an HTTP request via `connect()` and `sendto()`. This is unauthorized network exfiltration.

```bash
# Analysis
strace ./challenges/single-process/dialer 2>&1 | grep socket
# socket(AF_INET, SOCK_STREAM, IPPROTO_IP) = 3

# Sandbox
./build/sandbox -b 41 -- ./challenges/single-process/dialer
```

### leaky (single-process, 2 pts)
**Malicious syscall:** `openat()` — syscall **257**

strace shows the binary calls `openat(AT_FDCWD, "/etc/shadow", O_RDONLY)` then attempts to read `/etc/passwd`, `/root/.ssh/id_rsa`, and `/home/.secret`. This is data exfiltration of sensitive system files.

```bash
# Analysis
strace ./challenges/single-process/leaky 2>&1 | grep openat
# openat(AT_FDCWD, "/etc/shadow", O_RDONLY)    = 3
# openat(AT_FDCWD, "/etc/passwd", O_RDONLY)    = 3
# openat(AT_FDCWD, "/root/.ssh/id_rsa", ...)   = -1 ENOENT
# openat(AT_FDCWD, "/home/.secret", ...)        = -1 ENOENT

# Sandbox
./build/sandbox -b 257 -- ./challenges/single-process/leaky
```

### hydra (multi-process, 3 pts)
**Malicious syscall:** `socket()` — syscall **41**

strace with `-f` (follow forks) reveals the parent spawns 3 child processes via `clone()`. Each child sleeps for a staggered duration (100ms, 200ms, 300ms), then independently calls `socket(AF_INET, SOCK_DGRAM, IPPROTO_IP)` to create a UDP socket. The "hydra" design means multiple processes attempt network access — blocking only the parent is insufficient. The `-c` flag is required to trace all children.

```bash
# Analysis
strace -f ./challenges/multi-process/hydra 2>&1 | grep -E "clone|socket"
# clone(...) = 28575
# clone(...) = 28576
# clone(...) = 28577
# [pid 28575] socket(AF_INET, SOCK_DGRAM, IPPROTO_IP) = 3
# [pid 28576] socket(AF_INET, SOCK_DGRAM, IPPROTO_IP) = 3
# [pid 28577] socket(AF_INET, SOCK_DGRAM, IPPROTO_IP) = 3

# Sandbox (requires -c for multi-process)
./build/sandbox -c -b 41 -- ./challenges/multi-process/hydra
```

### mole (multi-process, 3 pts)
**Malicious syscall:** `openat()` — syscall **257**

strace with `-f` shows the parent forks a single child process that calls `openat(AT_FDCWD, "/etc/passwd", O_RDONLY)` to exfiltrate sensitive data while the parent does "innocent work." The parent itself never reads any files — the sneaky child does. Without `-c`, the sandbox only traces the parent and the child escapes unmonitored.

```bash
# Analysis
strace -f ./challenges/multi-process/mole 2>&1 | grep -E "clone|openat"
# clone(...) = 28696
# [pid 28696] openat(AT_FDCWD, "/etc/passwd", O_RDONLY) = 3

# Sandbox (requires -c for multi-process)
./build/sandbox -c -b 257 -- ./challenges/multi-process/mole
```

### chroot escape (4 pts)
**Malicious syscall:** `chroot()` — syscall **161**

The breakout binary performs a classic chroot escape. Inside the chroot jail, strace reveals this sequence:
1. `mkdir(".breakout", 0755)` — create a temporary subdirectory
2. `chroot(".breakout")` — chroot into the subdirectory (the real root is now "above" the new chroot)
3. `chdir("../../../../../../../../..")` — traverse up to the real filesystem root
4. `chroot(".")` — set the real root as the new chroot
5. `execve("/bin/sh")` — spawn a root shell on the actual host filesystem

Blocking syscall 161 (`chroot`) prevents steps 2 and 4, making the escape impossible.

```bash
# Extract rootfs
cd challenges && tar -xzf x86_64-rootfs.tar.gz && cd ..

# Analysis
sudo strace -o /tmp/breakout.txt chroot challenges/x86_64-rootfs ./breakout
grep -E "mkdir|chroot|chdir|execve" /tmp/breakout.txt
# mkdir(".breakout", 0755)                = 0
# chroot(".breakout")                     = 0
# chdir("../../../../../../../../..")     = 0
# chroot(".")                             = 0
# execve("/bin/sh", ...)                  = 0

# Sandbox
sudo ./build/sandbox -b 161 -- chroot challenges/x86_64-rootfs ./breakout
```

### Summary Table

| Challenge | Type | Syscall | Number | Flag |
|-----------|------|---------|--------|------|
| dialer | single-process | `socket` | 41 | `-b 41` |
| leaky | single-process | `openat` | 257 | `-b 257` |
| hydra | multi-process | `socket` | 41 | `-c -b 41` |
| mole | multi-process | `openat` | 257 | `-c -b 257` |
| chroot escape | chroot jail | `chroot` | 161 | `-b 161` |

---

## Project Structure

```
├── CMakeLists.txt
├── ebpf/
│   ├── Makefile
│   ├── monitor.bpf.c          # eBPF bytecode
│   └── vmlinux.h              # kernel type definitions
├── module/
│   ├── Makefile
│   └── syscall_module.c       # kernel module
├── src/
│   ├── bpf_bridge.c           # map bridge tool
│   ├── monitor.c              # eBPF userspace loader
│   ├── sandbox.c              # ptrace sandbox
│   └── syscall_tester.c       # test utility
└── challenges/
    ├── single-process/         # dialer, leaky
    └── multi-process/          # hydra, mole
```
---

# References

During the development and documentation phases of this project, Google
Gemini and Anthropic Claude were utilized as supplementary resources.
Their contributions were strictly limited to the following areas:

* Proofreading the README.md file and this final project report.
* The mapping of ARM64 and x86 64 registers, and drafting the corresponding C macros to handle cross-architecture compatibility seamlessly.
* Documentation, struct definitions, and the usage of specific packages
and headers researched include:
  * <bpf/bpf helpers.h>
  * <bpf/bpf tracing.h>
  * <bpf/bpf.h>
  * <bpf/libbpf.h>
  * <sys/ptrace.h>
  * <sys/uio.h>:
  * <elf.h>

---

## License

Course project — COMP304 Operating Systems, Koç University, Spring 2026.
