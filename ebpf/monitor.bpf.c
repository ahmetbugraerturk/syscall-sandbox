#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

//1.
//I am defining my own event struct here, as pdf suggested
struct syscall_event {
    __u32 pid;
    __u32 syscall_nr;
    __u64 timestamp_ns;
    char comm[16];
};

//3.
//I then need to define something to lookup the system events being called, if we are tracking them, inform (send event)! 
//If not, return!
//My maps will be here:
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32); // syscall number
    __type(value, __u8); // just a flag to indicate tracking
} tracked_syscalls SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} events SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32); // pid
    __type(value, __u8); // just a flag to indicate tracking
} tracked_pids SEC(".maps");


//2.
// so here, I need to "know" how ctx is presented to the program.
// in .h, it is possible to find struct trace_event_raw_sys_enter. it has fields int id, int args[6], char__data[0}, similar to ours

SEC("tracepoint/raw_syscalls/sys_enter")
int handle_sys_enter(struct trace_event_raw_sys_enter *ctx)
{
    struct syscall_event event = {};
    event.pid = bpf_get_current_pid_tgid() >> 32;
    event.syscall_nr = ctx->id;
    event.timestamp_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    //4. now apply the logic, check if tracked:
    __u8 *ok;
    ok = bpf_map_lookup_elem(&tracked_pids, &event.pid);
    if (!ok) {
        return 0;
    }

    ok = bpf_map_lookup_elem(&tracked_syscalls, &event.syscall_nr);
    if (!ok) {
        return 0;
    }
    bpf_ringbuf_output(&events, &event, sizeof(event), 0);

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
