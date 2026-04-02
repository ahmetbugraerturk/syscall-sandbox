#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <string.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

// I first create the same struct as the struct in monitor.bpf.c
struct syscall_event {
    __u32 pid;
    __u32 syscall_nr;
    __u64 timestamp_ns;
    char comm[16];
};

// This function print the event details in given format and is called by ring buffer when an event is received
static int handle_event(void *ctx, void *data, size_t data_sz) {
    const struct syscall_event *e = data;
    printf("[%s] pid=%u syscall=%u\n", e->comm, e->pid, e->syscall_nr);
    return 0;
}

int main(int argc, char *argv[]) {
    struct bpf_object *obj;
    struct bpf_program *prog;
    int pids_fd, sys_fd, rb_fd;
    unsigned int target_pid = 0;
    char *syscalls_str = NULL;

    // parser for arguments with -w and -p flags
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) {
            target_pid = atoi(argv[++i]);
        } else if (strcmp(argv[i], "-w") == 0 && i + 1 < argc) {
            syscalls_str = argv[++i];
        }
    }

    // load monitor.bpf.o that we compiled
    obj = bpf_object__open_file("../ebpf/monitor.bpf.o", NULL);
    if (!obj || bpf_object__load(obj)) return 1;

    // get file descriptors for the maps defined in monitor.bpf.c
    pids_fd = bpf_object__find_map_fd_by_name(obj, "tracked_pids");
    sys_fd = bpf_object__find_map_fd_by_name(obj, "watched_syscalls");
    unsigned char val = 1;

    // set the maps according to arguments
    if (target_pid > 0) 
        bpf_map_update_elem(pids_fd, &target_pid, &val, BPF_ANY);

    if (syscalls_str) {
        char *token = strtok(syscalls_str, ",");
        while (token) {
            unsigned int snr = atoi(token);
            bpf_map_update_elem(sys_fd, &snr, &val, BPF_ANY);
            token = strtok(NULL, ",");
        }
    }

    // ################ DELETE AFTER DEBUGGING ################
    unlink("/sys/fs/bpf/tracked_pids");
    unlink("/sys/fs/bpf/watched_syscalls");
    // ########################################################

    // pin the maps to the BPF filesystem for the kernel module can access them later
    bpf_map__pin(bpf_object__find_map_by_name(obj, "tracked_pids"), "/sys/fs/bpf/tracked_pids");
    bpf_map__pin(bpf_object__find_map_by_name(obj, "tracked_syscalls"), "/sys/fs/bpf/watched_syscalls");

    // attach the ebpf program to the specified tracepoint
    prog = bpf_object__find_program_by_name(obj, "handle_sys_enter");
    bpf_program__attach(prog);

    // set up the ring buffer to receive events from the kernel
    rb_fd = bpf_object__find_map_fd_by_name(obj, "events");
    struct ring_buffer *rb = ring_buffer__new(rb_fd, handle_event, NULL, NULL);

    // infinite loop to poll the ring buffer for new syscall events
    while (1) ring_buffer__poll(rb, 100);

    return 0;
}
