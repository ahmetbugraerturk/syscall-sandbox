#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <sys/uio.h>
#include <elf.h>
#include <string.h>

#if defined(__x86_64__)
    // x86_64 (Intel/AMD)
    #define SYSCALL_REG orig_rax
    #define RET_REG rax
#elif defined(__aarch64__)
    // ARM64 (Apple Silicon)
    #define SYSCALL_REG regs[8]
    #define RET_REG regs[0]
#endif

typedef struct {
    pid_t pid;
    bool is_blocked;
    long long curr_blocked;
} pstate;

pstate tracked_processes[1024];
int num_processes = 0;

pstate* get_pstate(pid_t pid) {
    for (int i = 0; i<num_processes; i++) {
        if (tracked_processes[i].pid == pid) {
            return &tracked_processes[i];
        }
    }

    tracked_processes[num_processes].pid = pid;
    tracked_processes[num_processes].is_blocked = false;
    tracked_processes[num_processes].curr_blocked = -1;
    return &tracked_processes[num_processes++];
}

int main(int argc, char *argv[])
{
    int kill_mode = 0;
    int c_flag = 0;
    int blocked_syscalls[128];
    int num_blocked = 0;
    char *program = NULL;
    char **prog_argv = NULL;

    if (argc < 2) {
        fprintf(stderr, "Usage: %s program [args...]\n", argv[0]);
        return 1;
    } else {
        int i = 1;
        for (; i < argc; i++) {
            if (strcmp(argv[i], "-b") == 0 && i + 1 < argc) {
                if (num_blocked < 128){
                    blocked_syscalls[num_blocked++] = atoi(argv[++i]);
                }
            } else if (strcmp(argv[i], "-k") == 0) {
                kill_mode = 1;
            } else if (strcmp(argv[i], "-c") == 0) {
                c_flag = 1;
            } else if (strcmp(argv[i], "--")==0) {
                i++; 
                break;
            }
        }
        if (i<argc){
            program = argv[i];
            prog_argv = &argv[i];
        } else {
            fprintf(stderr, "Error: program that will be executed was not determined.");
        }
    }

    pid_t child = fork();

    if (child < 0) {
        perror("fork");
        return 1;
    }

    if (child == 0) {
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        raise(SIGSTOP);
        execvp(program, prog_argv);
        perror("execvp");
        _exit(127);
    } 

    printf("[sandbox] child pid: %d\n", child);

    int status;
    waitpid(child, &status, 0);

    long ptrace_opts = PTRACE_O_TRACESYSGOOD;
    
    if (c_flag) {
        ptrace_opts |= PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE;
    }
    
    ptrace(PTRACE_SETOPTIONS, child, 0, ptrace_opts);


    struct user_regs_struct regs;
    struct iovec iov;

    iov.iov_base = &regs;
    iov.iov_len = sizeof(regs);

    get_pstate(child);
    ptrace(PTRACE_SYSCALL, child, NULL, NULL);

    while(1){
        pid_t curr_pid = waitpid(-1, &status, __WALL);

        if (curr_pid == -1){
            if (errno == ECHILD) break;
            continue;
        }

        if (WIFEXITED(status)) continue;;

        if (WIFSTOPPED(status)) {

            int event = status >> 16;
            if (c_flag && (event == PTRACE_EVENT_FORK || event == PTRACE_EVENT_VFORK || event == PTRACE_EVENT_CLONE)){
                unsigned long new_pid;
                ptrace(PTRACE_GETEVENTMSG, curr_pid, NULL, &new_pid);

                printf("[sandbox] child pid: %lu\n", new_pid);

                get_pstate((pid_t)new_pid);
                ptrace(PTRACE_SETOPTIONS, (pid_t)new_pid, 0, ptrace_opts);
                ptrace(PTRACE_SYSCALL, (pid_t)new_pid, NULL, NULL);
                ptrace(PTRACE_SYSCALL, curr_pid, NULL, NULL);
                continue;
            }

            if (WSTOPSIG(status) == (SIGTRAP | 0x80)){

                pstate *pstate = get_pstate(curr_pid);
                struct __ptrace_syscall_info info;

                if (ptrace(PTRACE_GET_SYSCALL_INFO, curr_pid, sizeof(info), &info) != -1) {

                    if (info.op == PTRACE_SYSCALL_INFO_ENTRY) {
                        ptrace(PTRACE_GETREGSET, curr_pid, NT_PRSTATUS, &iov);

                        long long sys_nr = regs.SYSCALL_REG;
                        bool match = false;

                        for (int j = 0; j< num_blocked; j++){
                            if (sys_nr == blocked_syscalls[j]){
                                match = true;
                                pstate->curr_blocked = sys_nr;
                                break;
                            }
                        }
                        if (match) {
                            pstate->is_blocked = true;
                            regs.SYSCALL_REG = -1;
                            #if defined(__x86_64__)
                                // x86_64 (Intel/AMD)
                                ptrace(PTRACE_SETREGSET, curr_pid, NT_PRSTATUS, &iov);
                            #elif defined(__aarch64__)
                                // ARM64 (Apple Silicon)
                                int cancel_sys = -1;
                                struct iovec sys_iov;
                                sys_iov.iov_base = &cancel_sys;
                                sys_iov.iov_len = sizeof(cancel_sys);
                                ptrace(PTRACE_SETREGSET, curr_pid, NT_ARM_SYSTEM_CALL, &sys_iov);
                            #endif
                            

                            if(kill_mode) {
                                printf("[sandbox] KILLED (syscall %lld)\n", pstate->curr_blocked);
                                kill(curr_pid, SIGKILL);
                                break;
                            }
                        } else {
                            pstate->is_blocked=false;
                        }
                    } else if (info.op == PTRACE_SYSCALL_INFO_EXIT) {
                        if(pstate->is_blocked){
                            ptrace(PTRACE_GETREGSET, curr_pid, NT_PRSTATUS, &iov);
                            regs.RET_REG = -ENOSYS;
                            #if defined(__x86_64__)
                                // x86_64 (Intel/AMD)
                                ptrace(PTRACE_SETREGSET, curr_pid, NT_PRSTATUS, &iov);
                            #elif defined(__aarch64__)
                                // ARM64 (Apple Silicon)
                                ptrace(PTRACE_SETREGSET, curr_pid, NT_PRSTATUS, &iov);
                            #endif                    
                            fprintf(stderr, "[sandbox] Blocked syscall %lld \n", pstate->curr_blocked);
                        }
                    }
                }
            }
        }
        
        ptrace(PTRACE_SYSCALL, curr_pid, NULL, NULL);
    }

    return 0;
}
