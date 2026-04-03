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

int main(int argc, char *argv[])
{
    int kill_mode = 0;
    int blocked_syscall = -1;
    char *program = NULL;
    char **prog_argv = NULL;

    if (argc < 2) {
        fprintf(stderr, "Usage: %s program [args...]\n", argv[0]);
        return 1;
    } else {
        int i = 1;
        for (; i < argc; i++) {
            if (strcmp(argv[i], "-b") == 0 && i + 1 < argc) {
                blocked_syscall = atoi(argv[++i]);
            } else if (strcmp(argv[i], "-k") == 0) {
                kill_mode = 1;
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

    ptrace(PTRACE_SETOPTIONS, child, 0, PTRACE_O_TRACESYSGOOD);


    struct user_regs_struct regs;
    struct iovec iov;

    iov.iov_base = &regs;
    iov.iov_len = sizeof(regs);

    bool is_blocked = false;

    while(1){
        if(ptrace(PTRACE_SYSCALL, child, NULL, NULL)<0) break;
        waitpid(child, &status, 0);

        if (WIFEXITED(status)) break;

        if (WIFSTOPPED(status) && WSTOPSIG(status) == (SIGTRAP | 0x80)) {

            struct __ptrace_syscall_info info;

            if (ptrace(PTRACE_GET_SYSCALL_INFO, child, sizeof(info), &info) != -1) {

                if (info.op == PTRACE_SYSCALL_INFO_ENTRY) {
                    ptrace(PTRACE_GETREGSET, child, NT_PRSTATUS, &iov);

                    if ((long long)regs.SYSCALL_REG == (long long)blocked_syscall) {
                        is_blocked = true;
                        regs.SYSCALL_REG = -1;
                        #if defined(__x86_64__)
                            // x86_64 (Intel/AMD)
                            ptrace(PTRACE_SETREGSET, child, NT_PRSTATUS, &iov);
                        #elif defined(__aarch64__)
                            // ARM64 (Apple Silicon)
                            int cancel_sys = -1;
                            struct iovec sys_iov;
                            sys_iov.iov_base = &cancel_sys;
                            sys_iov.iov_len = sizeof(cancel_sys);
                            ptrace(PTRACE_SETREGSET, child, NT_ARM_SYSTEM_CALL, &sys_iov);
                        #endif
                        

                        if(kill_mode) {
                            printf("[sandbox] KILLED (syscall %lld)\n", (long long)blocked_syscall);
                            kill(child, SIGKILL);
                            break;
                        }
                    } else {
                        is_blocked=false;
                    }
                } else if (info.op == PTRACE_SYSCALL_INFO_EXIT) {
                    if(is_blocked){
                        ptrace(PTRACE_GETREGSET, child, NT_PRSTATUS, &iov);
                        regs.RET_REG = -ENOSYS;
                        #if defined(__x86_64__)
                            // x86_64 (Intel/AMD)
                            ptrace(PTRACE_SETREGSET, child, NT_PRSTATUS, &iov);
                        #elif defined(__aarch64__)
                            // ARM64 (Apple Silicon)
                            ptrace(PTRACE_SETREGSET, child, NT_PRSTATUS, &iov);
                        #endif                    
                        fprintf(stderr, "[sandbox] Blocked syscall %lld \n", (long long)blocked_syscall);
                    }
                }
            }

        }
        
    }

    return 0;
}
