#!/usr/bin/env python3
import json
import random
import time
from datetime import datetime, timezone

COMMON_SYSCALLS = [
    "read", "write", "open", "close", "stat", "fstat", "lstat", "poll", "lseek",
    "mmap", "mprotect", "munmap", "brk", "ioctl", "pread64", "pwrite64",
    "readv", "writev", "access", "pipe", "select", "sched_yield", "mremap",
    "msync", "mincore", "madvise", "dup", "dup2", "pause", "nanosleep",
    "getitimer", "alarm", "setitimer", "getpid", "sendfile", "socket",
    "connect", "accept", "sendto", "recvfrom", "sendmsg", "recvmsg",
    "shutdown", "bind", "listen", "getsockname", "getpeername", "socketpair",
    "setsockopt", "getsockopt", "clone", "fork", "vfork", "execve", "exit",
    "wait4", "kill", "uname", "semget", "semop", "semctl", "shmdt", "msgget",
    "msgsnd", "msgrcv", "msgctl", "fcntl", "flock", "fsync", "fdatasync",
    "truncate", "ftruncate", "getdents", "getcwd", "chdir", "fchdir",
    "rename", "mkdir", "rmdir", "creat", "link", "unlink", "symlink",
    "readlink", "chmod", "fchmod", "chown", "fchown", "lchown", "umask",
    "gettimeofday", "getrlimit", "getrusage", "sysinfo", "times", "ptrace",
    "getuid", "syslog", "getgid", "setuid", "setgid", "geteuid", "getegid",
    "setpgid", "getppid", "getpgrp", "setsid", "setreuid", "setregid",
    "getgroups", "setgroups", "setresuid", "getresuid", "setresgid",
    "getresgid", "getpgid", "setfsuid", "setfsgid", "getsid", "capget",
    "capset", "rt_sigpending", "rt_sigtimedwait", "rt_sigqueueinfo",
    "rt_sigsuspend", "sigaltstack", "utime", "mknod", "uselib",
    "personality", "ustat", "statfs", "fstatfs", "sysfs", "getpriority",
    "setpriority", "sched_setparam", "sched_getparam", "sched_setscheduler",
    "sched_getscheduler", "sched_get_priority_max", "sched_get_priority_min",
    "sched_rr_get_interval", "mlock", "munlock", "mlockall", "munlockall",
    "vhangup", "modify_ldt", "pivot_root", "_sysctl", "prctl", "arch_prctl",
    "adjtimex", "setrlimit", "chroot", "sync", "acct", "settimeofday",
    "mount", "umount2", "swapon", "swapoff", "reboot", "sethostname",
    "setdomainname", "iopl", "ioperm", "create_module", "init_module",
    "delete_module", "get_kernel_syms", "query_module", "quotactl",
    "nfsservctl", "getpmsg", "putpmsg", "afs_syscall", "tuxcall", "security",
    "gettid", "readahead", "setxattr", "lsetxattr", "fsetxattr", "getxattr",
    "lgetxattr", "fgetxattr", "listxattr", "llistxattr", "flistxattr",
    "removexattr", "lremovexattr", "fremovexattr", "tkill", "time", "futex",
    "sched_setaffinity", "sched_getaffinity", "set_thread_area",
    "get_thread_area", "io_setup", "io_destroy", "io_getevents", "io_submit",
    "io_cancel", "epoll_create", "epoll_ctl_old", "epoll_wait_old",
    "remap_file_pages", "getdents64", "set_tid_address", "restart_syscall",
    "semtimedop", "fadvise64", "timer_create", "timer_settime", "timer_gettime",
    "timer_getoverrun", "timer_delete", "clock_settime", "clock_gettime",
    "clock_getres", "clock_nanosleep", "exit_group", "epoll_wait", "epoll_ctl",
    "tgkill", "utimes", "vserver", "mbind", "set_mempolicy", "get_mempolicy",
    "mq_open", "mq_unlink", "mq_timedsend", "mq_timedreceive", "mq_notify",
    "mq_getsetattr", "kexec_load", "waitid", "add_key", "request_key",
    "keyctl", "ioprio_set", "ioprio_get", "inotify_init", "inotify_add_watch",
    "inotify_rm_watch", "migrate_pages", "openat", "mkdirat", "mknodat",
    "fchownat", "futimesat", "fstatat64", "unlinkat", "renameat", "linkat",
    "symlinkat", "readlinkat", "fchmodat", "faccessat", "pselect6", "ppoll",
    "unshare", "set_robust_list", "get_robust_list", "splice", "tee",
    "sync_file_range", "vmsplice", "move_pages", "utimensat", "epoll_pwait",
    "signalfd", "timerfd_create", "eventfd", "fallocate", "timerfd_settime",
    "timerfd_gettime", "accept4", "signalfd4", "eventfd2", "epoll_create1",
    "dup3", "pipe2", "inotify_init1", "preadv", "pwritev", "rt_tgsigqueueinfo",
    "perf_event_open", "recvmmsg", "fanotify_init", "fanotify_mark",
    "prlimit64", "name_to_handle_at", "open_by_handle_at", "clock_adjtime",
    "syncfs", "sendmmsg", "setns", "getcpu", "process_vm_readv",
    "process_vm_writev", "kcmp", "finit_module", "sched_setattr",
    "sched_getattr", "renameat2", "seccomp", "getrandom", "memfd_create",
    "kexec_file_load", "bpf", "execveat", "userfaultfd", "membarrier",
    "mlock2", "copy_file_range", "preadv2", "pwritev2", "pkey_mprotect",
    "pkey_alloc", "pkey_free", "statx", "io_pgetevents", "rseq"
]

PROCESSES = [
    "bash", "ls", "cat", "vim", "python3", "node", "nginx", "docker",
    "systemd", "sshd", "cron", "rsyslog", "journald", "dbus-daemon",
    "NetworkManager", "firewalld", "postgres", "mysql", "redis-server",
    "mongod", "java", "chrome", "firefox", "code", "slack"
]

CALL_PATTERNS = {
    "bash": ["read", "write", "openat", "close", "stat", "fstat", "ioctl", "getpid", "getppid", "wait4", "clone", "execve"],
    "python3": ["read", "write", "openat", "close", "stat", "fstat", "lstat", "mmap", "munmap", "brk", "ioctl", "futex", "getpid"],
    "node": ["read", "write", "openat", "close", "stat", "fstat", "epoll_ctl", "epoll_pwait", "mmap", "munmap", "futex", "socket", "connect"],
    "nginx": ["accept", "read", "write", "close", "epoll_wait", "socket", "setsockopt", "fcntl", "stat", "openat"],
    "postgres": ["read", "write", "openat", "close", "lseek", "fsync", "fdatasync", "mmap", "munmap", "futex", "sendmsg", "recvmsg"]
}

def generate_syscall_sequence(process_name, length=10):
    pattern = CALL_PATTERNS.get(process_name, COMMON_SYSCALLS[:20])
    sequence = []
    for _ in range(length):
        if random.random() < 0.7:
            syscall = random.choice(pattern)
        else:
            syscall = random.choice(COMMON_SYSCALLS)
        sequence.append(syscall)
    return sequence

def generate_event(pid_counter, process_name, syscall_name, is_enter, duration=0):
    event = {
        "pid": pid_counter,
        "tgid": pid_counter,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "duration_ns": duration,
        "syscall_id": COMMON_SYSCALLS.index(syscall_name) if syscall_name in COMMON_SYSCALLS else -1,
        "comm": process_name,
        "syscall_name": syscall_name,
        "retval": random.randint(-5, 100) if not is_enter else 0,
        "is_enter": is_enter
    }
    return event

def main():
    print("Generating comprehensive syscall events for call chain tracing... (Ctrl+C to stop)")
    print(f"Monitoring {len(COMMON_SYSCALLS)} syscall types across {len(PROCESSES)} process types")
    
    pid_counter = 1000
    active_processes = {}
    
    try:
        while True:
            if len(active_processes) < 10 or random.random() < 0.1:
                pid = pid_counter
                pid_counter += 1
                process_name = random.choice(PROCESSES)
                seq = generate_syscall_sequence(process_name, random.randint(5, 20))
                active_processes[pid] = {
                    "name": process_name,
                    "sequence": seq,
                    "index": 0,
                    "in_call": False,
                    "start_time": None
                }
            
            pids_to_remove = []
            for pid, proc in active_processes.items():
                if proc["index"] >= len(proc["sequence"]):
                    pids_to_remove.append(pid)
                    continue
                
                if not proc["in_call"]:
                    syscall = proc["sequence"][proc["index"]]
                    event = generate_event(pid, proc["name"], syscall, True)
                    print(json.dumps(event))
                    proc["in_call"] = True
                    proc["start_time"] = time.time_ns()
                else:
                    syscall = proc["sequence"][proc["index"]]
                    duration = time.time_ns() - proc["start_time"] if proc["start_time"] else random.randint(1000, 100000)
                    event = generate_event(pid, proc["name"], syscall, False, duration)
                    print(json.dumps(event))
                    proc["in_call"] = False
                    proc["index"] += 1
                
                if random.random() < 0.3:
                    break
            
            for pid in pids_to_remove:
                del active_processes[pid]
            
            time.sleep(random.uniform(0.001, 0.01))
            
    except KeyboardInterrupt:
        print("\nStopped.")

if __name__ == "__main__":
    main()
