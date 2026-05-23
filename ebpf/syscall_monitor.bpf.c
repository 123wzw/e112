// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define TASK_COMM_LEN 16
#define MAX_FILENAME_LEN 256

struct event {
    __u32 pid;
    __u32 tgid;
    __u64 timestamp;
    __u64 duration;
    __s32 syscall_id;
    char comm[TASK_COMM_LEN];
    char syscall_name[32];
    char filename[MAX_FILENAME_LEN];
    __s32 retval;
    __u8 is_enter;
};

struct syscall_state {
    __u64 start_time;
    __s32 syscall_id;
    char syscall_name[32];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, struct syscall_state);
} syscall_states SEC(".maps");

static __always_inline int get_task_info(struct task_struct *task, char *comm, __u32 *pid, __u32 *tgid)
{
    if (!task) return -1;
    
    BPF_CORE_READ_STR_INTO(comm, task, comm);
    *pid = BPF_CORE_READ(task, pid);
    *tgid = BPF_CORE_READ(task, tgid);
    return 0;
}

static __always_inline void get_syscall_name(__s32 id, char *name, size_t name_len)
{
    switch (id) {
        case 0: __builtin_memcpy(name, "read", 5); break;
        case 1: __builtin_memcpy(name, "write", 6); break;
        case 2: __builtin_memcpy(name, "open", 5); break;
        case 3: __builtin_memcpy(name, "close", 6); break;
        case 4: __builtin_memcpy(name, "stat", 5); break;
        case 5: __builtin_memcpy(name, "fstat", 6); break;
        case 6: __builtin_memcpy(name, "lstat", 6); break;
        case 7: __builtin_memcpy(name, "poll", 5); break;
        case 8: __builtin_memcpy(name, "lseek", 6); break;
        case 9: __builtin_memcpy(name, "mmap", 5); break;
        case 10: __builtin_memcpy(name, "mprotect", 9); break;
        case 11: __builtin_memcpy(name, "munmap", 7); break;
        case 12: __builtin_memcpy(name, "brk", 4); break;
        case 13: __builtin_memcpy(name, "rt_sigaction", 13); break;
        case 14: __builtin_memcpy(name, "rt_sigprocmask", 15); break;
        case 15: __builtin_memcpy(name, "rt_sigreturn", 14); break;
        case 16: __builtin_memcpy(name, "ioctl", 6); break;
        case 17: __builtin_memcpy(name, "pread64", 8); break;
        case 18: __builtin_memcpy(name, "pwrite64", 8); break;
        case 19: __builtin_memcpy(name, "readv", 6); break;
        case 20: __builtin_memcpy(name, "writev", 7); break;
        case 21: __builtin_memcpy(name, "access", 7); break;
        case 22: __builtin_memcpy(name, "pipe", 5); break;
        case 23: __builtin_memcpy(name, "select", 7); break;
        case 24: __builtin_memcpy(name, "sched_yield", 12); break;
        case 25: __builtin_memcpy(name, "mremap", 7); break;
        case 26: __builtin_memcpy(name, "msync", 6); break;
        case 27: __builtin_memcpy(name, "mincore", 8); break;
        case 28: __builtin_memcpy(name, "madvise", 8); break;
        case 29: __builtin_memcpy(name, "shmget", 7); break;
        case 30: __builtin_memcpy(name, "shmat", 6); break;
        case 31: __builtin_memcpy(name, "shmctl", 7); break;
        case 32: __builtin_memcpy(name, "dup", 4); break;
        case 33: __builtin_memcpy(name, "dup2", 5); break;
        case 34: __builtin_memcpy(name, "pause", 6); break;
        case 35: __builtin_memcpy(name, "nanosleep", 10); break;
        case 36: __builtin_memcpy(name, "getitimer", 10); break;
        case 37: __builtin_memcpy(name, "alarm", 6); break;
        case 38: __builtin_memcpy(name, "setitimer", 10); break;
        case 39: __builtin_memcpy(name, "getpid", 7); break;
        case 40: __builtin_memcpy(name, "sendfile", 9); break;
        case 41: __builtin_memcpy(name, "socket", 7); break;
        case 42: __builtin_memcpy(name, "connect", 8); break;
        case 43: __builtin_memcpy(name, "accept", 7); break;
        case 44: __builtin_memcpy(name, "sendto", 7); break;
        case 45: __builtin_memcpy(name, "recvfrom", 9); break;
        case 46: __builtin_memcpy(name, "sendmsg", 8); break;
        case 47: __builtin_memcpy(name, "recvmsg", 8); break;
        case 48: __builtin_memcpy(name, "shutdown", 9); break;
        case 49: __builtin_memcpy(name, "bind", 5); break;
        case 50: __builtin_memcpy(name, "listen", 7); break;
        case 51: __builtin_memcpy(name, "getsockname", 12); break;
        case 52: __builtin_memcpy(name, "getpeername", 12); break;
        case 53: __builtin_memcpy(name, "socketpair", 11); break;
        case 54: __builtin_memcpy(name, "setsockopt", 11); break;
        case 55: __builtin_memcpy(name, "getsockopt", 11); break;
        case 56: __builtin_memcpy(name, "clone", 6); break;
        case 57: __builtin_memcpy(name, "fork", 5); break;
        case 58: __builtin_memcpy(name, "vfork", 6); break;
        case 59: __builtin_memcpy(name, "execve", 7); break;
        case 60: __builtin_memcpy(name, "exit", 5); break;
        case 61: __builtin_memcpy(name, "wait4", 6); break;
        case 62: __builtin_memcpy(name, "kill", 5); break;
        case 63: __builtin_memcpy(name, "uname", 6); break;
        case 64: __builtin_memcpy(name, "semget", 7); break;
        case 65: __builtin_memcpy(name, "semop", 6); break;
        case 66: __builtin_memcpy(name, "semctl", 7); break;
        case 67: __builtin_memcpy(name, "shmdt", 6); break;
        case 68: __builtin_memcpy(name, "msgget", 7); break;
        case 69: __builtin_memcpy(name, "msgsnd", 7); break;
        case 70: __builtin_memcpy(name, "msgrcv", 7); break;
        case 71: __builtin_memcpy(name, "msgctl", 7); break;
        case 72: __builtin_memcpy(name, "fcntl", 6); break;
        case 73: __builtin_memcpy(name, "flock", 6); break;
        case 74: __builtin_memcpy(name, "fsync", 6); break;
        case 75: __builtin_memcpy(name, "fdatasync", 10); break;
        case 76: __builtin_memcpy(name, "truncate", 9); break;
        case 77: __builtin_memcpy(name, "ftruncate", 10); break;
        case 78: __builtin_memcpy(name, "getdents", 9); break;
        case 79: __builtin_memcpy(name, "getcwd", 7); break;
        case 80: __builtin_memcpy(name, "chdir", 6); break;
        case 81: __builtin_memcpy(name, "fchdir", 7); break;
        case 82: __builtin_memcpy(name, "rename", 7); break;
        case 83: __builtin_memcpy(name, "mkdir", 6); break;
        case 84: __builtin_memcpy(name, "rmdir", 6); break;
        case 85: __builtin_memcpy(name, "creat", 6); break;
        case 86: __builtin_memcpy(name, "link", 5); break;
        case 87: __builtin_memcpy(name, "unlink", 7); break;
        case 88: __builtin_memcpy(name, "symlink", 8); break;
        case 89: __builtin_memcpy(name, "readlink", 9); break;
        case 90: __builtin_memcpy(name, "chmod", 6); break;
        case 91: __builtin_memcpy(name, "fchmod", 7); break;
        case 92: __builtin_memcpy(name, "chown", 6); break;
        case 93: __builtin_memcpy(name, "fchown", 7); break;
        case 94: __builtin_memcpy(name, "lchown", 7); break;
        case 95: __builtin_memcpy(name, "umask", 6); break;
        case 96: __builtin_memcpy(name, "gettimeofday", 13); break;
        case 97: __builtin_memcpy(name, "getrlimit", 10); break;
        case 98: __builtin_memcpy(name, "getrusage", 10); break;
        case 99: __builtin_memcpy(name, "sysinfo", 8); break;
        case 100: __builtin_memcpy(name, "times", 6); break;
        case 101: __builtin_memcpy(name, "ptrace", 7); break;
        case 102: __builtin_memcpy(name, "getuid", 7); break;
        case 103: __builtin_memcpy(name, "syslog", 7); break;
        case 104: __builtin_memcpy(name, "getgid", 7); break;
        case 105: __builtin_memcpy(name, "setuid", 7); break;
        case 106: __builtin_memcpy(name, "setgid", 7); break;
        case 107: __builtin_memcpy(name, "geteuid", 8); break;
        case 108: __builtin_memcpy(name, "getegid", 8); break;
        case 109: __builtin_memcpy(name, "setpgid", 8); break;
        case 110: __builtin_memcpy(name, "getppid", 8); break;
        case 111: __builtin_memcpy(name, "getpgrp", 8); break;
        case 112: __builtin_memcpy(name, "setsid", 7); break;
        case 113: __builtin_memcpy(name, "setreuid", 9); break;
        case 114: __builtin_memcpy(name, "setregid", 9); break;
        case 115: __builtin_memcpy(name, "getgroups", 10); break;
        case 116: __builtin_memcpy(name, "setgroups", 10); break;
        case 117: __builtin_memcpy(name, "setresuid", 10); break;
        case 118: __builtin_memcpy(name, "getresuid", 10); break;
        case 119: __builtin_memcpy(name, "setresgid", 10); break;
        case 120: __builtin_memcpy(name, "getresgid", 10); break;
        case 121: __builtin_memcpy(name, "getpgid", 8); break;
        case 122: __builtin_memcpy(name, "setfsuid", 9); break;
        case 123: __builtin_memcpy(name, "setfsgid", 9); break;
        case 124: __builtin_memcpy(name, "getsid", 7); break;
        case 125: __builtin_memcpy(name, "capget", 7); break;
        case 126: __builtin_memcpy(name, "capset", 7); break;
        case 127: __builtin_memcpy(name, "rt_sigpending", 14); break;
        case 128: __builtin_memcpy(name, "rt_sigtimedwait", 16); break;
        case 129: __builtin_memcpy(name, "rt_sigqueueinfo", 16); break;
        case 130: __builtin_memcpy(name, "rt_sigsuspend", 14); break;
        case 131: __builtin_memcpy(name, "sigaltstack", 12); break;
        case 132: __builtin_memcpy(name, "utime", 6); break;
        case 133: __builtin_memcpy(name, "mknod", 6); break;
        case 134: __builtin_memcpy(name, "uselib", 7); break;
        case 135: __builtin_memcpy(name, "personality", 12); break;
        case 136: __builtin_memcpy(name, "ustat", 6); break;
        case 137: __builtin_memcpy(name, "statfs", 7); break;
        case 138: __builtin_memcpy(name, "fstatfs", 8); break;
        case 139: __builtin_memcpy(name, "sysfs", 6); break;
        case 140: __builtin_memcpy(name, "getpriority", 12); break;
        case 141: __builtin_memcpy(name, "setpriority", 12); break;
        case 142: __builtin_memcpy(name, "sched_setparam", 15); break;
        case 143: __builtin_memcpy(name, "sched_getparam", 15); break;
        case 144: __builtin_memcpy(name, "sched_setscheduler", 18); break;
        case 145: __builtin_memcpy(name, "sched_getscheduler", 18); break;
        case 146: __builtin_memcpy(name, "sched_get_priority_max", 24); break;
        case 147: __builtin_memcpy(name, "sched_get_priority_min", 24); break;
        case 148: __builtin_memcpy(name, "sched_rr_get_interval", 25); break;
        case 149: __builtin_memcpy(name, "mlock", 6); break;
        case 150: __builtin_memcpy(name, "munlock", 8); break;
        case 151: __builtin_memcpy(name, "mlockall", 9); break;
        case 152: __builtin_memcpy(name, "munlockall", 11); break;
        case 153: __builtin_memcpy(name, "vhangup", 8); break;
        case 154: __builtin_memcpy(name, "modify_ldt", 11); break;
        case 155: __builtin_memcpy(name, "pivot_root", 11); break;
        case 156: __builtin_memcpy(name, "_sysctl", 8); break;
        case 157: __builtin_memcpy(name, "prctl", 6); break;
        case 158: __builtin_memcpy(name, "arch_prctl", 11); break;
        case 159: __builtin_memcpy(name, "adjtimex", 9); break;
        case 160: __builtin_memcpy(name, "setrlimit", 10); break;
        case 161: __builtin_memcpy(name, "chroot", 7); break;
        case 162: __builtin_memcpy(name, "sync", 5); break;
        case 163: __builtin_memcpy(name, "acct", 5); break;
        case 164: __builtin_memcpy(name, "settimeofday", 13); break;
        case 165: __builtin_memcpy(name, "mount", 6); break;
        case 166: __builtin_memcpy(name, "umount2", 8); break;
        case 167: __builtin_memcpy(name, "swapon", 7); break;
        case 168: __builtin_memcpy(name, "swapoff", 8); break;
        case 169: __builtin_memcpy(name, "reboot", 7); break;
        case 170: __builtin_memcpy(name, "sethostname", 12); break;
        case 171: __builtin_memcpy(name, "setdomainname", 14); break;
        case 172: __builtin_memcpy(name, "iopl", 5); break;
        case 173: __builtin_memcpy(name, "ioperm", 7); break;
        case 174: __builtin_memcpy(name, "create_module", 14); break;
        case 175: __builtin_memcpy(name, "init_module", 12); break;
        case 176: __builtin_memcpy(name, "delete_module", 14); break;
        case 177: __builtin_memcpy(name, "get_kernel_syms", 17); break;
        case 178: __builtin_memcpy(name, "query_module", 13); break;
        case 179: __builtin_memcpy(name, "quotactl", 9); break;
        case 180: __builtin_memcpy(name, "nfsservctl", 12); break;
        case 181: __builtin_memcpy(name, "getpmsg", 8); break;
        case 182: __builtin_memcpy(name, "putpmsg", 8); break;
        case 183: __builtin_memcpy(name, "afs_syscall", 12); break;
        case 184: __builtin_memcpy(name, "tuxcall", 8); break;
        case 185: __builtin_memcpy(name, "security", 9); break;
        case 186: __builtin_memcpy(name, "gettid", 7); break;
        case 187: __builtin_memcpy(name, "readahead", 10); break;
        case 188: __builtin_memcpy(name, "setxattr", 9); break;
        case 189: __builtin_memcpy(name, "lsetxattr", 10); break;
        case 190: __builtin_memcpy(name, "fsetxattr", 10); break;
        case 191: __builtin_memcpy(name, "getxattr", 9); break;
        case 192: __builtin_memcpy(name, "lgetxattr", 10); break;
        case 193: __builtin_memcpy(name, "fgetxattr", 10); break;
        case 194: __builtin_memcpy(name, "listxattr", 10); break;
        case 195: __builtin_memcpy(name, "llistxattr", 11); break;
        case 196: __builtin_memcpy(name, "flistxattr", 11); break;
        case 197: __builtin_memcpy(name, "removexattr", 11); break;
        case 198: __builtin_memcpy(name, "lremovexattr", 12); break;
        case 199: __builtin_memcpy(name, "fremovexattr", 12); break;
        case 200: __builtin_memcpy(name, "tkill", 6); break;
        case 201: __builtin_memcpy(name, "time", 5); break;
        case 202: __builtin_memcpy(name, "futex", 6); break;
        case 203: __builtin_memcpy(name, "sched_setaffinity", 19); break;
        case 204: __builtin_memcpy(name, "sched_getaffinity", 19); break;
        case 205: __builtin_memcpy(name, "set_thread_area", 16); break;
        case 206: __builtin_memcpy(name, "get_thread_area", 16); break;
        case 207: __builtin_memcpy(name, "io_setup", 9); break;
        case 208: __builtin_memcpy(name, "io_destroy", 11); break;
        case 209: __builtin_memcpy(name, "io_getevents", 13); break;
        case 210: __builtin_memcpy(name, "io_submit", 10); break;
        case 211: __builtin_memcpy(name, "io_cancel", 10); break;
        case 212: __builtin_memcpy(name, "get_thread_area", 16); break;
        case 213: __builtin_memcpy(name, "epoll_create", 12); break;
        case 214: __builtin_memcpy(name, "epoll_ctl_old", 16); break;
        case 215: __builtin_memcpy(name, "epoll_wait_old", 17); break;
        case 216: __builtin_memcpy(name, "remap_file_pages", 17); break;
        case 217: __builtin_memcpy(name, "getdents64", 10); break;
        case 218: __builtin_memcpy(name, "set_tid_address", 16); break;
        case 219: __builtin_memcpy(name, "restart_syscall", 15); break;
        case 220: __builtin_memcpy(name, "semtimedop", 11); break;
        case 221: __builtin_memcpy(name, "fadvise64", 10); break;
        case 222: __builtin_memcpy(name, "timer_create", 13); break;
        case 223: __builtin_memcpy(name, "timer_settime", 15); break;
        case 224: __builtin_memcpy(name, "timer_gettime", 15); break;
        case 225: __builtin_memcpy(name, "timer_getoverrun", 17); break;
        case 226: __builtin_memcpy(name, "timer_delete", 14); break;
        case 227: __builtin_memcpy(name, "clock_settime", 15); break;
        case 228: __builtin_memcpy(name, "clock_gettime", 15); break;
        case 229: __builtin_memcpy(name, "clock_getres", 14); break;
        case 230: __builtin_memcpy(name, "clock_nanosleep", 16); break;
        case 231: __builtin_memcpy(name, "exit_group", 11); break;
        case 232: __builtin_memcpy(name, "epoll_wait", 11); break;
        case 233: __builtin_memcpy(name, "epoll_ctl", 10); break;
        case 234: __builtin_memcpy(name, "tgkill", 7); break;
        case 235: __builtin_memcpy(name, "utimes", 7); break;
        case 236: __builtin_memcpy(name, "vserver", 8); break;
        case 237: __builtin_memcpy(name, "mbind", 6); break;
        case 238: __builtin_memcpy(name, "set_mempolicy", 15); break;
        case 239: __builtin_memcpy(name, "get_mempolicy", 15); break;
        case 240: __builtin_memcpy(name, "mq_open", 8); break;
        case 241: __builtin_memcpy(name, "mq_unlink", 10); break;
        case 242: __builtin_memcpy(name, "mq_timedsend", 13); break;
        case 243: __builtin_memcpy(name, "mq_timedreceive", 16); break;
        case 244: __builtin_memcpy(name, "mq_notify", 10); break;
        case 245: __builtin_memcpy(name, "mq_getsetattr", 14); break;
        case 246: __builtin_memcpy(name, "kexec_load", 11); break;
        case 247: __builtin_memcpy(name, "waitid", 7); break;
        case 248: __builtin_memcpy(name, "add_key", 8); break;
        case 249: __builtin_memcpy(name, "request_key", 12); break;
        case 250: __builtin_memcpy(name, "keyctl", 7); break;
        case 251: __builtin_memcpy(name, "ioprio_set", 11); break;
        case 252: __builtin_memcpy(name, "ioprio_get", 11); break;
        case 253: __builtin_memcpy(name, "inotify_init", 13); break;
        case 254: __builtin_memcpy(name, "inotify_add_watch", 18); break;
        case 255: __builtin_memcpy(name, "inotify_rm_watch", 17); break;
        case 256: __builtin_memcpy(name, "migrate_pages", 14); break;
        case 257: __builtin_memcpy(name, "openat", 7); break;
        case 258: __builtin_memcpy(name, "mkdirat", 8); break;
        case 259: __builtin_memcpy(name, "mknodat", 8); break;
        case 260: __builtin_memcpy(name, "fchownat", 9); break;
        case 261: __builtin_memcpy(name, "futimesat", 10); break;
        case 262: __builtin_memcpy(name, "fstatat64", 10); break;
        case 263: __builtin_memcpy(name, "unlinkat", 9); break;
        case 264: __builtin_memcpy(name, "renameat", 9); break;
        case 265: __builtin_memcpy(name, "linkat", 7); break;
        case 266: __builtin_memcpy(name, "symlinkat", 10); break;
        case 267: __builtin_memcpy(name, "readlinkat", 11); break;
        case 268: __builtin_memcpy(name, "fchmodat", 9); break;
        case 269: __builtin_memcpy(name, "faccessat", 10); break;
        case 270: __builtin_memcpy(name, "pselect6", 9); break;
        case 271: __builtin_memcpy(name, "ppoll", 6); break;
        case 272: __builtin_memcpy(name, "unshare", 8); break;
        case 273: __builtin_memcpy(name, "set_robust_list", 16); break;
        case 274: __builtin_memcpy(name, "get_robust_list", 16); break;
        case 275: __builtin_memcpy(name, "splice", 7); break;
        case 276: __builtin_memcpy(name, "tee", 4); break;
        case 277: __builtin_memcpy(name, "sync_file_range", 15); break;
        case 278: __builtin_memcpy(name, "vmsplice", 9); break;
        case 279: __builtin_memcpy(name, "move_pages", 11); break;
        case 280: __builtin_memcpy(name, "utimensat", 10); break;
        case 281: __builtin_memcpy(name, "epoll_pwait", 12); break;
        case 282: __builtin_memcpy(name, "signalfd", 10); break;
        case 283: __builtin_memcpy(name, "timerfd_create", 15); break;
        case 284: __builtin_memcpy(name, "eventfd", 8); break;
        case 285: __builtin_memcpy(name, "fallocate", 10); break;
        case 286: __builtin_memcpy(name, "timerfd_settime", 17); break;
        case 287: __builtin_memcpy(name, "timerfd_gettime", 17); break;
        case 288: __builtin_memcpy(name, "accept4", 8); break;
        case 289: __builtin_memcpy(name, "signalfd4", 11); break;
        case 290: __builtin_memcpy(name, "eventfd2", 9); break;
        case 291: __builtin_memcpy(name, "epoll_create1", 14); break;
        case 292: __builtin_memcpy(name, "dup3", 5); break;
        case 293: __builtin_memcpy(name, "pipe2", 6); break;
        case 294: __builtin_memcpy(name, "inotify_init1", 15); break;
        case 295: __builtin_memcpy(name, "preadv", 7); break;
        case 296: __builtin_memcpy(name, "pwritev", 8); break;
        case 297: __builtin_memcpy(name, "rt_tgsigqueueinfo", 18); break;
        case 298: __builtin_memcpy(name, "perf_event_open", 16); break;
        case 299: __builtin_memcpy(name, "recvmmsg", 9); break;
        case 300: __builtin_memcpy(name, "fanotify_init", 14); break;
        case 301: __builtin_memcpy(name, "fanotify_mark", 14); break;
        case 302: __builtin_memcpy(name, "prlimit64", 10); break;
        case 303: __builtin_memcpy(name, "name_to_handle_at", 18); break;
        case 304: __builtin_memcpy(name, "open_by_handle_at", 18); break;
        case 305: __builtin_memcpy(name, "clock_adjtime", 15); break;
        case 306: __builtin_memcpy(name, "syncfs", 7); break;
        case 307: __builtin_memcpy(name, "sendmmsg", 9); break;
        case 308: __builtin_memcpy(name, "setns", 6); break;
        case 309: __builtin_memcpy(name, "getcpu", 7); break;
        case 310: __builtin_memcpy(name, "process_vm_readv", 18); break;
        case 311: __builtin_memcpy(name, "process_vm_writev", 19); break;
        case 312: __builtin_memcpy(name, "kcmp", 5); break;
        case 313: __builtin_memcpy(name, "finit_module", 13); break;
        case 314: __builtin_memcpy(name, "sched_setattr", 15); break;
        case 315: __builtin_memcpy(name, "sched_getattr", 15); break;
        case 316: __builtin_memcpy(name, "renameat2", 10); break;
        case 317: __builtin_memcpy(name, "seccomp", 8); break;
        case 318: __builtin_memcpy(name, "getrandom", 10); break;
        case 319: __builtin_memcpy(name, "memfd_create", 13); break;
        case 320: __builtin_memcpy(name, "kexec_file_load", 17); break;
        case 321: __builtin_memcpy(name, "bpf", 4); break;
        case 322: __builtin_memcpy(name, "execveat", 9); break;
        case 323: __builtin_memcpy(name, "userfaultfd", 11); break;
        case 324: __builtin_memcpy(name, "membarrier", 11); break;
        case 325: __builtin_memcpy(name, "mlock2", 7); break;
        case 326: __builtin_memcpy(name, "copy_file_range", 16); break;
        case 327: __builtin_memcpy(name, "preadv2", 8); break;
        case 328: __builtin_memcpy(name, "pwritev2", 9); break;
        case 329: __builtin_memcpy(name, "pkey_mprotect", 14); break;
        case 330: __builtin_memcpy(name, "pkey_alloc", 11); break;
        case 331: __builtin_memcpy(name, "pkey_free", 10); break;
        case 332: __builtin_memcpy(name, "statx", 6); break;
        case 333: __builtin_memcpy(name, "io_pgetevents", 14); break;
        case 334: __builtin_memcpy(name, "rseq", 5); break;
        default: __builtin_memcpy(name, "unknown", 8); break;
    }
}

SEC("raw_tracepoint/sys_enter")
int BPF_PROG(raw_sys_enter, struct pt_regs *regs, long id)
{
    struct event *event;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u32 pid = bpf_get_current_pid_tgid();
    
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) return 0;
    
    event->timestamp = bpf_ktime_get_ns();
    get_task_info(task, event->comm, &event->pid, &event->tgid);
    
    event->syscall_id = id;
    event->is_enter = 1;
    event->duration = 0;
    get_syscall_name(id, event->syscall_name, sizeof(event->syscall_name));
    
    struct syscall_state state = {};
    state.start_time = event->timestamp;
    state.syscall_id = id;
    __builtin_memcpy(state.syscall_name, event->syscall_name, sizeof(state.syscall_name));
    bpf_map_update_elem(&syscall_states, &pid, &state, BPF_ANY);
    
    bpf_ringbuf_submit(event, 0);
    return 0;
}

SEC("raw_tracepoint/sys_exit")
int BPF_PROG(raw_sys_exit, struct pt_regs *regs, long id)
{
    struct event *event;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u32 pid = bpf_get_current_pid_tgid();
    
    struct syscall_state *state = bpf_map_lookup_elem(&syscall_states, &pid);
    
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) return 0;
    
    event->timestamp = bpf_ktime_get_ns();
    get_task_info(task, event->comm, &event->pid, &event->tgid);
    
    event->syscall_id = id;
    event->is_enter = 0;
    
    if (state) {
        event->duration = event->timestamp - state->start_time;
        __builtin_memcpy(event->syscall_name, state->syscall_name, sizeof(event->syscall_name));
    } else {
        event->duration = 0;
        get_syscall_name(id, event->syscall_name, sizeof(event->syscall_name));
    }
    
    event->retval = PT_REGS_RC(regs);
    
    bpf_map_delete_elem(&syscall_states, &pid);
    bpf_ringbuf_submit(event, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
