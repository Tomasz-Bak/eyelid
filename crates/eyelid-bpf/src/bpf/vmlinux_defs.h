#ifndef __VMLINUX_DEFS_H
#define __VMLINUX_DEFS_H

/* Fundamental scalar types */
typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;

typedef signed char __s8;
typedef signed short __s16;
typedef signed int __s32;
typedef signed long long __s64;

typedef __u32 pid_t;
typedef __u64 size_t;

#ifndef NULL
#define NULL ((void *)0)
#endif

/* BPF section annotation and map declaration macros */
#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

/* BPF Map Types */
#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_RINGBUF 27
#define RINGBUF_BYTES (8 * 1024 * 1024)

#define BPF_ANY 0
#define BPF_NOEXIST 1

/* Event classification constants matching PROJECT_SPEC.md Section 4.1 */
#define EVENT_TYPE_PROCESS_EXEC  1
#define EVENT_TYPE_PROCESS_EXIT  2
#define EVENT_TYPE_SOCKET_STATE  3

#define TASK_COMM_LEN            16
#define MAX_FILENAME_LEN         256
#define EXE_NAME_LEN             64

/* process_event_t.flags */
#define PROCESS_FLAG_UNLINKED    1  /* the exe file's inode had i_nlink == 0 at exec */

/* Network constants */
#define AF_INET                  2
#define AF_INET6                 10

#define IPPROTO_TCP              6
#define IPPROTO_UDP              17
#define DNS_PORT                 53
#define DOQ_PORT                 853
#define LOOPBACK_IFINDEX         1

#define TCP_ESTABLISHED 1
#define TCP_SYN_SENT 2
#define TCP_SYN_RECV 3
#define TCP_CLOSE 7
#define TCP_LISTEN 10

/* Ring buffer event for process execution (sched:sched_process_exec) */
struct process_event_t {
    __u32 type;                    /* EVENT_TYPE_PROCESS_EXEC */
    __u32 pid;                     /* Thread Group ID (userspace PID) */
    __u32 ppid;                    /* Parent Thread Group ID */
    __u32 uid;                     /* User ID */
    __u32 gid;                     /* Group ID */
    __u32 flags;                   /* PROCESS_FLAG_* */
    __u64 timestamp_ns;            /* Boot-time timestamp incl. suspend (bpf_ktime_get_boot_ns) */
    char  comm[TASK_COMM_LEN];     /* Process short name (16 bytes) */
    char  filename[MAX_FILENAME_LEN]; /* Executable binary path (256 bytes) */
    char  exe_name[EXE_NAME_LEN];  /* Dentry name of the exe file; set only with PROCESS_FLAG_UNLINKED */
} __attribute__((packed));

/* Ring buffer event for process exit (sched:sched_process_exit) */
struct process_exit_event_t {
    __u32 type;                    /* EVENT_TYPE_PROCESS_EXIT */
    __u32 pid;                     /* Thread Group ID */
    __s32 exit_code;               /* Exit status code */
    __u32 pad;                     /* Explicit 32-bit alignment padding */
    __u64 timestamp_ns;            /* Boot-time timestamp incl. suspend (bpf_ktime_get_boot_ns) */
} __attribute__((packed));

/* Ring buffer event for socket state change (sock:inet_sock_set_state) */
struct socket_event_t {
    __u32 type;                    /* EVENT_TYPE_SOCKET_STATE */
    __u32 pid;                     /* Thread Group ID associated with socket */
    __u8  protocol;                /* IPPROTO_TCP (6), IPPROTO_UDP (17) */
    __u8  family;                  /* AF_INET (2), AF_INET6 (10) */
    __u8  old_state;               /* Kernel TCP state before transition */
    __u8  new_state;               /* Kernel TCP state after transition */
    __u16 sport;                   /* Source port (host byte order) */
    __u16 dport;                   /* Destination port (host byte order) */
    __u32 saddr[4];                /* IPv4 in saddr[0], IPv6 in saddr[0..3] */
    __u32 daddr[4];                /* IPv4 in daddr[0], IPv6 in daddr[0..3] */
    __u64 timestamp_ns;            /* Boot-time timestamp incl. suspend (bpf_ktime_get_boot_ns) */
} __attribute__((packed));

struct sock_tuple_t {
    __u8 family;
    __u8 protocol;
    __u16 sport;
    __u16 dport;
    __u16 pad;
    __u8 saddr[16];
    __u8 daddr[16];
};

/* Kernel struct member offsets, resolved from vmlinux BTF by the loader. */
struct task_offsets_t {
    __u32 real_parent;   /* task_struct.real_parent */
    __u32 tgid;          /* task_struct.tgid */
    __u32 exit_code;     /* task_struct.exit_code */
    __u32 exe_check;     /* 1 when the offsets below are valid */
    __u32 mm;            /* task_struct.mm */
    __u32 mm_exe_file;   /* mm_struct.exe_file */
    __u32 file_inode;    /* file.f_inode */
    __u32 file_dentry;   /* file.f_path.dentry */
    __u32 inode_nlink;   /* inode.i_nlink (anonymous union member) */
    __u32 dentry_name;   /* dentry.d_name.name */
};

/* Kernel tracepoint raw context layouts */
struct trace_event_raw_sched_process_exec {
    __u64 _pad;
    __u32 filename_loc; /* Low 16 bits: data offset from ctx, High 16 bits: length */
    pid_t pid;
    pid_t old_pid;
};

struct trace_event_raw_sched_process_exit {
    __u64 _pad;
    char comm[16];
    pid_t pid;
    int prio;
};

struct trace_event_raw_inet_sock_set_state {
    __u64 _pad;
    const void *skaddr;
    int oldstate;
    int newstate;
    __u16 sport;
    __u16 dport;
    __u16 family;
    __u16 protocol;
    __u8 saddr[4];
    __u8 daddr[4];
    __u8 saddr_v6[16];
    __u8 daddr_v6[16];
};

struct trace_event_raw_fib_table_lookup {
    __u64 _pad;
    __u32 tb_id;
    int err;
    int oif;
    int iif;
    __u8 proto;
    __u8 tos;
    __u8 scope;
    __u8 flags;
    __u8 src[4];
    __u8 dst[4];
    __u8 gw4[4];
    __u8 gw6[16];
    __u16 sport;
    __u16 dport;
    char name[16];
};

struct trace_event_raw_fib6_table_lookup {
    __u64 _pad;
    __u32 tb_id;
    int err;
    int oif;
    int iif;
    __u32 flowlabel;
    __u8 tos;
    __u8 scope;
    __u8 flags;
    __u8 src[16];
    __u8 dst[16];
    __u16 sport;
    __u16 dport;
    __u8 proto;
    __u8 rt_type;
    char name[16];
    __u8 gw[16];
};

/* BPF Helper function prototypes (helper numbers defined by Linux UAPI) */
static __u64 (*bpf_ktime_get_ns)(void) __attribute__((unused)) = (void *) 5;
static __u64 (*bpf_ktime_get_boot_ns)(void) __attribute__((unused)) = (void *) 125;
static __u64 (*bpf_get_current_pid_tgid)(void) __attribute__((unused)) = (void *) 14;
static __u64 (*bpf_get_current_uid_gid)(void) __attribute__((unused)) = (void *) 15;
static __s32 (*bpf_get_current_comm)(void *buf, __u32 size_of_buf) __attribute__((unused)) = (void *) 16;
static __u64 (*bpf_get_current_task)(void) __attribute__((unused)) = (void *) 35;
static __s64 (*bpf_probe_read_kernel)(void *dst, __u32 size, const void *unsafe_ptr) __attribute__((unused)) = (void *) 113;
static __s64 (*bpf_probe_read_kernel_str)(void *dst, __u32 size, const void *unsafe_ptr) __attribute__((unused)) = (void *) 115;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) __attribute__((unused)) = (void *) 131;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) __attribute__((unused)) = (void *) 132;
static void (*bpf_ringbuf_discard)(void *data, __u64 flags) __attribute__((unused)) = (void *) 133;
static void *(*bpf_map_lookup_elem)(void *map, const void *key) __attribute__((unused)) = (void *) 1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) __attribute__((unused)) = (void *) 2;
static long (*bpf_map_delete_elem)(void *map, const void *key) __attribute__((unused)) = (void *) 3;

#endif /* __VMLINUX_DEFS_H */
