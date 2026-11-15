#include "vmlinux_defs.h"

/* Pre-allocated 8 MiB BPF ring buffer map */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RINGBUF_BYTES);
} ringbuf SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct task_offsets_t);
} task_offsets SEC(".maps");

/*
 * Tracepoint: sched:sched_process_exec
 * Fires when a thread successfully executes a new binary image (execve/execveat).
 */
SEC("tracepoint/sched/sched_process_exec")
int trace_sched_process_exec(struct trace_event_raw_sched_process_exec *ctx) {
    __u32 zero = 0;
    struct task_offsets_t *off = bpf_map_lookup_elem(&task_offsets, &zero);
    if (!off) return 0;

    struct process_event_t *event = bpf_ringbuf_reserve(&ringbuf, sizeof(*event), 0);
    if (!event) {
        return 0;
    }

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = (__u32)(pid_tgid >> 32);
    __u64 uid_gid = bpf_get_current_uid_gid();

    event->type = EVENT_TYPE_PROCESS_EXEC;
    event->pid = pid;
    event->uid = (__u32)uid_gid;
    event->gid = (__u32)(uid_gid >> 32);
    event->pad = 0;
    event->timestamp_ns = bpf_ktime_get_boot_ns();

    /* Extract parent PID via task_offsets and bpf_probe_read_kernel */
    __u32 ppid = 0;
    __u64 task = bpf_get_current_task();
    if (task) {
        __u64 parent = 0;
        if (bpf_probe_read_kernel(&parent, 8, (void *)(task + off->real_parent)) == 0 && parent) {
            __u32 parent_tgid = 0;
            if (bpf_probe_read_kernel(&parent_tgid, 4, (void *)(parent + off->tgid)) == 0) {
                ppid = parent_tgid;
            }
        }
    }
    event->ppid = ppid;
    /* Extract short command name */
    bpf_get_current_comm(event->comm, sizeof(event->comm));

    /* Extract binary filename from tracepoint context */
    const char *fname = (const char *)ctx + (ctx->filename_loc & 0xFFFF);
    bpf_probe_read_kernel_str(event->filename, sizeof(event->filename), fname);

    bpf_ringbuf_submit(event, 0);
    return 0;
}

/*
 * Tracepoint: sched:sched_process_exit
 * Fires when a task exits. Only process leader exits (pid == tgid) are emitted.
 */
SEC("tracepoint/sched/sched_process_exit")
int trace_sched_process_exit(struct trace_event_raw_sched_process_exit *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = (__u32)(pid_tgid >> 32);
    __u32 tid = (__u32)pid_tgid;

    /* Filter out secondary thread terminations; only emit for process leader */
    if (pid != tid) {
        return 0;
    }

    __u32 zero = 0;
    struct task_offsets_t *off = bpf_map_lookup_elem(&task_offsets, &zero);
    if (!off) return 0;

    struct process_exit_event_t *event = bpf_ringbuf_reserve(&ringbuf, sizeof(*event), 0);
    if (!event) {
        return 0;
    }

    event->type = EVENT_TYPE_PROCESS_EXIT;
    event->pid = pid;
    event->pad = 0;
    event->timestamp_ns = bpf_ktime_get_boot_ns();

    /* Extract process exit status code safely via bpf_probe_read_kernel */
    __s32 exit_code = 0;
    __u64 task = bpf_get_current_task();
    if (task) {
        int kexit_code = 0;
        if (bpf_probe_read_kernel(&kexit_code, 4, (void *)(task + off->exit_code)) == 0) {
            exit_code = (__s32)kexit_code;
        }
    }
    event->exit_code = exit_code;
    bpf_ringbuf_submit(event, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
