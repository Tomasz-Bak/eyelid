#include "vmlinux_defs.h"

/* Pre-allocated 8 MiB BPF ring buffer map */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RINGBUF_BYTES);
} ringbuf SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, __u32);
} sk_pids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, __u32);
} listen_pids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct sock_tuple_t);
    __type(value, __u32);
} seed_pids SEC(".maps");

static __always_inline void fill_tuple(struct sock_tuple_t *k, struct trace_event_raw_inet_sock_set_state *ctx) {
    __builtin_memset(k, 0, sizeof(*k));
    k->family = (__u8)ctx->family;
    k->protocol = (__u8)ctx->protocol;
    k->sport = ctx->sport;
    k->dport = ctx->dport;
    if (ctx->family == AF_INET) {
        __builtin_memcpy(k->saddr, ctx->saddr, 4);
        __builtin_memcpy(k->daddr, ctx->daddr, 4);
    } else {
        __builtin_memcpy(k->saddr, ctx->saddr_v6, 16);
        __builtin_memcpy(k->daddr, ctx->daddr_v6, 16);
    }
}

/*
 * Tracepoint: sock:inet_sock_set_state
 * Fires whenever an inet socket changes state (e.g. TCP_SYN_SENT, TCP_ESTABLISHED, TCP_CLOSE).
 */
SEC("tracepoint/sock/inet_sock_set_state")
int trace_inet_sock_set_state(struct trace_event_raw_inet_sock_set_state *ctx) {
    __u32 cur = (__u32)(bpf_get_current_pid_tgid() >> 32);
    __u64 sk = (__u64)ctx->skaddr;
    __u32 lkey = ((__u32)ctx->protocol << 16) | ctx->sport;
    __u32 pid = 0;
    if (ctx->newstate == TCP_SYN_SENT || ctx->newstate == TCP_LISTEN) {
        pid = cur;
        bpf_map_update_elem(&sk_pids, &sk, &pid, BPF_ANY);
        if (ctx->newstate == TCP_LISTEN)
            bpf_map_update_elem(&listen_pids, &lkey, &pid, BPF_ANY);
    } else {
        int known = 0;
        __u32 *owner = bpf_map_lookup_elem(&sk_pids, &sk);
        if (owner) {
            pid = *owner;
            known = 1;
        } else if (ctx->newstate == TCP_SYN_RECV) {
            /* Accepted child: created in softirq; inherit the listening port's owner. */
            __u32 *lp = bpf_map_lookup_elem(&listen_pids, &lkey);
            if (lp)
                pid = *lp;
        } else {
            /* Socket predates the taps: owner seeded from /proc at load. */
            struct sock_tuple_t key;
            fill_tuple(&key, ctx);
            __u32 *sp = bpf_map_lookup_elem(&seed_pids, &key);
            if (sp) {
                pid = *sp;
                bpf_map_delete_elem(&seed_pids, &key);
            }
        }
        if (ctx->newstate == TCP_CLOSE) {
            bpf_map_delete_elem(&sk_pids, &sk);
            if (ctx->oldstate == TCP_LISTEN) {
                __u32 *lp = bpf_map_lookup_elem(&listen_pids, &lkey);
                if (lp && *lp == pid)
                    bpf_map_delete_elem(&listen_pids, &lkey);
            }
        } else if (!known && pid) {
            bpf_map_update_elem(&sk_pids, &sk, &pid, BPF_ANY);
        }
    }

    struct socket_event_t *event = bpf_ringbuf_reserve(&ringbuf, sizeof(*event), 0);
    if (!event) {
        return 0;
    }
    event->type = EVENT_TYPE_SOCKET_STATE;
    event->pid = pid;
    event->protocol = (__u8)ctx->protocol;
    event->family = (__u8)ctx->family;
    event->old_state = (__u8)ctx->oldstate;
    event->new_state = (__u8)ctx->newstate;
    event->sport = ctx->sport;
    event->dport = ctx->dport;
    event->timestamp_ns = bpf_ktime_get_boot_ns();

    /* Zero IP address buffers */
    for (int i = 0; i < 4; i++) {
        event->saddr[i] = 0;
        event->daddr[i] = 0;
    }

    /* Populate IPv4 or IPv6 addresses */
    if (ctx->family == AF_INET) {
        __builtin_memcpy(&event->saddr[0], ctx->saddr, 4);
        __builtin_memcpy(&event->daddr[0], ctx->daddr, 4);
    } else if (ctx->family == AF_INET6) {
        __builtin_memcpy(event->saddr, ctx->saddr_v6, 16);
        __builtin_memcpy(event->daddr, ctx->daddr_v6, 16);
    }

    bpf_ringbuf_submit(event, 0);
    return 0;
}

/*
 * Tracepoint: fib:fib_table_lookup
 * Fires during routing lookup for outbound IPv4 datagrams.
 * Attributes outgoing UDP DNS (dport 53) and DNS-over-QUIC (dport 853) to the originating PID.
 */
SEC("tracepoint/fib/fib_table_lookup")
int trace_fib_table_lookup(struct trace_event_raw_fib_table_lookup *ctx) {
    if (ctx->proto != IPPROTO_UDP || (ctx->dport != DNS_PORT && ctx->dport != DOQ_PORT)) {
        return 0;
    }

    /*
     * Locally originated output lookups set flowi4_iif = LOOPBACK_IFINDEX; input/forward
     * lookups carry the receiving device and run in softirq context, where
     * bpf_get_current_pid_tgid() is an unrelated task.
     */
    if (ctx->iif != LOOPBACK_IFINDEX) {
        return 0;
    }

    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (!pid) {
        return 0;
    }

    struct socket_event_t *event = bpf_ringbuf_reserve(&ringbuf, sizeof(*event), 0);
    if (!event) {
        return 0;
    }
    event->type = EVENT_TYPE_SOCKET_STATE;
    event->pid = pid;
    event->protocol = IPPROTO_UDP;
    event->family = AF_INET;
    event->old_state = 0;
    event->new_state = 1;
    event->sport = ctx->sport;
    event->dport = ctx->dport;
    event->timestamp_ns = bpf_ktime_get_boot_ns();

    for (int i = 0; i < 4; i++) {
        event->saddr[i] = 0;
        event->daddr[i] = 0;
    }
    __builtin_memcpy(&event->saddr[0], ctx->src, 4);
    __builtin_memcpy(&event->daddr[0], ctx->dst, 4);

    bpf_ringbuf_submit(event, 0);
    return 0;
}

/*
 * Tracepoint: fib6:fib6_table_lookup
 * Fires during routing lookup for outbound IPv6 datagrams.
 * Attributes outgoing UDP DNS (dport 53) and DNS-over-QUIC (dport 853) to the originating PID.
 */
SEC("tracepoint/fib6/fib6_table_lookup")
int trace_fib6_table_lookup(struct trace_event_raw_fib6_table_lookup *ctx) {
    if (ctx->proto != IPPROTO_UDP || (ctx->dport != DNS_PORT && ctx->dport != DOQ_PORT)) {
        return 0;
    }

    /*
     * Locally originated output lookups set flowi6_iif = LOOPBACK_IFINDEX; input/forward
     * lookups carry the receiving device and run in softirq context, where
     * bpf_get_current_pid_tgid() is an unrelated task.
     */
    if (ctx->iif != LOOPBACK_IFINDEX) {
        return 0;
    }

    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (!pid) {
        return 0;
    }

    struct socket_event_t *event = bpf_ringbuf_reserve(&ringbuf, sizeof(*event), 0);
    if (!event) {
        return 0;
    }
    event->type = EVENT_TYPE_SOCKET_STATE;
    event->pid = pid;
    event->protocol = IPPROTO_UDP;
    event->family = AF_INET6;
    event->old_state = 0;
    event->new_state = 1;
    event->sport = ctx->sport;
    event->dport = ctx->dport;
    event->timestamp_ns = bpf_ktime_get_boot_ns();

    __builtin_memcpy(event->saddr, ctx->src, 16);
    __builtin_memcpy(event->daddr, ctx->dst, 16);

    bpf_ringbuf_submit(event, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
