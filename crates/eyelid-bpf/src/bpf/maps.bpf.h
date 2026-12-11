#ifndef __EYELID_MAPS_BPF_H
#define __EYELID_MAPS_BPF_H

#include "vmlinux_defs.h"

/*
 * Maps shared by every program. The loader creates each map once and patches the same file
 * descriptor into both objects, so all programs write into one ring buffer and one counter.
 */

/* Event ring buffer, drained by eyelidd. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RINGBUF_BYTES);
} ringbuf SEC(".maps");

/* Events lost because the ring buffer was full (no reader yet, or a reader too slow). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} drops SEC(".maps");

static __always_inline void count_drop(void) {
    __u32 zero = 0;
    __u64 *n = bpf_map_lookup_elem(&drops, &zero);
    if (n)
        __sync_fetch_and_add(n, 1);
}

#endif /* __EYELID_MAPS_BPF_H */
