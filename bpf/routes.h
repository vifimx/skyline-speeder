/* SPDX-License-Identifier: GPL-2.0-only */
/* The inactive bank is populated in userspace before flipping route_control.
 * Rule values encode zero as inherit, and explicit gaps as microseconds + 1. */
#define ROUTE_WINDOWS 16
struct route_seed { __u32 data_factor, retry_factor, data_gap, retry_gap; };
struct route_control_value { __u32 bank, enabled; __s64 local_tai_offset; __u64 generation; };
struct route_prefix { __u32 prefixlen; __u8 bank, family, dimension, address[16], pad; };
struct route_key { __u32 bank, region, isp; };
struct route_window { __u32 days, start, end; struct route_seed seed; };
struct route_scope { struct route_seed base; __u32 count; struct route_window windows[ROUTE_WINDOWS]; };
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
    __type(key, __u32); __type(value, struct route_control_value);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} route_control SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE); __uint(max_entries, 262144);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct route_prefix); __type(value, __u32);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} route_prefixes SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 2048);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct route_key); __type(value, struct route_scope);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} route_scopes SEC(".maps");

static __always_inline void route_overlay(struct route_seed *a, const struct route_seed *b)
{
    if (b->data_factor) a->data_factor = b->data_factor;
    if (b->retry_factor) a->retry_factor = b->retry_factor;
    if (b->data_gap) a->data_gap = b->data_gap;
    if (b->retry_gap) a->retry_gap = b->retry_gap;
}

static __noinline void route_scope_apply(struct route_key *key, struct route_seed *seed, __u32 minute)
{
    struct route_scope *scope = bpf_map_lookup_elem(&route_scopes, key);
    if (!scope) return;
    route_overlay(seed, &scope->base);
    __u32 day = minute / 1440, local = minute % 1440;
#pragma clang loop unroll(disable)
    for (int i = 0; i < ROUTE_WINDOWS; ++i) {
        if (i >= scope->count) break;
        const struct route_window *w = &scope->windows[i];
        __u32 d = day;
        if (w->start < w->end) {
            if (local < w->start || local >= w->end) continue;
        } else {
            if (local < w->end) d = (day + 6) % 7;
            else if (local < w->start) continue;
        }
        if (w->days & (1u << (d & 7))) {
            route_overlay(seed, &w->seed);
            /* Properly nested subwindows follow their parents. */
        }
    }
}

static __always_inline void route_apply_mode(struct route_key *key, struct route_seed *seed,
                                            __u32 minute, __u32 mode)
{
    route_scope_apply(key, seed, minute);
    key->bank |= mode << 8;
    route_scope_apply(key, seed, minute);
    key->bank &= 1;
}

static __noinline void route_select(struct tcp_sock *tp, const struct route_control_value *ctl,
                                    struct route_seed *seed, __u32 mode)
{
    struct sock_common *sk = &tp->inet_conn.icsk_inet.sk.__sk_common;
    /* Keep prefix IDs and scope lookup in the same bank during publication. */
    __u32 bank = *(const volatile __u32 *)&ctl->bank & 1;
    struct route_prefix addr = { .bank = bank, .dimension = 1 };
    if (sk->skc_family == 2) {
        addr.family = 4; addr.prefixlen = 24 + 32;
        __builtin_memcpy(addr.address, &sk->skc_daddr, 4);
    } else if (sk->skc_family == 10) {
        addr.family = 6; addr.prefixlen = 24 + 128;
        __builtin_memcpy(addr.address, &sk->skc_v6_daddr, 16);
        /* Dual-stack listeners can represent IPv4 peers as ::ffff:a.b.c.d. */
        if (addr.address[10] == 255 && addr.address[11] == 255 &&
            !__builtin_memcmp(addr.address, (__u8[10]){}, 10)) {
            __builtin_memmove(addr.address, addr.address + 12, 4);
            addr.family = 4; addr.prefixlen = 24 + 32;
        }
    } else return;
    __u32 *id = bpf_map_lookup_elem(&route_prefixes, &addr);
    __u32 region = id ? *id : 0;
    addr.dimension = 2;
    id = bpf_map_lookup_elem(&route_prefixes, &addr);
    __u32 isp = id ? *id : 0;
    __u64 seconds = bpf_ktime_get_tai_ns() / 1000000000 + ctl->local_tai_offset;
    __u32 minute = (seconds / 60 + 3 * 1440) % (7 * 1440);
    struct route_key key = { .bank = bank };
    route_apply_mode(&key, seed, minute, mode);
    if (region) { key.region = region; route_apply_mode(&key, seed, minute, mode); }
    if (isp) { key.region = 0; key.isp = isp; route_apply_mode(&key, seed, minute, mode); }
    if (region && isp) { key.region = region; route_apply_mode(&key, seed, minute, mode); }
}
