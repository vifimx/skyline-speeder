/* SPDX-License-Identifier: GPL-2.0-only */
/* Replace an entire policy with one hash update so packets see a consistent snapshot.
 * An empty map selects the stock first-flight policy. Percentages are basis points. */
#define MULTI_LIMIT 32
struct copy_gap { __u32 us, rtt_bp; };
struct multi_policy {
    __u32 mode, factor;
    __u32 gap2_us, gap3_us, gap4_us;
    __u32 low_bp, two_bp, three_bp, four_bp;
    __u32 sample_ms, sparse_ms, min_segments, down_windows;
    __u32 rtt_percent, slack_us, backoff_ms;
    __u32 minimum, retrans_factor, probe;
    struct copy_gap schedule[MULTI_LIMIT][MULTI_LIMIT];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
    __type(key, __u32);
    __type(value, struct multi_policy);
} sky_multi_v2 SEC(".maps");
/* Cookie-scoped userspace decision, with a monotonic deadline. The two
 * observed counters are incremented only on eligible data packets. */
struct joint_action {
    __u64 until, blocked_until, data_bytes, retry_bytes, brake_bytes;
    __u32 data_factor, retry_factor, data_gap_us, retry_gap_us;
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);
    __type(value, struct joint_action);
} joint_actions SEC(".maps");

struct flow_sample {
    __u64 time;
    __u64 hold_until;
    __u32 sent;
    __u32 retrans;
    __u32 factor;
    __u32 lower_windows;
    __u64 acked, baseline;
    __u32 incumbent, descend, blocked;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, struct flow_sample);
} multi_samples SEC(".maps");

/* Count original skb bytes by the factor chosen for its data. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, MULTI_LIMIT+1);
    __type(key, __u32);
    __type(value, __u64);
} multi_levels SEC(".maps");

static __always_inline __u32 data_factor(struct __sk_buff *skb, struct tcp_sock *tp, const struct multi_policy *p, bool *brake)
{
    __u64 key = bpf_get_socket_cookie(skb);
    __u64 now = bpf_ktime_get_ns();
    __u32 sent = tp->data_segs_out, retrans = tp->total_retrans;
    struct flow_sample *s = bpf_map_lookup_elem(&multi_samples, &key);
    if (!s) {
        struct flow_sample start = {.time=now, .sent=sent, .retrans=retrans, .factor=p->minimum, .acked=tp->bytes_acked};
        bpf_map_update_elem(&multi_samples, &key, &start, BPF_NOEXIST);
        return p->minimum;
    }
    if (s->hold_until) {
        if (now >= s->hold_until) {
            s->hold_until = 0;
            s->time = now;
            s->sent = sent;
            s->retrans = retrans;
            s->acked = tp->bytes_acked;
            s->baseline = 0;
        }
        *brake = true;
        return 1;
    }
    __u32 count = sent - s->sent, repeats = retrans - s->retrans;
    __u64 elapsed = now - s->time;
    __u32 factor = s->factor < p->factor ? s->factor : p->factor;
    __u64 window = (__u64)p->sample_ms * 1000000;
    if (p->probe && window < (__u64)(tp->srtt_us >> 3) * 4000)
        window = (__u64)(tp->srtt_us >> 3) * 4000;
    if (elapsed >= window && (count >= p->min_segments || elapsed >= (__u64)p->sparse_ms * 1000000)) {
        __u32 floor_us = tp->rtt_min.s[0].v;
        __u32 rtt = tp->srtt_us >> 3;
        if (count < p->min_segments || (floor_us && (__u64)rtt * 100 > (__u64)floor_us * p->rtt_percent + (__u64)p->slack_us * 100)) {
            factor = 1;
            s->blocked = 1;
            *brake = true;
            s->baseline = 0;
            s->lower_windows = 0;
        } else {
            s->blocked = 0;
            __u64 pct = (__u64)repeats * 10000;
            __u32 target = pct >= (__u64)count * p->four_bp ? 4 :
                           pct >= (__u64)count * p->three_bp ? 3 :
                           pct >= (__u64)count * p->two_bp ? 2 :
                           pct < (__u64)count * p->low_bp ? 1 : factor;
            if (count && pct >= (__u64)count * p->four_bp)
                target += (pct / count - p->four_bp) / 400;
            if (target < p->minimum) target = p->minimum;
            if (target > p->factor)
                target = p->factor;
            if (p->probe) {
                /* Compare adjacent factors using newly acknowledged application bytes.
                 * A probe occupies a full window. Refresh the baseline after each pair. */
                __u64 elapsed_us = elapsed / 1000;
                __u64 rate = (tp->bytes_acked - s->acked) * 1000 / (elapsed_us ? elapsed_us : 1);
                if (s->baseline) {
                    if (rate <= s->baseline + s->baseline / 20) {
                        factor = s->incumbent;
                        s->descend = !s->descend;
                    }
                    s->baseline = 0;
                } else if (rate) {
                    if (factor < p->minimum) factor = p->minimum;
                    s->incumbent = factor;
                    if (factor == p->minimum) s->descend = 0;
                    else if (factor >= p->factor) s->descend = 1;
                    else if (target > factor) s->descend = 0;
                    factor = s->descend ? factor - 1 : factor + 1;
                    s->baseline = rate;
                }
                if (factor < p->minimum) factor = p->minimum;
                if (factor > p->factor) factor = p->factor;
            } else if (target >= factor) {
                if (factor < target) factor++;
                s->lower_windows = 0;
            } else if (++s->lower_windows >= p->down_windows) {
                factor--;
                s->lower_windows = 0;
            }
        }
        s->acked = tp->bytes_acked;
        s->time = now;
        s->sent = sent;
        s->retrans = retrans;
        s->factor = factor;
    }
    if (factor < p->minimum && !s->blocked) factor = p->minimum;
    if (s->blocked) *brake = true;
    return factor >= 1 && factor <= p->factor ? factor : 1;
}

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} multi_brakes SEC(".maps");

static __always_inline void local_backoff(struct __sk_buff *skb, __u32 ms)
{
    __u64 key = bpf_get_socket_cookie(skb);
    struct flow_sample *s = bpf_map_lookup_elem(&multi_samples, &key);
    if (!s) return;
    s->factor = 1;
    s->blocked = 1;
    s->lower_windows = 0;
    s->hold_until = bpf_ktime_get_ns() + (__u64)ms * 1000000;
    __u32 zero = 0;
    __u64 *brakes = bpf_map_lookup_elem(&multi_brakes, &zero);
    if (brakes) (*brakes)++;
}
