/* SPDX-License-Identifier: GPL-2.0-only */
/* Per-socket feedback. Socket storage dies with the socket; only aggregate
 * counters are exported. The policy and scheduled gaps use the existing ABI. */
/* The row for one total transmission has no copy intervals. Keep its ABI
 * size unchanged and tag its first words so older policies use the defaults. */
#define RT_OPTIONS_MAGIC 0x52545031u
struct rt_options {
    __u32 magic, data_gap_max, retry_gap_max, train_rtt_pct, up_gain_pct;
    __u32 parallel_data_cap, parallel_retry_cap, data_gap_min, retry_gap_min, retry_minimum;
};
_Static_assert(sizeof(struct rt_options) <= sizeof(((struct multi_policy *)0)->schedule[0]), "option row size");

struct rt_state {
    struct route_seed seed;
    __u64 rule_generation, peer_check, peer_acked, last_bulk;
    __u32 peers, recent_rate, seed_mode;
    __u64 epoch, acked, offered, hold_until;
    __u32 sent, retrans, factor, retry, incumbent;
    __u32 base_rate, base_cost, previous_rtt, gap, retry_gap;
    __u32 rounds, wait, probing, settle, blocked;
};

struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct rt_state);
} rt_flows SEC(".maps");

struct rt_counters {
    __u64 data_bytes, data_copy_bytes, retry_bytes, retry_copy_bytes;
    __u64 data_copies, retry_copies, data_gap_sum, retry_gap_sum;
    __u64 probes, accepted, guard_bytes, parallel_bytes, rejected;
};
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct rt_counters);
} rt_totals SEC(".maps");

/* Count recent bulk streams to the same peer and service. Each bounded bucket
 * holds four socket cookies and their most recent activity; no address, log or
 * cross-session tuning history is retained. Stale slots never count. */
struct rt_peer_bucket {
    struct bpf_spin_lock lock;
    __u32 tag;
    __u64 cookie[4], seen[4];
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2048);
    __type(key, __u32);
    __type(value, struct rt_peer_bucket);
} rt_bulk_peers SEC(".maps");

static __noinline void rt_count_peers(struct rt_state *s, struct tcp_sock *tp, struct __sk_buff *skb)
{
    __u64 now = bpf_ktime_get_ns();
    if (now - s->peer_check < 250000000) return;
    s->peer_check = now;
    __u64 ttl = (__u64)(tp->srtt_us >> 3) * 6000;
    if (ttl < 1250000000) ttl = 1250000000;
    if (ttl > 3000000000ULL) ttl = 3000000000ULL;
    if (now - s->last_bulk > ttl) s->peers = 1;
    __u64 acked = tp->bytes_acked;
    if (acked - s->peer_acked < 32768) return;
    s->peer_acked = acked;
    s->last_bulk = now;
    struct sock_common *sk = &tp->inet_conn.icsk_inet.sk.__sk_common;
    __u32 h = sk->skc_num * 0x9e3779b1u;
    if (sk->skc_family == 2) {
        h ^= sk->skc_daddr;
    } else {
        __u32 word[4];
        __builtin_memcpy(word, &sk->skc_v6_daddr, sizeof(word));
#pragma clang loop unroll(full)
        for (int i = 0; i < 4; i++) h = (h ^ word[i]) * 0x85ebca6bu;
    }
    h ^= h >> 16; h *= 0x7feb352du; h ^= h >> 15;
    __u32 index = h & 2047;
    struct rt_peer_bucket *b = bpf_map_lookup_elem(&rt_bulk_peers, &index);
    __u64 cookie = bpf_get_socket_cookie(skb);
    if (!b || !cookie) return;
    __u32 count = 1, slot = 0;
    __u64 oldest = ~0ULL;
    bpf_spin_lock(&b->lock);
    if (b->tag != h) {
        b->tag = h;
        __builtin_memset(b->seen, 0, sizeof(b->seen));
        __builtin_memset(b->cookie, 0, sizeof(b->cookie));
    }
#pragma clang loop unroll(full)
    for (int i = 0; i < 4; i++) {
        if (b->cookie[i] == cookie) { slot = i; oldest = 0; }
        else {
            if (b->seen[i] && now - b->seen[i] <= ttl) count++;
            if (b->seen[i] < oldest) { oldest = b->seen[i]; slot = i; }
        }
    }
    b->cookie[slot & 3] = cookie;
    b->seen[slot & 3] = now;
    bpf_spin_unlock(&b->lock);
    s->peers = count > 4 ? 4 : count;
}

static __always_inline void rt_reset(struct rt_state *s, struct tcp_sock *tp, __u64 now)
{
    s->epoch = now;
    s->acked = tp->bytes_acked;
    s->sent = tp->data_segs_out;
    s->retrans = tp->total_retrans;
    s->offered = 0;
}

/* Limit each adjacent gap and the span from original to last copy. */
static __always_inline __u32 rt_gap(__u32 gap, __u32 rtt, __u32 factor,
                                    __u32 minimum, __u32 ceiling, __u32 train_pct)
{
    if (factor <= 1)
        return 0;
    if (gap < minimum) gap = minimum;
    if (rtt) {
        __u32 span = (__u64)rtt * train_pct / (100 * (factor - 1));
        if (gap > span) gap = span;
    }
    return gap < ceiling ? gap : ceiling;
}

/* Keep the feedback calculation out of the TC entry frame. Its spills must
 * not add to the separate route resolver's verifier call-stack budget. */
static __noinline void rt_update(struct rt_state *s, struct tcp_sock *tp,
                                      const struct multi_policy *p, __u32 ceiling,
                                      struct rt_counters *totals)
{
    __u64 now = bpf_ktime_get_ns();
    __u32 rtt = tp->srtt_us >> 3;
    __u32 floor = tp->rtt_min.s[0].v;
    __u32 low = p->minimum, high = p->factor;
    __u32 retry_max = p->retrans_factor ? p->retrans_factor : high;
    const struct rt_options *o = (const void *)&p->schedule[0][0];
    bool configured = o->magic == RT_OPTIONS_MAGIC;
    __u32 data_ceiling = configured && o->data_gap_max != ~0U ? o->data_gap_max : ceiling;
    __u32 retry_ceiling = configured && o->retry_gap_max != ~0U ? o->retry_gap_max : ceiling;
    __u32 data_gap_min = configured ? o->data_gap_min : 0;
    __u32 retry_gap_min = configured ? o->retry_gap_min : 0;
    __u32 retry_low = configured ? o->retry_minimum : 1;
    __u32 train_pct = configured ? o->train_rtt_pct : 25;
    if (!s->epoch) {
        s->factor = low;
        s->retry = low < retry_max ? low : retry_max;
        if (s->seed.data_factor) {
            s->factor = s->seed.data_factor < low ? low : s->seed.data_factor;
            if (s->factor > high) s->factor = high;
        }
        if (s->seed.retry_factor) s->retry = s->seed.retry_factor;
        if (s->retry < retry_low) s->retry = retry_low;
        if (s->retry > retry_max) s->retry = retry_max;
        s->previous_rtt = rtt;
        s->gap = rt_gap(s->seed.data_gap ? s->seed.data_gap - 1 : rtt/64,
                        rtt, s->factor, data_gap_min, data_ceiling, train_pct);
        s->retry_gap = rt_gap(s->seed.retry_gap ? s->seed.retry_gap - 1 : rtt/48,
                              rtt, s->retry, retry_gap_min, retry_ceiling, train_pct);
        rt_reset(s, tp, now);
        return;
    }
    if (s->hold_until) {
        if (s->hold_until > now)
            return;
        s->hold_until = 0;
        s->blocked = 0;
        s->factor = low;
        s->retry = 1;
        s->wait = p->down_windows;
        rt_reset(s, tp, now);
    }
    __u64 elapsed = now - s->epoch;
    if (s->settle) {
        if (elapsed >= (__u64)rtt*1000) {
            s->settle = 0;
            rt_reset(s, tp, now);
        }
        return;
    }
    __u64 window = (__u64)p->sample_ms*1000000;
    if (window < (__u64)rtt*4000) window = (__u64)rtt*4000;
    if (elapsed < window)
        return;
    __u32 sent = tp->data_segs_out - s->sent;
    if (sent < p->min_segments && elapsed < (__u64)p->sparse_ms*1000000)
        return;
    __u64 bytes = tp->bytes_acked - s->acked;
    __u32 repeats = tp->total_retrans - s->retrans;
    __u32 loss = (__u64)repeats*10000/(sent ? sent : 1);
    __u32 rate = bytes / (elapsed/1000000 + 1); /* ACKed payload bytes/ms */
    __u32 cost = s->offered*100/(bytes + 1);    /* includes submitted copies */
    __u32 last = s->factor, last_retry = s->retry;
    if (s->peers >= 2) {
        /* Multiple bulk streams can keep the path busy without amplifying
         * all of them. Permit a recovery probe if ACK progress collapses. */
        __u32 data_cap = configured ? o->parallel_data_cap : 1;
        __u32 retry_cap = configured ? o->parallel_retry_cap : 2;
        if (data_cap && high > data_cap) high = data_cap;
        if (low > high) low = high;
        if (retry_cap && retry_max > retry_cap) retry_max = retry_cap;
        bool collapse = s->recent_rate && (__u64)rate * 2 < s->recent_rate;
        if (!(loss >= p->four_bp && (collapse || s->probing == 2))) retry_max = 1;
        if (retry_low > retry_max) retry_low = retry_max;
    }
    /* A new ceiling can equal the active trial but exclude its old baseline.
     * Discard that pair before a rejection could restore the excluded count. */
    bool obsolete = (s->probing == 1 && (s->incumbent < low || s->incumbent > high)) ||
                    (s->probing == 2 && (s->incumbent < retry_low || s->incumbent > retry_max));
    if (obsolete || s->factor > high || s->retry > retry_max || s->retry < retry_low || s->factor < low) {
        s->probing = 0;
        if (obsolete) s->wait = p->down_windows;
        if (s->factor < low) s->factor = low;
        if (s->factor > high) s->factor = high;
        if (s->retry < retry_low) s->retry = retry_low;
        if (s->retry > retry_max) s->retry = retry_max;
    }
    s->recent_rate = s->recent_rate ? ((__u64)s->recent_rate * 3 + rate) / 4 : rate;
    bool congested = floor && (__u64)rtt*100 > (__u64)floor*p->rtt_percent + (__u64)p->slack_us*100;
    bool sparse = sent < p->min_segments;
    s->blocked = congested || sparse || !tp->snd_wnd;
    if (s->blocked) {
        s->factor = 1;
        s->retry = 1;
        s->probing = 0;
        s->wait = p->down_windows;
    } else {
        __u32 previous = s->previous_rtt;
        __u32 jitter = rtt > previous ? rtt - previous : previous - rtt;
        __u32 spacing = rtt/64 + jitter/4;
        if (loss >= p->three_bp) spacing += rtt/64;
        if (loss >= p->four_bp) spacing += rtt/64;

        if (s->factor < low) s->factor = low;
        if (s->factor > high) s->factor = high;
        if (s->retry > retry_max) s->retry = retry_max;
        if (s->probing) {
            /* Compare one dimension at a time with the previous settled
             * window. Give a more expensive train a higher hurdle. */
            bool data_trial = s->probing == 1;
            __u32 active = data_trial ? s->factor : s->retry;
            bool up = active > s->incumbent;
            __u32 extra = cost > s->base_cost ? (cost-s->base_cost)/8 : 0;
            if (extra > 12) extra = 12;
            bool cheaper = (__u64)cost * 100 <= (__u64)s->base_cost * 90;
            /* Every upward step must buy throughput, even if the following
             * sample had fewer native retransmissions and looked cheaper. */
            __u32 gain = configured ? o->up_gain_pct : 5;
            __u32 required = up ? 100 + gain + extra : cheaper ? 97 : 100;
            if ((__u64)rate*100 < (__u64)s->base_rate*required || (up && !bytes)) {
                if (data_trial) s->factor = s->incumbent;
                else s->retry = s->incumbent;
                if (totals) totals->rejected++;
            } else if (totals) {
                totals->accepted++;
            }
            s->probing = 0;
            s->wait = p->down_windows;
        } else if (s->wait) {
            s->wait--;
        } else if (rate && bytes >= 8ULL*tp->mss_cache) {
            bool capped = (__u64)tp->snd_wnd*1000 <= (__u64)rate*rtt;
            bool queued = (__s32)(tp->write_seq - tp->snd_una) > (__s32)(4*tp->mss_cache);
            /* Try the recovery path first. Allow only one outstanding trial
             * per socket, periodically testing a cheaper neighbor as well. */
            __u32 turn = s->rounds++;
            bool data_trial = retry_max <= 1 || (high > low && ((turn & 1) || repeats < 3));
            __u32 current = data_trial ? s->factor : s->retry;
            __u32 minimum = data_trial ? low : retry_low;
            __u32 maximum = data_trial ? high : retry_max;
            __u32 candidate = current;
            if (current > minimum && (turn == 0 || (turn & 2) || loss < p->low_bp || capped || !queued))
                candidate--;
            else if (current < maximum && loss >= p->two_bp && queued &&
                     !capped && (data_trial || repeats >= 3)) {
                candidate++;
            }
            if (candidate != current) {
                s->base_rate = rate;
                s->base_cost = cost;
                s->incumbent = current;
                s->probing = data_trial ? 1 : 2;
                if (data_trial) s->factor = candidate;
                else s->retry = candidate;
                if (totals) totals->probes++;
            }
        }
        s->gap = rt_gap(spacing,rtt,s->factor,data_gap_min,data_ceiling,train_pct);
        __u32 retry_span = spacing + spacing/3;
        __u32 retry_gap = s->retry > 2 ? retry_span / (s->retry - 1) : retry_span;
        s->retry_gap = rt_gap(retry_gap,rtt,s->retry,retry_gap_min,retry_ceiling,train_pct);
        s->previous_rtt = rtt;
    }
    s->settle = last != s->factor || last_retry != s->retry;
    rt_reset(s,tp,now);
}
