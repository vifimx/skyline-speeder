# Full-stream TCP redundancy

This optional extension sends additional copies on the configured TC egress hook. It requires the matching TC object, Python 3.11+, bpftool, iproute2 and an mq device with fq leaf queues for the controller. No kernel rebuild or client software is required on a host that already supports Skyline. The original daemon map ABI and command line remain compatible.

## Packet selection

Skyline's redundancy enable flag is the master switch. With an empty policy map or `original`, the stock first-flight byte limit applies. Fixed mode covers eligible skyline_cc TCP payloads for the entire flow. The multiplier includes the original. A separate override can select another profile when Skyline identifies a previously sent TCP byte range. Pure ACKs are skipped. SYN-ACKs with a socket qualify independently of congestion control and handshakes use at most two transmissions. The extension targets TCP. A proxy connection using skyline_cc qualifies, while QUIC uses UDP.

Each automatic connection starts at its configured minimum. With the default thresholds, a window of at least 1 s and 16 sent segments maps retransmission ratios of 2%, 8% and 16% to targets of 2x, 3x and 4x. Above the fourth threshold each additional four percentage points raises the target by one. Below 1% the target falls to the minimum. These sender-side counters include some effects of reordering. The threshold algorithm climbs one step per evaluation and descends after three lower-target windows by default.

The optional throughput probe compares newly acknowledged bytes per elapsed time in adjacent windows. Each window covers at least the configured sample time and four smoothed RTTs. It tests a neighboring multiplier, keeps an improvement above 5%, and otherwise returns to the previous level. A changing route or an application pause can affect the comparison. Both algorithms use one transmission during sparse traffic, RTT congestion or clone-failure backoff, including for retransmissions. Fixed mode keeps its selected multiplier.

## Installation and operation

Build the repository's BPF objects as described in the top-level Makefile and install the matching object and daemon through the normal Skyline deployment path. Back up the previous TC object and configuration first. The opt-in policy tools can be installed from this directory as root:

```sh
install -d /usr/local/lib/skyline-fullstream
install -m 0755 control.py fq_limit.py /usr/local/lib/skyline-fullstream/
install -m 0644 joint_config.py /usr/local/lib/skyline-fullstream/
install -m 0644 skyline-fullstream*.service skyline-fullstream.socket /etc/systemd/system/
systemctl daemon-reload
systemctl enable skyline-fullstream-boot.service
systemctl start skyline-fullstream-boot.service
systemctl enable --now skyline-fullstream.socket
/usr/local/lib/skyline-fullstream/control.py status
/usr/local/lib/skyline-fullstream/control.py fixed-3
```

An active matching TC object is required before status or apply. Reload Skyline in a maintenance window if replacing the installed object. Boot restores the policy before the daemon loads it. Arrange for `fq_limit.py boot` to run **after** your network service has configured the mq/fq layout if you use persistent queue tuning. Naming an implicit mq root can recreate its leaf queues and reset their counters and other custom leaf options. Use explicitly named existing fq leaves for live tuning on a customized host. TCP copy scheduling requires a qdisc that honors departure timestamps.

`original` restores prefix-only behavior while retaining the extension. To remove it, restore the saved TC object, reload the daemon, and disable the optional units. An upstream update can replace the patched object. Rebase and build against the new release before reinstalling. Status checks that the attached program references the pinned map and rejects an incompatible stock attachment.

## Local API and units

The root-only Unix stream socket accepts one newline-terminated JSON request. `{"op":"state"}` returns live and saved values, an optimistic revision, the master gate, reference delay in microseconds, program ID and queue capacity. To save, send `{"op":"apply","revision":"<from state>","values":{...}}` with the complete live value object. HTTP-style status 409 indicates that a fresh read is required. Writes are serialized, read back, and journaled with rollback on failure. The web site is a separate project and must authenticate writes before forwarding to this socket.

| Field | Unit and meaning |
| --- | --- |
| mode, factor | original, fixed, auto. Fixed total transmissions or automatic upper bound from 1 to 32 in this build. |
| minimum, probe | Automatic lower bound and strategy (0 for threshold tracking, 1 for acknowledged-throughput probes). |
| retrans_factor | 0 follows regular data. Values 1 through 32 select a separate total count for retransmitted data. Automatic backoff takes precedence. |
| schedules | Per-multiplier list of adjacent intervals. Key N takes N−1 pairs of [microseconds or null, RTT basis points]. A null base inherits that multiplier's spacing. A zero base starts at zero. Add 0 through 10000 basis points of the socket's smoothed RTT. |
| gap2_us, gap3_us, gap4_us | Adjacent-copy spacing in microseconds. Zero sends immediately. Null inherits the daemon reference delay, divided by 1, 3 or 6 respectively. Divided values of at least 1 ms are rounded down to whole milliseconds. With a 10 ms reference the default positions are 10 ms, 3/6 ms, and 1/2/3 ms. |
| low_bp, two_bp, three_bp, four_bp | Retransmission thresholds in basis points. 100 means 1%. |
| sample_ms, sparse_ms, min_segments | Shortest evaluation interval, sparse-flow deadline, and minimum sample size. |
| down_windows | Consecutive lower-target windows before reducing one level. |
| rtt_percent, slack_us | Relative RTT ceiling and additive allowance in microseconds. |
| backoff_ms | Cooldown after a local clone failure. |
| fq_limit | Per-flow skb queue capacity per fq leaf, bounded by the smallest total leaf packet limit. |
| channels | Number of active combined RX/TX queue pairs as reported by ethtool. Writes need driver support and an mq/fq layout. More hardware queues primarily distribute multiple flows. A qdisc may retain dormant leaves after reducing the active channel count. |

State also reports `level_bytes` and `level_clock`. Subtract observations for the same program ID to see which factors actually carried traffic. Counters represent eligible original skb bytes across the interface, including TCP retransmissions and excluding injected copies. Traffic counters are outside the configuration revision so normal data transfer cannot invalidate an edit.

For example, `"schedules":{"3":[[3000,250],[7000,0]]}` at a 200 ms smoothed RTT requests departures at 0, 8 and 15 ms. Delays are cumulative and fq schedules the departures subject to its horizon, queue capacity and available link bandwidth. Without a per-copy override, the default gap for N ≥ 3 is the reference delay divided by N(N−1)/2, rounded down to whole milliseconds when at least 1 ms. The 2x through 4x profiles can also inherit their configured uniform spacing.

`sky_multi_v2` publishes the complete policy in one hash update. Upgrade the controller and TC object together. The controller imports an existing JSON policy with its previous thresholds and spacing, and supplies defaults for the new fields. The compiled bounded loop permits up to 31 extra copies. `multi_levels` counts eligible original skb bytes by selected factor and `multi_brakes` counts local automatic backoffs. Existing redundancy counters count clone submissions and local helper failures. Measure delivered application bytes at the client to compare configurations.

## Joint per-route tuning

Install `joint_config.py` and `joint_worker.py` alongside `control.py`, install
`skyline-joint.service` in the system unit directory, then run
`systemctl daemon-reload` and `systemctl enable --now skyline-joint.service`.
Use a matching TC object containing `joint_actions`. After checking status, select
`joint` in the site or run `control.py joint`. Existing modes and saved legacy policies
remain supported. Boot restores the global mode and settings. The worker discovers
the attached program and starts with fresh socket cookies after a restart.

Joint mode applies to eligible TCP data on Skyline sockets. The worker samples the
sender's established Internet sockets once per second using inet_diag via ss.
A socket cookie identifies a connection to both inet_diag and TC. Only active data
senders participate in the concurrent-flow count for a peer. The worker installs a
time-limited action for each eligible cookie. Each action specifies independent
normal and retransmitted total counts and uniform adjacent gaps, even at equal
counts. The first data before classification, stale or absent decisions, excessive
RTT inflation and local failure backoff use one transmission. SYN handling follows
the existing handshake policy. No per-packet database or network lookups occur.

The four candidate lists under `learning` accept independent sorted values. A
singleton locks one coordinate. Counts include the original (1–32); spacings are
milliseconds (0–1000, one microsecond resolution). The selector seeds single and
concurrent senders separately, projected onto permitted candidates. It scores
sampled actions by a recency-weighted mean log reward, shrinks sparse estimates
toward the context average and occasionally tests a neighboring coordinate using
an upper-confidence bonus. IP group, region/operator, local time slot, prior
retransmitted-byte ratio and prior acknowledged rate affect historical weights.
The reward combines acknowledged payload throughput and a low percentile of
one-second samples. Single flows separate small advertised windows (up to `small_window_mib`, default 9 MiB) from larger ones. The small-window seed is 4/4 copies with 3 ms spacing. After a new local backoff or substantial RTT protection the worker holds a conservative in-range candidate for `recovery_windows` evaluations (default two). The kernel cooldown still takes priority. Newly triggered protection contributes a throughput penalty, while inherited cooldowns, short transition windows and severely buffer-limited observations remain diagnostic. Sender retransmitted bytes can include reordering. A transport
window is not an end-to-end application benchmark.

By default logs are local and private, retained for seven days and at most
100000 samples. A periodic purge enforces both limits; setting retention to zero
clears stored history and disables disk learning. Keep the directory
`/var/lib/skyline-joint` private, including its SQLite WAL and HMAC key. Address
and subnet groups store keyed identifiers (IPv4 /24, IPv6 /56); group-only mode
omits that identifier. Optional keep_rules override the retention period by private peer identifier, region or operator, with the most specific matching rule first. Global zero disables every group. Older entries expire according to the retention policy.
Each logged window links to a saved configuration snapshot. The revision includes
the persisted Skyline, copy policy and fq settings, so unrelated configurations do
not train each other. Changing log limits or candidate lists reuses compatible observations; excluded actions are filtered before selection. Availability and effective setting adoption are reported by
the worker heartbeat. `joint_status.flows` contains kernel action readback and
separate counts of bytes that actually used each branch. No traffic produces no
effective sample. The evidence is an egress decision, not a count of delivered
duplicate packets.

Optional offline labels require Python maxminddb. Set `SKYLINE_GEO_DB` to a local
City MMDB and `SKYLINE_ISP_DB` to a local ASN/operator MMDB in a systemd drop-in.
Missing labels fall back to `?`. User-supplied CIDR rules override either database
using longest-prefix matching. No visitor address is sent to an external service.
Use an IANA time zone for grouping. The socket bridge also supports `op: history`
with a text filter and exclusive row cursor, or a configuration revision for snapshot
lookup. Switch to an existing fixed/auto policy to leave joint mode immediately.
