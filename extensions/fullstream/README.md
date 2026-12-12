# Full-stream TCP redundancy

This optional extension sends additional copies on the configured TC egress hook. It requires the matching TC object, Python 3.11+, bpftool, iproute2 and an mq device with fq leaf queues for the controller. No kernel rebuild or client software is required on a host that already supports Skyline. The original daemon map ABI and command line remain compatible.

## Packet selection

Skyline's redundancy enable flag is the master switch. With an empty policy map or `original`, the stock first-flight byte limit applies. Fixed mode covers eligible skyline_cc TCP payloads for the entire flow. The multiplier includes the original. A separate override can select another profile when Skyline identifies a previously sent TCP byte range. Pure ACKs are skipped. SYN-ACKs with a socket qualify independently of congestion control and handshakes use at most two transmissions. The extension targets TCP. A proxy connection using skyline_cc qualifies, while QUIC uses UDP.

Without a matching startup rule, an automatic connection starts at its configured minimum. With the default thresholds, a window of at least 1 s and 16 sent segments maps retransmission ratios of 2%, 8% and 16% to targets of 2x, 3x and 4x. Above the fourth threshold each additional four percentage points raises the target by one. Below 1% the target falls to the minimum. These sender-side counters include some effects of reordering. The threshold algorithm climbs one step per evaluation and descends after three lower-target windows by default.

The optional throughput probe compares newly acknowledged bytes per elapsed time in adjacent windows. Each window covers at least the configured sample time and four smoothed RTTs. It tests a neighboring multiplier, keeps an improvement above 5%, and otherwise returns to the previous level. A changing route or an application pause can affect the comparison. Both algorithms use one transmission during sparse traffic, RTT congestion or clone-failure backoff, including for retransmissions. Fixed mode keeps its selected multiplier.

## Installation and operation

Build the repository's BPF objects as described in the top-level Makefile and install the matching object and daemon through the normal Skyline deployment path. Back up the previous TC object and configuration first. The opt-in policy tools can be installed from this directory as root:

```sh
install -d /usr/local/lib/skyline-fullstream
install -m 0755 control.py fq_limit.py routes.py install_prefix_catalog.py /usr/local/lib/skyline-fullstream/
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
| minimum, probe | Automatic lower bound and strategy (0 for threshold tracking, 1 for acknowledged-throughput probes, 2 for real-time traffic-aware control). |
| retrans_factor | In fixed and legacy automatic modes, 0 follows ordinary data and 1–32 select a total count. In real-time auto, 0 shares the ordinary ceiling and a positive value sets an independent retry ceiling. Automatic backoff takes precedence. |
| schedules | Per-multiplier list of adjacent intervals. Key N takes N−1 pairs of [microseconds or null, RTT basis points]. A null base inherits that multiplier's spacing. A zero base starts at zero. Add 0 through 10000 basis points of the socket's smoothed RTT. |
| gap2_us, gap3_us, gap4_us | Adjacent-copy spacing in microseconds. Zero sends immediately. Null inherits the daemon reference delay, divided by 1, 3 or 6 respectively. Divided values of at least 1 ms are rounded down to whole milliseconds. With a 10 ms reference the default positions are 10 ms, 3/6 ms, and 1/2/3 ms. |
| low_bp, two_bp, three_bp, four_bp | Retransmission thresholds in basis points. 100 means 1%. |
| sample_ms, sparse_ms, min_segments | Shortest evaluation interval, sparse-flow deadline, and minimum sample size. |
| down_windows | Consecutive lower-target windows for threshold tracking or cooldown windows between real-time trials. |
| rtt_percent, slack_us | Relative RTT ceiling and additive allowance in microseconds. |
| backoff_ms | Cooldown after a local clone failure. |
| rt_data_gap_min_us, rt_retry_gap_min_us, rt_data_gap_max_us, rt_retry_gap_max_us | Independent lower and upper bounds on adjacent ordinary or retry copies in microseconds. Minimum defaults to zero. Null maximum inherits the daemon reference. The RTT budget and the inherited ceiling can further shorten the interval. |
| rt_train_rtt_pct | Maximum span from original to last copy as a percentage of smoothed RTT, 1–100, default 25. With no RTT estimate yet, the time ceilings apply. Both limits also apply to rule-selected startup gaps. |
| rt_retry_minimum | Minimum retry count on a single bulk flow, 1–32, default 1, subject to the effective retry ceiling. Safety backoff and parallel caps may reduce it. |
| rt_up_gain_pct | Minimum measured ACK throughput gain to keep an extra copy, 0–100%, default 5. An increase in bytes offered per acknowledged byte adds up to 12 more percentage points. |
| rt_parallel_data_cap, rt_parallel_retry_cap | Per-class limits during concurrent bulk transfers, 0–32, defaults 1 and 2. Zero shares the global ceiling. A parallel cap takes priority over a larger single-flow floor. Retry probes on concurrent flows require high retransmissions and collapsing ACK progress. |
| fq_limit | Per-flow skb queue capacity per fq leaf, bounded by the smallest total leaf packet limit. |
| channels | Number of active combined RX/TX queue pairs as reported by ethtool. Writes need driver support and an mq/fq layout. More hardware queues primarily distribute multiple flows. A qdisc may retain dormant leaves after reducing the active channel count. |

State also reports `level_bytes` and `level_clock`. Subtract observations for the same program ID to see which factors actually carried traffic. Counters represent eligible original skb bytes across the interface, including TCP retransmissions and excluding injected copies. Traffic counters are outside the configuration revision so normal data transfer cannot invalidate an edit.

`copy_bytes_total` counts skb bytes in successfully submitted copies in every mode. Read two samples with the same `copy_counter_id` for a transfer interval. `interface_tx_bytes` is the configured interface's transmit counter and includes concurrent traffic and native retransmissions. The copy counter measures local submissions, so downstream drops can affect comparisons with driver counters. Missing counters are null. `routes_generation` identifies the active rule set.

For example, `"schedules":{"3":[[3000,250],[7000,0]]}` at a 200 ms smoothed RTT requests departures at 0, 8 and 15 ms. Delays are cumulative and fq schedules the departures subject to its horizon, queue capacity and available link bandwidth. Without a per-copy override, the default gap for N ≥ 3 is the reference delay divided by N(N−1)/2, rounded down to whole milliseconds when at least 1 ms. The 2x through 4x profiles can also inherit their configured uniform spacing.

`sky_multi_v2` publishes the complete policy in one hash update. Upgrade the controller and TC object together. The controller imports an existing JSON policy with its previous thresholds and spacing, and supplies defaults for the new fields. The compiled bounded loop permits up to 31 extra copies. `multi_levels` counts eligible original skb bytes by selected factor and `multi_brakes` counts local automatic backoffs. Existing redundancy counters count clone submissions and local helper failures. Measure delivered application bytes at the client to compare configurations.

## Real-time automatic mode

Set `mode=auto` and `probe=2` in the complete policy. Start with minimum 1, a data ceiling of 2, and retry ceiling 0 to use the same ceiling. A positive retry ceiling is independent. The controller reads ACKed payload, TCP retransmissions, data segments, receive window, pending data and RTT. It compares one neighboring data or retry multiplier at a time over at least four smoothed RTTs, dropping one RTT of feedback after changing levels. The acceptance threshold accounts for the amount offered to TC per acknowledged byte, including TCP retransmissions and submitted copies. A cheaper setting is periodically retested. RTT variation and retransmission pressure determine the spacing. The retry train spreads its copies within a separate delay budget.

Real-time settings appear in status when `rt_options_supported` is true. Existing pinned policy maps keep their size. The version-tagged options use the unused scheduling row for a single transmission. A map written by an earlier controller loads with the documented defaults. Increasing a multiplier requires a throughput gain even if the candidate had fewer native retransmissions. A downward probe can trade up to 3% throughput for a reduction of at least 10% in offered bytes per acknowledged byte. This feedback uses server TCP counters. Confirm both delivered rate and total traffic with complete client downloads.

Concurrent bulk transfers to the same peer and local service are detected from recent ACK progress on distinct sockets. While several streams keep the path busy, the parallel caps apply and a collapsing ACK rate may trigger a limited recovery probe. Sparse samples, zero receive window, excess RTT or a local clone failure reduce the allowance. A socket's observation state expires with the socket. Shared concurrency counters use expiring cookie slots. No history database or sampling service is required. The site shows aggregate submitted copies and their planned gaps. Verify end-to-end useful rate and actual interface bytes on your own route.

## Per-region, carrier and time rules

The optional rules live in `/etc/skyline-speeder/routes.json`. They apply at the first eligible TCP payload. Fixed mode uses the resolved counts and gaps throughout that connection. Real-time automatic mode (probe 2) uses them as initial values within its configured limits. The legacy thresholds and throughput strategies (probe 0 and 1) use global settings throughout. Status reports whether the current mode can consume an active rule in `routes_current`. Prefix-only mode keeps its standard behavior. Changes to enabled rules take effect on fresh connections. Switching rules off restores global fixed behavior. The master redundancy switch applies to all modes.

For each field the order from lowest to highest priority is global policy, default rule, region, carrier, then region plus carrier. A rule can apply to both modes, only fixed, or only automatic. Within a geographic scope, shared values are followed by mode-specific values. An automatic-only default can seed new sockets while preserving manual presets. The status fields `routes_auto` and `routes_fixed` report which modes have active rules. A fixed transfer skips route lookup and per-socket rule storage when every rule applies only to automatic mode. Within each scope and mode an all-day rule applies first, followed by matching times from broadest to narrowest. An empty value inherits. An explicit zero in a fixed rule schedules an immediate copy. Real-time seeds observe the per-class gap floor, ceiling and total-train RTT budget. A fixed rule gap supersedes that packet class's manual spacing schedule. When a fixed count changes and no gap was supplied, the corresponding global multiplier schedule applies. Automatic gaps revert to live estimation after startup. Time uses Beijing time (UTC+8), Monday through Sunday, start inclusive and end exclusive. Overnight windows belong to the starting day. Within a scope, disjoint windows and proper subwindows are valid. Partial overlaps and duplicates give a validation error.

Use the site's rule editor and preview, or send `route-state`, `route-preview` and `route-apply` to the local bridge. Writes require the current revision. The boot unit restores the rules and the pinned maps. The loader builds an inactive map bank before switching new connections to it. The rules run on the server without per-connection database writes or an online address lookup.

Run `install_prefix_catalog.py` once to install the on-demand offline address catalogs. Domestic provinces come from [metowolf/iplist](https://github.com/metowolf/iplist/tree/master/data/cncity) and domestic carriers from [gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip/tree/ip-lists). Outside mainland China, [ipverse/country-ip-blocks](https://github.com/ipverse/country-ip-blocks) supplies IPv4 and IPv6 country and territory prefixes from the regional registries. The editor accepts localized country names and ISO two-letter codes. These labels identify the registered network of the TCP peer. VPN exits, anycast sites and roaming users can have a different physical location.

Each install records exact source commits. Use `install_prefix_catalog.py --countries-only` to add or update the global catalog alongside existing domestic data. An archive from a pinned ipverse commit can be passed via `--country-archive <file.zip>` for offline installation. Refresh the catalogs and reapply the rules to adopt a newer version. The country index is local, read-only during use, and contains published prefixes only. The kernel receives prefixes for the selected labels and any narrower exclusions needed to preserve longest-prefix matching. Each dimension resolves independently. Manual CIDRs take precedence on identical prefixes.

When migrating from the retired learner, stop and disable its separate service before upgrading the controller. On boot the new controller strips retired learning settings and converts an old learning-only mode to fixed one copy. The optional catalog and the rule file hold configuration. Neither requires an IP history or an identity key.
