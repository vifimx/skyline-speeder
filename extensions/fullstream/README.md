# Full-stream TCP redundancy

This optional extension sends additional copies on the configured TC egress hook. It requires the matching TC object, Python 3.11+, bpftool, iproute2 and an mq device with fq leaf queues for the controller. No kernel rebuild or client software is required on a host that already supports Skyline. The original daemon map ABI and command line remain compatible.

## Packet selection

Skyline's redundancy enable flag is the master switch. With an empty policy map or `original`, the stock first-flight byte limit applies. Fixed mode applies to eligible skyline_cc TCP data including retransmissions for the entire flow. The multiplier counts the original packet. Pure ACKs are skipped. As in stock Skyline, SYN-ACKs with a socket qualify independently of congestion control. Auto mode sends two handshake copies and starts data at one copy. UDP/QUIC and other established congestion-control flows are outside this policy.

Each socket's automatic state is keyed by its kernel cookie. Defaults evaluate after 1 s and at least 16 sent data segments. The ratio is delta total retransmissions divided by delta data segments sent, a sender-side signal that can include reordering. Targets are 2x at 2%, 3x at 8%, 4x at 16%, and 1x below 1%. Between 1% and 2% retain the current level. Rise by one level per window and fall one level after three lower-target windows. Return to 1x when a 4 s sparse window has too few samples or smoothed RTT exceeds 150% of minimum RTT plus 20 ms. A local clone failure cools that socket down for 10 s. Fixed mode keeps the requested factor even on clone failure. Extra traffic can worsen congestion.

## Installation and operation

Build the repository's BPF objects as described in the top-level Makefile and install the matching object and daemon through the normal Skyline deployment path. Back up the previous TC object and configuration first. The opt-in policy tools can be installed from this directory as root:

```sh
install -d /usr/local/lib/skyline-fullstream
install -m 0755 control.py fq_limit.py /usr/local/lib/skyline-fullstream/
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
| mode, factor | original, fixed, auto. Fixed total copies or automatic upper bound from 1 to 4. |
| gap2_us, gap3_us, gap4_us | Adjacent-copy spacing in microseconds. Zero sends immediately. Null inherits the daemon reference delay, divided by 1, 3 or 6 respectively. Divided values of at least 1 ms are rounded down to whole milliseconds. With a 10 ms reference the default positions are 10 ms, 3/6 ms, and 1/2/3 ms. |
| low_bp, two_bp, three_bp, four_bp | Retransmission thresholds in basis points. 100 means 1%. |
| sample_ms, sparse_ms, min_segments | Shortest evaluation interval, sparse-flow deadline, and minimum sample size. |
| down_windows | Consecutive lower-target windows before reducing one level. |
| rtt_percent, slack_us | Relative RTT ceiling and additive allowance in microseconds. |
| backoff_ms | Cooldown after a local clone failure. |
| fq_limit | Per-flow skb queue capacity per fq leaf, bounded by the smallest total leaf packet limit. |

`sky_multi_v1` is a single-entry pinned hash map. One replacement publishes the complete 16-word policy. `multi_levels` counts eligible original skb bytes by selected factor and `multi_brakes` counts local automatic backoffs. Existing redundancy counters count clone submissions and local helper failures. Actual delivery requires client-side measurement.
