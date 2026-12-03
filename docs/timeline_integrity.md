# Timeline Integrity and Partial-Order Reconstruction

Builds on three DFRWS papers: "Was the clock correct?" (time anchors, 2024), "Beyond timestamps" (implicit
timing information, 2024) and the SoK on timeline-based event reconstruction (2025). NetCause implements a
small, deterministic subset. It does not reproduce those papers' tools.

## Principles
- Evidence is read-only. Results live in `integrity_runs`, `temporal_anomalies`, `clock_offsets`, `time_experiments`.
- No timestamp is altered. Estimated times are computed at display time and always shown beside the original.
- An anomaly is a reason to look closer. It is never evidence of tampering. Each explanation lists ordinary causes.
- Events with no usable timestamp get bounds from file neighbours, never an invented time.

## Checks
| Kind | Rule |
|---|---|
| order_regression | record earlier than the previous parsed record in its file by more than the tolerance, next record returns to the earlier base |
| clock_step | backward jump after which later records continue from the lower time |
| gap | a source silent longer than the threshold (minute resolution); says whether other sources kept recording |
| timezone_assumed | log has no timezone, UTC was assumed |
| normalization_mismatch | stored timestamp or timezone flag differs from a fresh parse of the raw record text (sampled) |
| cross_source_offset | two hosts disagree on the time of the same lookups by a stable amount (anchor rule below) |
| precedes_tunnel_assignment | tunnel-address traffic recorded before the VPN log assigned it, while the VPN log was recording |
| missing_timestamp | events without a timestamp (only exist in working copies) |

## Anchor conditions
1. Both events describe the same occurrence (identical domain and query type).
2. The key occurs exactly once on each host in scope. Repeats are discarded.
3. Differences cluster within 3 s of their median for at least the minimum pairs and at least 60% of candidates.
4. The result is one host's clock relative to another, including unknown forwarding delay. It is not a correction to UTC.
5. A source with no corroborating second host yields no estimate. Nothing is assumed to be an anchor.

## Partial order
Edges "A precedes B" come only from: line order in files judged reliable (no clock step, regression rate at most
0.1%), timestamp differences above the tolerance, and bounds from timestamped neighbours for ordering-only events.
Pairs with no path are unknown. Contradictory evidence forms a cycle and is reported as a conflict, not resolved.
Ordered pairs count transitive order. At most 400 events are analysed at a time.

## Experiments
`tools.time_integrity experiment` or the Time integrity page. An in-memory copy gets an offset or removed
timestamps (seeded, reproducible). Baseline and perturbed copies get the same analysis. Parameters, seed,
affected event IDs, results and a SHA-256 fingerprint of the original evidence before and after are saved.

## Limits
- One anchor rule only. One-second timestamp resolution. Tolerances are analyst settings, not validated constants.
- Syslog lines carry no year, so the raw-record check cannot verify it.
- Partial-order edges for derived events look at the nearest 50 candidates per source group.
- Gaps are not classified beyond what other sources show.