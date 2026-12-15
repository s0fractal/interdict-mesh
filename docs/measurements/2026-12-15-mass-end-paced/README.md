# A mass end of claims in a full table, and lease records at their bound (2026-12-15)

Serves G1's obligations `d1ec9f31` (a tick that ends many claims at once in a full table stays within
S7, 0.5 s) and `d657aaaf744a` (lease records at their bound in a running node).

**In short.**
- **The pacer of #114 holds the mass end.** About 70 000 targets came due at A in 17 seconds with its
  table full (65 536 applied, 196 608 pending); 4 096 were settled a tick, the backlog peaked at 20 375
  and emptied in 18 ticks, about 0.2 s each. The same workload took a tick to 0.811 s before the pacer
  ([r3 of 2026-12-07](../2026-12-07-records-at-their-bounds/README.md), section 5).
- **What still crossed S7 was the node's own digest, not the mass end.** Every 16 s the node hashes
  its own shared claims under the table lock. With 65 536 of them that tick took 0.30 s at A and up to
  0.50 s at B (r5), and where it met a tick that also copies the state the sum passed S7: 0.555 s at A
  in r4. `observes` made several map lookups per claim to say "no" where no source observes; it now
  answers at once. Alone, the digest of 65 536 claims went from 36 ms to 12 ms, with the same value.
- **With that (r6) every tick of both nodes stayed within S7:** at most 0.440 s at A and 0.218 s at B,
  against 0.555 s and 0.897 s on the same workload without it (r4).
- **Lease records reached their bound in a running node:** A held 262 144 for 669 of r5's samples,
  one a second, from 1 054 s on. No tick of A there was longer than 0.261 s.
- **Found on the way: a full kernel map filled the disk.** Every refused insert logged its own ERROR
  line, 506 MB of A's node log in r4. It is now one line per 10 s with the count held back; each refusal
  keeps its signed event (`BLOCK_PENDING`). r6's build does not have this change.

## Method

`run-mesh.sh` of 2026-12-04, two nodes on one host, 1 800 s each, with `gauges.py` beside it
(both nodes' ticks and bound gauges of #114 and #115, once a second) and `perf record -F 99` on A (r4, r5) or on
both nodes (r6):

```
sudo env CHURN_AT=20000 docs/measurements/2026-12-04-mesh-share-and-reasons/run-mesh.sh target/release/orchestrator OUT 1800 16 none retract     # r4, r6
sudo env CHURN_AT=20000 docs/measurements/2026-12-04-mesh-share-and-reasons/run-mesh.sh target/release/orchestrator OUT 1800 16 retract retract  # r5
```

Builds: r4 and r5 `ed109d8a83f8` (main), r6 `8313ba057d90` (main and the `observes` change). Host: the
reference VM `sokol-lab` (Lima vz, aarch64, 10 vCPU, 16 GiB), the runs' memory held to 8 GiB (9 GiB in r6).

## Ticks

`interdict_tick_seconds`, one sample a second and node; "longest" is `interdict_tick_seconds_max`.

| | A, r4 | A, r6 | B, r4 | B, r6 | A, r5 | B, r5 |
|---|---|---|---|---|---|---|
| longest | **0.555 s** | 0.440 s | **0.897 s** | 0.218 s | 0.278 s | **0.501 s** |
| samples over 0.25 s | 75 | 15 | 30 | 0 | 10 | 35 |
| p99 of samples | 0.370 s | 0.214 s | 0.379 s | 0.146 s | | |
| largest settle backlog | 19 866 | 20 375 | 12 766 | 15 179 | 19 518 | 22 366 |

A's longest tick in r6 (109 s, the table still filling) is again a digest on a tick that copies the state.

## What the tick of a mass end is made of

A's main thread used 3.85 s of CPU in the 18 s of r6's mass end. The named samples are mostly the copy of the
state taken under the lock (`take_persisted_unsorted`): string comparisons of the sort of own claims (`memcmp`, 18%
and more), copying and hex. Settling 4 096 targets does not stand out. Such a copy is made on every tick that
changes the table, so a full table that keeps changing holds its tick near 0.18 s, mass end or not (RUNBOOK names
about 0.2 s). That is now the largest part of a tick; sorting the claims off the lock is the lead.

## Not covered

- One run each. r4 began while a local model was loaded on the Mac that hosts the VM; r6 did not check for
  one. The 16 s period and the profile, not the difference of two runs, name the cause.
- B's 0.897 s in r4 was not profiled. B's slow ticks in r5 come 16 s apart, as A's do, and r6 has none.
- A node with a source in observe still takes the long path in `observes` for every own claim.
- A target whose turn has not come stays blocked after its claims end: here up to about five ticks
  (20 375 of backlog at 4 096 a tick).
- 23% of the samples in the mass end have no symbol.
- Three or more nodes; a NIC in native XDP mode.

## Files

`rN-gauges.csv`, and per run what earlier measurements keep (`final-metrics.txt`, `state-summary.json`,
`driven/`, `sampled/`, `counters.csv`). The profiles, node logs, event logs and state files were not kept.
