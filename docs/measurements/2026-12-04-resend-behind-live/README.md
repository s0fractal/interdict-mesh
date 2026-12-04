# A whole-table resend behind live claims, a digest among them (2026-12-04)

Serves G1's obligation `94fe5b469c89`: with a node's whole table full and its peer churning,
the node's view of that peer matches the peer's digest, so no digest asks for a whole table that
cannot change it. [The measurement before](../2026-12-04-mesh-share-and-reasons/README.md) (r8)
found the view about 104 ids larger than the digest through every snapshot, and 25 whole tables
in 370 s. It did not find the cause.

**In short.**
- **The cause was the transport, not the table.**
  - A snapshot of B's share (196 592 claims) is about 525 frames, some 58 MiB. A peer reads 4 MiB/s
    after a 32 MiB burst (ADR-0013), so a snapshot takes seconds.
  - In the urgent queue (256 frames) it kept the queue full the whole time. Every live claim and
    retraction B sent meanwhile was dropped: 155 479 urgent broadcasts at B in r8, about 48 a
    second through the hold. The measurement before read only A's count and said "no broadcast
    was dropped in the hold". That was wrong for B.
  - A lost retraction of a claim A had refused left a stale refused id. The snapshot's retraction
    list was taken before the loss and did not carry it. So the next digest differed, and the next
    snapshot dropped more.
- **Two more orderings made a digest differ once nothing was dropped.**
  - The digest rode the background queue, so live claims sent after it overtook it.
  - It was hashed and queued after the table lock was released, so claims changed in between
    went first.
- **The fix (r15):**
  - a snapshot goes in the background queue, behind live claims, and its sender waits for room;
  - a digest goes in the urgent queue with the live claims, hashed and queued under the table
    lock.

  With B churning against A's full table, A's view differed from B's digest once, 17 s after
  B's table filled, and not in the 280 s after. B sent 3 whole tables in all, the last at 110 s
  (25 in r8, the last at 376 s); it dropped no live broadcast from 120 s to the end.
- **Not shown:** that S7 holds. B's longest tick crossed 500 ms in r10, r12 and r14 (0.62 s,
  0.61 s, 0.80 s), on builds with and without these changes; in r15 it was 0.48 s. That goes to
  the RC-2 campaign `48d8c59b9677` with the 0.705 s of the measurement before.

**Host and workload.** As before:
- the reference VM `sokol-lab`;
- both nodes on one host;
- the runner `../2026-12-04-mesh-share-and-reasons/run-mesh.sh` with a 300 s hold, 16 connections,
  A's churn `none` and B's `retract` (r8's workload).

```
sudo docs/measurements/2026-12-04-mesh-share-and-reasons/run-mesh.sh target/release/orchestrator OUT 300 16 none retract
```

## 1. Runs

Each run is one build of this branch, in order. B's table was full at 88 s, and the hold ran to
386 s. The counts are from `counters.csv`: the run's total and when the last one came.

| Run | Build | Change | A: digest mismatches (last at) | B: whole tables sent (last at) | B: live broadcasts dropped, 120 s to the end |
|---|---|---|---|---|---|
| r8 (before) | `18262a54` | none | 22 (381 s) | 24 (376 s) | 12 970 |
| r10 | `ada5cbb7` | a snapshot fills at most half the urgent queue | 24 (376 s) | 1 (0 s), 25 failed part way | 743 |
| r11 | `6a61b613` | a snapshot goes in the background queue | 11 (356 s) | 12 (361 s) | 0 |
| r12 | `9f662443` | r11, and a digest goes in the urgent queue | 8 (341 s) | 9 (346 s) | 0 |
| r13 | `9f662443-dirty` | r12, the digest hashed and queued under the lock as it was (`r13-digest-under-lock.patch`) | 4 (95 s) | 6 (120 s) | 0 |
| r14 | `1768f302` | r12, hashed under the lock over borrowed ids, queued after it | 6 (391 s) | 7 (391 s) | 0 |
| r15 | `d07d2c3b` | r14, queued under the lock too | 1 (105 s) | 3 (110 s) | 0 |
| r16 | `df18e573` | r15, and no digest while an own publication is in flight (review of #99, F1) | 4 (110 s) | 5 (126 s) | 0 |

- **r10, rejected.** It left half the urgent queue free while a snapshot was sent
  (`r10-half-queue.patch`). The paced link kept the queue half full for 2 s at a time, so every
  snapshot after the first failed part way. B sent 25, none whole, and A's view was never
  repaired.
- **r11.** Live claims no longer waited behind a snapshot, so none was dropped. A's view still
  differed about every third digest. A digest in the background queue was overtaken by live
  claims sent after it whenever the link was paced, as it was after each snapshot.
- **r12.** The digest now travelled with the live claims. A's view still differed about once in
  40 s. The tick took the ids under the lock, but hashed and queued them in a task of its own,
  and claims changed in between were queued first. Live broadcasts are queued after the table
  lock is released (IPC, `ipc.rs`).
- **r13** was a diagnostic build that hashed and queued the digest under the lock. The last
  mismatch came 7 s after B's table filled, and none in the 290 s after.
- **r14.** Hashing under the lock but queueing after it was not enough. Sealing the digest left
  room for live claims to go first.
- **r15** is the form on this branch. Its one mismatch came 17 s after B's table filled, and none
  in the 280 s after.

## 2. What it costs

| Run | A: tick max | B: tick max | B: signal round trip p99.9 | B: retraction round trip p99 / max |
|---|---|---|---|---|
| r8 (before) | 0.217 s | 0.359 s | | |
| r11 | 0.208 s | 0.371 s | 0.124 s | 0.675 / 0.830 s |
| r12 | 0.216 s | 0.611 s | 0.228 s | 0.617 / 0.694 s |
| r13 | 0.218 s | 0.406 s | 0.322 s | 0.623 / 0.790 s |
| r14 | 0.340 s | 0.798 s | 0.259 s | 0.645 / 0.808 s |
| r15 | 0.241 s | 0.482 s | 0.202 s | 0.875 / 1.177 s |
| r16 | 0.302 s | 0.498 s | 0.207 s | 0.690 / 0.978 s |

- **The lock.** It is now held while B hashes its own ids (196 592 borrowed, not copied) and
  queues the digest, once per 15 s. One run each cannot separate that from the noise. B's longest
  tick ranged from 0.37 s to 0.80 s across builds that do not hash under the lock (r11, r12, r14
  queues after it) and builds that do. B's retraction round trips wait for the state write
  (ADR-4). r15's tail (1.18 s) is the longest here, against 0.69 to 0.83 s in r11 to r14.
- **The background class.** Telemetry and alerts sent while a snapshot streams are dropped: the
  waiting snapshot takes each freed slot first. B dropped 1 to 12 in these runs
  (`interdict_mesh_broadcasts_dropped_total{class="bulk"}`).

## 3. Not covered

- One run per build. The claim rests on r15 and the diagnostic r13, which agree.
- r7 (a full share at rest) and r9 (churn with no table full) were not rerun on these builds.
  Neither involved a snapshot after the fill.
- Three or more nodes, and a link that drops frames, were not measured.
- **After these runs**, the review of #99 (F1) found one more order r15 left open. A decision or
  retraction waiting for the registry lock had already changed the table, so a tick in that
  window could queue a digest that named it before it was queued. The fix: such a publication is
  marked in flight, and the tick then sends no digest (ADR-0013, amendment 2026-12-04). r16 in
  the tables above is the run on that build. A's view differed 4 times up to 22 s after B's
  table filled, and B's last whole table went at 126 s; none came in the 260 s after. B's longest
  tick was 0.498 s, just under S7, and its retraction round trip reached 0.98 s. One run, so it
  shows that the mark does not starve the digest under this churn, not that it lowers the count.

## Files

- `rN/version.txt`, `rN/state-files.txt`, `rN/counters.csv`: as in the measurement before.
- `rN/{a,b}/final-metrics.txt`, `rN/{a,b}/state-summary.json`, `rN/{a,b}/driven/`,
  `rN/a/sampled/samples.csv`.
- `r10-half-queue.patch`: the rejected variant of r10.
- `r13-digest-under-lock.patch`: the diagnostic change of r13 (against `9f662443`).

The nodes' logs and audit logs were not kept. B's log recorded snapshots that failed part way
("queue stayed half full for 2 s" in r10, "queue stayed full for 2 s" after): 25 in r10, 2 in
r11, at most 1 in r12 to r15.
