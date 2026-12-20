# A mass end of claims in a full table, and lease records at their bound (2026-12-15)

Serves G1's obligations `7b111fe72f16` (room freed in a full table), `d6418acc1f18` (every known claim ending in one tick), `e4207c0d9ff4` (a full share until room frees), `d1ec9f31` (a tick that ends many claims at once in a full table stays within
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
- **Most of what was left was the sort of the state copy under the lock.** The writer now sorts the
  claims. The same workload (r7): at most 0.254 s at A and 0.086 s at B, and a tick of the mass end at A
  went from 0.19 s to 0.11 s (medians).
- **Lease records reached their bound in a running node:** A held 262 144 for 669 of r5's samples,
  one a second, from 1 054 s on. No tick of A there was longer than 0.261 s.
- **Found on the way: full tables filled the disk.** Every refusal logged its own line, 506 MB of A's
  node log in r4. A refused kernel insert, a claim refused because
  the table is full and a peer's claim refused for the same or because its share is full now log one line
  per 10 s each, with the count held back; a refused detection keeps its signed event (`BLOCK_PENDING`,
  `BLOCK_REFUSED`). r7 had the first of these only and still wrote 399 MB, mostly claims refused for a full
  table. With the second and third (r8, four minutes of the same fill, build `fdfed3d471ad`) A logged 14
  lines for its 268 245 refused detections and 20 MB in all, nearly all of it blocks put in force; the
  share-full line came after r8 and has only its unit test.

- **65 536 enforced blocks that end in one tick** (2026-12-20, below): that tick took 0.632 s, over S7, about
  0.25 s of it waiting for the table's lock. The tick now asks for the lock twice instead of five times and leaves the digest to a
  later tick when it is already long: 0.366 s.
- **A freed table stood empty while live claims waited** (r13): the tick took in 256 a second. It now takes in what the kernel
  accepts, and in the same workload both tables are full in every sample while live claims wait (r19).
- **Refused claims come in once room frees, and the nodes agree again** (r15).

## Method

`run-mesh.sh` of 2026-12-04, two nodes on one host, 1 800 s each, with `gauges.py` beside it
(both nodes' ticks and bound gauges of #114 and #115, once a second) and `perf record -F 99` on A (r4, r5) or on
both nodes (r6); r7 ran without `perf`:

```
sudo env CHURN_AT=20000 docs/measurements/2026-12-04-mesh-share-and-reasons/run-mesh.sh target/release/orchestrator OUT 1800 16 none retract     # r4, r6, r7
sudo env CHURN_AT=20000 docs/measurements/2026-12-04-mesh-share-and-reasons/run-mesh.sh target/release/orchestrator OUT 1800 16 retract retract  # r5
```

Builds: r4 and r5 `ed109d8a83f8` (main); r6 `8313ba057d90` (main and the `observes` change); r7
`f34bf6ab5772` (r6's, the writer's sort and the first log gate). Host: the reference VM `sokol-lab` (Lima vz,
aarch64, 10 vCPU, 16 GiB), the runs' memory held to 8 GiB (9 GiB in r6).

## Ticks

`interdict_tick_seconds`, one sample a second and node; "longest" is `interdict_tick_seconds_max`.

| | A, r4 | A, r6 | A, r7 | B, r4 | B, r6 | B, r7 | A, r5 | B, r5 |
|---|---|---|---|---|---|---|---|---|
| longest | **0.555 s** | 0.440 s | 0.254 s | **0.897 s** | 0.218 s | 0.086 s | 0.278 s | **0.501 s** |
| samples over 0.25 s | 75 | 15 | 1 | 30 | 0 | 0 | 10 | 35 |
| p99 of samples | 0.370 s | 0.214 s | 0.159 s | 0.379 s | 0.146 s | 0.067 s | | |
| largest settle backlog | 19 866 | 20 375 | 21 422 | 12 766 | 15 179 | 22 850 | 19 518 | 22 366 |
| median tick with a backlog | 0.164 s | 0.194 s | 0.109 s | 0.038 s | 0.038 s | 0.033 s | 0.051 s | 0.030 s |

A's longest tick in r6 (109 s, the table still filling) is again a digest on a tick that copies the state.

## What the tick of a mass end is made of

A's main thread used 3.85 s of CPU in the 18 s of r6's mass end. The named samples are mostly the copy of the
state taken under the lock (`take_persisted_unsorted`): string comparisons of the sort of own claims (`memcmp`, 18%
and more), copying and hex. Settling 4 096 targets does not stand out. Such a copy is made on every tick that
changes the table, so a full table that keeps changing pays it mass end or not.

The sort needs no lock, so the writer does it (`Persisted::sort`). `measure_memory_at_all_bounds`
(262 144 own claims, 512-byte reasons; three runs each):

| the claims are sorted | copy under the lock | writer |
|---|---|---|
| under the lock (before) | 0.204 to 0.207 s | 0.255 to 0.269 s |
| by the writer, which hashes them again for their ids (kept) | 0.144 to 0.148 s | 0.585 to 0.587 s |
| by the writer, the ids copied along | 0.152 to 0.181 s, 23 MB more | 0.343 to 0.411 s |

The writer runs off the lock, so the kept form costs CPU, not ticks; its file is the same byte for byte.

## Every block of a full table ended in one tick (r9 to r12, 2026-12-20)

r6 and r7 counted targets due, not blocks the kernel enforced, and split the tick by a profile that was
not kept. Codex's challenge of G1's closing `c55052de7687` asked for both: the enforced claims that
ended, counted, and the tick split into kernel updates, events and state.

**The split.** A node now keeps its longest tick's time by part
(`interdict_tick_longest_part_seconds{part}`): waiting for the table's lock, the table's own work, the kernel's
map operations inside it, reading the gauges, the events (a record and a log line for each block that ended, claims taken
back), the copy of the state, the digest, the rest. The parts add up to the tick.

**The mass end.** Blocks put in force over 20 s end over 20 s. To end all of them in one tick,
`pause-past-end.py` stops A (SIGSTOP) five seconds before its first block ends and lets it go five seconds after its
last one does. Its clock has run on, so the next tick finds every block's end past. A block the
kernel enforced is counted as it is removed (`interdict_block_outcomes_total`).

```
sudo env CHURN_AT=20000 docs/measurements/2026-12-04-mesh-share-and-reasons/run-mesh.sh target/release/orchestrator OUT 1000 16 none retract
sudo python3 docs/measurements/2026-12-15-mass-end-paced/pause-past-end.py OUT2     # beside it
python3 docs/measurements/2026-12-15-mass-end-paced/ticks.py                         # the table below
```

| A | r9 | r10 | r11 | r12 |
|---|---|---|---|---|
| enforced, and targets waiting, before | 65 536, 196 608 | 65 536, 196 608 | 65 536, 196 608 | 65 536, 196 608 |
| enforced blocks removed until the backlog was empty | 65 572 | 65 524 | 65 564 | 65 568 |
| longest tick of the run: the mass end | **0.632 s** | 0.445 s | 0.455 s | **0.366 s** |
| of it: waiting for the lock | not told apart | 127 ms | 136 ms | 125 ms |
| the table | 143 ms | 150 ms | 148 ms | 164 ms |
| the kernel | 6 ms | 7 ms | 4 ms | 7 ms |
| events | 10 ms | 7 ms | 12 ms | 4 ms |
| the state's copy | 206 ms, waiting included | 61 ms | 58 ms | 64 ms |
| the digest | 128 ms, waiting included | 94 ms | 95 ms | 0 |
| gauges and the rest | 139 ms, waiting included | 1 ms | 1 ms | 1 ms |
| longest tick before the mass end | 0.225 s | 0.307 s | 0.226 s | 0.231 s |
| longest copy of the state in the run | 0.124 s | 0.168 s | 0.147 s | 0.125 s |
| B's longest tick | 0.063 s | 0.052 s | 0.084 s | 0.074 s |

One tick finds all these ends; it removes 4 096 of the entries (`MAX_TICK_SETTLES`) and queues the rest for the next ones.

- **r9 passed S7: 0.632 s.** The kernel was not the cause: 4 096 removals took 6 ms. About 0.25 s was waiting
  (the same parts in r10 and r11, where the wait is told apart, are that much shorter). The
  table's lock is fair, and the tick asked for it five times (the table, the state, the digest, the
  gauges twice), each time behind everyone who had asked meanwhile: the "rest" took 139 ms instead of 10, and the state's
  part 206 ms where no copy of the run took more than 124.
- **r10 asks for it twice.** The gauges are read under the first lock, the copy and the digest are made
  under the second. The rest took 0.5 ms and the tick 0.445 s. The margin was luck: the copy took 61 ms in that
  tick and 163 ms in another of the same run, and with that one the tick would have passed S7.
- **r11 was to leave the digest out of a tick that is already long** (`NC-DIGEST-PUT-OFF`, 0.25 s), for at most
  one more interval of 15 s. It did not: A had been stopped for 28 s, so that interval was over by the first tick.
- **r12 counts ticks instead of time,** at most 15 in a row. The digest went with a later tick, and the mass end took
  0.366 s. With the longest copy of the state in r9 to r12 (0.168 s) in place of that tick's 0.064 it would be 0.47 s;
  r18 below has less to spare.
- **The pause makes the node catch up:** the ticks it missed run one after another, so the backlog of 16 to 20
  ticks was gone in two seconds. Without a pause it is one such tick a second, as in r6 and r7.
- **The freed table filled again in about 20 s, and mostly with the drivers' new signals.** The next section
  has the same without them, and the fix.

Builds: r9 `b51c6f23b654`, r10 `e3199b7cab32`, r11 `5a37c2d90f3b`, r12 `69d7fce8dc39`. Host as before; nothing else
ran in the VM. r12 kept its files in memory (`/dev/shm`), the VM's disk being full: the tick never waits for the
disk, but the state's writer was done sooner than it would be. r13 to r20 did too. r12's `counters.csv` is missing, a fault of the sampler
corrected since. r13's build is `bc3594024716`, r12's code; r14, the mass end with the first change below, took 0.399 s.

## A freed table takes in what waits for it (r13 to r20, 2026-12-20)

In r13 both drivers fill both tables and then say nothing more; every claim lasts 300 s.

```
sudo env CLAIM_TTL=300 docs/measurements/2026-12-04-mesh-share-and-reasons/run-mesh.sh target/release/orchestrator OUT 340 16 still still   # r13, r16, r17, r19
python3 docs/measurements/2026-12-15-mass-end-paced/room.py                                                                                # the second table
```

| B in r13, seconds into the run | 300 | 320 | 340 | 360 | 372 | 376 | 380 | 384 |
|---|---|---|---|---|---|---|---|---|
| blocks in force, of 65 536 | 65 536 | 32 650 | 21 427 | 22 754 | **0** | **0** | **0** | **0** |
| targets waiting for room | 147 456 | 142 654 | 115 696 | 72 617 | 52 693 | 36 309 | 19 925 | 11 095 |
| of them at most this many ended, their turn not come (the backlog) | 0 | 48 510 | 51 060 | 44 285 | 17 597 | 9 214 | 830 | 0 |

From 300 s on the claims end in the order they came. The room they leave was given to a waiting target only when the
tick retried it, 256 a second (`MAX_RETRIES_PER_TICK`), a bound meant for a map that refuses, and those that have waited longest
are the next to end. So from 370 to 390 s B enforced nothing while 39 095, falling to 1 095, of its targets were live and
waiting and the table was empty.

Three changes:
- **The bound counts refusals.** A tick goes on as long as the kernel takes the entries, up to 4 096 of them
  (`MAX_TICK_SETTLES`), and stops at 256 that fail. A retried removal waits while the tick's own removals fill the room for
  outcomes.
- **A place in the retry queue whose claims have ended is not a try.** r16 had the first change only: A's table was full for
  50 s and then stood half empty for 20 s, with up to 34 403 live targets waiting behind about 90 000 such places.
- **A try spent on a target whose claims have ended is not a try either.** r17 had the first two changes, and Codex's challenge
  of the closing pointed at what was left: in 17 samples A's table was short while live targets waited, by up to 1 115 places.
  Claims that end while they wait stand in two queues, the pacer's and the retries'. About a thousand of a tick's 4 096 tries went
  to them, so fewer entries came in than went out. Such a target now leaves the retries, and the pacer settles it.

| samples (one a second) in which the table was short while live targets waited | A | B | at worst |
|---|---|---|---|
| r13, before | 88 | 88 | 49 881 |
| r16, the first change | 39 | 7 | 34 403 |
| r17, the first two | 17 | 1 | 1 115 |
| **r19, all three** | 0 | 0 | 0 |

No tick of these runs took more than 0.225 s. The mass end of r12 was repeated with the first two changes (r18: 0.439 s, 65 558
blocks ended, the table full again 1.7 s after, not 19 s) and with all three (r20: 0.417 s, 65 536 ended, full again in 1.8 s). S7
holds, with less to spare than the numbers say. r18's tick copied the state in 0.094 s, and the longest copy of the run took
0.196 s: together they would have made 0.54 s.

**Not within S7: every known claim ending in one tick.** `full-end-timing.rs.txt` (a test appended to `block_table.rs`, the kernel
replaced by a set, on this VM) fills a node with 262 144 claims of its own that all end together. The table's part of that tick
alone took 0.46 and 0.50 s before the third change, 0.53 and 0.56 s with it. With 65 536 of them ending it took 0.12 to 0.15 s.
This was obligation `d6418acc1f18`; the next section answers it.

## Every known claim ends in one tick (r21, r22, 2026-12-20)

Timed step by step, that tick spent 0.29 to 0.31 s of 0.55 to 0.60 s in forgetting the ended claims one after another, and another
0.11 s in copying their ids to do so. A tick now forgets at most 32 768 of them (`MAX_TICK_FORGETS`). The first tick
after a claim's end still takes it out of everything that counts: no block rests on it, and it takes no room. A new claim that finds the
table full of ended ones is given the place of one, and the table stays within 262 144. The ids are no longer copied for the rest.

| the table's part, alone (`full-end-timing.rs.txt`) | all 262 144 end | 65 536 of them end |
|---|---|---|
| before | 0.55, 0.60 s | 0.16, 0.16 s |
| with the change | 0.24, 0.27 s | 0.07, 0.07 s |
| the ticks after it, until all are forgotten | 0.03 to 0.05 s | 0.05 s |

In a running node: both drivers fill both tables, every claim lasts 600 s, and A is stopped from before its first claim ends until its
last one has.

```
sudo env CLAIM_TTL=600 docs/measurements/2026-12-04-mesh-share-and-reasons/run-mesh.sh target/release/orchestrator OUT 700 16 still still
sudo python3 docs/measurements/2026-12-15-mass-end-paced/pause-past-end.py OUT2 262144 600     # beside it
python3 docs/measurements/2026-12-15-mass-end-paced/ticks.py r21 r22
```

| A | r22, before | r21, with the change |
|---|---|---|
| enforced, and targets waiting, before | 65 536, 196 608 | 65 536, 196 608 |
| stopped for | 88 s | 74 s |
| the tick that found all of them ended | 0.463 s | **0.277 s** |
| of it: the table | 447 ms | 252 ms |
| the kernel, the events, the state's copy | 15 ms | 24 ms |
| waiting for the lock, the digest | 0 | 0 |
| longest tick before it | 0.203 s | 0.131 s |
| all 65 536 entries removed, after the node was let go | 0.75 s | 0.94 s |
| B's longest tick | 0.169 s | 0.210 s |

- **All 262 144 ended in that one tick:** it removed 4 096 entries and left 258 048 targets to the next ones; those of them a
  sample caught took 0.056 to 0.065 s in r21.
- **r22 did not cross S7, but nothing else ran in it.** Nobody asked for the table meanwhile, so the lock cost nothing, and with no claim left
  the state's copy was small. In r9 to r12, where drivers kept asking, the lock alone took 125 to 136 ms: with that r22's tick would
  have taken 0.59 s and r21's 0.41 s.
- One run of each. r21's build is `47b5f2f7` with this change, not committed yet when it was built: the same node code as the commit that has it.
  r22's is `530c2d57ad35`, r20's.

## A full share, until room frees (r15, 2026-12-20)

Serves `e4207c0d9ff4`: a peer's claims that were refused for want of room count in its digest until room frees. Codex's
challenge of its closing `7c223b5b026b` asked for the second half in a mesh: room freed, the difference seen, the refused
claims taken in, and agreement again. As r13, but only each driver's first 40 000 claims last 300 s; the others 900 s.

```
sudo env CLAIM_TTL=300 CLAIM_TTL_FIRST=40000 docs/measurements/2026-12-04-mesh-share-and-reasons/run-mesh.sh target/release/orchestrator OUT 500 16 still still
```

A node now also counts the digests that match its view (`interdict_mesh_digest_matches_total`). Counts since the start, from `r15/counters.csv`:

| A's view of B | 105 s | 297 s | 302 s | 322 s | 585 s |
|---|---|---|---|---|---|
| B's digests that differed | 2 | 2 | 3 | 4 | 4 |
| B's digests that matched | 0 | **12** | 12 | 12 | **28** |
| whole tables B sent | 4 | 4 | 4 | 6 | 6 |
| claims of B taken in | 126 899 | 126 899 | 132 195 | **196 608** | 196 608 |

- **Full, at rest:** from 105 s to 297 s both tables were full, A having refused tens of thousands of B's claims. All 12 of B's
  digests matched A's view, and all 12 of A's matched B's; no whole table was sent.
- **Room frees at 300 s:** the next digest differs, A asks, and B's whole table brings in the claims refused before. Nothing had been
  signalled for 200 s, so each of the 69 709 taken in after 297 s had been refused. They make 196 608, every claim B ever held.
- **Agreement again:** the 16 digests after 322 s all match, and no whole table is sent. At B, 32 333 of A's refused claims came in
  until A's share was full again (65 536), and its next 16 matched too.

The second difference, at 322 s, came while the first claims were still ending and the table was still coming in. r15's
build is `8d83a8f8346b`, r16's too (the first change only); r17 and r18 `2e33c58e51e4`, r19 and r20 `530c2d57ad35`.

## Not covered

- One run of each build. r7 ran without `perf`, r6 with it on both nodes. r4 began while a local model was loaded on the Mac that hosts the VM; r6 did not check for
  one. The 16 s period and the profile, not the difference of two runs, name the cause.
- B's 0.897 s in r4 was not profiled. B's slow ticks in r5 come 16 s apart, as A's do, and r6 has none.
- A node with a source in observe still takes the long path in `observes` for every own claim.
- A target whose turn has not come stays blocked after its claims end: here up to about five ticks
  (20 375 of backlog at 4 096 a tick).
- 23% of the samples in the mass end have no symbol.
- Three or more nodes; a NIC in native XDP mode.

## Files

`rN-gauges.csv`, r13, r15 to r17 and r19 without state summaries, r9 to r12, r14, r18 and r20 with `rN/pause-marks.json` and `rN/pause-after.csv`, and per run what earlier measurements keep (`final-metrics.txt`, `state-summary.json`,
`driven/`, `sampled/`, `counters.csv`). The profiles, node logs, event logs and state files were not kept.
