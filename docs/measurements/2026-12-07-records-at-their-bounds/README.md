# Retraction records at their bound: a peer's retractions took a node's own room (2026-12-07)

Serves G1's obligation `d657aaaf744a`: retraction and lease records at their own bounds, measured
in a running node. [The measurement of 2026-12-04](../2026-12-04-mesh-share-and-reasons/README.md)
reached 72 760 retraction records and 127 296 lease records, both bounds being 262 144
(`MAX_KNOWN_CLAIMS`).

**In short.**
- **The retraction records reached their bound at 663 s.** Both nodes churned (each retracts its
  newest claim and signals a new one, about 200 a second each). A node keeps a record for its own
  retractions and for its peer's, for 600 s past the claim's end, so the two nodes' retractions
  together filled each node's 262 144 records.
- **From then on every retraction of a node's own claim was refused**, at both nodes at the same
  second: A refused 169 213 (`OK refused retraction state capacity`), B 216 615. Each claim it could
  not take back kept blocking until its 900 s end, and the drivers' held claims grew from 20 015 to
  169 229 (A) and 216 631 (B) until both tables were full and every new claim was refused for want of
  room (1 359 882 at A).
- **The room was the peer's as much as the node's.** Claims have a room only this node's own
  decisions may use (`OWN_RESERVE`, ADR-0025); retraction records have none: `retract`
  (`orchestrator/src/block_table.rs`, a peer's retractions) fills the same 262 144 as
  `retract_detection` (this node's). A peer that retracts fast, or retracts ids it never sent (a
  record for an unseen claim is kept for the policy's maximum), leaves a node unable to lift its own
  false positives.
- **At the bound a peer's retraction is dropped too.** When the records are full, `retract`
  skips an id with no record yet (`continue`) before releasing the claim, so a claim the peer has
  taken back stays held and enforced here until it ends. This run did not count those: no counter
  names a peer retraction dropped.
- **Lease records came near their bound, not to it:** A ended with 254 160 (`peer_ends`), B with
  77 668. Whether A touched 262 144 between samples is not known: the state is summarised only at
  the end.
- **The tick crossed S7 once:** A's longest was 0.667 s at 1 518 s, when the first claims of the
  hold ended together; B's was 0.486 s.

**The fix and its rerun (r2, build `fa4c3386bd00`).** A peer's records now stop at
`MAX_PEER_RETRACTIONS`, and a peer's retraction past it still lifts a claim held here (ADR-0025,
amendment 2026-12-07). On the same workload the first own refusal came later (A at 1 106 s, B at
904 s, against 664 s and 663 s), but it came: by the end A had refused 152 526 own retractions
and B 249 366. The reserve keeps a peer from taking a node's room; it does not make room for a
node's own churn, which at about 200 retractions a second keeps more records than the reserve
holds (A kept 92 246 own records at the end, past its 65 536). §3 has the numbers.

**Build.** `b44efd476365` (`orchestrator 0.1.0 (build b44efd476365)`): its `orchestrator/`,
`common/` and `ebpf/` are those of main at `bfaab96`.

**Host.** The reference VM `sokol-lab` (Lima vz, aarch64, 10 vCPU, 16 GiB, Ubuntu 24.04), both
nodes on one host, XDP generic on two veth pairs, meshed over loopback.

## 1. Method

The runner and driver of 2026-12-04, with r9's workload held for 1 800 s instead of 300 s:

```
sudo env CHURN_AT=20000 docs/measurements/2026-12-04-mesh-share-and-reasons/run-mesh.sh target/release/orchestrator OUT 1800 16 retract retract
```

Each driver fills 20 000 claims over 16 connections, then each connection retracts its newest claim
and signals a new one. At r9's rate a record lives up to 1 500 s (a 900 s claim and 600 s of
`FORGET_GRACE`), so the records of both nodes' retractions pass 262 144 after about 650 s.

## 2. What the nodes answered

| | A | B |
|---|---|---|
| retractions lifted | 142 738 | 153 303 |
| retractions refused (`retraction state capacity`) | 169 213 | 216 615 |
| first refusal (held past 20 115) | 664 s | 663 s |
| new claims refused (`too many known claims`) | 1 359 882 | 1 333 645 |
| retraction records at the end (`retracted`) | 70 406 | 80 075 |
| lease records at the end (`peer_ends`) | 254 160 | 77 668 |
| longest tick | **0.667 s** | 0.486 s |
| signal round trip in the hold, p99 / max | 0.033 / 0.288 s | 0.019 / 0.347 s |

(From `rN/{a,b}/driven/replies.json`, `latency.json`, `samples.csv`, `final-metrics.txt` and
`state-summary.json`.)

The refusals stopped growing at about 1 080 s because each driver forgets a claim whose retraction
was refused: by then its connections had none left to retract, not because the records had room
again. The records of the first retractions are forgotten from about 1 500 s on, and the lifted
count rose again (A 127 521 at 1 140 s, 142 738 at the end).

## 3. The rerun with the fix (r2)

| | A, r1 | A, r2 | B, r1 | B, r2 |
|---|---|---|---|---|
| own retractions lifted | 142 738 | 157 859 | 153 303 | 171 543 |
| own retractions refused | 169 213 | 152 526 | 216 615 | 249 366 |
| first refusal (held past 20 115) | 664 s | **1 106 s** | 663 s | **904 s** |
| a peer's retraction lifted without a record | (not counted) | 65 425 | (not counted) | 60 266 |
| a peer's retraction of an id not held, dropped | (not counted) | 196 410 | (not counted) | 1 153 275 |
| new claims refused for room | 1 359 882 | 7 967 | 1 333 645 | 16 945 |
| own retraction records at the end | 70 406 | 92 246 | 80 075 | 99 454 |
| claims held at the end | 27 011 | 152 526 | 14 010 | 244 042 |
| longest tick | 0.667 s | 0.514 s | 0.486 s | **0.948 s** |
| retraction round trip p99 / max | 0.275 / 2.347 s | 0.504 / 0.807 s | | 0.638 / 1.088 s |

- **What the fix shows.** A peer's records stopped at their bound: past it 65 425 of B's
  retractions lifted claims at A without a record, and none was skipped. Own retractions were
  refused 240 to 440 s later than before. At the end A held 92 246 own records, more than the
  65 536 the reserve guarantees, so the peer did not take the reserve.
- **What it does not.** At this churn a node's own records outgrow the reserve: a record lives
  up to 1 500 s, so about 200 own retractions a second keep some 300 000 records, more than the
  whole map. The refusals that remain are a node's own load meeting its own bound, the case
  NC-PEER-RETRACTIONS names in its `not`.
- **`dropped` counts repeats.** Most of a peer's retractions of ids not held here are copies of
  ones already lifted (B: 1 153 275 against 60 266 lifted), not ids never sent.
- **B's tick crossed S7: 0.948 s.** B ended holding 244 042 claims it could not take back, against
  14 010 in r1, and its retraction answers waited up to 1.09 s. A's longest was 0.514 s (at 1 456 s).
  One run; B's tick was not sampled per second, so when it crossed is not known. It goes to the
  RC-2 campaign (`48d8c59b9677`).

## 4. Lease records at their bound: the cost of making room (2026-12-08)

Neither run took the lease records to their bound (A's most was 254 160 of 262 144, in r1), so
what a node pays there was read from the code and timed in a unit test instead. At
`MAX_KNOWN_CLAIMS` records, `record_lease` (`orchestrator/src/block_table.rs`) made room for each
new peer claim by a pass over every record, to find the one of a claim no longer held whose
horizon comes first, and forgot that one record. The next new claim paid the same pass.

Timed on the reference VM (release build, `record_lease` on a table whose 262 144 records are
all of claims no longer held; a test kept out of the tree):

| | per new record | 200 new records | 10 000 new records |
|---|---|---|---|
| one record found per pass (before) | 1.2 ms | 240 ms | about 12 s (estimated from 1.2 ms each) |
| `LEASE_ROOM_BATCH` = 1 024 found per pass (after) | 3.2 µs (amortised) | 4.6 ms | 32 ms |

At r9's rate (about 200 new claims a second from a peer) the old pass took a fifth of every
second of the tick once the records were full, and a peer's burst of new claims (a snapshot
resent after a reconnect, say) stalled the tick for seconds. A pass now finds the 1 024 records
of claims no longer held whose horizons come first (`NC-LEASE-ROOM-BATCH`), and the next 1 024 new
records forget them one at a time in that order, so the record forgotten is the same as before.
A claim let go meanwhile with a horizon before theirs empties the list, and the next new record
starts a new pass.

This does not explain B's tick of 0.948 s in r2: B held 24 963 lease records at the end, far from
the bound.

## 5. A run meant to reach the lease bound, which did not (r3, build `4c62ade73457`)

With the fix of section 4, the same runner held for 1 800 s with only B churning
(`CHURN_AT=20000 ... 1800 16 none retract`). The plan was that each of B's new claims leaves a
lease record at A for up to 1 500 s, so about 200 a second would pass 262 144 records near
1 300 s. They did not: A ended with 7 362 lease records.

- **A's table filled with B's claims instead.** A held 257 873 claims at the end. Of B's claims
  it enforced 12 213, held 42 252 and refused 382 618 (`interdict_mesh_claims_total`). A lease
  record is kept only for an enforced claim, and B's share at A stayed full of claims B had
  already taken back.
- **A recorded few of B's retractions.** A's records for a peer's retractions reached their
  bound (`MAX_PEER_RETRACTIONS`). Past it, 6 326 of B's retractions lifted a claim held at A
  without a record, and 278 393 named ids A did not hold
  (`interdict_mesh_retractions_unrecorded_total`). A's own driver was refused 2 988 323 times
  for want of room.
- **B's own retraction records filled again.** B refused 72 332 of its own retractions
  (`retraction state capacity`), the residual named in section 3.
- **A's tick reached 0.811 s at 978 s, with no lease bound near.** A's table was full
  (65 536 blocks active and 196 608 pending) when about 41 600 claims ended together (pending
  fell to 155 000 between 901 s and 971 s); through 971 to 985 s the tick stayed near 0.15 s,
  with one sample at 0.811 s and one at 0.352 s. A's longest in r1 (0.667 s at 1 518 s) came the
  same way, when the first claims of the hold ended together. It goes to the RC-2 campaign
  (`48d8c59b9677`) as a lead: many claims ending at once in a full table, not the lease records.
  The table's own share of that tick was timed in a unit test (build `4c62ade73457` with a test
  kept out of the tree, a fake kernel list of 65 536): with 196 608 peer claims known, a tick
  that ends the 65 536 enforced ones took 0.20 s against 2.5 ms for a tick that ends none, spread
  over hashing with no single hot spot (`perf`). The rest of the 0.811 s (kernel list updates,
  events, state) was not split here.

So the lease bound in a running node is still not measured. A workload that reaches it needs B's
claims to stay enforced at A and to turn over, for example B's retractions reaching A, rather
than more of B's claims.

## 6. Every own refusal held to the reserve (r4, 2026-12-20)

r2 read the reserve from the end state and from when the refusals came. Codex's challenge of G1's
closing `a2919e412013` asked for the counts at each refusal. A node now counts its own records as
they come and go, logs at debug what it held at each own retraction it refuses, and counts those
refused while its own records were within the reserve
(`interdict_own_retractions_refused_below_reserve_total`, expected 0).

r2's workload again, with the table's debug lines kept (`e31b3493b59a-dirty`: the commit and a
`run-mesh.sh` that keeps them and samples both counts each second):

```
sudo env CHURN_AT=20000 NODE_LOG=warn,orchestrator::block_table=debug docs/measurements/2026-12-04-mesh-share-and-reasons/run-mesh.sh target/release/orchestrator OUT 1800 16 retract retract
python3 docs/measurements/2026-12-07-records-at-their-bounds/refusals.py OUT/a/node.log OUT/a/final-metrics.txt
```

| | A | B |
|---|---|---|
| own retractions refused, by the node's counter | 65 536 | 223 717 |
| refusal lines in its log | 65 536 | 223 717 |
| own records held at every refusal | 158 005 | 169 675 |
| peer's records held at every refusal | 104 139 | 92 469 |
| records needed by each refused retraction | 1 | 1 |
| refused while own records were within 65 536 | **0** | **0** |
| own records pass the reserve (counters.csv) | 427 s | 397 s |
| the peer's records stop growing | 608 s | 608 s |
| all 262 144 records held | 1 185 s | 1 004 s |

- **Every refusal came far beyond the reserve**, with the map full: 158 005 and 169 675 own records,
  against the 65 536 the reserve keeps. `refusals.py` reads every line, checks each against the
  reserve and the number of lines against the node's counter, and fails on any difference.
- **The peer's records stopped when the map held 196 608 of both kinds**
  (`MAX_PEER_RETRACTIONS`), and did not grow after it; the rest went to the node's own.
- **The own and peer counts do not move during the refusals**: nothing is forgotten until the first
  records' end, about 1 500 s on.

This is one workload, in which each node's own records pass the reserve long before the map is full.
That a node far below its reserve is never refused is what the table's property test and the
counter hold; this run does not exercise it.

## 7. Not covered

- One run each. The onset at 663 s at both nodes, and the explicit refusal reason, leave little doubt
  about the cause; the rates are one run's.
- In r1 no counter named a peer retraction dropped at the bound; r2 counts them.
- In r1 to r3 own and peer records were not sampled apart: there the reserve is read from the end
  state and the refusals' timing. r4 samples both and logs them at each refusal.
- Lease records at their bound in a running node: 254 160 of 262 144 at the end; §4 times the
  cost at the bound in a unit test, not in a running node.
- Three or more nodes.

## Files

- `rN/version.txt`, `rN/state-files.txt`, `rN/counters.csv` (r1 before the fix, r2 after, r3
  section 5, r4 section 6).
- `refusals.py`, `r4/{a,b}/refusals.csv`: r4's refusal lines, checked and summed by ten seconds.
- `rN/{a,b}/final-metrics.txt`, `rN/{a,b}/state-summary.json`, `rN/{a,b}/driven/`,
  `rN/a/sampled/samples.csv`.

The nodes' logs, event logs and state files (2.8 GB) were not kept.
