# Two nodes at their bounds, again: a full share, reasons past 65 536 targets (2026-12-04)

Serves G1's obligations `e4207c0d9ff4` (no whole-table resend while a peer's share is full, in a
mesh) and `d657aaaf744a` (retraction and lease records at their bounds; a retraction past 65 536
own targets finds its reasons), and reruns the 30-minute hold of
[the measurement of 2026-11-07](../2026-11-07-tick-at-every-bound/README.md).

**In short.**
- **A full share at rest no longer makes its peer resend (r6, r7).** A node whose whole table
  is full keeps matching its peer's digest while it holds the peer's claims it refused, and no
  snapshot is asked for. The 2026-11-30 fix holds in a mesh.
- **A churning peer against a full table still does (r8, open).** A's view of B held about 100
  ids more than B's digest, through every snapshot, so each digest asked for a whole table that
  could not change it: 25 in 370 s. A table-level model at the same bounds does not reproduce
  it, so the cause is in how the messages reach the table. This is a new obligation; it is not
  fixed here.
- **A retraction past 65 536 own targets finds its reasons (r8).** B lifted 10 926 of its newest
  claims, all past its 65 536th target, while it held 196 592 own claims with a reason for every
  one. The 30-minute run (r5) could not show this: its oldest-first churn reached those targets
  only after they had ended.
- **Not reached:** retraction and lease records at their bounds (262 144 each); continuous
  saturation for 1 800 s.
- **The tick crossed S7's 500 ms once (r5).** A's longest tick was 0.705 s and B's 0.689 s,
  against 0.328 s on 2026-11-07. Through each 30-minute run both sides asked each other for
  whole tables about every 15 s, as r5's new counters show.

**Build.** `18262a54` (`orchestrator 0.1.0 (build 18262a54526d)`): main at `87be27d` with two
counters this branch adds, `interdict_mesh_digest_mismatches_total` (a peer's digest differed
from this node's view; each asks for the whole table) and `interdict_mesh_snapshots_sent_total`
(whole tables sent). Without them, finding 4 of the measurement before was read from throttled
requests alone.

**Host.** The reference VM `sokol-lab` (Lima vz, aarch64, 10 vCPU, 16 GiB, Ubuntu 24.04). Both
nodes on one host, XDP generic on two veth pairs, meshed over loopback.

## 1. Method

`run-mesh.sh` is the runner of 2026-11-07 with two additions. It samples both nodes'
counters every 5 s (`counters.csv`): digest mismatches, snapshots sent, throttled requests and
dropped urgent broadcasts. `CHURN_AT=N` starts each driver's hold once it holds N claims.
The driver of 2026-11-06 gained that option (`drive.py --churn-at`; 0, its default, starts
the hold as before). As before:
- A (node 1, measured) takes B's whole peer share (196 608);
- B keeps its defaults (65 536 of A's claims);
- each driver signals over 16 connections until its node first refuses, then holds.

| Run | Hold | A's churn | B's churn | What it asks |
|---|---|---|---|---|
| r5 | 1 800 s | retract-oldest | retract-oldest | the 2026-11-07 run again, with the counters |
| r6 | 300 s | none | none | a full share at rest: does the peer still resend? |
| r7 | 300 s | none | none | r6 again with `counters.csv`, for when the mismatches happen |
| r8 | 300 s | none | retract (newest) | lifts past 65 536 own targets, before they end |
| r9 | 300 s | retract | retract | as r8, but `CHURN_AT=20000`: churn with no table full |

```
sudo docs/measurements/2026-12-04-mesh-share-and-reasons/run-mesh.sh target/release/orchestrator OUT 1800 16                  # r5
sudo docs/measurements/2026-12-04-mesh-share-and-reasons/run-mesh.sh target/release/orchestrator OUT 300 16 none none        # r6, r7
sudo docs/measurements/2026-12-04-mesh-share-and-reasons/run-mesh.sh target/release/orchestrator OUT 300 16 none retract     # r8
sudo env CHURN_AT=20000 docs/measurements/2026-12-04-mesh-share-and-reasons/run-mesh.sh target/release/orchestrator OUT 300 16 retract retract  # r9
```

r5 and r6 ran with the 2026-11-07 runner (the same, without `counters.csv`), r7 and r8 with this
copy before `CHURN_AT`, and r9 with this copy and the driver's new option (then a copy of the
driver beside it; the same code).

## 2. A full share and its peer's digest

| Run | A: digest mismatches | B: snapshots sent | A: urgent broadcasts dropped | B: digest mismatches | A: snapshots sent |
|---|---|---|---|---|---|
| r5 | 100 | 103 | 102 309 | 98 | 97 |
| r6 | 6 | 6 | 104 838 | 4 | 3 |
| r7 | 6 | 6 | 103 621 | 4 | 4 |
| r8 | 22 | 25 | 87 700 | 2 | 4 |
| r9 | 8 | 9 | 21 634 | 11 | 12 |

**At rest (r6, r7).** Both nodes filled their tables while the two drivers ran: A to 262 144
claims (65 536 active, 196 608 pending), refusing 165 164 of B's claims for want of room, and B
refusing 155 000 of A's. In r7 A's six mismatches all came by 100 s, while the fill was still
dropping urgent broadcasts (the count stopped rising at 103 621 by 70 s). From 100 s to 387 s,
about 19 digests with both tables full, none differed and no snapshot was sent. Before the
2026-11-30 fix every one of those digests would have differed, since A's view held only what it
kept. B's four, by 100 s, read the same way.

**Under churn with no table full (r9).** Each node lifted about 70 000 of its claims in 300 s
(69 193 and 72 760). A's mismatches rose from 6 to 8 in the hold. Churn alone does not make every
digest differ.

**Under churn against a full table (r8, open).** B retracted its newest claim and signalled a
new one, about 36 a second, while A's table was full. A's mismatches rose about one per
digest through the hold, and B sent 25 whole tables. A dropped no broadcast in the hold, but
B dropped 12 970, and that was the cause (a correction of the same day, found in
[the next measurement](../2026-12-04-resend-behind-live/README.md)). No snapshot adopted
anything at A (A's log has no "adopted" line). Each one made A refuse
B's refused claims again: 1 355 404 refusals in all.

A diagnostic build logged A's view on each mismatch and B's digest size on each digest
(`probe-lines.txt`, `probe/counters.csv`; a temporary patch, not on this branch).
- B's digest named 196 592 claims.
- A held 119 401 of them and remembered 77 278 to 77 322 more as refused (it had no room: "too
  many known claims").
- So A's view had about 104 ids more than B's digest, and kept them through every snapshot.

A snapshot adds what it carries and applies its retractions. It does not take away a refused id
it does not carry, so a stale refused id stays. A model in `block_table`'s tests (run once, not
kept on this branch) did not reproduce the excess: 100 000 own and 200 000 peer claims, so A's table full at 262 144, and 20
rounds of "B retracts its newest, A adopts the new one". The table's rules match. The stale ids
come from how the messages reach it, and where is not found yet. (Found the same day: B's
retractions dropped behind its own snapshots; see the next measurement.)

The 30-minute r5 mixes the drops with this. Its urgent broadcasts were dropped through the whole
churn, as on 2026-11-07 (98 006 to 125 349 there). Each drop leaves a view that differs until a
snapshot repairs it, so r5's 100 mismatches are not finding 4 alone.

## 3. Reasons past 65 536 own targets

`retract-by-index.py` counts a node's `DETECTOR_RETRACT` audit records by result and by whether
the target is past the driver's 65 536th address (`rN/retract-by-index.txt`).

| Run | Node | Lifted within | Lifted past | `before_signal` within | `before_signal` past |
|---|---|---|---|---|---|
| r5 | A | 37 685 | 0 | 27 803 | 42 755 |
| r5 | B | 28 372 | 0 | 37 148 | 43 760 |
| r8 | B | 0 | 10 926 | 0 | 0 |

- **r5 cannot show it.** The oldest-first churn retracts in signal order. Everything past
  the 65 536th address was signalled in the first ~90 s of the fill and retracted after about 18
  minutes, when its 900 s blocks had ended. A retraction that finds nothing is recorded before
  its signal.
- **r8 shows it.** B held 196 592 own claims with a reason for each (`support` 196 592,
  `support_sources` 196 592), and each of its 10 926 retractions of its newest claim lifted.
- **The measurement before.** On 2026-11-07 B held 74 320 to 75 652 own claims with reasons for
  65 504, and newest-claim churn answered "nothing held" every time.

## 4. What was not reached

- **Retraction and lease records at their bounds.** The most were:
  - 72 760 retraction records (B in r9);
  - 127 296 lease records for a peer's claims (A in r8).

  Both bounds are 262 144. At r9's rate a node needs about 18 minutes of churn for 262 144
  retractions, and its claims end at 15 minutes. `d657aaaf744a` stays open for this part.
- **Saturation for 1 800 s (r5).** In the hold, 212 of 1 793 samples of A's active IPv4 blocks
  were below 60 000 (minimum 32 040). Its claims end at 900 s while the oldest-first churn holds
  them, so this workload cannot keep the map full for 30 minutes.

## 5. The tick

| Run | A: `interdict_tick_seconds_max` | B | A: sampled p50 / p90 / p99 | A: samples over 0.25 s / 0.5 s | A: peak RSS |
|---|---|---|---|---|---|
| r5 | **0.705 s** | **0.689 s** | 0.012 / 0.111 / 0.242 | 16 / 1 of 1 884 | 1 804 MiB |
| r6 | 0.245 s | 0.310 s | 0.019 / 0.081 / 0.140 | 0 / 0 of 389 | 785 MiB |
| r7 | 0.238 s | 0.322 s | 0.027 / 0.093 / 0.153 | 0 / 0 of 389 | 808 MiB |
| r8 | 0.217 s | 0.359 s | 0.009 / 0.080 / 0.122 | 0 / 0 of 389 | 811 MiB |
| r9 | 0.031 s | 0.051 s | | | |

r5's longest tick was over S7's 500 ms at both nodes, once at A (1 384 s into the run, with
65 503 active and 31 686 pending). The runs of 2026-11-07 stayed at 0.208–0.328 s with the same
workload. This run cannot say why.
- **What differs.** The build differs by #91 and the source modes (ADR-0035 to ADR-0037), and r5
  sent whole tables about every 15 s each way.
- **What is not known.** The 2026-11-07 runs did not count how often they sent whole tables.

The RC-2 campaign (`48d8c59b9677`) is where S7 is judged. This result goes to it as a finding.

## Files

- `run-mesh.sh`: the runner (a copy, changed as §1 says); the driver is
  `../2026-11-06-tick-at-bounds/drive.py`.
- `retract-by-index.py`: retraction results by target index, from a node's audit records.
- `rN/version.txt`, `rN/state-files.txt`: the build and both state files' sizes.
- `rN/counters.csv` (r7 to r9): both nodes' mesh repair counters every 5 s.
- `rN/a/sampled/samples.csv`: A every second.
- `rN/{a,b}/driven/`: each driver's samples, answers and round trips.
- `rN/{a,b}/state-summary.json`, `rN/{a,b}/final-metrics.txt`: each node at the end.
- `rN/retract-by-index.txt` (r5, r8).
- `probe-lines.txt`, `probe/counters.csv`: the diagnostic run of §2 (r8's workload, 200 s hold).

The nodes' logs and audit logs (up to 0.9 GB a run) were not kept.
