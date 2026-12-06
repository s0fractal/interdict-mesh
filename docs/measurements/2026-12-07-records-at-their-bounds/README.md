# Retraction records at their bound: a peer's retractions take a node's own room (2026-12-07)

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

This is a finding, not a fix. The obligation it opens is filed with this measurement.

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

## 3. Not covered

- One run. The onset at 663 s at both nodes, and the explicit refusal reason, leave little doubt
  about the cause; the rates are one run's.
- No counter names a peer retraction dropped at the bound (§ In short): the effect on a peer's
  claims is read from the code, not measured.
- Lease records at their bound: 254 160 of 262 144 at the end.
- Three or more nodes.

## Files

- `r1/version.txt`, `r1/state-files.txt`, `r1/counters.csv`.
- `r1/{a,b}/final-metrics.txt`, `r1/{a,b}/state-summary.json`, `r1/{a,b}/driven/`,
  `r1/a/sampled/samples.csv`.

The nodes' logs, event logs and state files (2.8 GB) were not kept.
