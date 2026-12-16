# RC-2 candidate `2612f8e`: the three-hour half again, on a quiet host (2026-12-16)

**Status: NOT ADMITTED, and not the whole RC-2 campaign.** RC-2 also needs `--profile long` (24 h and 72 h,
ADR-0031 rule 5), which has not run, and the owner's signed tag. This digest replaces
[`7ac9cf7`](../2026-12-15-rc2-candidate-7ac9cf7/README.md): the copy of the state and the freeing of the last one no
longer fight for one lock ([measurement](../2026-12-16-state-copy-contention/README.md)), and four gauges show both.

| | |
|---|---|
| archive sha256 | `6ead1496b3a25f2278d17c38a34a424a8d53213d1bac9f6c9d7107e29304f8de` (`candidate-aarch64.json`), built by CI on main at `2612f8eb4ef76bf4f3c0c7da75b94273a3bf79de` (the merge of PR #121), CI run 49690200907 |
| provenance | `gh attestation verify` output: `attestation-verify.json` |
| `interdictd` | `1c88b54b646e13f51f22ce7122d84e42e43639bbd764003f80f40da7ff3fd44e` |
| `interdict-mon` | `810eb746bacf371f90bd63ffb7e9027acb7144207c6d41469d8d7fdbfc616664` (the same as `7ac9cf7`'s) |

Lab: Lima `sokol-lab`, aarch64, 10 vCPU, kernel 6.8.0-151, XDP `generic`, nodes in network namespaces on one bridge,
no netem. One run at a time ([run.sh](bench/run.sh), [progress.log](progress.log)).

**The host was quiet:** nothing heavier than reading files and asking GitHub ran on the Mac, unlike the day before.

`progress.log` begins with a false stop: the script waited on `RUNNING` and met `LAUNCHING`. It was started again a minute
later, while the campaign ran on untouched.

In every table the last column is `7ac9cf7`, measured the same way on a host that was not quiet.

## Rule 5, the three-hour half: campaign `--profile rc1`, LIMITED_PASS

**Chaos, 60 min:** 59 restarts, 39 cuts, 15 845 events. All 3 nodes agree on the active blocks (395), every audit
chain verifies, no node panicked, no block is pending at the end. Of 183 samples 126 read `blocks_pending`, every one 0;
the other 57 fell in a restart and are unknown, not zero. Longest tick 0.010 s (0.049 s on `7ac9cf7`: that was the host's
load). RSS at the last sample: 32 548 / 32 932 / 33 240 kB.

The console says "RSS growth … max 440.3%". That is the bench's arithmetic, not the node: the first sample after five minutes
met node 1 in a restart, at 6 MB (`7ac9cf7`: 419.9 %, not noticed then). Between samples in which a node answered the growth is
3.2 to 6.9 %. The bench counts so from this change on.

**Plateau, 120 min:** no restarts, 23 cuts, 31 692 events, the event memory saturated first (65 536 ids, 4 096 evicted
on every node). Agreement (256), audit chains, no panic, nothing pending at the end. `blocks_pending` read in all 363 samples, 0 in
every one. Longest tick 0.032 s. Judged from t = 1 320 s, first against last third:

| Node | RSS peak (kB) | State file peak (bytes) | fds |
|---|---|---|---|
| 1 | 52 244 → 53 044 | 3 708 942 → 3 704 625 | 27 → 27 |
| 2 | 50 844 → 51 368 | 3 708 623 → 3 703 114 | 27 → 27 |
| 3 | 50 860 → 51 156 | 3 705 384 → 3 706 446 | 28 → 27 |

RSS rose 1.5 / 1.0 / 0.6 % (3.2 / 0.6 / 2.6 %). On every node the last sample is still the highest.
**The 7 to 9 MB over `579a392` are the build's, not the host's:** they are here on a quiet host too.
The copy thread is the likely holder, not isolated.

## Rule 4: benches on the candidate

Commands: [run.sh](bench/run.sh). The exit status of every run is in [progress.log](progress.log): 0, and 1 for the control, as it must be.

| # | Target (ADR-0031) | Measured here (worst) | `7ac9cf7` | Within |
|---|---|---|---|---|
| S1 | signal → node 1 stops passing ≤ 500 ms | 11 ms (n=20, median 10) | 11 ms | yes |
| S2 | → every peer stops ≤ 3 s | 11 ms (n=60) | 11 ms | yes |
| S3 | lift → node passes again ≤ 1 s; peer ≤ 3 s | node 1 ≤ 12 ms, peers ≤ 13 ms over retract / unban / flush; unban in reaction R3 ≤ 17 ms | 11 / 15 / 16 ms | yes |
| S4 | lease end → XDP and peers ≤ 2 s after the signed end | expiry recorded ≤ 982 ms after the signed end, then node 1 ≤ 12 ms, peers ≤ 34 ms | 974, then 10 / 25 ms | yes |
| S5 | block end → rule gone from the node's RIB ≤ 5 s (≤ 64 changes) | 2 009 ms (unban; retract 2 005, flush 1 067, expiry 949) | 2 003 ms | yes |
| S6 | legitimate loss during blocks ≤ 0.5 % | 0 of 104 200 pings lost | 0 of 111 654 | yes |
| S7 | control socket under flood ≤ 1 s; tick ≤ 500 ms; repair ≤ 120 s | control max 0 ms (22 answers); no tick over 500 ms; all 3 nodes hold 16 384 (the envelope) 10 s after the flood; 56 030 urgent broadcasts dropped, so the repair path was exercised | 1 ms; none; 11 s | yes |
| RTO | crash (SIGKILL) with a block on disk: apply ≤ 10 s, mesh ≤ 30 s | control answers 110–148 ms; attacker's last reply 38–70 ms; all peers back 114–1 142 ms, in 20 rounds (3 and 10 nodes) | 128–156; 53–81; 132–1 140 ms | yes |
| control | a node that restores nothing must fail X2 | attacker still answered 3 101–3 118 ms after the kill; X2 FAIL in 3 of 3 rounds | 2 139–3 109 ms | as intended |

## Rule 3: runbook rehearsal, against RC-1's binaries in both directions

`scripts/runbook-rehearsal.sh` of `2612f8e`, the candidate against the admitted RC-1 binaries (build `ee16318a3dc9`; hashes in
`rehearsal/*/inputs.sha256`): `rc1-new` (RC-1 installed, upgraded to the candidate, rolled back) and `new-rc1` (the reverse), each
33 PASS, 0 failed, 0 runbook deviations. One node at a time with a rehearsal's load; a mesh of mixed versions and a large
state file were not tried here.

## Rule 6: a running node with every table at its bound

`bounds/`: `run-mesh.sh` of 2026-11-07, two nodes meshed over loopback, 1 800 s held, 16 retracting connections a node.

| | A (measured) | B (its peer) | `7ac9cf7`: A / B |
|---|---|---|---|
| longest tick | 0.290 s | 0.216 s | 0.343 / 0.393 s |
| ticks over 0.5 s (S7) | 0 of 1 887 samples | 0 of 1 887 | 0 |
| event ids, strikes, active blocks | 65 536 each | 65 536 each | the same |
| blocks waiting for the kernel map, most | 196 608 | 153 842 | 204 765 / 147 468 |
| own claims lifted by the run | 14 834 | 14 864 | 14 787 / 17 686 |
| **a retraction answered, p50 / p99** | 0.18 / **0.93 s** | 0.16 / **0.92 s** | 0.18 / 1.24 and 0.16 / 1.27 s |
| longest copy of the state | 0.124 s | 0.100 s | not shown by that build |
| longest write of it | 0.601 s | 0.597 s | not shown |
| RSS, most | 1.70 GB | 1.66 GB | 1.59 / 1.70 GB |

**The tail is shorter, and no copy was a long one:** the longest took 0.124 s in half an hour, where a copy that fought
for the allocator's lock took 0.19 to 0.38. Part of the difference from `7ac9cf7` may be the quiet host; the runs that
separate the two are in the [measurement](../2026-12-16-state-copy-contention/README.md).

The tick is within S7 and the memory within the plan of RUNBOOK §4 (2.2 GiB, 2.36 GB). **On A the RSS was still rising
at the end:** 1.65 GB from the 10th to the 20th minute, then 1.70 GB, its highest, in the last minutes. On B it was level from the
15th. Whether A's rise ends is not known: the long campaign does not run a node at its bounds.

Not reached: own retraction records and lease records at 262 144 (100 089 lease records at A's end).

## Found after the runs: this candidate was packed from the test step's programs

Its node holds tokio's test clock, as RC-1's does: `cargo test` had written its own build of the programs
over the product's before CI packed them ([how it was found](../2026-12-16-reproducible-build/README.md)).
Nothing in the node calls that clock, and every figure above was measured on these very bytes. But the next candidate is
another program, 1 MB smaller, so **these figures do not carry over to it: rules 3 to 6 are to be run again.**

## What this does not establish

- Nothing with a period over three hours: log rotation at a day's volume, the host's daily timers. That is what
  `--profile long` is for. A leak slower than the plateau sees is not: that profile then restarted a random node every 10 minutes
  (corrected 2026-12-16, and its 24 h no longer do; [a separate run](../2026-12-16-memory-over-events/README.md) looked for one).
- One VM, three nodes (ten in one bench), generic XDP: no physical NIC, no upstream router's FlowSpec
  validation, no mesh above ten nodes here.
- No second agent has read this record.
