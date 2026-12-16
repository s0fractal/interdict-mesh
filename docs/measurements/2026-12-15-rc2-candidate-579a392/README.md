# RC-2 candidate `579a392`: what three hours on the reference VM show (2026-12-15)

**Status: NOT ADMITTED, and not the RC-2 campaign.** RC-2 also needs `--profile long` (24 h and 72 h,
ADR-0031 rule 5), which has not run, and the owner's signed tag. This record holds the parts of the rule
that fit in a day, on one digest, so that the four-day run starts on a candidate known to pass them.

**This digest is not that candidate.** At every bound it holds 3.78 GB where the RUNBOOK plans 2.2 GiB (the
section on rule 6). The cause is fixed in the change that carries this record, so RC-2 needs a new digest, and
the three-hour half again on it.

| | |
|---|---|
| archive sha256 | `1eedc77eb178225e470e6d3262c63aea1814958b7ecfa2796d10c7e568e31857` (`candidate-aarch64.json`), built by CI on main at `579a392bf000ea990cc4ea2bd768b313bd406471` (the merge of PR #118), CI run 49479973757 |
| provenance | `gh attestation verify` output: `attestation-verify.json` |
| `interdictd` | `21872677c5060d5c4b2e797e050b86e3400e012042974e036e56dbbfb12ae071`, `build 579a392bf000` |
| `interdict-mon` | `810eb746bacf371f90bd63ffb7e9027acb7144207c6d41469d8d7fdbfc616664` |

Lab: Lima `sokol-lab`, aarch64, 10 vCPU, kernel 6.8.0-151, XDP `generic`, nodes in network namespaces on
one bridge, no netem. Campaign first, then the benches, the rehearsals and the run at the bounds; one at a
time ([run.sh](bench/run.sh), [progress.log](bench/progress.log)). Every number is from the archive's binaries.

## Rule 5, the three-hour half: campaign `--profile rc1`, LIMITED_PASS

`campaign/report.json`; unit `sokol-campaign-1797323462426493241`, seed 1729, 10:31–13:35 local.

**Chaos, 60 min:** 59 restarts, 39 cuts, 15 841 events. All 3 nodes agree on the active blocks (395), every
audit chain verifies, no node panicked, no block is pending at the end. Of 183 samples 125 read
`blocks_pending`, every one 0; the other 58 fell in a restart and are unknown, not zero. Longest tick 0.010 s
over the 128 samples that read it. The console's "RSS growth … max 419.9 %" is no criterion and no growth:
node 1's first sample after 5 min fell inside a restart (6 132 kB); its last is 31 880 kB.

**Plateau, 120 min:** no restarts, 23 cuts, 31 747 events, the event memory saturated first (65 536 ids, 4 096
evicted on every node). Agreement (256), audit chains, no panic; `blocks_pending` read in all 363 samples, 0 in
every one. Longest tick 0.054 s. Judged from t = 1 320 s, first against last third:

| Node | RSS peak (kB) | State file peak (bytes) | fds |
|---|---|---|---|
| 1 | 44 584 → 45 236 | 3 711 546 → 3 704 842 | 28 → 27 |
| 2 | 42 340 → 43 300 | 3 711 206 → 3 704 003 | 27 → 27 |
| 3 | 43 016 → 43 528 | 3 707 758 → 3 706 608 | 27 → 27 |

RSS rose 1.5 / 2.3 / 1.2 %, against 5.0 / 7.8 / 7.2 % on RC-1's candidate, and its peak is about 12 MB lower.
On every node the last sample is still the highest: the rise is smaller, and not shown to have stopped.

## Rule 4: benches on the candidate

Commands: [run.sh](bench/run.sh). The exit status of every run is in [progress.log](bench/progress.log): 0, and 1 for the control, as it must be.

| # | Target (ADR-0031) | Measured here (worst) | RC-1's candidate | Within |
|---|---|---|---|---|
| S1 | signal → node 1 stops passing ≤ 500 ms | 11 ms (n=20, median 10) | 12 ms | yes |
| S2 | → every peer stops ≤ 3 s | 12 ms (n=60) | 12 ms | yes |
| S3 | lift → node passes again ≤ 1 s; peer ≤ 3 s | node 1 ≤ 12 ms, peers ≤ 18 ms over retract / unban / flush; unban in reaction R3 ≤ 19 ms | 12 / 12 / 17 ms | yes |
| S4 | lease end → XDP and peers ≤ 2 s after the signed end | expiry recorded ≤ 974 ms after the signed end, then node 1 ≤ 15 ms, peers ≤ 29 ms | 998, then 10 / 15 ms | yes |
| S5 | block end → rule gone from the node's RIB ≤ 5 s (≤ 64 changes) | 1 997 ms (flush; retract 1 995, unban 1 947, expiry 985) | 1 999 ms | yes |
| S6 | legitimate loss during blocks ≤ 0.5 % | 0 of 104 312 pings lost | 0 of 104 295 | yes |
| S7 | control socket under flood ≤ 1 s; tick ≤ 500 ms; repair ≤ 120 s | control max 1 ms (21 answers); no tick over 500 ms; all 3 nodes hold 16 384 (the envelope) 9 s after the flood; 56 379 urgent broadcasts dropped, so the repair path was exercised | 0 ms; none; 8 s | yes |
| RTO | crash (SIGKILL) with a block on disk: apply ≤ 10 s, mesh ≤ 30 s | control answers 113–148 ms; attacker's last reply 55–71 ms; all peers back 137–1 140 ms, in 20 rounds (3 and 10 nodes) | 119–148; 41–73; 138–1 131 ms | yes |
| control | a node that restores nothing must fail X2 | attacker still answered 2 132–3 113 ms after the kill; X2 FAIL in 3 of 3 rounds | 2 130–3 106 ms | as intended |

Upstream GoBGP follows the node's own RIB within 5 ms at the worst case of each way. Peers pass again up to
29 ms after an expiry, against 15 ms on RC-1's candidate: one run each, far inside S4, cause not looked for.

## Rule 3: runbook rehearsal, against RC-1's binaries in both directions

`scripts/runbook-rehearsal.sh` of `579a392`, the candidate against the admitted RC-1 binaries
(`42c3047b…`, build `ee16318a3dc9`; hashes in `rehearsal/*/inputs.sha256`):

- `rehearsal/rc1-new`: RC-1 installed, upgraded to the candidate, rolled back. 33 PASS, 0 failed, 0 runbook deviations.
- `rehearsal/new-rc1`: the candidate installed, swapped for RC-1, returned. 33 PASS, 0 failed, 0 runbook deviations.

So one state file is read by both builds in both directions, the operator's ban kept through each swap. This is one
node at a time with a rehearsal's load; a mesh of mixed versions and a large state file were not tried here.

## Rule 6: a running node with every table at its bound

`bounds/`: `run-mesh.sh` of 2026-11-07, two nodes meshed over loopback, 1 800 s held, 16 retracting
connections a node.

| | A (measured) | B (its peer) |
|---|---|---|
| longest tick | 0.257 s | 0.357 s |
| ticks over 0.5 s (S7) | 0 of 1 890 samples | 0 of 1 887 |
| event ids, strikes, active blocks | 65 536 each | 65 536 each |
| blocks waiting for the kernel map, most | 198 898 | 160 962 |
| own claims lifted by the run | 13 809 | 14 042 |
| **RSS, most** | **3.78 GB** | **3.78 GB** |

Not reached: own retraction records and lease records at 262 144 (88 704 lease records at A's end).

**The tick is within S7; the memory is not within the plan.** RUNBOOK §4 plans 2.2 GiB, from two runs of
2026-11-07 whose peak was 2.11 GB. A unit given that much as its limit would have been killed.

### Why: a copy of the state in every worker's arena

The same load with a 60 s hold, one build at a time ([run.sh](memory/run.sh), `memory/`):

| Build | RSS peak A / B, GB | Longest tick A / B, s | Retraction answered, p50 A / B, s |
|---|---|---|---|
| RC-1 `ee16318` | 1.67 / 2.04 | 2.022 / 1.701 | 0.54 / 0.42 |
| 2026-12-04 `6453c4d` | 2.16 / 2.01 | 0.417 / 0.408 | 0.47 / 0.45 |
| 2026-12-15 `e9e8857`, built on the VM | 2.86 / 3.03 | 0.139 / 0.333 | 0.60 / 0.85 |
| the candidate `579a392`, built by CI | 3.22 / 3.07 | 0.260 / 0.277 | 0.94 / 0.93 |
| the candidate, `MALLOC_ARENA_MAX=2` | 1.09 / 1.03 | 0.461 / 0.331 | 0.86 / 1.01 |
| the candidate, `TOKIO_WORKER_THREADS=2` | 1.34 / 1.26 | 0.222 / 0.255 | 0.96 / 0.94 |
| **the candidate with one copy thread** | **1.12 / 1.06** | 0.258 / 0.314 | 0.73 / 0.73 |
| the same, again | **0.94 / 1.15** | 0.269 / 0.217 | 0.86 / 0.82 |

- So the CI build is not the cause: the VM's build of the same code holds as much.
- 2.3 of the candidate's 3.2 GB lay in malloc arenas other than the main one (`smaps` at 150 s: 45
  mappings of 64 MB). glibc returns what is freed to the arena it was allocated from, and a thread keeps
  its arena. The durable copy of the state, over a million small strings, was made on whichever of the
  ten runtime workers ran the tick or the answer, so in time each worker's arena was as large as a copy.
- With two workers the same binary holds 1.3 GB, its ticks no longer.
- Which change after 2026-12-04 made it grow was not isolated.

**Fixed after the candidate, in the change that carries this record:** one thread, `interdict-copy`, makes
every copy (`StateStore::copy_for_writer`; `one_thread_makes_every_state_copy` fails without it). The caller
waits with the table lock held, as it did while it made the copy itself.

The run of the table above again with that change (`bounds-copy-thread/`; the candidate's tree plus the change,
built on the VM as `579a392bf000-dirty`):

| 1 800 s held | Without: A / B | With the copy thread: A / B |
|---|---|---|
| RSS, most | 3.78 / 3.78 GB | **1.50 / 1.67 GB** |
| longest tick | 0.257 / 0.357 s | 0.159 / 0.295 s |
| a retraction answered, p99 | 0.98 s (A) | 0.76 / 0.92 s |

RSS had stopped growing: over the last ten minutes A gained 1 MB and B none. At 900 s, 1.3 of A's 1.4 GB and
1.5 of B's 1.7 GB still lay in malloc arenas. The whole-table snapshots the nodes sent each other (74 and 64) are
the likely next holder: they too are copied on any worker. That was not tested.

**Also seen, not fixed.** At these bounds a retraction's answer takes about twice as long as on 2026-12-04
(p50 0.94 s against 0.47 s): it waits for the disk, and the writer's sort off the lock made each write longer
(0.26 s to 0.59 s, [measured then](../2026-12-15-mass-end-paced/README.md)). It took 0.06 s off the lock, so off
the tick. The answer has no target in ADR-0031; over 1 800 s its p50 is 0.16 to 0.19 s.

## What this does not establish

- Nothing with a period over three hours: log rotation at a day's volume, the host's daily timers. That is what
  `--profile long` is for. A leak slower than the plateau sees is not: that profile then restarted a random node every 10 minutes
  (corrected 2026-12-16, and its 24 h no longer do; [a separate run](../2026-12-16-memory-over-events/README.md) looked for one).
- One VM, three nodes (ten in one bench), generic XDP: no physical NIC, no upstream router's FlowSpec
  validation, no mesh above ten nodes here.
- The copy thread: one 1 800 s run and two of 60 s, on one VM with ten workers and glibc 2.39.
- No second agent has read this record.
