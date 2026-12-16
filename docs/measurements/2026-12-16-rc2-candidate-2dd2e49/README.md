# RC-2 candidate `2dd2e49`: the first one holding the product's own programs, three hours (2026-12-16)

**Status: NOT ADMITTED, and not the whole RC-2 campaign.** RC-2 also needs `--profile long` (24 h and 72 h,
ADR-0031 rule 5), which has not run, and the owner's signed tag. This digest replaces
[`2612f8e`](../2026-12-16-rc2-candidate-2612f8e/README.md), which CI had packed from the test step's build of the programs
([how that was found](../2026-12-16-reproducible-build/README.md)). The node's source is the same in both.

| | |
|---|---|
| archive sha256 | `34a62b02981b10700a5267cc920da95972368fcf8cd9021ae9af9dec7bf5d2df` (`candidate-aarch64.json`), built by CI on main at `2dd2e49e843423129e22c814f6df6ec1c8f7c673` (the merge of PR #122), CI run 49729691609 |
| provenance | `gh attestation verify` output: `attestation-verify.json` |
| **built again** | before the campaign, on the lab VM, by `scripts/reproduce-candidate.sh`: **7 of 7 programs the same, byte for byte** |
| `interdictd` | `9f3af2cfa0e9f46ba30eaa5cdaf07b82f5201855031ed0dfee01b481aaf38c94` |
| `interdict-mon` | `792eccacf8b7930597c8ea37dbe73ef6cff20bc867f580954ad75b8a805c9fec` |

Lab: Lima `sokol-lab`, aarch64, 10 vCPU, kernel 6.8.0-151, XDP `generic`, nodes in network namespaces on one bridge,
no netem. One run at a time ([run.sh](bench/run.sh), [progress.log](progress.log)).

**The host was not wholly quiet.** It was the Mac's working day. During the plateau two short builds of a Python package and
some 20 s of tests on several cores ran on it, by the agent that ran this campaign; what else ran is not recorded.

In every table the last column is `2612f8e`, measured the same way the night before on a quiet host.

## Rule 5, the three-hour half: campaign `--profile rc1`, LIMITED_PASS

**Chaos, 60 min:** 59 restarts, 39 cuts, 15 781 events. All 3 nodes agree on the active blocks (400), every audit
chain verifies, no node panicked, no block is pending at the end. Of 183 samples 124 read `blocks_pending`, every one 0;
the other 59 fell in a restart and are unknown, not zero. Longest tick 0.012 s (0.010 s). RSS growth between samples in which
a node answered: 2.2 to 6.0 %.

**Plateau, 120 min:** no restarts, 23 cuts, 31 644 events, the event memory saturated first (65 536 ids, 4 096 evicted
on every node). Agreement (256), audit chains, no panic, nothing pending at the end. `blocks_pending` read in all 363 samples, 0 in
every one. Longest tick 0.029 s (0.032 s). Judged from t = 1 320 s, first against last third:

| Node | RSS peak (kB) | State file peak (bytes) | fds |
|---|---|---|---|
| 1 | 52 868 → 53 892 | 3 710 502 → 3 701 746 | 27 → 27 |
| 2 | 49 976 → 50 636 | 3 710 085 → 3 699 014 | 27 → 27 |
| 3 | 52 324 → 53 464 | 3 707 419 → 3 703 207 | 27 → 27 |

RSS rose 1.9 / 1.3 / 2.2 % (1.5 / 1.0 / 0.6 %), and on every node the last sample is the highest, as on the last three
candidates. Two hours cannot say whether that ends; [90 000 events more a node](../2026-12-16-memory-over-events/README.md) added 2.3 MB at most.

## Rule 4: benches on the candidate

Commands: [run.sh](bench/run.sh). The exit status of every run is in [progress.log](progress.log): 0, and 1 for the control, as it must be.

| # | Target (ADR-0031) | Measured here (worst) | `2612f8e` | Within |
|---|---|---|---|---|
| S1 | signal → node 1 stops passing ≤ 500 ms | 11 ms (n=20, median 10) | 11 ms | yes |
| S2 | → every peer stops ≤ 3 s | 12 ms (n=60) | 11 ms | yes |
| S3 | lift → node passes again ≤ 1 s; peer ≤ 3 s | node 1 ≤ 16 ms, peers ≤ 15 ms over retract / unban / flush; unban in reaction R3 ≤ 17 ms | 12 / 13 / 17 ms | yes |
| S4 | lease end → XDP and peers ≤ 2 s after the signed end | expiry recorded ≤ 965 ms after the signed end, then node 1 ≤ 12 ms, peers ≤ 29 ms | 982, then 12 / 34 ms | yes |
| S5 | block end → rule gone from the node's RIB ≤ 5 s (≤ 64 changes) | 1 978 ms (retract; unban 1 947, flush 1 942, expiry 984) | 2 009 ms | yes |
| S6 | legitimate loss during blocks ≤ 0.5 % | 0 of 103 533 pings lost | 0 of 104 200 | yes |
| S7 | control socket under flood ≤ 1 s; tick ≤ 500 ms; repair ≤ 120 s | control max 0 ms (22 answers); no tick over 500 ms; all 3 nodes hold 16 384 (the envelope) 8 s after the flood; 56 436 urgent broadcasts dropped, so the repair path was exercised | 0 ms; none; 10 s | yes |
| RTO | crash (SIGKILL) with a block on disk: apply ≤ 10 s, mesh ≤ 30 s | control answers 129–147 ms; attacker's last reply 57–71 ms; all peers back 141–1 135 ms, in 20 rounds (3 and 10 nodes) | 110–148; 38–70; 114–1 142 ms | yes |
| control | a node that restores nothing must fail X2 | attacker still answered 2 145–2 157 ms after the kill; X2 FAIL in 3 of 3 rounds | 3 101–3 118 ms | as intended |

## Rule 3: runbook rehearsal, against RC-1's binaries in both directions

`scripts/runbook-rehearsal.sh` of `2dd2e49`, the candidate against the admitted RC-1 binaries (build `ee16318a3dc9`; hashes in
`rehearsal/*/inputs.sha256`): `rc1-new` (RC-1 installed, upgraded to the candidate, rolled back) and `new-rc1` (the reverse), each
33 PASS, 0 failed, 0 runbook deviations. One node at a time with a rehearsal's load; a mesh of mixed versions and a large
state file were not tried here.

## Rule 6: a running node with every table at its bound

`bounds/`: `run-mesh.sh` of 2026-11-07, two nodes meshed over loopback, 1 800 s held, 16 retracting connections a node.

| | A (measured) | B (its peer) | `2612f8e`: A / B |
|---|---|---|---|
| longest tick | 0.320 s | 0.351 s | 0.290 / 0.216 s |
| ticks over 0.5 s (S7) | 0 of 1 890 samples | 0 of 1 890 | 0 |
| event ids, strikes, active blocks | 65 536 each | 65 536 each | the same |
| blocks waiting for the kernel map, most | 201 933 | 160 954 | 196 608 / 153 842 |
| own claims lifted by the run | 13 002 | 13 154 | 14 834 / 14 864 |
| **a retraction answered, p50 / p99** | 0.18 / **1.07 s** | 0.16 / **1.03 s** | 0.18 / 0.93 and 0.16 / 0.92 s |
| the same, p99.9 | 1.43 s | 1.41 s | 0.96 / 0.95 s |
| longest copy of the state | 0.095 s | 0.110 s | 0.124 / 0.100 s |
| longest write of it | **0.893 s** | **0.901 s** | 0.601 / 0.597 s |
| RSS, most | 1.66 GB | 1.65 GB | 1.70 / 1.66 GB |

**The tail is longer than the night before, by the write, not by the copy:** no copy was a long one here either, and the
longest write took half as long again. An answer waits for its write to be durable. A busier host's disk would do that; this is the
likely reading, not a measured one. Both runs lie within what the same source showed in
[four runs](../2026-12-16-state-copy-contention/README.md) (p99 0.68 to 1.06 s), A's 1.07 at its edge. **So the 0.93 s of
`2612f8e` was a good night, and about 1.1 s is what to count on here.** No target of ADR-0031 is set for this time.

The tick is within S7 and the memory within the plan of RUNBOOK §4 (2.2 GiB, 2.36 GB). A peaked at 1.66 GB
943 s into the run and stayed under 1.63 after. **B was still setting new highs five minutes before the end** (1.65 GB at
1 601 s, 35 MB over ten minutes before), and went no higher in the rest. On `2612f8e` it was A that rose last. Whether either
ends is not known: the long campaign does not run a node at its bounds.

Not reached: own retraction records and lease records at 262 144 (93 870 lease records at A's end).

## What this does not establish

- Nothing with a period over three hours: log rotation at a day's volume, the host's daily timers. That is what
  `--profile long` is for. A leak slower than the plateau sees is not: that profile then restarted a random node every 10 minutes
  (corrected 2026-12-16, and its 24 h no longer do; [a separate run](../2026-12-16-memory-over-events/README.md) looked for one).
- One VM, three nodes (ten in one bench), generic XDP: no physical NIC, no upstream router's FlowSpec
  validation, no mesh above ten nodes here.
- The x86_64 candidate was neither run nor built again.
- No second agent has read this record.
