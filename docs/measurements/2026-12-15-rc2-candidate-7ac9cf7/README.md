# RC-2 candidate `7ac9cf7`: what three hours on the reference VM show (2026-12-15)

**Status: NOT ADMITTED, and not the whole RC-2 campaign.** RC-2 also needs `--profile long` (24 h and 72 h,
ADR-0031 rule 5), which has not run, and the owner's signed tag. This is the half that fits in a day, on the
digest that carries the copy thread. Earlier the same day [`579a392`](../2026-12-15-rc2-candidate-579a392/README.md)
passed the same half and held 3.78 GB at every bound.

| | |
|---|---|
| archive sha256 | `0ad9771fe705ba95ed5e3c15e5a7ea761d7d0afca08a3e9575a85e7ff5e8b5e4` (`candidate-aarch64.json`), built by CI on main at `7ac9cf795b9dafbff5fe10e2524a8e01bd78379f` (the merge of PR #119), CI run 49554223160 |
| provenance | `gh attestation verify` output: `attestation-verify.json` |
| `interdictd` | `c95116337093945115dd4ad1248312e96c7ebb1798a3c3f18415e99780ab14f1` |
| `interdict-mon` | `810eb746bacf371f90bd63ffb7e9027acb7144207c6d41469d8d7fdbfc616664` |

Lab: Lima `sokol-lab`, aarch64, 10 vCPU, kernel 6.8.0-151, XDP `generic`, nodes in network namespaces on one bridge,
no netem. One run at a time ([run.sh](bench/run.sh), [progress.log](progress.log)).

**The host was not quiet.** Test suites and mutant runs of another repository ran on the same Mac at low priority
(`nice`) during the chaos phase and the plateau. Times below are with that load; no run was repeated without it.

## Rule 5, the three-hour half: campaign `--profile rc1`, LIMITED_PASS

**Chaos, 60 min:** 59 restarts, 39 cuts, 15 872 events. All 3 nodes agree on the active blocks (395), every audit
chain verifies, no node panicked, no block is pending at the end. Of 183 samples 128 read `blocks_pending`, every one 0;
the other 55 fell in a restart and are unknown, not zero. Longest tick 0.049 s over those 128 samples (0.010 s on
`579a392`; the host's load is not separated from it). RSS at the last sample: 32 564 / 32 232 / 32 672 kB.

**Plateau, 120 min:** no restarts, 23 cuts, 31 822 events, the event memory saturated first (65 536 ids, 4 096 evicted
on every node). Agreement (256), audit chains, no panic, nothing pending at the end. `blocks_pending` read in all 363 samples, 0 in every one. Longest tick 0.049 s.
Judged from t = 1 320 s, first against last third:

| Node | RSS peak (kB) | State file peak (bytes) | fds |
|---|---|---|---|
| 1 | 50 996 → 52 640 | 3 714 266 → 3 706 866 | 27 → 27 |
| 2 | 51 084 → 51 396 | 3 713 651 → 3 705 325 | 27 → 27 |
| 3 | 50 840 → 52 168 | 3 710 799 → 3 710 978 | 29 → 27 |

RSS rose 3.2 / 0.6 / 2.6 %, against 1.5 / 2.3 / 1.2 % on `579a392`, and its peak is 7 to 9 MB higher (52.6, 51.4 and
52.2 MB against 45.2, 43.3 and 43.5). The code of the two builds differs in the copy thread alone (three files), so the
likely reading is that at a small state the thread costs what it saves many times over at the bounds (rule 6 below);
one run of each, not isolated from the host's load. On every node the last sample is still the highest.

## Rule 4: benches on the candidate

Commands: [run.sh](bench/run.sh). The exit status of every run is in [progress.log](progress.log): 0, and 1 for the control, as it must be.

| # | Target (ADR-0031) | Measured here (worst) | `579a392` | Within |
|---|---|---|---|---|
| S1 | signal → node 1 stops passing ≤ 500 ms | 11 ms (n=20, median 10) | 11 ms | yes |
| S2 | → every peer stops ≤ 3 s | 11 ms (n=60) | 12 ms | yes |
| S3 | lift → node passes again ≤ 1 s; peer ≤ 3 s | node 1 ≤ 11 ms, peers ≤ 15 ms over retract / unban / flush; unban in reaction R3 ≤ 16 ms | 12 / 18 / 19 ms | yes |
| S4 | lease end → XDP and peers ≤ 2 s after the signed end | expiry recorded ≤ 974 ms after the signed end, then node 1 ≤ 10 ms, peers ≤ 25 ms | 974, then 15 / 29 ms | yes |
| S5 | block end → rule gone from the node's RIB ≤ 5 s (≤ 64 changes) | 2 003 ms (unban; retract 1 061, flush 1 017, expiry 987) | 1 997 ms | yes |
| S6 | legitimate loss during blocks ≤ 0.5 % | 0 of 111 654 pings lost | 0 of 104 312 | yes |
| S7 | control socket under flood ≤ 1 s; tick ≤ 500 ms; repair ≤ 120 s | control max 1 ms (21 answers); no tick over 500 ms; all 3 nodes hold 16 384 (the envelope) 11 s after the flood; 56 493 urgent broadcasts dropped, so the repair path was exercised | 1 ms; none; 9 s | yes |
| RTO | crash (SIGKILL) with a block on disk: apply ≤ 10 s, mesh ≤ 30 s | control answers 128–156 ms; attacker's last reply 53–81 ms; all peers back 132–1 140 ms, in 20 rounds (3 and 10 nodes) | 113–148; 55–71; 137–1 140 ms | yes |
| control | a node that restores nothing must fail X2 | attacker still answered 2 139–3 109 ms after the kill; X2 FAIL in 3 of 3 rounds | 2 132–3 113 ms | as intended |

Upstream GoBGP follows the node's own RIB within 6 ms at the worst case of each way.

## Rule 3: runbook rehearsal, against RC-1's binaries in both directions

`scripts/runbook-rehearsal.sh` of `7ac9cf7`, the candidate against the admitted RC-1 binaries
(`42c3047b…`, build `ee16318a3dc9`; hashes in `rehearsal/*/inputs.sha256`):

- `rehearsal/rc1-new`: RC-1 installed, upgraded to the candidate, rolled back. 33 PASS, 0 failed, 0 runbook deviations.
- `rehearsal/new-rc1`: the candidate installed, swapped for RC-1, returned. 33 PASS, 0 failed, 0 runbook deviations.

One node at a time with a rehearsal's load; a mesh of mixed versions and a large state file were not tried here.

## Rule 6: a running node with every table at its bound

`bounds/`: `run-mesh.sh` of 2026-11-07, two nodes meshed over loopback, 1 800 s held, 16 retracting
connections a node. The run that failed the plan on `579a392`, now on the binary CI built.

| | A (measured) | B (its peer) | `579a392`: A / B |
|---|---|---|---|
| longest tick | 0.343 s | 0.393 s | 0.257 / 0.357 s |
| ticks over 0.5 s (S7) | 0 of 1 880 samples | 0 of 1 885 | 0 |
| event ids, strikes, active blocks | 65 536 each | 65 536 each | the same |
| blocks waiting for the kernel map, most | 204 765 | 147 468 | 198 898 / 160 962 |
| own claims lifted by the run | 14 787 | 17 686 | 13 809 / 14 042 |
| a retraction answered, p50 / p99 | 0.18 / 1.24 s | 0.16 / 1.27 s | 0.18 / 0.98 and 0.17 / 0.97 s |
| **RSS, most** | **1.59 GB** | **1.70 GB** | 3.78 / 3.78 GB |

**The tick is within S7, and the memory within the plan** of RUNBOOK §4 (2.2 GiB, 2.36 GB). RSS reached its highest by the
25th minute on A and by the 15th on B, and did not rise after. The change measured on a build of the VM
(1.50 / 1.67 GB) holds on the archive's binary.

Not reached: own retraction records and lease records at 262 144 (95 867 lease records at A's end).

**Slower at the tail:** the slowest hundredth of the retractions waited 1.24 to 1.27 s, against 0.97 to 0.98 s before and 0.76 to
0.92 s on the VM's build of the same change. The answer waits for the disk and has no target in ADR-0031; the cause was
not looked for then; it was found [the next day](../2026-12-16-state-copy-contention/README.md): the copy and the freeing of
the last one fought for one lock.

## What this does not establish

- Nothing with a period over three hours: log rotation at a day's volume, the host's daily timers. That is what
  `--profile long` is for. A leak slower than the plateau sees is not: that profile then restarted a random node every 10 minutes
  (corrected 2026-12-16, and its 24 h no longer do; [a separate run](../2026-12-16-memory-over-events/README.md) looked for one).
- One VM, three nodes (ten in one bench), generic XDP: no physical NIC, no upstream router's FlowSpec
  validation, no mesh above ten nodes here.
- No second agent has read this record.
