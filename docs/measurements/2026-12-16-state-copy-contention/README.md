# Why some retractions waited 1.4 s at the bounds: the copy and the freeing of the last one (2026-12-16)

The RC-2 candidate [`7ac9cf7`](../2026-12-15-rc2-candidate-7ac9cf7/README.md) answered its slowest retractions in 1.24 to
1.27 s, and its record said the cause was not looked for. It is this: after a write, the writer thread frees the snapshot
it wrote, about a million small pieces; the copy thread often makes the next copy at that moment, out of the same malloc
arena, and both wait for that arena's lock. Such a copy takes 190 to 380 ms instead of 50 to 90. The next copy may start
only four copy lengths later (`COPY_SPACING`), so the answer that waits for it waits longer too.

**The change:** the two take turns (`arena_turn` in `state_store.rs`). Answers still go out before the freeing. A caller that
needs a copy waits for the freeing before it takes the table, not while it holds it.

## Runs

`run-mesh.sh` of 2026-11-07: two nodes, every table at its bound, 16 retracting connections a node. Lab: Lima `sokol-lab`,
aarch64, 10 vCPU. Build: the candidate's code and four new gauges (`interdict_state_{copy,write}_seconds`, `…_max`); `fixed` also
has the change. After the fill (t > 110 s):

| run, node | copies over 150 ms | copy, median / longest | write, median | retraction p50 / p99 | longest tick |
|---|---|---|---|---|---|
| quiet-1 A | 0 of 579 | 52 / 64 ms | 238 ms | 0.61 / 0.66 s | 0.143 s |
| quiet-1 B | 411 of 577 | 231 / 282 | 334 | 0.73 / **1.40** | 0.408 |
| loaded A | 9 of 639 | 107 / 210 | 542 | 1.36 / 1.52 | 0.411 |
| loaded B | 102 of 603 | 85 / 387 | 512 | 1.34 / 1.92 | 0.438 |
| quiet-2 A | 131 of 582 | 69 / 324 | 361 | 0.96 / **1.47** | 0.355 |
| quiet-2 B | 1 of 587 | 68 / 174 | 349 | 0.94 / 1.19 | 0.215 |
| default-1 A | 192 of 281 | 232 / 291 | 356 | 0.79 / **1.47** | 0.359 |
| default-1 B | 199 of 280 | 232 / 302 | 353 | 0.76 / **1.48** | 0.354 |
| default-2 A | 0 of 289 | 72 / 83 | 364 | 0.98 / 1.06 | 0.295 |
| default-2 B | 0 of 288 | 65 / 72 | 362 | 0.98 / 1.06 | 0.208 |
| keep-1 A | 164 of 279 | 212 / 299 | 335 | 0.85 / **1.39** | 0.362 |
| keep-1 B | 183 of 278 | 213 / 290 | 331 | 0.73 / **1.38** | 0.324 |
| keep-2 A | 160 of 279 | 188 / 261 | 301 | 0.78 / **1.27** | 0.371 |
| keep-2 B | 196 of 278 | 205 / 305 | 330 | 0.65 / **1.39** | 0.346 |
| **fixed-1 A** | **0 of 287** | 75 / 89 | 346 | 0.93 / 1.06 | 0.228 |
| **fixed-1 B** | **0 of 288** | 64 / 74 | 345 | 0.93 / 1.03 | 0.205 |
| **fixed-2 A** | **0 of 277** | 53 / 86 | 245 | 0.63 / 0.68 | 0.156 |
| **fixed-2 B** | **0 of 282** | 61 / 84 | 340 | 0.92 / 0.97 | 0.309 |

The first three runs held 600 s, the rest 300 s. `loaded`: as many `nice yes` on the Mac as it has cores. `keep`: malloc told to
keep freed memory. A copy is counted when the gauge, read two to four times a second, shows a new length; two equal in a row count once.

## What was expected, and what came ([PLAN.md](PLAN.md), each part written before its runs)

1. *The host's load made the tail.* **Refuted:** both quiet runs passed 1.2 s. Load is a second cause: it doubled the
   median (longer writes).
2. *Freed memory goes back to the kernel, and the next copy pays for it in page faults.* **Refuted:** the long copies take no
   faults ([faults.txt](faults.txt)), and kept memory changed nothing.
3. *Taking turns ends the long copies, with p99 at most 1.0 s on all four nodes.* **The first half held:** 0 of 1 134. **The second
   did not on two nodes** (1.06 and 1.03 s). What is left there is the write, about 0.35 s, which a retraction can meet twice.

What named the cause was the profile ([overlap.txt](overlap.txt)): while eight short copies ran, the writer was not on a
processor once; while 28 bursts of copying ran on a node in the long mode, it ran for a third of the time, in malloc, `cfree` and
the lock's slow path (`__lll_lock_wait_private`), and the copy thread showed the same lock.

A node without the change can run for minutes without one long copy (default-2, quiet-1 A), so two clean runs alone would show
little. What carries the claim is the profile with the test that the two cannot overlap
(`a_copy_and_the_freeing_of_a_written_one_take_turns`).

## What this does not establish

- Gain in the middle: the median is not better than before (0.63 to 0.93 s against 0.61 to 0.98 s).
- A comparison with the candidate's 1.24 s as a number: that run held 1 800 s, and 14 787 of A's 95 802
  retractions lifted a claim, so its percentiles are over another mixture (its median is 0.18 s).
- Memory: RSS was not compared. The change frees the same memory, on the same thread, later by at most one copy.
- The freeing of a snapshot whose write failed, which is replaced by a newer one: it does not take turns.
- One VM, one libc (glibc 2.39). No second agent has read this record.

Files: [copies.csv](copies.csv) (every copy and write seen), [runs.json](runs.json) (the table), `reduce.py`, `faults.py`, `overlap.py`
(the reductions), `run-load.sh`, `run-faults.sh`, `profile.sh` (the runs; `fixed` is `run-faults.sh` with `A=1` on the changed
build). Raw samples and profiles are not kept here.
