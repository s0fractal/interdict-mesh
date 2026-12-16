> Kept as written. Its clock times were guessed and are up to 25 minutes late; by the runs' logs the parts were written before
> 00:56, 01:32 and 02:00, when their runs began.

# Does the retraction tail at the bounds follow the host's load? Written before the runs, 2026-12-16 01:20
Node 1688c14 (7ac9cf7's code plus four gauges), run-mesh.sh of 2026-11-07, two nodes, hold 600 s, 16 connections a node.
Runs: quiet-1, loaded (as many `nice yes` on the Mac as it has cores), quiet-2.
Expected if the host's load made 1.24 s on 2026-12-15: p99 of a retraction is at most 1.0 s on both nodes in both quiet runs,
and at least 1.2 s on one node in the loaded one; the longest copies or writes grow with it.
If quiet runs give 1.2 s or more, the load is not the cause. Anything between: not settled.

# Second question, written 2026-12-16 01:35 before its runs: why a copy has two lengths
Seen: a node's copy at the bounds is 57-75 ms or 250-380 ms, stays in one mode for minutes, and switches by itself, quiet or loaded.
Guess: glibc gives a freed copy's memory back to the kernel in some rounds (a heap's top is free) and keeps it in others; a copy
into returned memory takes a page fault for every page. timings2.sh: 300 s, default malloc against MALLOC_TRIM_THRESHOLD_=1G with
MALLOC_TOP_PAD_=64M, twice each, in turn, with the copy thread's page faults.
Expected if so: the copy thread takes tens of thousands of faults a copy in the long mode and few in the short one, and the runs
that keep memory have no long mode after the fill. If long copies come without faults, or with kept memory, the guess is wrong.

# Outcome of the second question and the third, written 2026-12-16 01:57 before the fixed runs
The guess was wrong: the long copies take no page faults, and kept memory changed nothing. perf: during short copies the writer is
idle; every long copy runs while the writer frees the snapshot it wrote, and both wait for one arena lock.
Change: the copy and the freeing take turns. Expected of fixed-1 and fixed-2 (300 s): no copy over 150 ms after the fill on
either node, p99 of a retraction at most 1.0 s on all four. If long copies stay, the cause is not (only) this.
