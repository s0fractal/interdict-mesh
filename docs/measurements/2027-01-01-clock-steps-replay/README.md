# A node's log over clock steps replays (REPLAY-R6), 2027-01-01

`bench/mesh.sh clock`, three nodes in the reference VM (aarch64, generic XDP), clocks shifted with
libfaketime. Output: [clock.txt](clock.txt).

- Node 2's clock stepped nine times: an hour both ways (S4), 15 minutes and an hour both ways (S6).
  Around each step of S6 it took an event, the same again, a second reason, both taken back, and a
  new block, and answered each as without a step.
- `--replay` of its log: 32 decisions reproduced, 0 mismatched, 0 left out (C11).
- Control, in a shortened run (S6 only): a node built to write the wall clock into its decision
  records fails the replay (exit 1); the unchanged node passes it (30 reproduced).

One full run of the build. A restart under a wrong clock restores a state file, which replay does not cover.
