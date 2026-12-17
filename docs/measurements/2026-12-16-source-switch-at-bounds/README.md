# A source returned to observe with every block it holds on the mesh (2026-12-16)

Serves `31906713` (a claim only observing sources hold is taken back from the mesh,
[#127](https://github.com/s0fractal/interdict-mesh/pull/127)), whose closure said the cost was not measured in a
running node at its bounds.

**In short.** A held 262 144 own claims, all a table can, and B enforced 65 536 of them, all a kernel
map can. Switched to observe, A took every claim back in 64 ticks and B let the last target go after
64.5 s. A's longest tick in that time was 0.286 s, within S7 (0.5 s). Switched to drop again, B
enforced 65 536 targets after 5.9 s.

## Run

```
sudo docs/measurements/2026-12-16-source-switch-at-bounds/source-switch.sh target/release/orchestrator OUT
```

The first run (`r1`), build `906f481619e8`, reference VM `sokol-lab` (Lima vz, aarch64, 10 vCPU, 16 GiB), both
nodes on one host over loopback, sampled four times a second by `samples.py`.

| | expected before the run | measured |
|---|---|---|
| A's longest tick while taking back | at most 0.5 s (S7) | 0.286 s; median 0.159 s, against 0.021 s in the 15 s before |
| B enforces nothing of A's | yes | after 64.5 s |
| whole tables A sent because the views differed | none or one | **two**, 13.6 s and 29.8 s after the switch |
| the same after the switch back to drop | one | one |

## What it says

- **The delay is the pace.** 4 096 targets a tick: a node with 65 536 claims takes 16 s, one with a full
  table 64 s. Until its turn a target is still blocked on the peers, though the node itself stopped
  dropping it at the switch.
- **The two resends came from the peer's full share, by design.** B had room for 196 608 of A's
  262 144 claims. While A has no room at B, B counts the refused claims in its view of A; once the
  retractions free some, it stops (`digest_ids_of`), the digests differ, and B asks for the table to
  fill the room. Checked by a control run (`r2`, below). Left as it is: B cannot know that the claims it
  asks for are also about to go, and requests are limited by the cooldown.

## Control: a peer with room for every claim (`r2`)

```
sudo docs/measurements/2026-12-16-source-switch-at-bounds/source-switch.sh target/release/orchestrator OUT 49152
```

Build `d67d779be735`, 196 608 claims at A, all of them held by B. Expected before the run: no resend
while A takes its claims back.

| | r1, 262 144 claims | r2, 196 608 claims |
|---|---|---|
| whole tables sent while taking back | 2 | **0** |
| after the switch back to drop | 1 | 1 |
| A's longest tick while taking back | 0.286 s | 0.183 s |
| B enforces nothing of A's after | 64.5 s | 48.5 s |
| B enforces 65 536 again after | 5.9 s | 2.0 s |

## Not covered

- A second switch to observe while the table is full: the 262 144 retraction records of the first one fill
  their memory until the claims' ends, so the claims offered again would stay offered until records
  are forgotten.
- Peers on other hosts, more than one peer, and a table that keeps changing while claims are taken back.
