# Does a node's memory grow with the events it has handled? (2026-12-16)

**Why it was asked.** On the plateaus of the last three RC-2 candidates every node's RSS was still rising at the end of two hours, by 180 to
1 240 kB an hour after the 40th minute. The candidates' records said the long campaign would show whether that ends. **It could not:**
until this day `--profile long` ran the soak with its default of a random node restarted every 10 minutes, and a restarted node starts
from 28 MB again. The two-hour plateau is the longest life of a process in all of RC-2.

**Run:** candidate `2dd2e49`'s binaries, the plateau phase as `campaign.py` sets it (3 nodes, 256 addresses, event memory saturated first, a cut
every 300 s, no restarts), 100 minutes. From the 40th to the 70th minute [event-burst.py](event-burst.py) added 50 signals a second with new event ids to
each node: 89 996 a node, as many as the plain load gives it in 51 hours. The expectations were written first:
[PLAN.md](PLAN.md). Samples every 30 s: [memory.csv](memory.csv).
The driver ran under the name `drive.py`; it was renamed here, its code unchanged, because an older record cites a file of that name.

| RSS, kB | node 1 | node 2 | node 3 |
|---|---|---|---|
| at 40 min, before the fast part | 50 868 | 49 704 | 50 780 |
| at 70 min, after 90 000 events more | 52 264 | 52 036 | 52 736 |
| **gained in the fast half hour** | **1 396** | **2 332** | **1 956** |
| of it in its last 10 minutes | 88 | 304 | 368 |
| gained in the plain half hour after it | 80 | 156 | 524 |
| of it in its last 10 minutes | 0 | 0 | 0 |

The run itself passed as a plateau: agreement on 256 blocks, audit chains, no panic, nothing pending, longest tick 0.031 s.

## What the registered expectations say

- **E, a cost per event never given back: refuted.** It wanted 9 to 60 MB a node; the most was 2.3 MB.
- **T, a cost per hour whatever the load: refuted as the whole story.** It wanted under 1 MB in the fast half hour.
- **H, the heap settling: met in part.** The last 10 fast minutes stayed under 1 MB on every node. The half hour after was to stay
  under 0.3 MB, and node 3 gained 0.5. So "settled" is shown for two nodes of three. No node gained anything in the last ten minutes.

**What can be relied on:** if all of the fast part's rise were a cost per event and never ended, the plain load would add about 3 MB a node in
72 hours. A leak of the size the plateaus' slopes suggested (13 to 87 MB in 72 hours) is not there.

## What it does not establish

- A cost that comes with time alone and is small: 100 minutes cannot tell 0.3 MB an hour from none.
- The mesh's relay under the same number of claims: signals merged into running claims, and each node's audit log grew by 106 bytes for each fast event
  in the mesh against about 340 for a plain one. The node's own intake had two days' events, the relay had fewer.
- New addresses, a full block table (its RSS is another matter: the records of rule 6), another allocator or architecture.
- The driver's reader saw no reply lines, so that the events were handled rests on the audit logs' growth, not on answers.

A direct test is a phase of the long profile without restarts. Since the same day `--profile long` has one: its 24 h are the plateau again, judged.
10 % of about 51 MB between the first and last third, 16 hours apart, is about 0.3 MB an hour: growth at six of the nine slopes that
started this would fail it. This record first said such a phase had to wait for the next candidate because a campaign is tied to the
candidate's commit. It is not: the receipt names the binary by digest, and the commit is the harness's.
