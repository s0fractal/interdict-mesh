# Does a node's memory grow with the events it has handled? Written 2026-12-16 about 12:33, before the run

Seen: on the plateaus of the last three candidates every node's RSS still rises after the 40th minute, by 180 to 1 240 kB an hour
(least squares), at about 5 300 events an hour over the whole mesh. Nothing in RC-2 can say whether it ends: `--profile long` restarts a random
node every 10 minutes, so the two-hour plateau is the longest life of a process in the whole campaign.

Run: candidate 2dd2e49's binaries, the plateau phase of campaign.py (256 addresses, saturated event memory, no restarts, cuts every 300 s),
100 minutes. From t = 40 min to t = 70 min a driver adds 50 new-id signals a second to each node over one connection,
on the same 256 addresses: about 90 000 a node, 270 000 in the mesh, as many as the plateau brings in two days.
Before and after, the plain load only. Each minute: RSS, and from smaps_rollup the anonymous part.

What each explanation expects of the fast half hour, over what RSS was at t = 40 min:
  E  a cost per event that is never given back   50 times the plain slope: +9 to +60 MB at each node, and it stays
  H  the heap settling (fragmentation)           a rise that ends within the half hour: the last 10 of its 30 minutes under +1 MB,
                                                 and no plain growth after it (under 0.3 MB in the last 25 minutes)
  T  a cost per hour, whatever the load          the same slope as before, under +1 MB
More than one may hold. If E: the next step is a heap profile, and 2dd2e49 does not go to the long campaign.
