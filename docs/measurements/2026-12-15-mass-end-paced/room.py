#!/usr/bin/env python3
"""How much of a freed table stood empty while live targets waited: `room.py [rN ...]`, from rN-gauges.csv.

A target that waits and is not in the settle backlog is live, so `waiting - backlog` is the least number of live ones.
A second counts when at least CAPACITY - active of them, or 1 000, could have been in force and were not."""
import csv
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CAPACITY = 65_536

for run in sys.argv[1:] or ["r13", "r16", "r17"]:
    with open(os.path.join(HERE, f"{run}-gauges.csv"), encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    for node in "ab":
        active_at = [(float(r["t_s"]), int(r["blocks_active_v4"]), int(r["blocks_pending"]) - int(r["settle_backlog"]))
                     for r in rows if r["node"] == node and float(r["t_s"]) > 290]
        idle = [(min(CAPACITY - active, live), t, active, live) for t, active, live in active_at if live > 0]
        worst = max(idle, default=(0, 0, 0, 0))
        seconds = sum(i[0] >= 1_000 for i in idle)
        print(f"{run} {node}: {seconds} s with room for 1 000 or more that waited; at worst {worst[0]} of them, at "
              f"{worst[1]:.0f} s ({worst[2]} in force, {worst[3]} live and waiting); longest tick {rows[-2 if node == 'a' else -1]['tick_max_s']} s")
