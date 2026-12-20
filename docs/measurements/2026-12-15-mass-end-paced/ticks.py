#!/usr/bin/env python3
"""What a pause past the blocks' end did, one line per run: `ticks.py [rN ...]`, from rN/pause-*.

Removed counts blocks the kernel enforced and no longer does (`interdict_block_outcomes_total`), so the fall of the
backlog to 0 with CAPACITY of them removed is the mass end of that many enforced claims."""
import csv
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CAPACITY = 65_536

for run in sys.argv[1:] or ["r9", "r10", "r11", "r12", "r14", "r18", "r20", "r21", "r22"]:
    marks = json.load(open(os.path.join(HERE, run, "pause-marks.json"), encoding="utf-8"))
    rows = [{k: float(v) for k, v in r.items()} for r in
            csv.DictReader(open(os.path.join(HERE, run, "pause-after.csv"), encoding="utf-8"))]
    before = marks["before"]
    start = next(i for i, r in enumerate(rows) if r["removed"] > before["removed"])
    done = next(r for r in rows[start:] if r["backlog"] == 0)
    full = next((r["t_s"] for r in rows[start:] if r["t_s"] > done["t_s"] and r["active"] >= CAPACITY), None)
    parts = {k.split('"')[1]: round(v * 1000, 1) for k, v in marks["longest_tick_after"].items()}
    print(f"{run}: {before['active']:.0f} enforced, {before['pending']:.0f} waiting; stopped {marks['stopped_for_s']} s")
    print(f"  ended by {done['t_s']} s after: {done['removed'] - before['removed']:.0f}; full again at {full} s")
    print(f"  longest tick before {before['tick_max_s']:.3f} s, after {marks['after']['tick_max_s']:.3f} s")
    print(f"  that tick, ms: {parts}")
