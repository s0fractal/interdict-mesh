#!/usr/bin/env python3
"""End every block of node A's full table in one tick: `pause-past-end.py OUT_DIR [KNOWN TTL]` beside run-mesh.sh (root).

A's table is watched until the first block is in force and until all CAPACITY are. A block's lease is TTL seconds from
then, so A is stopped (SIGSTOP) just before the first one ends and let go just after the last: its clock has run on, and
the next tick finds them all ended. With KNOWN and TTL (the run's CLAIM_TTL) it waits for that many targets, blocked or
waiting for room, and stops A until the last of those claims has ended too. OUT_DIR/marks.json has the times and what A held before and after the stop;
OUT_DIR/after.csv has A's table, its removed entries and its tick ten times a second for a minute after."""
import json
import os
import signal
import subprocess
import sys
import time
import urllib.request

CAPACITY = 65_536
URL = "http://127.0.0.1:9471/metrics"
OUTCOMES = ["interdict_block_outcomes_total{effect=\"%s\"}" % e for e in ("dropped", "none", "unknown")]
COLUMNS = {
    "active": ["interdict_blocks_active{family=\"ipv4\"}"],
    "pending": ["interdict_blocks_pending"],
    "backlog": ["interdict_mesh_settle_backlog"],
    "removed": [*OUTCOMES, "interdict_block_outcomes_lost_total"],
    "tick_s": ["interdict_tick_seconds"],
    "tick_max_s": ["interdict_tick_seconds_max"],
}


def read():
    with urllib.request.urlopen(URL, timeout=5) as r:
        text = r.read().decode()
    m = dict(line.rsplit(" ", 1) for line in text.splitlines() if line and line[0] != "#")
    row = {k: sum(float(m.get(n, 0)) for n in names) for k, names in COLUMNS.items()}
    return row, {k: float(v) for k, v in m.items() if k.startswith("interdict_tick_longest_part_seconds")}


def wait(test):
    while True:
        try:
            if test(read()[0]):
                return time.monotonic()
        except OSError:
            pass
        time.sleep(0.1)


def main(out, known=0, ttl=900):
    os.makedirs(out, exist_ok=True)
    first = wait(lambda m: m["active"] > 0)
    full = wait(lambda m: m["active"] >= CAPACITY and m["active"] + m["pending"] >= known)
    pid = int(subprocess.check_output(["pgrep", "-x", "-f", r".*--interface ima0 .*"]).split()[0])
    time.sleep(max(0.0, first + ttl - 5 - time.monotonic()))
    before, parts_before = read()
    os.kill(pid, signal.SIGSTOP)
    stopped = time.monotonic()
    try:
        time.sleep(max(0.0, full + ttl + 5 - time.monotonic()))
    finally:
        os.kill(pid, signal.SIGCONT)
    let_go = time.monotonic()
    with open(os.path.join(out, "after.csv"), "w", encoding="utf-8") as f:
        f.write("t_s," + ",".join(COLUMNS) + "\n")
        while time.monotonic() < let_go + 60:
            try:
                row, parts = read()
                f.write(f"{time.monotonic() - let_go:.2f}," + ",".join(f"{v:g}" for v in row.values()) + "\n")
            except OSError:
                pass
            time.sleep(0.1)
    with open(os.path.join(out, "marks.json"), "w", encoding="utf-8") as f:
        json.dump({"filled_in_s": round(full - first, 1), "stopped_for_s": round(let_go - stopped, 1), "before": before,
                   "after": row, "longest_tick_before": parts_before, "longest_tick_after": parts}, f, indent=1)
        f.write("\n")


if __name__ == "__main__":
    main(sys.argv[1], *map(int, sys.argv[2:4]))
