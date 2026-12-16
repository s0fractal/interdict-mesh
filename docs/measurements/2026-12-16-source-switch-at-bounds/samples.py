#!/usr/bin/env python3
"""Sample both nodes of source-switch.sh four times a second until killed. Only reads /metrics."""
import sys
import time
import urllib.request

NAMES = {
    "active": 'interdict_blocks_active{family="ipv4"}',
    "tick_s": "interdict_tick_seconds",
    "tick_max_s": "interdict_tick_seconds_max",
    "copy_s": "interdict_state_copy_seconds",
    "mismatches": "interdict_mesh_digest_mismatches_total",
    "snapshots": "interdict_mesh_snapshots_sent_total",
    "dropped_urgent": 'interdict_mesh_broadcasts_dropped_total{class="urgent"}',
    "dropped_bulk": 'interdict_mesh_broadcasts_dropped_total{class="bulk"}',
    "retractions_own": 'interdict_mesh_retraction_records{scope="own"}',
    "retractions_peer": 'interdict_mesh_retraction_records{scope="peer"}',
}

with open(sys.argv[1], "w") as f:
    f.write("unix_s,node," + ",".join(NAMES) + "\n")
    while True:
        t = time.time()
        for node, port in (("a", 9481), ("b", 9482)):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as r:
                    text = r.read().decode()
            except OSError:
                continue            # gone or slow: a missing line, not a zero
            m = dict(x.rsplit(" ", 1) for x in text.splitlines() if x and x[0] != "#")
            f.write(f"{time.time():.2f},{node}," + ",".join(m.get(k, "") for k in NAMES.values()) + "\n")
        f.flush()
        time.sleep(max(0.0, 0.25 - (time.time() - t)))
