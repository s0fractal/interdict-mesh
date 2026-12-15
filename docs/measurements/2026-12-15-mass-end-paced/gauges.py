#!/usr/bin/env python3
"""Sample both nodes' bound gauges and ticks every second while run-mesh.sh runs.

    python3 gauges.py OUT.csv SECONDS

Waits for node A's endpoint (9471), then writes one line per node and second. Only reads /metrics.
"""
import sys
import time
import urllib.request

NAMES = {
    "tick_s": "interdict_tick_seconds",
    "tick_max_s": "interdict_tick_seconds_max",
    "settle_backlog": "interdict_mesh_settle_backlog",
    "lease_records": "interdict_mesh_lease_records",
    "retractions_own": 'interdict_mesh_retraction_records{scope="own"}',
    "retractions_peer": 'interdict_mesh_retraction_records{scope="peer"}',
    "blocks_active_v4": 'interdict_blocks_active{family="ipv4"}',
    "blocks_pending": "interdict_blocks_pending",
}
NODES = {"a": 9471, "b": 9472}


def read(port):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as r:
        text = r.read().decode()
    return dict(line.rsplit(" ", 1) for line in text.splitlines() if line and line[0] != "#")


def main(out, seconds):
    for _ in range(600):
        try:
            read(NODES["a"])
            break
        except OSError:
            time.sleep(0.2)
    t0 = time.time()
    with open(out, "w") as f:
        f.write("t_s,unix_s,node," + ",".join(NAMES) + "\n")
        while (t := time.time()) - t0 < seconds:
            for n, port in NODES.items():
                try:
                    m = read(port)
                except OSError:
                    continue        # the node is gone or slow: a missing line, not a zero
                f.write(f"{t - t0:.1f},{t:.1f},{n}," + ",".join(m.get(k, "") for k in NAMES.values()) + "\n")
            f.flush()
            time.sleep(max(0.0, 1 - (time.time() - t)))


if __name__ == "__main__":
    main(sys.argv[1], float(sys.argv[2]))
