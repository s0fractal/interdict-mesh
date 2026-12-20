#!/usr/bin/env python3
"""What each own retraction refused in a run was refused at: `refusals.py NODE_LOG METRICS [OUT.csv]`.

The node (log filter `orchestrator::block_table=debug`) writes one line per refusal, under the table's lock, with the
records the retraction needed and the own and the peer records held then. Every line is held to the reserve: a
refusal for want of a record with own + needed <= OWN_RESERVE is room a peer took. The lines are held to the node's
own counter of refusals (METRICS, the run's final-metrics.txt), so a lost line is seen. OUT.csv has one row per ten seconds.
Exit 1 when a refusal is below the reserve, or the lines are not all the refusals."""
import re
import sys
from datetime import datetime

OWN_RESERVE, MAX = 65_536, 262_144
LINE = re.compile(r"\[(\S+) DEBUG orchestrator::block_table\] own retraction refused: records_short=(true|false) "
                  r"needed=(\d+) own=(\d+) peer=(\d+) claims=(\d+)\s*\Z")


def main(log, metrics, out=None):
    rows, unread = [], 0
    for line in open(log, encoding="utf-8", errors="replace"):
        if "own retraction refused" not in line:
            continue
        m = LINE.match(line)
        if m is None:
            unread += 1
            continue
        at = datetime.fromisoformat(m[1].replace("Z", "+00:00")).timestamp()
        rows.append((at, m[2] == "true", *map(int, m.groups()[2:])))
    text = open(metrics, encoding="utf-8").read()
    value = lambda name: int(float(re.search(rf"^{re.escape(name)} (\S+)$", text, re.M)[1]))  # noqa: E731
    counted = value('interdict_detector_retractions_total{result="refused"}')
    counter = value("interdict_own_retractions_refused_below_reserve_total")
    short = [r for r in rows if r[1]]
    below = [r for r in short if r[3] + r[2] <= OWN_RESERVE]
    early = [r for r in short if r[3] + r[4] + r[2] <= MAX]
    print(f"refusals: {len(rows)} lines, {counted} counted by the node, {unread} unread")
    print(f"  for want of a record: {len(short)}; for another reason: {len(rows) - len(short)}")
    if short:
        print(f"  own records held then: {min(r[3] for r in short)} to {max(r[3] for r in short)}; "
              f"peer records: {min(r[4] for r in short)} to {max(r[4] for r in short)}; "
              f"records needed by one: {min(r[2] for r in short)} to {max(r[2] for r in short)}")
    print(f"  below the reserve: {len(below)} (the node's counter: {counter}); with room for the records: {len(early)}")
    if out and rows:
        by = {}
        for r in rows:
            by.setdefault(int((r[0] - rows[0][0]) // 10) * 10, []).append(r)
        with open(out, "w", encoding="utf-8") as f:
            f.write("since_first_s,refusals,own_min,own_max,peer_min,peer_max,needed_max\n")
            for t, rs in sorted(by.items()):
                own, peer = [r[3] for r in rs], [r[4] for r in rs]
                f.write(f"{t},{len(rs)},{min(own)},{max(own)},{min(peer)},{max(peer)},{max(r[2] for r in rs)}\n")
    return 1 if below or early or counter or unread or len(rows) != counted else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
