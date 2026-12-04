#!/usr/bin/env python3
"""Counts a node's DETECTOR_RETRACT audit records by result and by whether the target's index
from the driver's first address is past the support bound (65 536 targets). Reads record texts,
one per line, on stdin (for example `strings -n 8 events.sntl* | grep ^DETECTOR_RETRACT`).
Measurement only.
    retract-by-index.py FIRST_ADDRESS < records
"""
import collections
import ipaddress
import json
import sys

BOUND = 65536


def main() -> None:
    base = int(ipaddress.ip_address(sys.argv[1]))
    counts = collections.Counter()
    for line in sys.stdin:
        if not line.startswith("DETECTOR_RETRACT|"):
            continue
        fields = dict(f.split(":", 1) for f in line.strip().split("|")[1:] if ":" in f)
        try:
            index = int(ipaddress.ip_address(fields["IP"])) - base
        except (KeyError, ValueError):
            counts["unreadable"] += 1
            continue
        result = fields.get("Result", "?")
        counts[f"{result} {'past' if index >= BOUND else 'within'}"] += 1
    print(json.dumps(dict(sorted(counts.items())), indent=1))


if __name__ == "__main__":
    main()
