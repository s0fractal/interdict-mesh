#!/usr/bin/env python3
"""The shadow gate's verdicts, filed as signed records in the node's store (ADR-0036).

    shadow-bridge.py file --store DIR --actor A --key SEED --gate MIN_DECISIONS MIN_USEFUL NUM/DEN
                          [--audit PATH] [--monitor BIN] [--node NAME]

Runs `monitor --shadow-verdicts` on the node's audit chain, outside the node's loop, and files one
`shadow-verdict@1` lineage per local source in the Warrant 3 store at DIR (a directory holding
`.warrant/`, whose `.warrant/v3.json` binds the key to the actor and, until the schema is in the
store, gives the actor the schema/author role). A new version is filed when what the
verdict says changed, or when the newest is older than REFRESH_SECONDS; a source the chain no longer
holds gets one version saying so. Nothing here changes what the node does: the compiler of the store
into source modes is its own decision (G3), and reads these records under its own trust.

Needs the pinned warrant-graph (.github/warrant-requirements.txt).
"""
import argparse
import contextlib
import fcntl
import json
import re
import subprocess
import sys
import time
from pathlib import Path

SCHEMA = "shadow-verdict@1"
STATE = "judged"
FORMAT = "interdict-shadow-verdicts/1"
# A source name the node's per-source modes can name (ADR-0035): not the operator, a static block, a peer
# or an outcome whose cause did not read.
NOT_LOCAL = ("operator", "static", "other")
# Local sources judged in one run; past it the run files nothing (a node's detectors are named by its
# adapters, MAX_SOURCES = 16 of them in the node's metrics).
MAX_SOURCES = 64
# What monitor may print; past it the run files nothing.
MAX_OUTPUT_BYTES = 1024 * 1024
MONITOR_SECONDS = 600
# A verdict that says the same is filed again once its newest version is this old, so a reader can tell
# a current verdict from one the bridge stopped renewing.
REFRESH_SECONDS = 3600
# Runs on one store take turns: a run holds LOCK_NAME in the store's directory from the monitor's read to
# its last filed version, so two runs never plan on the same leaf (a fork, which refuses every later run)
# and the later holder reads a chain no older than the earlier one's. A run that waits longer than
# LOCK_SECONDS (one whole run of the holder, and a minute) files nothing.
LOCK_NAME = ".shadow-bridge.lock"
LOCK_SECONDS = MONITOR_SECONDS + 60
LOCK_POLL_SECONDS = 0.05
VERDICTS = ("INVALID_POLICY", "INVALID_COUNTS", "INSUFFICIENT_DECISIONS", "INSUFFICIENT_UTILITY",
            "REGRET_EXCEEDED", "ELIGIBLE", "AUDIT_GAP")
# JSON integers a Warrant record holds exactly.
MAX_INT = 2 ** 53 - 1
COUNTS = ("blocks", "useful", "regret", "unknown", "observed")
SCHEMA_BODY = {
    "name": SCHEMA,
    "fields": {"state": "str", "source": "str", "verdict": "str", "blocks": "int", "useful": "int", "regret": "int",
               "unknown": "int", "observed": "int", "policy": "obj", "audit": "obj", "node": "str?"},
    # One state and no guard: a verdict is what its filer computed, relied on as far as a reader trusts the
    # filer; nothing closes it.
    "states": {STATE: None}, "closed": [], "successors": {},
}
HEX64 = re.compile(r"[0-9a-f]{64}\Z")


class Refused(Exception):
    """A run that files nothing: printed as `FAIL <why>`, exit 1."""


def count(v):
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= MAX_INT


def read_verdicts(text):
    """The monitor's document, checked field by field; Refused when any field is not what ADR-0036 says."""
    try:
        doc = json.loads(text)
    except ValueError as e:
        raise Refused(f"monitor printed no JSON document: {e}") from None
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        raise Refused(f"monitor's output is not {FORMAT}")
    audit, policy = doc.get("audit"), doc.get("policy")
    if not (isinstance(audit, dict) and set(audit) == {"head", "first_seq", "next_seq", "segments"}
            and isinstance(audit["head"], str) and HEX64.match(audit["head"])
            and all(count(audit[k]) for k in ("first_seq", "next_seq", "segments"))):
        raise Refused("monitor's audit summary does not read")
    if not (isinstance(policy, dict) and set(policy) == {"min_decisions", "min_useful", "max_regret_num", "max_regret_den"}
            and all(count(v) for v in policy.values())):
        raise Refused("monitor's policy does not read")
    if not count(doc.get("gaps")) or not isinstance(doc.get("sources"), list):
        raise Refused("monitor's gaps or sources do not read")
    for s in doc["sources"]:
        if not (isinstance(s, dict) and set(s) == {"source", *COUNTS, "verdict"} and isinstance(s["source"], str)
                and s["source"] and s["verdict"] in VERDICTS and all(count(s[k]) for k in COUNTS)):
            raise Refused(f"a source's verdict does not read: {s!r:.200}")
    # Asked of the document, before anything is filed: a refused run leaves a new store without even the schema.
    judged = [s["source"] for s in doc["sources"] if local(s["source"])]
    if len(set(judged)) != len(judged):
        raise Refused("monitor named a source twice")
    if len(judged) > MAX_SOURCES:
        raise Refused(f"{len(judged)} local sources, more than {MAX_SOURCES}: nothing is filed")
    return doc


def local(name):
    return name not in NOT_LOCAL and not name.startswith("peer ")


def run_monitor(monitor, audit, gate):
    try:
        r = subprocess.run([monitor, "--shadow-verdicts", audit, "--shadow-gate", *gate],
                           capture_output=True, timeout=MONITOR_SECONDS, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Refused(f"monitor did not run: {e}") from None
    if r.returncode != 0:
        raise Refused(f"monitor exited {r.returncode}: {r.stderr.decode(errors='replace').strip()[:500]}")
    if len(r.stdout) > MAX_OUTPUT_BYTES:
        raise Refused(f"monitor printed more than {MAX_OUTPUT_BYTES} bytes")
    return r.stdout.decode(errors="replace")


def says(body):
    """What a version says, without the chain it was read from: the same verdict on a longer chain says the same."""
    return {k: v for k, v in body.items() if k != "audit"}


def plan(doc, current, node, now):
    """[(version it follows or None, body)] to file: each local source of `doc`, and each source of `current`
    (source -> (leaf id, leaf body, leaf at)) that `doc` no longer holds."""
    judged = [s for s in doc["sources"] if local(s["source"])]
    base = {"state": STATE, "policy": doc["policy"], "audit": doc["audit"], **({"node": node} if node is not None else {})}
    out = []
    for s in judged:
        body = dict(base, **{k: s[k] for k in ("source", "verdict", *COUNTS)})
        lineage, leaf, at = current.get(s["source"], (None, None, None))
        if leaf is None or says(leaf) != says(body) or now - at >= REFRESH_SECONDS:
            out.append((lineage, body))
    # A source whose outcomes left the retained chain is judged on none: min_decisions >= 1, so the gate's
    # first refusal (common::shadow::evaluate) is INSUFFICIENT_DECISIONS, unless the chain declares a gap.
    gone = "AUDIT_GAP" if doc["gaps"] > 0 else "INSUFFICIENT_DECISIONS"
    held = {s["source"] for s in judged}
    for source, (lineage, leaf, _) in sorted(current.items()):
        if source in held:
            continue
        body = dict(base, source=source, verdict=gone, **{k: 0 for k in COUNTS})
        if says(leaf) != says(body):
            out.append((lineage, body))
    return out


@contextlib.contextmanager
def holding(store):
    """The store's turn: an exclusive flock on LOCK_NAME, released when the run ends or dies."""
    path = Path(store) / LOCK_NAME
    if not path.parent.is_dir():
        raise Refused(f"{store} is no directory")
    with open(path, "a") as held:
        deadline = time.monotonic() + LOCK_SECONDS
        while True:
            try:
                fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise Refused(f"another run holds {path} past {LOCK_SECONDS} s: nothing is filed")
                time.sleep(LOCK_POLL_SECONDS)
        try:
            yield
        finally:
            fcntl.flock(held, fcntl.LOCK_UN)


def file(store, actor, key, gate, audit, monitor, node):
    """One run's read and filing; its caller holds the store (`holding`)."""
    from warrant import records as R
    from warrant.repo import Repo, load_key
    doc = read_verdicts(run_monitor(monitor, audit, gate))
    repo = Repo(store)
    seed = load_key(key, repo.root)
    rep = repo.report()
    if SCHEMA not in rep["schemas"]:
        # A schema counts only when a schema/author of the store's profile files it (Warrant 3): an
        # uncounted one would leave every verdict INVALID, so the run files nothing instead.
        _, profile, _ = repo.config()
        if actor not in profile["roles"].get("schema/author", []):
            raise Refused(f"the store does not count {SCHEMA} and {actor} is no schema/author in its .warrant/v3.json")
        repo.file(actor, seed, [R.record("schema", actor, 0, SCHEMA_BODY)])
        rep = repo.report()
        if SCHEMA not in rep["schemas"]:
            raise Refused(f"the store does not count the {SCHEMA} filed now: {rep['problems']!r:.300}")
    recs = rep["_recs"]
    current = {}
    for L, lin in rep["lineages"].items():
        if lin["schema"] != SCHEMA or recs[L]["actor"] != actor:
            continue
        if lin["leaf"] is None and len(lin["versions"]) > 1:
            raise Refused(f"the {SCHEMA} lineage {L[:12]} forks")
        # A new version names the one it follows: the leaf, which is the root while it stands alone.
        last = lin["leaf"] or L
        leaf = recs[last]
        source = leaf["body"].get("source")
        if source in current:
            raise Refused(f"two {SCHEMA} lineages of {actor} name {source!r}")
        current[source] = (last, leaf["body"], leaf["at"])
    todo = plan(doc, current, node, int(time.time()))
    repo.file(actor, seed, [R.record("entity", actor, 0, body, SCHEMA, lineage=L) for L, body in todo])
    return {"filed": len(todo)}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("file")
    f.add_argument("--store", required=True, type=Path)
    f.add_argument("--actor", required=True)
    f.add_argument("--key", required=True)
    f.add_argument("--gate", required=True, nargs=3, metavar=("MIN_DECISIONS", "MIN_USEFUL", "NUM/DEN"))
    f.add_argument("--audit", default="/var/lib/interdict/audit.log")
    f.add_argument("--monitor", default="monitor")
    f.add_argument("--node")
    a = ap.parse_args(argv)
    from warrant.repo import Failed
    try:
        with holding(a.store):
            done = file(a.store, a.actor, a.key, a.gate, a.audit, a.monitor, a.node)
        print(json.dumps(done, sort_keys=True))
    except (Refused, Failed) as e:
        print(f"FAIL {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
