#!/usr/bin/env python3
"""A source's signals on known-good addresses as challenges to its verdict, and their replay (ADR-0038).

    source-challenge.py file   --store DIR --actor A --key SEED --verdicts-by B --source S --good CIDR [--good CIDR ...]
                               [--audit PATH] [--monitor BIN]
    source-challenge.py replay --store DIR --actor A --key SEED --challenger C [--challenger C ...]
                               --good CIDR [--good CIDR ...] [--audit PATH] [--monitor BIN]

The shadow gate (ADR-0014) judges a source by what its blocks did: a block that dropped packets is useful,
whoever sent them. A detector that signals a client the operator knows is good passes the gate as long as the
client keeps sending. That is a counterexample only someone who knows the client can give.

`file` reads the node's audit chain (`monitor --verify`, then `monitor --dump`) and finds the `SIGNAL`
records of source S whose target holds an address of a `--good` network (a prefix that covers one counts).
It cites up to MAX_RECORDS of those not cited before by A, each by its sequence number and its exact
text, in one `challenge` against the newest `shadow-verdict@1` version of S filed by B
(scripts/shadow-bridge.py, ADR-0036).

`replay`, run by an actor holding the store's `replayer` role, attests on each challenge of a `--challenger`
it has not replayed yet, on the version that challenge targets (Warrant 3 §5):
- `reproduces`: every cited record is on its own verified chain with the same text, is a `SIGNAL` of the
  challenged version's source, and its target holds an address of the replayer's own `--good` networks;
- `does_not_reproduce`: a cited record says otherwise;
- `no_result`: a cited record is not in the chain's active file (rotated away, or never there);
- `does_not_apply`: the challenge does not read as one of these.

The compiler (scripts/mode-compiler.py, ADR-0037) returns a source to observe on a reproduced challenge of a
named challenger. Nothing here changes a mode.

Needs the pinned warrant-graph (.github/warrant-requirements.txt).
"""
import argparse
import contextlib
import fcntl
import ipaddress
import json
import re
import subprocess
import sys
import time
from pathlib import Path

SCHEMA = "shadow-verdict@1"
# Records one challenge cites; a run cites the rest in a later challenge.
MAX_RECORDS = 16
# --good networks and --challenger names one run takes.
MAX_GOOD = 16
MAX_CHALLENGERS = 8
# Challenges one replay run attests on; the rest wait for the next run.
MAX_REPLAYS = 64
# What monitor may print (the active file's dump) and how long it may take.
MAX_DUMP_BYTES = 256 * 1024 * 1024
MONITOR_SECONDS = 600
# One run at a time per store and command, as the bridge and the compiler take turns.
LOCK_SECONDS = MONITOR_SECONDS + 60
LOCK_POLL_SECONDS = 0.05
# A source name the node accepts (source_modes::is_source_name).
SOURCE_NAME = re.compile(r"[A-Za-z0-9._-]{1,64}\Z")
DUMP_LINE = re.compile(r"(0|[1-9][0-9]{0,18})\t[0-9]{1,20}\t(.*)\Z")


class Refused(Exception):
    """A run that files nothing: printed as `FAIL <why>`, exit 1."""


def networks(values):
    if not values:
        raise Refused("--good: at least one network")
    if len(values) > MAX_GOOD:
        raise Refused(f"--good: at most {MAX_GOOD} networks")
    try:
        return [ipaddress.ip_network(v, strict=False) for v in values]
    except ValueError as e:
        raise Refused(f"--good: {e}") from None


def fields(text):
    """(kind, {field: value}) of a record's text: `KIND|Name:value|...`."""
    kind, *rest = text.split("|")
    out = {}
    for part in rest:
        name, sep, value = part.partition(":")
        if sep and name not in out:
            out[name] = value
    return kind, out


def known_good(target, good):
    """Whether a signal's target holds any address of the `good` networks: a prefix that covers a known-good
    client blocks it, however much else it covers (review of #97, F1)."""
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return False
    return any(net.version == g.version and net.overlaps(g) for g in good)


def signal_on_good(text, source, good):
    kind, f = fields(text)
    return kind == "SIGNAL" and f.get("Source") == source and known_good(f.get("Target", ""), good)


def run(monitor, flag, audit):
    try:
        return subprocess.run([monitor, flag, audit], capture_output=True, timeout=MONITOR_SECONDS, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Refused(f"monitor did not run: {e}") from None


def read_chain(monitor, audit):
    """{seq: text} of the active file, after the whole retained chain verified."""
    v = run(monitor, "--verify", audit)
    if v.returncode != 0:
        raise Refused(f"the chain does not verify (monitor --verify exited {v.returncode}): "
                      f"{v.stdout.decode(errors='replace').strip()[:300]}")
    d = run(monitor, "--dump", audit)
    if d.returncode != 0:
        raise Refused(f"monitor --dump exited {d.returncode}: {d.stderr.decode(errors='replace').strip()[:300]}")
    if len(d.stdout) > MAX_DUMP_BYTES:
        raise Refused(f"monitor --dump printed more than {MAX_DUMP_BYTES} bytes")
    chain = {}
    for line in d.stdout.decode(errors="replace").split("\n"):        # monitor ends a line with \n alone: a record may hold U+2028
        if not line:
            continue
        m = DUMP_LINE.match(line)
        if not m or int(m.group(1)) in chain:
            raise Refused(f"a dump line that does not read: {line[:200]!r}")
        chain[int(m.group(1))] = m.group(2)
    return chain


@contextlib.contextmanager
def holding(store, name):
    path = Path(store) / name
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


def open_store(store, key):
    from warrant.repo import Repo, load_key
    repo = Repo(store)
    return repo, load_key(key, repo.root)


def cited_records(body):
    """[(seq, text)] a challenge body cites, or None when it does not read."""
    records = body.get("records")
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_RECORDS:
        return None
    out = []
    for r in records:
        if (not isinstance(r, dict) or set(r) != {"seq", "text"} or type(r["seq"]) is not int or r["seq"] < 0
                or not isinstance(r["text"], str)):
            return None
        out.append((r["seq"], r["text"]))
    return out


def file(store, actor, key, verdicts_by, source, good, audit, monitor):
    from warrant import records as R
    chain = read_chain(monitor, audit)
    repo, seed = open_store(store, key)
    rep = repo.report()
    recs = rep["_recs"]
    found = []
    for L, lin in rep["lineages"].items():
        if lin["schema"] != SCHEMA or recs[L]["actor"] != verdicts_by:
            continue
        leaf = lin["leaf"] or (L if len(lin["versions"]) == 1 else None)
        if leaf is not None and recs[leaf]["body"].get("source") == source:
            found.append((L, lin, leaf))
    if len(found) != 1:
        raise Refused(f"{len(found)} {SCHEMA} lineages of {verdicts_by} with one newest version name {source!r}: "
                      "no shadow-verdict@1 to challenge")
    [(_, lin, leaf)] = found
    versions = set(lin["versions"])
    cited = set()
    for c, info in rep["challenges"].items():
        if recs[c]["actor"] == actor and info["target"] in versions and recs[c]["body"].get("source") == source:
            cited.update(seq for seq, _ in cited_records(recs[c]["body"]) or [])
    new = [(seq, text) for seq, text in sorted(chain.items())
           if seq not in cited and signal_on_good(text, source, good)][:MAX_RECORDS]
    if not new:
        return {"filed": 0}
    targets = sorted({fields(text)[1]["Target"] for _, text in new})
    body = {"target": leaf, "source": source,
            "statement": f"{source} signalled known-good {', '.join(targets)} ({len(new)} record(s) of the node's chain)",
            "records": [{"seq": seq, "text": text} for seq, text in new], "good": [str(g) for g in good]}
    [cid] = repo.file(actor, seed, [R.record("challenge", actor, 0, body, refs=[leaf])])
    return {"filed": 1, "challenge": cid, "records": len(new)}


def judge(body, version, chain, good):
    """The replay verdict on one challenge body against the version it targets."""
    records = cited_records(body)
    source = body.get("source")
    if records is None or not isinstance(source, str) or not SOURCE_NAME.match(source):
        return "does_not_apply"
    if version.get("source") != source:
        return "does_not_reproduce"
    if any(seq not in chain for seq, _ in records):
        return "no_result"
    if any(chain[seq] != text or not signal_on_good(text, source, good) for seq, text in records):
        return "does_not_reproduce"
    return "reproduces"


def replay(store, actor, key, challengers, good, audit, monitor):
    from warrant import records as R
    if not challengers:
        raise Refused("--challenger: at least one")
    if len(challengers) > MAX_CHALLENGERS:
        raise Refused(f"--challenger: at most {MAX_CHALLENGERS}")
    repo, seed = open_store(store, key)
    _, profile, _ = repo.config()
    if actor not in profile["roles"].get("replayer", []):
        raise Refused(f"{actor} holds no replayer role in the store's .warrant/v3.json: its replays would not count")
    chain = read_chain(monitor, audit)
    rep = repo.report()
    recs = rep["_recs"]
    done = {r["body"].get("target") for r in recs.values() if r["kind"] == "attest" and r["actor"] == actor}
    todo = []
    for c, info in sorted(rep["challenges"].items(), key=lambda kv: (recs[kv[0]]["at"], kv[0])):
        target = info["target"]
        if recs[c]["actor"] not in challengers or c in done or target not in recs:
            continue
        version = recs[target]
        if version["kind"] != "entity" or version.get("schema") != SCHEMA:
            continue
        verdict = judge(recs[c]["body"], version["body"], chain, good)
        todo.append(R.record("attest", actor, 0, {"target": c, "on": target, "verdict": verdict}, refs=[c]))
        if len(todo) == MAX_REPLAYS:
            break
    repo.file(actor, seed, todo)
    return {"replayed": len(todo)}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("file", "replay"):
        p = sub.add_parser(name)
        p.add_argument("--store", required=True, type=Path)
        p.add_argument("--actor", required=True)
        p.add_argument("--key", required=True)
        p.add_argument("--good", action="append", default=[])
        p.add_argument("--audit", default="/var/lib/interdict/audit.log")
        p.add_argument("--monitor", default="monitor")
        if name == "file":
            p.add_argument("--verdicts-by", required=True)
            p.add_argument("--source", required=True)
        else:
            p.add_argument("--challenger", action="append", default=[])
    a = ap.parse_args(argv)
    from warrant.repo import Failed
    try:
        good = networks(a.good)
        with holding(a.store, f".source-challenge-{a.cmd}.lock"):
            if a.cmd == "file":
                if not SOURCE_NAME.match(a.source):
                    raise Refused(f"--source {a.source!r} is not a source name the node accepts")
                out = file(a.store, a.actor, a.key, a.verdicts_by, a.source, good, a.audit, a.monitor)
            else:
                out = replay(a.store, a.actor, a.key, a.challenger, good, a.audit, a.monitor)
    except (Refused, Failed) as e:
        print(f"FAIL {e}")
        return 1
    print(json.dumps(out, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
