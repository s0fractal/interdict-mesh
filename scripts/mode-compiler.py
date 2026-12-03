#!/usr/bin/env python3
"""The store's compiler: shadow verdicts and reproduced challenges to the node's source modes (ADR-0037).

    mode-compiler.py compile --store DIR --verdicts-by ACTOR --gate MIN_DECISIONS MIN_USEFUL NUM/DEN
                             --brake SECONDS --modes-file PATH [--challenger ACTOR ...] [--node NAME]
                             [--control-socket PATH] [--now SECONDS]

Reads the node's Warrant 3 store at DIR under that store's own trust and profile (its `.warrant/v3.json`),
and writes the per-source mode table the node reads (`--source-modes-file`, `interdict-source-modes/1`),
then asks the node to switch (`RELOAD_SOURCE_MODES` on its control socket). For each `shadow-verdict@1`
lineage of the `--verdicts-by` actor (scripts/shadow-bridge.py files them):

- drop, when its newest versions say ELIGIBLE under the `--gate` policy (and for `--node`, if named), one
  after another no more than MAX_VERDICT_GAP_SECONDS apart, the newest no older than that, since at least
  `--brake` seconds, every one of them filed after the last reproduced challenge against the lineage;
- observe, otherwise.

A challenge against a version of the lineage counts when a `--challenger` filed it and an actor holding the
store's `replayer` role attested that it `reproduces` (Warrant 3 §5). At most MAX_CHALLENGES_PER_WINDOW of
one challenger's challenges count in any CHALLENGE_WINDOW_SECONDS; later ones are reported and do not count.
Nothing else in the store changes a mode: the decision is this script's, the node only applies the table.

Needs the pinned warrant-graph (.github/warrant-requirements.txt).
"""
import argparse
import contextlib
import fcntl
import json
import os
import re
import socket
import sys
import time
from pathlib import Path

SCHEMA = "shadow-verdict@1"
FORMAT = "interdict-source-modes/1"
# The node's per-source table (block_table::MAX_SOURCE_NAMES); a store judging more names gets nothing.
MAX_SOURCES = 16
# Named challengers (`--challenger`): whose reproduced challenges may return a source to observe.
MAX_CHALLENGERS = 8
# The bridge renews a verdict that says the same every REFRESH_SECONDS (3600, scripts/shadow-bridge.py);
# twice that between two versions, or since the newest, and the run is broken.
MAX_VERDICT_GAP_SECONDS = 2 * 3600
# --brake: the shortest an ELIGIBLE run must last before a source drops.
MIN_BRAKE_SECONDS = 60
MAX_BRAKE_SECONDS = 30 * 86400
CHALLENGE_WINDOW_SECONDS = 86400
MAX_CHALLENGES_PER_WINDOW = 4
# The node's bounds on a cause (source_modes::MAX_CAUSE_BYTES) and on the file it reads.
MAX_CAUSE_BYTES = 256
MAX_FILE_BYTES = 64 * 1024
# A source name the node accepts (source_modes::is_source_name).
SOURCE_NAME = re.compile(r"[A-Za-z0-9._-]{1,64}\Z")
CONTROL_SECONDS = 10
MAX_REPLY_BYTES = 1024
LOCK_NAME = ".mode-compiler.lock"
LOCK_SECONDS = 60
LOCK_POLL_SECONDS = 0.05


class Refused(Exception):
    """A run that writes nothing: printed as `FAIL <why>`, exit 1."""


def shown(text):
    """An actor name or id as a cause may carry it: printable ASCII without `|`."""
    return "".join(c if " " <= c <= "~" and c != "|" else "?" for c in str(text))[:64]


def parse_gate(gate):
    """MIN_DECISIONS MIN_USEFUL NUM/DEN as the record's `policy` member holds it."""
    try:
        num, den = gate[2].split("/")
        policy = {"min_decisions": int(gate[0]), "min_useful": int(gate[1]),
                  "max_regret_num": int(num), "max_regret_den": int(den)}
    except ValueError:
        raise Refused(f"--gate {' '.join(gate)} is not MIN_DECISIONS MIN_USEFUL NUM/DEN")
    if min(policy.values()) < 0 or policy["max_regret_den"] == 0:
        raise Refused(f"--gate {' '.join(gate)} is not a policy the gate judges under")
    return policy


def counted_challenges(rep, challengers, now):
    """{lineage: [(at, challenge id, replayer)]} of the challenges reproduced by `now` that count, and the ones
    a challenger's rate left out: [(challenger, challenge id)]. `at` is the first reproducing replay's."""
    recs = rep["_recs"]
    root_of = {v: L for L, lin in rep["lineages"].items() for v in lin["versions"]}
    found = []
    for c, info in rep["challenges"].items():
        actor, target = recs[c]["actor"], info["target"]
        if actor not in challengers or target not in root_of:
            continue
        # The engine lists only replays by holders of the store's replayer role.
        replayers = {who for _, _, who in info["replays"]}
        reproducing = sorted((r["at"], r["actor"]) for r in recs.values()
                             if r["kind"] == "attest" and r["actor"] in replayers and r["body"].get("target") == c
                             and r["body"].get("on") == target and r["body"].get("verdict") == "reproduces")
        if reproducing and reproducing[0][0] <= now:
            at, who = reproducing[0]
            found.append((at, c, actor, root_of[target], who))
    out, limited, kept = {}, [], {}
    for at, c, actor, L, who in sorted(found):
        recent = [t for t in kept.get(actor, []) if t > at - CHALLENGE_WINDOW_SECONDS]
        if len(recent) >= MAX_CHALLENGES_PER_WINDOW:
            limited.append((actor, c))
            continue
        kept.setdefault(actor, []).append(at)
        out.setdefault(L, []).append((at, c, who))
    return out, limited


def judge(versions, challenges, policy, node, brake, now):
    """(mode, cause) of one source: `versions` its records oldest first, `challenges` the reproduced ones that
    count against its lineage."""
    last = max(challenges, default=None)
    versions = [v for v in versions if v["at"] <= now]
    if not versions:
        return "observe", "compiler: no verdict filed by now"
    newest = versions[-1]
    body = newest["body"]
    if body.get("verdict") != "ELIGIBLE":
        cause = f"newest verdict {shown(body.get('verdict'))}"
    elif now - newest["at"] > MAX_VERDICT_GAP_SECONDS:
        cause = f"newest verdict is {now - newest['at']} s old"
    else:
        start, later = None, newest["at"]
        for v in reversed(versions):
            b = v["body"]
            if (b.get("verdict") != "ELIGIBLE" or b.get("policy") != policy or (node and b.get("node") != node)
                    or later - v["at"] > MAX_VERDICT_GAP_SECONDS or (last and v["at"] <= last[0])):
                break
            start, later = v["at"], v["at"]
        if start is None:
            if body.get("policy") != policy:
                cause = "newest verdict is under another policy"
            elif node and body.get("node") != node:
                cause = f"newest verdict is of node {shown(body.get('node'))}"
            else:
                cause = f"no ELIGIBLE verdict since challenge {last[1][:12]} reproduced by {shown(last[2])}"
        elif now - start < brake:
            cause = f"ELIGIBLE since {start}, drops at {start + brake} (brake {brake} s)"
        else:
            return "drop", f"compiler: ELIGIBLE since {start} (brake {brake} s)"
    if last:
        cause += f"; challenge {last[1][:12]} reproduced by {shown(last[2])} at {last[0]}"
    return "observe", f"compiler: {cause}"[:MAX_CAUSE_BYTES]


def compile_modes(store, verdicts_by, challengers, policy, node, brake, now):
    """The table: {"format", "sources": [{source, mode, cause}]} sorted by source, and the challenges left out."""
    from warrant.repo import Repo
    rep = Repo(store).report()
    recs = rep["_recs"]
    counted, limited = counted_challenges(rep, challengers, now)
    entries = {}
    for L, lin in rep["lineages"].items():
        if lin["schema"] != SCHEMA or recs[L]["actor"] != verdicts_by:
            continue
        source = recs[L]["body"].get("source")
        if not isinstance(source, str) or not SOURCE_NAME.match(source) or source == "other":
            raise Refused(f"the {SCHEMA} lineage {L[:12]} names {shown(source)!r}, which is no source name")
        if source in entries:
            raise Refused(f"two {SCHEMA} lineages of {verdicts_by} name {source!r}")
        if lin["verdict"] == "FORK":
            entries[source] = ("observe", f"compiler: the verdict lineage {L[:12]} forks")
            continue
        # The lineage's versions in order: its path, root first, to the leaf.
        versions = [recs[v] for v in lin["path"]]
        entries[source] = judge(versions, counted.get(L, []), policy, node, brake, now)
    if len(entries) > MAX_SOURCES:
        raise Refused(f"{len(entries)} sources judged, more than the node's {MAX_SOURCES}: nothing is written")
    table = {"format": FORMAT, "sources": [{"source": s, "mode": m, "cause": c}
                                           for s, (m, c) in sorted(entries.items())]}
    return table, limited


def write_table(path, table):
    """Writes the table whole (a file beside it, then a rename); False when the file already says it."""
    path = Path(path)
    text = json.dumps(table, sort_keys=True, indent=1) + "\n"
    if len(text.encode()) > MAX_FILE_BYTES:
        raise Refused(f"the table is {len(text.encode())} bytes, more than the node reads")
    try:
        if path.read_text() == text:
            return False
    except (FileNotFoundError, UnicodeDecodeError):
        pass
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with open(tmp, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    return True


def reload_node(control_socket):
    """`RELOAD_SOURCE_MODES` on the node's control socket: its reply, refused unless it is `OK`
    with no kernel update pending."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(CONTROL_SECONDS)
        try:
            s.connect(str(control_socket))
            s.sendall(b"RELOAD_SOURCE_MODES\n")
            reply = b""
            while not reply.endswith(b"\n") and len(reply) <= MAX_REPLY_BYTES:
                chunk = s.recv(MAX_REPLY_BYTES + 1 - len(reply))
                if not chunk:
                    break
                reply += chunk
        except OSError as e:
            raise Refused(f"the node's control socket {control_socket}: {e}")
    if not reply.endswith(b"\n") or len(reply) > MAX_REPLY_BYTES:
        # The node ends every reply with a newline: anything else was cut off or is no reply
        # of the node's, and its OK says nothing (review of #96, F3).
        raise Refused(f"no whole reply from the node: {reply[:200]!r}")
    text = reply.decode(errors="replace").strip()
    if not text.startswith("OK"):
        raise Refused(f"the node did not switch: {text[:200]!r}")
    if "pending" in text:
        # The node took the modes and retries its kernel entries (review of #96, F2).
        raise Refused(f"the node took the modes but its kernel has not followed: {text[:200]!r}")
    return text


@contextlib.contextmanager
def holding(store):
    """One compiler run per store at a time: an exclusive flock on LOCK_NAME in the store's directory."""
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
                    raise Refused(f"another run holds {path} past {LOCK_SECONDS} s: nothing is written")
                time.sleep(LOCK_POLL_SECONDS)
        try:
            yield
        finally:
            fcntl.flock(held, fcntl.LOCK_UN)


def run(a):
    if not MIN_BRAKE_SECONDS <= a.brake <= MAX_BRAKE_SECONDS:
        raise Refused(f"--brake {a.brake} is outside {MIN_BRAKE_SECONDS}..{MAX_BRAKE_SECONDS} s")
    if len(a.challenger) > MAX_CHALLENGERS or len(set(a.challenger)) != len(a.challenger):
        raise Refused(f"--challenger: at most {MAX_CHALLENGERS} actors, each once")
    policy = parse_gate(a.gate)
    now = int(time.time()) if a.now is None else a.now
    with holding(a.store):
        table, limited = compile_modes(a.store, a.verdicts_by, set(a.challenger), policy, a.node, a.brake, now)
        written = write_table(a.modes_file, table)
        reply = reload_node(a.control_socket) if a.control_socket else None
    return {"sources": {e["source"]: [e["mode"], e["cause"]] for e in table["sources"]}, "written": written,
            "reload": reply, "rate_limited": [[who, c] for who, c in limited]}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("compile")
    c.add_argument("--store", required=True, type=Path)
    c.add_argument("--verdicts-by", required=True)
    c.add_argument("--gate", required=True, nargs=3, metavar=("MIN_DECISIONS", "MIN_USEFUL", "NUM/DEN"))
    c.add_argument("--brake", required=True, type=int)
    c.add_argument("--modes-file", required=True, type=Path)
    c.add_argument("--challenger", action="append", default=[])
    c.add_argument("--node")
    c.add_argument("--control-socket", type=Path)
    c.add_argument("--now", type=int)
    a = ap.parse_args(argv)
    from warrant.repo import Failed
    try:
        print(json.dumps(run(a), sort_keys=True))
    except (Refused, Failed) as e:
        print(f"FAIL {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
