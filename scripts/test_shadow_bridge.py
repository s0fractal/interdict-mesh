"""scripts/shadow-bridge.py: the shadow gate's verdicts as signed records in a node's store (ADR-0036).

A stand-in monitor prints the document `monitor --shadow-verdicts` prints (its own test is in
orchestrator/src/bin/monitor.rs); the store is a real Warrant 3 store, read back through warrant-graph.

    python3 scripts/test_shadow_bridge.py     (needs warrant-graph: .github/warrant-requirements.txt)
"""
import contextlib
import fcntl
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest

from warrant import keys as K
from warrant import records as R
from warrant.repo import Repo
from warrant.store import Store

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("shadow_bridge", ROOT / "scripts/shadow-bridge.py")
bridge = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bridge)

HEAD = "ab" * 32
# The stand-in monitor: prints the file named where the audit log goes, exits with the code beside it.
FAKE_MONITOR = """#!/usr/bin/env python3
import sys
from pathlib import Path
audit = Path(sys.argv[2])
assert sys.argv[1] == "--shadow-verdicts" and sys.argv[3] == "--shadow-gate" and len(sys.argv) == 7, sys.argv
sys.stdout.write(audit.read_text())
sys.exit(int((audit.parent / "code").read_text()) if (audit.parent / "code").exists() else 0)
"""


def sb_source(name, verdict="ELIGIBLE", blocks=10, useful=9, regret=1, unknown=0, observed=10):
    return {"source": name, "verdict": verdict, "blocks": blocks, "useful": useful, "regret": regret,
            "unknown": unknown, "observed": observed}


def sb_doc(sources, gaps=0, next_seq=20):
    return {"format": bridge.FORMAT, "audit": {"head": HEAD, "first_seq": 0, "next_seq": next_seq, "segments": 1},
            "policy": {"min_decisions": 1, "min_useful": 1, "max_regret_num": 1, "max_regret_den": 5},
            "gaps": gaps, "sources": sources}


class ShadowBridge(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        base = Path(self.temp.name).resolve()
        self.store = base / "node"
        dot = self.store / ".warrant"
        dot.mkdir(parents=True)
        self.key = K.Key.generate()
        (dot / "v3.json").write_text(json.dumps({
            "warrant": "repository/3", "repository": "node",
            "trust": {"warrant": "trust/3", "keys": {"shadow-bridge": [self.key.public]}},
            "profile": {"warrant": "profile/3", "roles": {"schema/author": ["shadow-bridge"]}}}))
        Store(dot).init()
        self.seed = base / "bridge.seed"
        self.seed.write_text(self.key.seed_hex())
        self.monitor = base / "monitor"
        self.monitor.write_text(FAKE_MONITOR)
        self.monitor.chmod(0o755)
        self.out = base / "out"
        self.out.mkdir()
        self.audit = self.out / "verdicts.json"

    def tearDown(self):
        self.temp.cleanup()

    def run_bridge(self, doc, code=0, seed=None, store=None):
        self.audit.write_text(doc if isinstance(doc, str) else json.dumps(doc))
        (self.out / "code").write_text(str(code))
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            status = bridge.main(["file", "--store", str(store or self.store), "--actor", "shadow-bridge",
                                  "--key", str(seed or self.seed), "--gate", "1", "1", "1/5",
                                  "--audit", str(self.audit), "--monitor", str(self.monitor), "--node", "n1"])
        self.printed = printed.getvalue()
        return status

    def verdicts(self):
        """{source: [bodies, oldest first]} of the store's shadow-verdict@1 lineages, and the report's problems."""
        rep = Repo(self.store).report()
        recs, out = rep["_recs"], {}
        # Filing order: the one actor's chain of `prev` links.
        after = {r["prev"]: i for i, r in recs.items()}
        order, i = {}, after.get(None)
        while i is not None:
            order[i] = len(order)
            i = after.get(i)
        for L, lin in rep["lineages"].items():
            if lin["schema"] == bridge.SCHEMA:
                bodies = [recs[v]["body"] for v in sorted(lin["versions"], key=order.__getitem__)]
                out[bodies[0]["source"]] = bodies
                self.assertEqual(recs[lin["leaf"] or L]["body"], bodies[-1])
        self.assertEqual((rep["problems"], rep["rejected"]), ([], {}))
        self.assertTrue(all(r["actor"] == "shadow-bridge" for r in recs.values()))
        return out

    def test_each_local_source_gets_a_signed_lineage_with_its_verdict_and_the_chain(self):
        doc = sb_doc([sb_source("suricata"), sb_source("crowdsec", "INSUFFICIENT_UTILITY", useful=0, regret=10),
                      sb_source("operator"), sb_source("static"), sb_source("peer node-2"), sb_source("other")])
        self.assertEqual(self.run_bridge(doc), 0)
        got = self.verdicts()
        self.assertEqual(sorted(got), ["crowdsec", "suricata"], "operator, static, peers and other are no source modes")
        [suricata] = got["suricata"]
        self.assertEqual(suricata, {**sb_source("suricata"), "state": "judged", "policy": doc["policy"], "audit": doc["audit"],
                                     "node": "n1"})
        self.assertEqual(got["crowdsec"][0]["verdict"], "INSUFFICIENT_UTILITY")
        schemas = [r for r in Repo(self.store).report()["_recs"].values() if r["kind"] == "schema"]
        self.assertEqual([s["body"]["name"] for s in schemas], [bridge.SCHEMA])

    def test_a_run_that_says_the_same_files_nothing_and_a_change_is_a_new_version(self):
        self.assertEqual(self.run_bridge(sb_doc([sb_source("suricata")])), 0)
        self.assertEqual(self.run_bridge(sb_doc([sb_source("suricata")], next_seq=40)), 0)
        self.assertEqual(len(self.verdicts()["suricata"]), 1, "a longer chain with the same verdict says the same")
        self.assertEqual(self.run_bridge(sb_doc([sb_source("suricata", "REGRET_EXCEEDED", useful=5, regret=5)])), 0)
        versions = self.verdicts()["suricata"]
        self.assertEqual([v["verdict"] for v in versions], ["ELIGIBLE", "REGRET_EXCEEDED"])
        schemas = [r for r in Repo(self.store).report()["_recs"].values() if r["kind"] == "schema"]
        self.assertEqual(len(schemas), 1)

    def test_a_verdict_that_says_the_same_is_renewed_once_its_newest_version_is_old(self):
        doc = bridge.read_verdicts(json.dumps(sb_doc([sb_source("suricata")])))
        [(lineage, body)] = bridge.plan(doc, {}, None, 1000)
        self.assertIsNone(lineage)
        current = {"suricata": ("L", body, 1000)}
        self.assertEqual(bridge.plan(doc, current, None, 1000 + bridge.REFRESH_SECONDS - 1), [])
        self.assertEqual(bridge.plan(doc, current, None, 1000 + bridge.REFRESH_SECONDS), [("L", body)])

    def test_a_source_the_chain_no_longer_holds_is_judged_on_no_decisions_once(self):
        self.assertEqual(self.run_bridge(sb_doc([sb_source("suricata"), sb_source("crowdsec")])), 0)
        self.assertEqual(self.run_bridge(sb_doc([sb_source("crowdsec")])), 0)
        self.assertEqual(self.run_bridge(sb_doc([sb_source("crowdsec")])), 0)
        gone = self.verdicts()["suricata"]
        self.assertEqual([v["verdict"] for v in gone], ["ELIGIBLE", "INSUFFICIENT_DECISIONS"])
        self.assertEqual({k: gone[-1][k] for k in bridge.COUNTS}, dict.fromkeys(bridge.COUNTS, 0))
        self.assertEqual(self.run_bridge(sb_doc([sb_source("crowdsec", "AUDIT_GAP")], gaps=2)), 0)
        self.assertEqual(self.verdicts()["suricata"][-1]["verdict"], "AUDIT_GAP",
                         "with a gap in the chain, a missing source's outcomes may be what was lost")

    def test_a_monitor_that_fails_or_prints_what_does_not_read_files_nothing(self):
        good = sb_doc([sb_source("suricata")])
        bad_head = json.loads(json.dumps(good))
        bad_head["audit"]["head"] = "AB" * 32
        negative = sb_doc([sb_source("suricata", blocks=-1)])
        unknown_verdict = sb_doc([sb_source("suricata", "PROBABLY_FINE")])
        twice = sb_doc([sb_source("suricata"), sb_source("suricata")])
        many = sb_doc([sb_source(f"d{i}") for i in range(bridge.MAX_SOURCES + 1)])
        other_format = dict(good, format="interdict-shadow-verdicts/2")
        extra = sb_doc([dict(sb_source("suricata"), mode="drop")])
        for doc, code, why in [(good, 1, "monitor exited 1"), ("not json", 0, "no JSON document"),
                               (bad_head, 0, "audit summary does not read"), (negative, 0, "does not read"),
                               (unknown_verdict, 0, "does not read"), (twice, 0, "named a source twice"),
                               (many, 0, f"more than {bridge.MAX_SOURCES}"), (other_format, 0, "is not " + bridge.FORMAT),
                               (extra, 0, "does not read")]:
            with self.subTest(doc=str(doc)[:80], code=code):
                self.assertEqual(self.run_bridge(doc, code), 1)
                self.assertTrue(self.printed.startswith("FAIL ") and why in self.printed, self.printed)
                self.assertEqual(self.verdicts(), {})
        self.assertEqual(self.run_bridge(sb_doc([sb_source(f"d{i}") for i in range(bridge.MAX_SOURCES)])), 0)
        self.assertEqual(len(self.verdicts()), bridge.MAX_SOURCES)

    def test_a_store_that_would_not_count_the_schema_gets_nothing(self):
        v3 = self.store / ".warrant/v3.json"
        doc = json.loads(v3.read_text())
        doc["profile"]["roles"] = {}
        v3.write_text(json.dumps(doc))
        self.assertEqual(self.run_bridge(sb_doc([sb_source("suricata")])), 1)
        self.assertIn("is no schema/author", self.printed)
        self.assertEqual(Repo(self.store).report()["_recs"], {}, "not even the schema")

    def test_a_key_the_store_does_not_bind_to_the_actor_files_nothing(self):
        other = Path(self.temp.name) / "other.seed"
        other.write_text(K.Key.generate().seed_hex())
        self.assertEqual(self.run_bridge(sb_doc([sb_source("suricata")]), seed=other), 1)
        self.assertIn("binds to 'shadow-bridge'", self.printed)
        self.assertEqual(self.verdicts(), {})
        inside = self.store / "bridge.seed"
        inside.write_text(self.key.seed_hex())
        self.assertEqual(self.run_bridge(sb_doc([sb_source("suricata")]), seed=inside), 1,
                         "a seed inside the store it writes to is refused")
        self.assertIn("a seed lives outside", self.printed)
        self.assertEqual(self.verdicts(), {})

    def test_a_run_waits_for_the_run_that_holds_the_store_and_then_reads_what_it_filed(self):
        # Codex's finding 12517a987499 on #95: two overlapping runs planned on the same leaf, filed two
        # versions after it, and the forked lineage refused every later run.
        self.assertEqual(self.run_bridge(sb_doc([sb_source("suricata")])), 0)
        changed = sb_doc([sb_source("suricata", "REGRET_EXCEEDED", useful=5, regret=5)])
        held = open(self.store / ".shadow-bridge.lock", "a")
        fcntl.flock(held, fcntl.LOCK_EX)
        try:
            saved = getattr(bridge, "LOCK_SECONDS", None)
            bridge.LOCK_SECONDS = 0.3
            try:
                self.assertEqual(self.run_bridge(changed), 1, "a run that cannot take the store in time files nothing")
            finally:
                bridge.LOCK_SECONDS = saved
            self.assertIn("another run holds", self.printed)
            self.assertEqual(len(self.verdicts()["suricata"]), 1)
            waiting = threading.Thread(target=self.run_bridge, args=(changed,))
            waiting.start()
            waiting.join(0.5)
            self.assertTrue(waiting.is_alive(), "a run waits while another holds the store")
            self.assertEqual(len(self.verdicts()["suricata"]), 1)
            # The holder files the change meanwhile; the waiting run must plan on that version, not the first.
            self.audit.write_text(json.dumps(changed))
            with contextlib.redirect_stdout(io.StringIO()):
                bridge.file(self.store, "shadow-bridge", str(self.seed), ["1", "1", "1/5"], str(self.audit),
                            str(self.monitor), "n1")
        finally:
            fcntl.flock(held, fcntl.LOCK_UN)
            held.close()
        waiting.join(bridge.MONITOR_SECONDS)
        self.assertFalse(waiting.is_alive())
        self.assertEqual([v["verdict"] for v in self.verdicts()["suricata"]], ["ELIGIBLE", "REGRET_EXCEEDED"],
                         "the waiting run read the version filed while it waited: no fork, nothing twice")
        self.assertEqual(self.run_bridge(changed), 0, "and later runs still file")

    def test_a_refused_run_files_not_even_the_schema(self):
        for doc in (sb_doc([sb_source("suricata"), sb_source("suricata")]),
                    sb_doc([sb_source(f"d{i}") for i in range(bridge.MAX_SOURCES + 1)])):
            self.assertEqual(self.run_bridge(doc), 1)
            self.assertEqual(Repo(self.store).report()["_recs"], {}, "a refused run changes nothing in a new store")

    def test_a_version_by_another_actor_changes_nothing_the_bridge_says(self):
        # Who may add a version to a lineage is the engine's rule (LINEAGE_NOT_AUTHOR), and the bridge rests on it:
        # a pin of warrant-graph without that rule fails here.
        v3, other = self.store / ".warrant/v3.json", K.Key.generate()
        doc = json.loads(v3.read_text())
        doc["trust"]["keys"]["other"] = [other.public]
        v3.write_text(json.dumps(doc))
        poor = sb_doc([sb_source("suricata", "INSUFFICIENT_UTILITY", useful=0, regret=10)])
        self.assertEqual(self.run_bridge(poor), 0)
        [root] = Repo(self.store).report()["lineages"]
        forged = {**sb_source("suricata"), "state": bridge.STATE, "policy": poor["policy"], "audit": poor["audit"], "node": "n1"}
        Repo(self.store).file("other", other, [R.record("entity", "other", 0, forged, bridge.SCHEMA, lineage=root)])
        for said, filed in ((poor, 0), (sb_doc([sb_source("suricata")]), 1)):
            self.assertEqual(self.run_bridge(said), 0, self.printed)
            self.assertEqual(json.loads(self.printed), {"filed": filed}, "compared with the bridge's own last word, not theirs")
        rep = Repo(self.store).report()
        self.assertEqual({rep["_recs"][v]["actor"] for v in rep["lineages"][root]["versions"]}, {"shadow-bridge"})


if __name__ == "__main__":
    unittest.main(verbosity=2) if len(sys.argv) > 1 else unittest.main()
