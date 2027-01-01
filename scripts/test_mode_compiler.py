"""scripts/mode-compiler.py: shadow verdicts and reproduced challenges to the node's source modes (ADR-0037).

The store is a real Warrant 3 store read back through warrant-graph; its records are filed with the times each
case needs (Store.extend), and the compiler runs at a chosen `--now`.

    python3 scripts/test_mode_compiler.py     (needs warrant-graph: .github/warrant-requirements.txt)
"""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest

from warrant import keys as K
from warrant import records as R
from warrant.repo import Repo
from warrant.store import Store

ROOT = Path(__file__).resolve().parents[1]


def mc_load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


compiler = mc_load("mode_compiler", "scripts/mode-compiler.py")
bridge = mc_load("shadow_bridge_for_compiler", "scripts/shadow-bridge.py")

MC_POLICY = {"min_decisions": 1, "min_useful": 1, "max_regret_num": 1, "max_regret_den": 5}
MC_GATE = ["1", "1", "1/5"]
MC_BRAKE = 6 * 3600
MC_HOUR = 3600
# Records are filed at fixed times before the wall clock, so none is later than the store's reader.
MC_T0 = 1_700_000_000
MC_ACTORS = ("shadow-bridge", "alice", "mallory", "replayer1", "bystander")


def mc_body(source, verdict="ELIGIBLE", policy=MC_POLICY, node="n1"):
    return {"state": bridge.STATE, "source": source, "verdict": verdict, "blocks": 10, "useful": 9, "regret": 1,
            "unknown": 0, "observed": 0, "policy": policy,
            "audit": {"head": "ab" * 32, "first_seq": 0, "next_seq": 20, "segments": 1}, "node": node}


class ModeCompiler(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        base = Path(self.temp.name).resolve()
        self.store = base / "node"
        self.dot = self.store / ".warrant"
        self.dot.mkdir(parents=True)
        self.keys = {a: K.Key.generate() for a in MC_ACTORS}
        (self.dot / "v3.json").write_text(json.dumps({
            "warrant": "repository/3", "repository": "node",
            "trust": {"warrant": "trust/3", "keys": {a: [k.public] for a, k in self.keys.items()}},
            "profile": {"warrant": "profile/3", "roles": {"schema/author": ["shadow-bridge"],
                                                         "replayer": ["replayer1"]}}}))
        Store(self.dot).init()
        self.trust = Repo(self.store).config()[0]
        self.modes = base / "modes.json"
        self.file("shadow-bridge", [R.record("schema", "shadow-bridge", MC_T0, bridge.SCHEMA_BODY)])
        self.leaf = {}
        self.pending = []

    def tearDown(self):
        self.temp.cleanup()

    def file(self, actor, records):
        return Store(self.dot).extend(records, self.keys[actor], self.trust)

    def verdict(self, source, at, verdict="ELIGIBLE", **kw):
        """Plans the next version of `source`'s lineage at `at`. The bridge's chain takes its records in time
        order, so planned versions are filed together (`settle`), each source's in turn."""
        self.pending.append((at, len(self.pending), source, mc_body(source, verdict, **kw)))

    def settle(self):
        """Files the planned versions in time order; {source: its newest version's id}."""
        for at, _, source, body in sorted(self.pending):
            r = R.record("entity", "shadow-bridge", at, body, bridge.SCHEMA, lineage=self.leaf.get(source))
            [self.leaf[source]] = self.file("shadow-bridge", [r])
        self.pending = []
        return dict(self.leaf)

    def leaf_first(self, source):
        """The root version of `source`'s lineage."""
        rep = Repo(self.store).report()
        [root] = [L for L, lin in rep["lineages"].items() if self.leaf[source] in lin["versions"]]
        return root

    def run_of(self, source, start, hours, verdict="ELIGIBLE"):
        """Plans an hourly run of versions from `start`."""
        for h in range(hours + 1):
            self.verdict(source, start + h * MC_HOUR, verdict)

    def challenge(self, actor, target, at):
        [cid] = self.file(actor, [R.record("challenge", actor, at, {"target": target, "statement": "a false positive"},
                                           refs=[target])])
        return cid

    def replay(self, actor, cid, on, at, verdict="reproduces"):
        self.file(actor, [R.record("attest", actor, at, {"target": cid, "on": on, "verdict": verdict}, refs=[cid])])

    def compile(self, now, challengers=("alice",), brake=MC_BRAKE, extra=()):
        self.settle()
        argv = ["compile", "--store", str(self.store), "--verdicts-by", "shadow-bridge", "--gate", *MC_GATE,
                "--brake", str(brake), "--modes-file", str(self.modes), "--node", "n1", "--now", str(now)]
        for c in challengers:
            argv += ["--challenger", c]
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            self.status = compiler.main(argv + list(extra))
        self.printed = printed.getvalue()
        return json.loads(self.printed) if self.status == 0 else None

    def modes_of(self, now, **kw):
        out = self.compile(now, **kw)
        self.assertIsNotNone(out, self.printed)
        table = json.loads(self.modes.read_text())
        self.assertEqual(table["format"], compiler.FORMAT)
        self.assertEqual({e["source"]: [e["mode"], e["cause"]] for e in table["sources"]}, out["sources"])
        for e in table["sources"]:
            self.assertRegex(e["cause"], r"\A[ -{}~]{1,256}\Z", "printable ASCII without '|', as the node reads it")
        return {s: m for s, (m, _) in out["sources"].items()}

    def test_a_source_drops_once_its_verdict_has_been_eligible_for_the_brake(self):
        self.run_of("suricata", MC_T0, 5)
        self.run_of("crowdsec", MC_T0, 7)
        now = MC_T0 + 7 * MC_HOUR
        self.verdict("suricata", MC_T0 + 6 * MC_HOUR)
        self.verdict("suricata", now)
        self.assertEqual(self.modes_of(MC_T0 + MC_BRAKE - 1), {"suricata": "observe", "crowdsec": "observe"})
        self.assertIn(f"drops at {MC_T0 + MC_BRAKE}", self.compile(MC_T0 + MC_BRAKE - 1)["sources"]["suricata"][1])
        self.assertEqual(self.modes_of(MC_T0 + MC_BRAKE), {"suricata": "drop", "crowdsec": "drop"},
                         "at the brake exactly; the versions after this time are not read yet")
        self.assertEqual(self.modes_of(MC_T0 + MC_HOUR - 1), {"suricata": "observe", "crowdsec": "observe"})
        self.assertEqual(self.modes_of(MC_T0 - 1), {"suricata": "observe", "crowdsec": "observe"})
        self.assertIn("no verdict filed by now", self.compile(MC_T0 - 1)["sources"]["suricata"][1])
        self.assertEqual(self.modes_of(now), {"suricata": "drop", "crowdsec": "drop"})
        self.assertEqual(self.compile(now)["sources"]["suricata"][1],
                         f"compiler: ELIGIBLE since {MC_T0} (brake {MC_BRAKE} s)")

    def test_a_verdict_that_is_not_eligible_stale_broken_or_under_another_policy_observes(self):
        now = MC_T0 + 10 * MC_HOUR
        self.run_of("ids-regret", MC_T0, 9)
        self.verdict("ids-regret", now, "REGRET_EXCEEDED")
        self.run_of("ids-stale", MC_T0, 7)
        # A gap of more than MAX_VERDICT_GAP_SECONDS breaks the run: it starts again after it.
        self.run_of("ids-gap", MC_T0, 2)
        self.run_of("ids-gap", MC_T0 + 2 * MC_HOUR + compiler.MAX_VERDICT_GAP_SECONDS + 1, 4)
        self.run_of("ids-policy", MC_T0, 9)
        self.verdict("ids-policy", now, policy=dict(MC_POLICY, max_regret_num=4))
        self.run_of("ids-node", MC_T0, 9)
        self.verdict("ids-node", now, node="n2")
        self.run_of("ids-ok", MC_T0, 10)
        got = self.compile(now)["sources"]
        self.assertEqual({s: m for s, (m, _) in got.items()},
                         {"ids-regret": "observe", "ids-stale": "observe", "ids-gap": "observe",
                          "ids-policy": "observe", "ids-node": "observe", "ids-ok": "drop"})
        self.assertIn("newest verdict REGRET_EXCEEDED", got["ids-regret"][1])
        self.assertIn("s old", got["ids-stale"][1])
        self.assertIn("drops at", got["ids-gap"][1])
        self.assertIn("another policy", got["ids-policy"][1])
        self.assertIn("of node n2", got["ids-node"][1])

    def test_only_the_named_actors_versions_are_its_verdicts(self):
        # Anyone the store trusts may append to the bridge's lineage: a version by another actor neither
        # switches a source to drop nor holds it at observe (the engine's LINEAGE_NOT_AUTHOR, which the compiler rests on).
        def appended(source, at, verdict):
            [self.leaf[source]] = self.file("mallory", [R.record("entity", "mallory", at, mc_body(source, verdict),
                                                                 bridge.SCHEMA, lineage=self.leaf[source])])
        self.verdict("suricata", MC_T0, "INSUFFICIENT_UTILITY")
        self.settle()
        for h in range(1, 8):
            appended("suricata", MC_T0 + h * MC_HOUR, "ELIGIBLE")
        now = MC_T0 + 7 * MC_HOUR + 60
        self.assertEqual(self.modes_of(now), {"suricata": "observe"}, "an ELIGIBLE run of another's own making")
        self.run_of("crowdsec", now, 7)
        self.settle()
        appended("crowdsec", now + 7 * MC_HOUR + 1, "INSUFFICIENT_UTILITY")
        self.assertEqual(self.modes_of(now + 7 * MC_HOUR + 60), {"crowdsec": "drop", "suricata": "observe"},
                         "nor does another's word end the bridge's own run")

    def test_a_reproduced_challenge_returns_a_source_to_observe_until_a_new_run_passes_the_brake(self):
        now = MC_T0 + 10 * MC_HOUR
        self.run_of("suricata", MC_T0, 10)
        self.assertEqual(self.modes_of(now), {"suricata": "drop"})
        target = self.leaf["suricata"]
        cid = self.challenge("alice", target, now + 60)
        self.assertEqual(self.modes_of(now + 120), {"suricata": "drop"}, "not reproduced yet")
        self.replay("replayer1", cid, target, now + 300)
        self.assertEqual(self.modes_of(now + 299), {"suricata": "drop"}, "reproduced from the replay's time on")
        self.assertEqual(self.modes_of(now + 600), {"suricata": "observe"})
        cause = self.compile(now + 600)["sources"]["suricata"][1]
        self.assertIn(f"challenge {cid[:12]} reproduced by replayer1 at {now + 300}", cause)
        later = now + MC_HOUR
        self.run_of("suricata", later, 5)
        self.assertEqual(self.modes_of(later + 5 * MC_HOUR), {"suricata": "observe"},
                         "versions after the challenge count from it: the brake again")
        self.run_of("suricata", later + 6 * MC_HOUR, 0)
        self.assertEqual(self.modes_of(later + 6 * MC_HOUR), {"suricata": "drop"})

    def test_a_challenge_counts_only_from_a_named_challenger_reproduced_by_a_replayer(self):
        now = MC_T0 + 10 * MC_HOUR
        self.run_of("suricata", MC_T0, 10)
        target = self.settle()["suricata"]
        unnamed = self.challenge("mallory", target, now + 10)
        self.replay("replayer1", unnamed, target, now + 20)
        named = self.challenge("alice", target, now + 30)
        self.replay("bystander", named, target, now + 40)
        self.replay("replayer1", named, target, now + 50, verdict="does_not_reproduce")
        first = self.leaf_first("suricata")
        self.replay("replayer1", named, first, now + 55)
        self.assertEqual(self.modes_of(now + 60), {"suricata": "drop"},
                         "a replay names the version the challenge targets, or it reproduces nothing here")
        self.replay("replayer1", named, target, now + 70)
        self.replay("replayer1", named, target, now + 80)
        self.assertIn(f"reproduced by replayer1 at {now + 70}", self.compile(now + 90)["sources"]["suricata"][1],
                      "the first reproduction dates it")
        self.assertEqual(self.modes_of(now + 60, challengers=("mallory",)), {"suricata": "observe"},
                         "mallory's reproduced challenge counts once mallory is named")

    def test_a_challengers_reproduced_challenges_are_rate_limited(self):
        now = MC_T0 + 10 * MC_HOUR
        n = compiler.MAX_CHALLENGES_PER_WINDOW + 1
        for i in range(n):
            self.run_of(f"s{i}", MC_T0, 10)
        leaves = self.settle()
        targets = [leaves[f"s{i}"] for i in range(n)]
        cids = [self.challenge("alice", t, now + 10 * (i + 1)) for i, t in enumerate(targets)]
        for i, (cid, t) in enumerate(zip(cids, targets)):
            self.replay("replayer1", cid, t, now + 100 + i)
        out = self.compile(now + 200)
        self.assertEqual({s: m for s, (m, _) in out["sources"].items()},
                         {**{f"s{i}": "observe" for i in range(n - 1)}, f"s{n - 1}": "drop"})
        self.assertEqual(out["rate_limited"], [["alice", cids[-1]]])
        # Past the window the challenge would count; this one was reproduced inside it and stays out.
        self.assertEqual(self.compile(now + compiler.CHALLENGE_WINDOW_SECONDS + 200)["rate_limited"],
                         [["alice", cids[-1]]])

    def test_the_table_is_written_whole_and_only_when_it_changes(self):
        self.run_of("suricata", MC_T0, 10)
        now = MC_T0 + 10 * MC_HOUR
        self.assertTrue(self.compile(now)["written"])
        before = self.modes.stat().st_ino
        self.assertFalse(self.compile(now)["written"], "the same table is not written again")
        self.assertEqual(self.modes.stat().st_ino, before)
        self.verdict("suricata", now + MC_HOUR, "INSUFFICIENT_UTILITY")
        self.assertTrue(self.compile(now + MC_HOUR)["written"])
        self.assertNotEqual(self.modes.stat().st_ino, before, "a new file renamed over the old one")
        self.assertEqual(sorted(p.name for p in self.modes.parent.iterdir() if p.name.startswith(".modes")), [])

    def test_a_store_or_flags_the_node_could_not_take_write_nothing(self):
        now = MC_T0 + 10 * MC_HOUR
        for i in range(compiler.MAX_SOURCES + 1):
            self.run_of(f"s{i}", MC_T0, 1)
        self.assertIsNone(self.compile(now))
        self.assertIn(f"more than the node's {compiler.MAX_SOURCES}", self.printed)
        self.assertFalse(self.modes.exists())
        for extra, why in [(["--brake", str(compiler.MIN_BRAKE_SECONDS - 1)], "--brake"),
                           (["--gate", "1", "1", "1/0"], "--gate")]:
            argv_brake = int(extra[1]) if extra[0] == "--brake" else MC_BRAKE
            with self.subTest(extra=extra):
                if extra[0] == "--gate":
                    self.compile(now, extra=extra)
                else:
                    self.compile(now, brake=argv_brake)
                self.assertEqual(self.status, 1)
                self.assertIn(why, self.printed)
        many = tuple(f"c{i}" for i in range(compiler.MAX_CHALLENGERS + 1))
        self.compile(now, challengers=many)
        self.assertIn(f"at most {compiler.MAX_CHALLENGERS}", self.printed)
        self.assertFalse(self.modes.exists())

    def test_the_node_is_asked_to_switch_and_a_refusal_fails_the_run(self):
        self.run_of("suricata", MC_T0, 10)
        now = MC_T0 + 10 * MC_HOUR
        path = Path(self.temp.name) / "ctl.sock"
        for answer, status in [(b"OK 1 source modes changed\n", 0), (b"ERR x; previous source modes kept\n", 1)]:
            with self.subTest(answer=answer):
                heard = []
                server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                path.unlink(missing_ok=True)
                server.bind(str(path))
                server.listen(1)

                def serve():
                    conn, _ = server.accept()
                    with conn:
                        heard.append(conn.recv(1024))
                        conn.sendall(answer)

                t = threading.Thread(target=serve)
                t.start()
                out = self.compile(now, extra=["--control-socket", str(path)])
                t.join(5)
                server.close()
                self.assertEqual(heard, [b"RELOAD_SOURCE_MODES\n"])
                self.assertEqual(self.status, status, self.printed)
                if status == 0:
                    self.assertEqual(out["reload"], "OK 1 source modes changed")
                else:
                    self.assertIn("the node did not switch", self.printed)
        path.unlink()
        self.compile(now, extra=["--control-socket", str(path)])
        self.assertEqual(self.status, 1)
        self.assertIn("control socket", self.printed)


    def test_a_node_whose_kernel_has_not_followed_fails_the_run(self):
        # Review of #96, F2: the node took the modes but its kernel entries are pending.
        self.run_of("suricata", MC_T0, 10)
        now = MC_T0 + 10 * MC_HOUR
        path = Path(self.temp.name) / "ctl-pending.sock"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(path))
        server.listen(1)

        def serve():
            conn, _ = server.accept()
            with conn:
                conn.recv(1024)
                conn.sendall(b"OK 1 source modes changed; kernel update pending for 1 entries, "
                             b"retried every second\n")

        t = threading.Thread(target=serve)
        t.start()
        self.compile(now, extra=["--control-socket", str(path)])
        t.join(5)
        server.close()
        self.assertEqual(self.status, 1, self.printed)
        self.assertIn("its kernel has not followed", self.printed)
        self.assertTrue(self.modes.exists(), "the table is written; the node retries")

    def test_a_reply_cut_before_its_newline_fails_the_run(self):
        # Review of #96, F3: the prefix of a pending reply, then the connection closes.
        self.run_of("suricata", MC_T0, 10)
        now = MC_T0 + 10 * MC_HOUR
        path = Path(self.temp.name) / "ctl-cut.sock"
        for answer in (b"OK 1 source modes changed; kernel update ",
                       b"OK " + b"x" * compiler.MAX_REPLY_BYTES):
            with self.subTest(answer=answer[:40]):
                server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                path.unlink(missing_ok=True)
                server.bind(str(path))
                server.listen(1)

                def serve():
                    conn, _ = server.accept()
                    with conn:
                        conn.recv(1024)
                        conn.sendall(answer)

                t = threading.Thread(target=serve)
                t.start()
                self.compile(now, extra=["--control-socket", str(path)])
                t.join(5)
                server.close()
                self.assertEqual(self.status, 1, self.printed)
                self.assertIn("no whole reply", self.printed)

if __name__ == "__main__":
    unittest.main(verbosity=2) if len(sys.argv) > 1 else unittest.main()
