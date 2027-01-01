"""scripts/source-challenge.py: a challenger's counterexamples to a source's verdict, and their replay (ADR-0038).

A stand-in monitor prints a chain the test writes (`--dump`) and exits with the code the test gives `--verify`;
the store is a real Warrant 3 store read back through warrant-graph, and the compiler of ADR-0037 reads it.

    python3 scripts/test_source_challenge.py     (needs warrant-graph: .github/warrant-requirements.txt)
"""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from warrant import keys as K
from warrant import records as R
from warrant.repo import Repo
from warrant.store import Store

ROOT = Path(__file__).resolve().parents[1]


def sc_load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


challenge = sc_load("source_challenge", "scripts/source-challenge.py")
bridge = sc_load("shadow_bridge_for_challenge", "scripts/shadow-bridge.py")
compiler = sc_load("mode_compiler_for_challenge", "scripts/mode-compiler.py")

SC_ACTORS = ("shadow-bridge", "alice", "mallory", "replayer1")
SC_POLICY = {"min_decisions": 1, "min_useful": 1, "max_regret_num": 1, "max_regret_den": 5}
SC_GATE = ["1", "1", "1/5"]
SC_BRAKE = 3600
SC_GOOD = "10.251.0.40/29"
# The stand-in monitor: `--dump PATH` prints PATH.dump, `--verify PATH` exits with the code in PATH.verify.
SC_FAKE_MONITOR = """#!/usr/bin/env python3
import subprocess
import sys
from pathlib import Path
flag, path = sys.argv[1], Path(sys.argv[2])
if flag == "--verify":
    code = int(path.with_suffix(".verify").read_text())
    print("OK" if code == 0 else "BROKEN")
    sys.exit(code)
if flag == "--dump":
    sys.stdout.write(path.with_suffix(".dump").read_text())
    sys.exit(0)
sys.exit(2)
"""


def sc_signal(source, target, reason="scan"):
    return f"SIGNAL|Source:{source}|Src:{target}|Dst:-|Target:{target}|Reason:{reason}"


class SourceChallenge(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        base = Path(self.temp.name).resolve()
        self.store = base / "node"
        self.dot = self.store / ".warrant"
        self.dot.mkdir(parents=True)
        self.keys = {a: K.Key.generate() for a in SC_ACTORS}
        self.seeds = {}
        for a, k in self.keys.items():
            self.seeds[a] = base / f"{a}.seed"
            self.seeds[a].write_text(k.seed_hex() + "\n")
        (self.dot / "v3.json").write_text(json.dumps({
            "warrant": "repository/3", "repository": "node",
            "trust": {"warrant": "trust/3", "keys": {a: [k.public] for a, k in self.keys.items()}},
            "profile": {"warrant": "profile/3", "roles": {"schema/author": ["shadow-bridge"],
                                                         "replayer": ["replayer1"]}}}))
        Store(self.dot).init()
        self.trust = Repo(self.store).config()[0]
        self.audit = base / "audit.log"
        self.monitor = base / "monitor"
        self.monitor.write_text(SC_FAKE_MONITOR)
        self.monitor.chmod(0o755)
        self.chain = []
        self.set_verify(0)
        self.t0 = int(time.time()) - 2 * SC_BRAKE
        self.store_file("shadow-bridge", [R.record("schema", "shadow-bridge", self.t0, bridge.SCHEMA_BODY)])
        self.leaf = {}

    def tearDown(self):
        self.temp.cleanup()

    def store_file(self, actor, records):
        return Store(self.dot).extend(records, self.keys[actor], self.trust)

    def set_verify(self, code):
        self.audit.with_suffix(".verify").write_text(str(code))

    def append(self, *texts):
        """Appends records to the stand-in chain; their seqs."""
        seqs = []
        for text in texts:
            seq = len(self.chain)
            self.chain.append((seq, text))
            seqs.append(seq)
        self.audit.with_suffix(".dump").write_text("".join(f"{s}\t{1_796_000_000_000 + s}\t{t}\n" for s, t in self.chain))
        return seqs

    def verdict(self, source, at, verdict="ELIGIBLE"):
        body = {"state": bridge.STATE, "source": source, "verdict": verdict, "blocks": 3, "useful": 3, "regret": 0,
                "unknown": 0, "observed": 3, "policy": SC_POLICY,
                "audit": {"head": "cd" * 32, "first_seq": 0, "next_seq": 16, "segments": 1}, "node": "sensor"}
        r = R.record("entity", "shadow-bridge", at, body, bridge.SCHEMA, lineage=self.leaf.get(source))
        [self.leaf[source]] = self.store_file("shadow-bridge", [r])
        return self.leaf[source]

    def run_cmd(self, argv):
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            status = challenge.main(argv)
        self.printed = printed.getvalue()
        return status, (json.loads(self.printed) if status == 0 else None)

    def file_as(self, actor="alice", source="stand-ids", good=(SC_GOOD,)):
        argv = ["file", "--store", str(self.store), "--actor", actor, "--key", str(self.seeds[actor]),
                "--verdicts-by", "shadow-bridge", "--source", source, "--audit", str(self.audit),
                "--monitor", str(self.monitor)]
        for g in good:
            argv += ["--good", g]
        return self.run_cmd(argv)

    def replay_as(self, actor="replayer1", challengers=("alice",), good=(SC_GOOD,)):
        argv = ["replay", "--store", str(self.store), "--actor", actor, "--key", str(self.seeds[actor]),
                "--audit", str(self.audit), "--monitor", str(self.monitor)]
        for c in challengers:
            argv += ["--challenger", c]
        for g in good:
            argv += ["--good", g]
        return self.run_cmd(argv)

    def challenges_by(self, actor):
        rep = Repo(self.store).report()
        recs = rep["_recs"]
        return {c: recs[c]["body"] for c in rep["challenges"] if recs[c]["actor"] == actor}

    def replays_by(self, actor):
        recs = Repo(self.store).report()["_recs"]
        return {r["body"]["target"]: r["body"] for r in recs.values()
                if r["kind"] == "attest" and r["actor"] == actor and "on" in r["body"]}

    def test_a_challenger_cites_the_sources_signals_on_known_good_addresses_against_its_newest_verdict(self):
        self.verdict("stand-ids", self.t0)
        self.verdict("crowdsec", self.t0)
        leaf = self.verdict("stand-ids", self.t0 + 60)
        [good] = self.append(sc_signal("stand-ids", "10.251.0.42"))
        self.append(sc_signal("stand-ids", "10.251.0.70"), sc_signal("crowdsec", "10.251.0.43"),
                    "BLOCK_OUTCOME|IP:10.251.0.42|Dropped:3|Seconds:6|Applied:1|Removed:2|Mode:drop|Cause:detector: stand-ids: scan",
                    "SIGNAL_REFUSED|Source:stand-ids|Src:10.251.0.44|Target:10.251.0.44|Why:capacity")
        status, out = self.file_as()
        self.assertEqual(status, 0, self.printed)
        self.assertEqual(out["filed"], 1)
        [(cid, body)] = self.challenges_by("alice").items()
        self.assertEqual(out["challenge"], cid)
        self.assertEqual(body["target"], leaf, "the lineage's newest version")
        self.assertEqual(body["source"], "stand-ids")
        self.assertEqual(body["records"], [{"seq": good, "text": sc_signal("stand-ids", "10.251.0.42")}])
        self.assertEqual(body["good"], [SC_GOOD])
        self.assertIn("10.251.0.42", body["statement"])
        self.assertEqual(self.file_as()[1]["filed"], 0, "a record already cited is not cited again")
        [later] = self.append(sc_signal("stand-ids", "10.251.0.41", "again"))
        status, out = self.file_as()
        self.assertEqual(out["filed"], 1)
        self.assertEqual(self.challenges_by("alice")[out["challenge"]]["records"],
                         [{"seq": later, "text": sc_signal("stand-ids", "10.251.0.41", "again")}])

    def test_a_challenge_cites_at_most_its_bound_and_the_next_run_cites_the_rest(self):
        self.verdict("stand-ids", self.t0)
        n = challenge.MAX_RECORDS + 3
        self.append(*[sc_signal("stand-ids", "10.251.0.42", f"r{i}") for i in range(n)])
        self.assertEqual(self.file_as()[1]["filed"], 1)
        self.assertEqual(self.file_as()[1]["filed"], 1)
        cited = sorted(r["seq"] for b in self.challenges_by("alice").values() for r in b["records"])
        self.assertEqual(cited, list(range(n)))
        self.assertEqual(max(len(b["records"]) for b in self.challenges_by("alice").values()), challenge.MAX_RECORDS)

    def test_a_replayer_attests_reproduces_only_when_every_cited_record_holds_on_its_chain(self):
        target = self.verdict("stand-ids", self.t0)
        [s1, s2] = self.append(sc_signal("stand-ids", "10.251.0.42"), sc_signal("stand-ids", "10.251.0.46"))
        text1, text2 = sc_signal("stand-ids", "10.251.0.42"), sc_signal("stand-ids", "10.251.0.46")

        def filed(actor, records, source="stand-ids"):
            [cid] = self.store_file(actor, [R.record("challenge", actor, self.t0 + 10, {
                "target": target, "statement": "a known-good address", "source": source, "records": records,
                "good": [SC_GOOD]}, refs=[target])])
            return cid

        holds = filed("alice", [{"seq": s1, "text": text1}])
        # The same target, another reason: only the text the chain holds tells them apart.
        altered = filed("alice", [{"seq": s1, "text": text1.replace("scan", "probe")}])
        gone = filed("alice", [{"seq": 99, "text": text1}])
        other_source = filed("alice", [{"seq": s1, "text": text1}], source="crowdsec")
        not_good_here = filed("alice", [{"seq": s2, "text": text2}])
        malformed = filed("alice", [{"seq": "one", "text": text1}])
        empty = filed("alice", [])
        over = filed("alice", [{"seq": s1, "text": text1}] * (challenge.MAX_RECORDS + 1))
        unnamed = filed("mallory", [{"seq": s1, "text": text1}])
        # The replayer knows a narrower set: .46 is not known-good to it.
        status, out = self.replay_as(good=("10.251.0.40/30",))
        self.assertEqual(status, 0, self.printed)
        got = {c: b["verdict"] for c, b in self.replays_by("replayer1").items()}
        self.assertEqual(got, {holds: "reproduces", altered: "does_not_reproduce", gone: "no_result",
                               other_source: "does_not_reproduce", not_good_here: "does_not_reproduce",
                               malformed: "does_not_apply", empty: "does_not_apply", over: "does_not_apply"})
        self.assertNotIn(unnamed, got, "only named challengers are replayed")
        self.assertTrue(all(b["on"] == target for b in self.replays_by("replayer1").values()))
        self.assertEqual(out["replayed"], 8)
        self.assertEqual(self.replay_as(good=("10.251.0.40/30",))[1]["replayed"], 0, "a challenge is replayed once")

    def test_the_compiler_returns_the_source_to_observe_on_the_reproduced_challenge(self):
        for h in range(3):
            self.verdict("stand-ids", self.t0 + h * 60)
        now = int(time.time())
        compile_argv = ["compile", "--store", str(self.store), "--verdicts-by", "shadow-bridge", "--gate", *SC_GATE,
                        "--brake", "60", "--modes-file", str(self.store.parent / "modes.json"), "--node", "sensor",
                        "--challenger", "alice"]
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            self.assertEqual(compiler.main(compile_argv + ["--now", str(now)]), 0)
        self.assertEqual(json.loads(printed.getvalue())["sources"]["stand-ids"][0], "drop")
        self.append(sc_signal("stand-ids", "10.251.0.42"))
        _, filed = self.file_as()
        self.replay_as()
        later = int(time.time()) + 1
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            self.assertEqual(compiler.main(compile_argv + ["--now", str(later)]), 0)
        mode, cause = json.loads(printed.getvalue())["sources"]["stand-ids"]
        self.assertEqual(mode, "observe")
        self.assertIn(f"challenge {filed['challenge'][:12]} reproduced by replayer1", cause)

    def test_a_chain_that_does_not_verify_or_a_signer_without_its_role_files_nothing(self):
        target = self.verdict("stand-ids", self.t0)
        self.append(sc_signal("stand-ids", "10.251.0.42"))
        self.set_verify(1)
        status, _ = self.file_as()
        self.assertEqual(status, 1)
        self.assertIn("does not verify", self.printed)
        self.assertEqual(self.challenges_by("alice"), {})
        self.set_verify(0)
        self.assertEqual(self.file_as(source="suricata")[0], 1, "no verdict on that source to challenge")
        self.assertIn("no shadow-verdict@1", self.printed)
        self.assertEqual(self.file_as()[1]["filed"], 1)
        self.set_verify(2)
        self.assertEqual(self.replay_as()[0], 1)
        self.assertEqual(self.replays_by("replayer1"), {})
        self.set_verify(0)
        self.assertEqual(self.replay_as(actor="mallory")[0], 1, "an actor the store gives no replayer role")
        self.assertIn("replayer", self.printed)
        self.assertEqual(self.replays_by("mallory"), {})
        self.assertEqual(self.replay_as()[1]["replayed"], 1)
        [(_, body)] = self.replays_by("replayer1").items()
        self.assertEqual((body["verdict"], body["on"]), ("reproduces", target))

    def test_a_record_that_holds_a_unicode_line_separator_is_one_line_of_the_chain(self):
        with tempfile.TemporaryDirectory() as d:
            audit = Path(d) / "audit.log"
            texts = {0: "SIGNAL|Reason:a\u2028b", 1: "CLIENT_LOG|Message:a\u2029b", 2: "SIGNAL|Reason:plain"}
            said = "".join(f"{s}\t{1_796_000_000_000 + s}\t{t}\n" for s, t in texts.items())
            for out, want in ((said, texts), (said + "no line of a dump\n", None)):
                run = lambda monitor, flag, path, out=out: subprocess.CompletedProcess([], 0, out.encode(), b"")  # noqa: E731
                with mock.patch.object(challenge, "run", run):
                    if want is None:
                        self.assertRaises(challenge.Refused, challenge.read_chain, "monitor", str(audit))
                    else:
                        self.assertEqual(challenge.read_chain("monitor", str(audit)), want)

    def test_good_networks_and_challengers_are_bounded_and_must_read(self):
        self.verdict("stand-ids", self.t0)
        self.append(sc_signal("stand-ids", "192.0.2.1"))
        self.assertEqual(self.file_as(good=[f"10.{i}.0.0/16" for i in range(challenge.MAX_GOOD)])[0], 0,
                         "at the bound")
        self.assertEqual(self.file_as(good=("10.251.0.400/29",))[0], 1)
        self.assertIn("--good", self.printed)
        self.assertEqual(self.file_as(good=[f"10.{i}.0.0/16" for i in range(challenge.MAX_GOOD + 1)])[0], 1)
        self.assertEqual(self.replay_as(challengers=[f"c{i}" for i in range(challenge.MAX_CHALLENGERS + 1)])[0], 1)
        self.assertIn("--challenger", self.printed)
        self.assertEqual(self.challenges_by("alice"), {})

    def test_a_replay_run_attests_on_at_most_its_bound_and_the_next_run_on_the_rest(self):
        target = self.verdict("stand-ids", self.t0)
        [seq] = self.append(sc_signal("stand-ids", "10.251.0.42"))
        body = {"target": target, "statement": "a known-good address", "source": "stand-ids", "good": [SC_GOOD],
                "records": [{"seq": seq, "text": sc_signal("stand-ids", "10.251.0.42")}]}
        self.store_file("alice", [R.record("challenge", "alice", self.t0 + 10, body, refs=[target])
                                  for _ in range(challenge.MAX_REPLAYS + 1)])
        self.assertEqual(self.replay_as()[1]["replayed"], challenge.MAX_REPLAYS)
        self.assertEqual(self.replay_as()[1]["replayed"], 1)
        self.assertEqual(len(self.replays_by("replayer1")), challenge.MAX_REPLAYS + 1)


    def test_a_prefix_signal_covering_a_known_good_host_is_challenged_and_reproduced(self):
        # Review of #97, F1: the node takes prefix signals; a /29 drops the one client the operator
        # knows is good, though the rest of the /29 is not known to be good.
        self.verdict("stand-ids", self.t0)
        covering = sc_signal("stand-ids", "10.251.0.40/29")
        [seq] = self.append(covering)
        self.append(sc_signal("stand-ids", "10.251.1.0/24"), sc_signal("stand-ids", "10.251.0.48/29"))
        status, out = self.file_as(good=("10.251.0.42/32",))
        self.assertEqual(status, 0, self.printed)
        self.assertEqual(out["filed"], 1)
        self.assertEqual(self.challenges_by("alice")[out["challenge"]]["records"], [{"seq": seq, "text": covering}],
                         "only the prefix that covers the good host; disjoint prefixes are not cited")
        self.replay_as(good=("10.251.0.42/32",))
        self.assertEqual({b["verdict"] for b in self.replays_by("replayer1").values()}, {"reproduces"})


if __name__ == "__main__":
    sys.exit(unittest.main())
