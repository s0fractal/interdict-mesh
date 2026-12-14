#!/usr/bin/env python3
"""Unit tests for scripts/fitness-gate.py (ADR-0040)."""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load_gate():
    spec = importlib.util.spec_from_file_location("fitness_gate", ROOT / "scripts" / "fitness-gate.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


FG = _load_gate()


def _contract(cid="NODE-T1", stmt="holds invariant", wits=("w_one",), tier="active", status=None):
    doc = {"id": cid, "profile": "sokol.contract-shadow.v1", "statement": stmt,
           "evidence_text": ", ".join(f"`{w}`" for w in wits), "witnesses": list(wits)}
    if tier == "provisional":
        doc["tier"] = "provisional"
    if status == "retired":
        doc["status"] = "retired"
        doc["retirement"] = {"mode": "WITHDRAWN", "loss": ["dropped"], "replacement": None, "counterexamples": []}
    return doc


class TestFitnessGate(unittest.TestCase):
    def test_classification_asymmetry(self):
        base = _contract(wits=("w_one",))
        cl_base = {"w_one": ["hash_a"]}
        # Unchanged
        k0, _ = FG.classify_contract_delta(base, _contract(wits=("w_one",)), cl_base, {"w_one": ["hash_a"]})
        self.assertEqual(k0, "UNCHANGED")
        # Strictly added witness with preserved AST closure -> STRENGTHENING
        k1, _ = FG.classify_contract_delta(base, _contract(wits=("w_one", "w_two")), cl_base,
                                           {"w_one": ["hash_a"], "w_two": ["hash_b"]})
        self.assertEqual(k1, "STRENGTHENING")
        # New witnessed contract: provisional -> STRENGTHENING, active -> PROMOTION
        k2p, _ = FG.classify_contract_delta(None, _contract(wits=("w_one",), tier="provisional"), {}, cl_base)
        self.assertEqual(k2p, "STRENGTHENING")
        k2a, _ = FG.classify_contract_delta(None, base, {}, cl_base)
        self.assertEqual(k2a, "PROMOTION")
        # Reviving retired contract: REFUTED -> WEAKENING, WITHDRAWN -> PROMOTION
        refuted = _contract(wits=("w_one",), status="retired")
        refuted["retirement"] = {"mode": "REFUTED", "loss": ["broken"], "replacement": None, "counterexamples": ["w_cx"]}
        self.assertEqual(FG.classify_contract_delta(refuted, base, cl_base, cl_base)[0], "WEAKENING")
        self.assertEqual(FG.classify_contract_delta(_contract(wits=("w_one",), status="retired"), base, cl_base, cl_base)[0], "PROMOTION")
        # Provisional -> active -> PROMOTION
        k3, _ = FG.classify_contract_delta(_contract(wits=("w_one",), tier="provisional"),
                                           _contract(wits=("w_one",), tier="active"),
                                           cl_base, {"w_one": ["hash_a"]})
        self.assertEqual(k3, "PROMOTION")
        # Dropped witness, changed statement, altered closure, or retired -> WEAKENING
        self.assertEqual(FG.classify_contract_delta(base, _contract(wits=("w_two",)), cl_base, {"w_two": ["b"]})[0], "WEAKENING")
        self.assertEqual(FG.classify_contract_delta(base, _contract(stmt="softer", wits=("w_one",)), cl_base, cl_base)[0], "WEAKENING")
        self.assertEqual(FG.classify_contract_delta(base, _contract(wits=("w_one",)), cl_base, {"w_one": ["hash_changed"]})[0], "WEAKENING")
        self.assertEqual(FG.classify_contract_delta(base, _contract(wits=("w_one",), status="retired"), cl_base, cl_base)[0], "WEAKENING")

    def test_weakening_gates_apply_to_owner_and_collapse_families(self):
        t0 = 1_700_000_000
        shadow_id = "s" * 64
        chal_id = "c" * 64
        self_chal_id = "d" * 64
        head_id = "h" * 64
        root_id = "0" * 64
        base_store = {
            root_id: {"kind": "entity", "actor": "s0fractal", "at": t0 - 1000, "lineage": None,
                      "body": {"id": "NODE-T1", "statement": "old", "state": "active"}},
            head_id: {"kind": "entity", "actor": "s0fractal", "at": t0, "lineage": root_id,
                      "refs": [shadow_id],
                      "body": {"id": "NODE-T1", "statement": "weaker", "state": "active",
                               "decision": {"because": "relaxed", "shadow_ref": shadow_id}}},
            shadow_id: {"kind": "entity", "actor": "antigravity", "at": t0 - 10, "schema": "shadow-verdict@1",
                        "body": {"state": "judged", "verdict": "JUDGED"}},
            chal_id: {"kind": "challenge", "actor": "antigravity", "at": t0 - 5, "body": {"target": root_id}},
            self_chal_id: {"kind": "challenge", "actor": "s0fractal", "at": t0 - 4, "body": {"target": root_id}},
        }
        af = {"claude": "anthropic", "claude-alt": "anthropic", "codex": "openai", "s0fractal": "owner"}

        # Author's own uncounted challenge + shadow alone does NOT pass gate 1 or gate 5, and untrusted acceptors in store_recs are ignored.
        untrusted_store = dict(base_store, **{
            "u1": {"kind": "attest", "actor": "claude", "at": t0 + 1, "body": {"target": head_id, "verdict": "accept"}},
            "u2": {"kind": "attest", "actor": "codex", "at": t0 + 2, "body": {"target": head_id, "verdict": "accept"}},
        })
        untrusted_assessed = {
            "versions": {head_id: {"accepted_by": []}},
            "challenges": {self_chal_id: {"target": root_id, "counted": False, "replays": []}},
        }
        res_untrusted = FG.evaluate_weakening("NODE-T1", head_id, untrusted_store,
                                              assessed=untrusted_assessed, actor_families=af, now=t0 + 72 * 3600)
        self.assertFalse(res_untrusted["passed"])
        self.assertIn("counterexample_or_exaptation", res_untrusted["missing"])
        self.assertIn("multi_family_quorum", res_untrusted["missing"])
        self.assertIn("external_anchor", res_untrusted["missing"])
        self.assertNotIn("shadow_period", res_untrusted["missing"])

        # Same-family collapse: two anthropic keys count as 1 family -> rejected even when authored by s0fractal!
        assessed_same = {
            "versions": {head_id: {"accepted_by": ["claude", "claude-alt"]}},
            "challenges": {chal_id: {"target": root_id, "counted": False, "replays": [[root_id, "reproduces", "replayer"]]}},
        }
        res_same = FG.evaluate_weakening("NODE-T1", head_id, base_store,
                                         assessed=assessed_same, actor_families=af, now=t0 + 72 * 3600)
        self.assertFalse(res_same["passed"])
        self.assertEqual(res_same["families"], ["anthropic"])
        self.assertIn("multi_family_quorum", res_same["missing"])

        # Add openai family: before timelock (72h - 1s) refused; at 72h passed!
        assessed_cross = {
            "versions": {head_id: {"accepted_by": ["claude", "claude-alt", "codex"]}},
            "challenges": {chal_id: {"target": root_id, "counted": False, "replays": [[root_id, "reproduces", "replayer"]]}},
        }
        res_early = FG.evaluate_weakening("NODE-T1", head_id, base_store,
                                          assessed=assessed_cross, actor_families=af, now=t0 + 72 * 3600 - 1)
        self.assertFalse(res_early["passed"])
        self.assertIn("time_lock", res_early["missing"])
        res_ok = FG.evaluate_weakening("NODE-T1", head_id, base_store,
                                       assessed=assessed_cross, actor_families=af, now=t0 + 72 * 3600)
        self.assertTrue(res_ok["passed"], res_ok)
        self.assertEqual(res_ok["families"], ["anthropic", "openai"])

    def test_evolution_counts_follow_full_path(self):
        v0, v1, v2 = "a" * 64, "b" * 64, "c" * 64
        recs = {
            v0: {"kind": "entity", "schema": FG.WP.SCHEMA, "lineage": None, "body": _contract(wits=("w_one",))},
            v1: {"kind": "entity", "schema": FG.WP.SCHEMA, "lineage": v0, "body": _contract(wits=("w_one", "w_two"))},
            v2: {"kind": "entity", "schema": FG.WP.SCHEMA, "lineage": v0, "body": _contract(wits=("w_one",))},
        }
        assessed = {"lineages": {v0: {"schema": FG.WP.SCHEMA, "path": [v0, v1, v2]}}}
        s, p, w = FG._evolution_counts(recs, assessed)
        self.assertEqual((s, p, w), (1, 0, 1))

    def test_live_grounding_report(self):
        rep = FG.grounding_report(ROOT)
        self.assertGreater(rep["contracts"]["active"], 50)
        self.assertIn("role_decay", rep)
        self.assertEqual(rep["role_decay"]["stage1_mechanical_strengthening"]["status"], "classifier_only")
        self.assertFalse(rep["role_decay"]["stage1_mechanical_strengthening"]["wired"])

    def test_evaluate_promotion_requires_multi_family_and_streak(self):
        head_id = "h" * 64
        recs = {head_id: {"kind": "entity", "actor": "codex", "at": 1_700_000_000, "body": {"id": "NODE-P1"}}}
        af = {"antigravity": "google", "claude": "anthropic", "codex": "openai", "claude-2": "anthropic"}
        # Single external family + same-family account + author self-accept fail quorum.
        same = {"versions": {head_id: {"accepted_by": ["codex", "claude", "claude-2"]}}}
        r1 = FG.evaluate_promotion("NODE-P1", head_id, recs, assessed=same, actor_families=af, streak=5)
        self.assertFalse(r1["passed"])
        self.assertEqual(r1["missing"], ["multi_family_quorum"])
        self.assertEqual(r1["families"], ["anthropic"])
        # Author's own family under a distinct key also does not count toward quorum (f9d9ee28).
        af_same = {**af, "codex-2": "openai"}
        same_fam = {"versions": {head_id: {"accepted_by": ["codex-2", "claude"]}}}
        r_fam = FG.evaluate_promotion("NODE-P1", head_id, recs, assessed=same_fam, actor_families=af_same, streak=5)
        self.assertFalse(r_fam["passed"])
        self.assertEqual(r_fam["missing"], ["multi_family_quorum"])
        self.assertEqual(r_fam["families"], ["anthropic"])
        # Two distinct non-author families with short streak fails streak gate.
        cross = {"versions": {head_id: {"accepted_by": ["claude", "antigravity"]}}}
        r2 = FG.evaluate_promotion("NODE-P1", head_id, recs, assessed=cross, actor_families=af, streak=4)
        self.assertFalse(r2["passed"])
        self.assertEqual(r2["missing"], ["strengthening_streak"])
        # Both quorum + streak pass cleanly.
        r3 = FG.evaluate_promotion("NODE-P1", head_id, recs, assessed=cross, actor_families=af, streak=5)
        self.assertTrue(r3["passed"])
        self.assertEqual(r3["families"], ["anthropic", "google"])

    def test_live_role_decay_status_and_cli(self):
        import json
        import subprocess
        import sys
        st = FG.role_decay_status(ROOT)
        self.assertIn("stage1", st)
        self.assertIn("stage2", st)
        self.assertIn("stage3", st)
        self.assertTrue(st["stage1"]["classifier_ready"])
        self.assertEqual(st["stage2"]["required_streak"], 5)
        self.assertEqual(st["stage3"]["required_grounding_ratio"], 0.50)
        proc = subprocess.run([sys.executable, str(ROOT / "scripts" / "fitness-gate.py"), "role-decay", "--json"],
                              cwd=ROOT, capture_output=True, text=True, check=True)
        parsed = json.loads(proc.stdout)
        self.assertEqual(parsed["summary"], st["summary"])

    def test_rev_argument_injection_refused(self):
        for bad in ("--output=/tmp/x", "-f", "main..HEAD", "bad rev"):
            with self.assertRaises(ValueError):
                FG._resolve_commit_oid(ROOT, bad)


if __name__ == "__main__":
    unittest.main(verbosity=2)
