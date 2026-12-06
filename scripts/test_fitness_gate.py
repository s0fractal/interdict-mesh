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
        # New witnessed contract -> STRENGTHENING
        k2, _ = FG.classify_contract_delta(None, base, {}, cl_base)
        self.assertEqual(k2, "STRENGTHENING")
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
        rep_id = "r" * 64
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
            rep_id: {"kind": "attest", "actor": "replayer", "at": t0 - 4,
                     "body": {"target": chal_id, "verdict": "reproduces"}},
        }
        af = {"claude": "anthropic", "claude-alt": "anthropic", "codex": "openai", "s0fractal": "owner"}
        # Same-family collapse: two anthropic keys count as 1 family -> rejected even when authored by s0fractal!
        s_same = dict(base_store, **{
            "a1": {"kind": "attest", "actor": "claude", "at": t0 + 1, "body": {"target": head_id, "verdict": "accept"}},
            "a2": {"kind": "attest", "actor": "claude-alt", "at": t0 + 2, "body": {"target": head_id, "verdict": "accept"}},
        })
        res_same = FG.evaluate_weakening("NODE-T1", head_id, s_same, actor_families=af, now=t0 + 72 * 3600)
        self.assertFalse(res_same["passed"])
        self.assertEqual(res_same["families"], ["anthropic"])
        self.assertIn("multi_family_quorum", res_same["missing"])

        # Add openai family: before timelock (72h - 1s) refused; at 72h passed!
        s_cross = dict(s_same, **{"a3": {"kind": "attest", "actor": "codex", "at": t0 + 3, "body": {"target": head_id, "verdict": "accept"}}})
        res_early = FG.evaluate_weakening("NODE-T1", head_id, s_cross, actor_families=af, now=t0 + 72 * 3600 - 1)
        self.assertFalse(res_early["passed"])
        self.assertIn("time_lock", res_early["missing"])
        res_ok = FG.evaluate_weakening("NODE-T1", head_id, s_cross, actor_families=af, now=t0 + 72 * 3600)
        self.assertTrue(res_ok["passed"], res_ok)
        self.assertEqual(res_ok["families"], ["anthropic", "openai"])

    def test_live_grounding_report(self):
        rep = FG.grounding_report(ROOT)
        self.assertGreater(rep["contracts"]["active"], 50)
        self.assertIn("role_decay", rep)
        self.assertEqual(rep["role_decay"]["stage1_mechanical_strengthening"]["status"], "active")

    def test_rev_argument_injection_refused(self):
        for bad in ("--output=/tmp/x", "-f", "main..HEAD", "bad rev"):
            with self.assertRaises(ValueError):
                FG._resolve_commit_oid(ROOT, bad)


if __name__ == "__main__":
    unittest.main(verbosity=2)
