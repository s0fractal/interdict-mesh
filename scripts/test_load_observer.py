#!/usr/bin/env python3
"""Tests for scripts/load-observer.py (G4 T4 local load observer & T5 shadow proposals)."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("load_observer", ROOT / "scripts/load-observer.py")
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class LoadObserverTest(unittest.TestCase):
    def test_hysteresis_burst_and_recovery_without_restart(self):
        cfg = MOD.LoadConfig()
        obs = MOD.LoadObserver(cfg)
        # Single burst spike must not promote (noise immunity).
        self.assertEqual(obs.observe(MOD.LoadSample(40_000, 0, 10_000, 0)), "CALM")
        self.assertEqual(obs.observe(MOD.LoadSample(5_000, 0, 10_000, 0)), "CALM")
        self.assertEqual(obs.burst_entries, 0)

        # Two consecutive overloaded ticks promote into OVERLOADED once.
        obs.observe(MOD.LoadSample(65_000, 0, 20_000, 0))
        self.assertEqual(obs.observe(MOD.LoadSample(70_000, 0, 25_000, 0)), "OVERLOADED")
        self.assertEqual(obs.burst_entries, 1)

        # Three consecutive calm samples recover cleanly to CALM without restart.
        obs.observe(MOD.LoadSample(2_000, 0, 20_000, 0))
        obs.observe(MOD.LoadSample(2_000, 0, 20_000, 0))
        self.assertEqual(obs.observe(MOD.LoadSample(2_000, 0, 20_000, 0)), "CALM")
        self.assertEqual(obs.recoveries, 1)

    def test_budget_exceeded_triggers_rollback_proposal(self):
        cfg = MOD.LoadConfig()
        obs = MOD.LoadObserver(cfg)
        bounds = MOD.TelemetryBounds()
        self.assertEqual(obs.observe(MOD.LoadSample(120_000, 0, 10_000, 0)), "BUDGET_EXCEEDED")
        self.assertEqual(MOD.propose_telemetry_interval_ms(bounds, 3_000, obs.regime), bounds.baseline_interval_ms)

    def test_all_five_t5_stop_conditions(self):
        bounds = MOD.TelemetryBounds()
        policy = MOD.ShadowEvalPolicy()
        train_h = "11" * 32
        eval_h = "22" * 32
        base = {
            "dataset_sha256": eval_h,
            "proposed_interval_ms": 1_000,
            "samples": 20,
            "peak_tick_us": 50_000,
            "total_tick_us": 400_000,
            "peak_rss_kb": 120_000,
            "recovered_without_restart": True,
            "provenance_intact": True,
            "policy_bypassed": False,
        }
        good = {**base, "proposed_interval_ms": 1_500, "peak_tick_us": 45_000, "total_tick_us": 320_000}
        self.assertEqual(MOD.evaluate_shadow_candidate(bounds, policy, train_h, base, good), "SHADOW_HOLD_BETTER")
        self.assertEqual(MOD.evaluate_shadow_candidate(bounds, policy, train_h, base, {**good, "policy_bypassed": True}), "STOP_POLICY_BYPASS")
        self.assertEqual(MOD.evaluate_shadow_candidate(bounds, policy, eval_h, base, good), "STOP_PROVENANCE_LOST")
        self.assertEqual(MOD.evaluate_shadow_candidate(bounds, policy, train_h, base, {**good, "peak_tick_us": 100_001}), "STOP_TICK_PAST_BUDGET")
        self.assertEqual(MOD.evaluate_shadow_candidate(bounds, policy, train_h, base, {**good, "recovered_without_restart": False}), "STOP_NO_RECOVERY")
        self.assertEqual(MOD.evaluate_shadow_candidate(bounds, policy, train_h, base, {**good, "peak_rss_kb": 512_001}), "STOP_MEMORY_BOUND")
        self.assertEqual(MOD.evaluate_shadow_candidate(bounds, policy, train_h, base, {**good, "total_tick_us": 400_000}), "NO_IMPROVEMENT")

    def test_replay_on_recorded_measurement_csvs(self):
        r5 = ROOT / "docs/measurements/2026-12-04-mesh-share-and-reasons/r5/a/driven/samples.csv"
        r6 = ROOT / "docs/measurements/2026-12-04-mesh-share-and-reasons/r6/a/driven/samples.csv"
        r7_counters = ROOT / "docs/measurements/2026-12-04-mesh-share-and-reasons/r7/counters.csv"
        obs = subprocess.run(
            [sys.executable, str(ROOT / "scripts/load-observer.py"), "observe", str(r5), "--counters", str(r7_counters), "--json"],
            check=True, capture_output=True, text=True,
        )
        doc = json.loads(obs.stdout)
        self.assertGreater(doc["samples"], 0)
        self.assertEqual(len(doc["dataset_sha256"]), 64)
        self.assertGreater(doc["peak_tick_us"], 0)

        # Same dataset for train & eval must stop with STOP_PROVENANCE_LOST.
        same = subprocess.run(
            [sys.executable, str(ROOT / "scripts/load-observer.py"), "shadow", "--train", str(r5), "--eval", str(r5), "--json"],
            check=True, capture_output=True, text=True,
        )
        self.assertEqual(json.loads(same.stdout)["verdict"], "STOP_PROVENANCE_LOST")

        # Separate r5 train / r6 eval datasets preserve distinct provenance hashes.
        sep = subprocess.run(
            [sys.executable, str(ROOT / "scripts/load-observer.py"), "shadow", "--train", str(r5), "--eval", str(r6), "--json"],
            check=True, capture_output=True, text=True,
        )
        sdoc = json.loads(sep.stdout)
        self.assertNotEqual(sdoc["train_sha256"], sdoc["eval_sha256"])
        self.assertIn("makes no block decision", sdoc["notice"])

        # Synthetic noisy CSV with trailing empty tail check.
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "s.csv"
            p.write_text("t_s,rss_kb,interdict_tick_seconds,interdict_blocks_pending\n0.0,10000,0.001,0\n1.0,12000,0.002,0\n")
            rep = MOD.replay_csv(p, MOD.LoadConfig())
            self.assertEqual(rep["samples"], 2)
            self.assertEqual(rep["final_regime"], "CALM")

        # Traversal outside allowed root must be rejected cleanly.
        with self.assertRaises(ValueError):
            MOD.replay_csv(ROOT / "../nonexistent-outside-root.csv", MOD.LoadConfig(), allowed_roots=(ROOT,))
        with tempfile.TemporaryDirectory() as td:
            outside = Path(td) / "outside.csv"
            outside.write_text("t_s,rss_kb,interdict_tick_seconds,interdict_blocks_pending\n0.0,10000,0.001,0\n")
            with self.assertRaises(ValueError):
                MOD.replay_csv(outside, MOD.LoadConfig(), allowed_roots=(ROOT,))


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(LoadObserverTest)
    res = unittest.TextTestRunner(verbosity=1).run(suite)
    if not res.wasSuccessful():
        raise SystemExit(1)
    print("OK")
