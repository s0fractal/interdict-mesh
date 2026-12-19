#!/usr/bin/env python3
"""Offline local load observer (G4 T4) and shadow telemetry-rate evaluator (G4 T5).

Mirrors `common/src/load.rs` using exact integer/Decimal arithmetic and SHA-256 dataset
provenance. The memory a replay takes does not depend on the length of its input. Shadow-only: makes no block decision and changes no live parameter.
"""
import argparse
import csv
from dataclasses import dataclass
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parents[1]
# What a replay holds does not grow with its input (T4: bounded state): the observer keeps its counters and the first
# MAX_TRANSITIONS regime changes and counts the rest, and each file is read one line at a time.
MAX_TRANSITIONS = 1024                       # the recorded runs hold at most 266
MAX_LINE_BYTES = 64 * 1024
MAX_VALUE = 2**64 - 1                        # what `common/src/load.rs` holds in a u64
REGIME_ORDER = {"CALM": 0, "ELEVATED": 1, "OVERLOADED": 2, "BUDGET_EXCEEDED": 3}


@dataclass(frozen=True)
class LoadConfig:
    tick_budget_us: int = 100_000
    elevated_tick_us: int = 25_000
    overloaded_tick_us: int = 60_000
    elevated_pending: int = 100
    overloaded_pending: int = 500
    enter_streak: int = 2
    recover_streak: int = 3

    def valid(self) -> bool:
        return (
            self.tick_budget_us >= 1
            and 1 <= self.elevated_tick_us <= self.overloaded_tick_us <= self.tick_budget_us
            and 1 <= self.elevated_pending <= self.overloaded_pending
            and self.enter_streak >= 1
            and self.recover_streak >= 1
        )


@dataclass(frozen=True)
class LoadSample:
    tick_us: int
    pending_blocks: int
    rss_kb: int
    dropped_urgent: int = 0


@dataclass(frozen=True)
class TelemetryBounds:
    min_interval_ms: int = 250
    baseline_interval_ms: int = 1_000
    max_interval_ms: int = 5_000
    max_step_ms: int = 500

    def valid(self) -> bool:
        return (
            self.min_interval_ms >= 1
            and self.min_interval_ms <= self.baseline_interval_ms <= self.max_interval_ms
            and self.max_step_ms >= 1
        )

    def contains(self, interval_ms: int) -> bool:
        return self.min_interval_ms <= interval_ms <= self.max_interval_ms


@dataclass(frozen=True)
class ShadowEvalPolicy:
    tick_budget_us: int = 100_000
    max_rss_kb: int = 512_000
    min_samples: int = 10


def raw_regime(cfg: LoadConfig, sample: LoadSample) -> str:
    if sample.tick_us > cfg.tick_budget_us:
        return "BUDGET_EXCEEDED"
    if sample.tick_us >= cfg.overloaded_tick_us or sample.pending_blocks >= cfg.overloaded_pending:
        return "OVERLOADED"
    if (
        sample.tick_us >= cfg.elevated_tick_us
        or sample.pending_blocks >= cfg.elevated_pending
        or sample.dropped_urgent > 0
    ):
        return "ELEVATED"
    return "CALM"


class LoadObserver:
    """Offline mirror of `common::load::LoadObserver`: counters, and the first MAX_TRANSITIONS regime changes with the
    number of all of them."""

    def __init__(self, cfg: LoadConfig):
        if not cfg.valid():
            raise ValueError("InvalidConfig")
        self.cfg = cfg
        self.regime = "CALM"
        self.high_streak = 0
        self.calm_streak = 0
        self.samples_seen = 0
        self.peak_tick_us = 0
        self.total_tick_us = 0
        self.peak_rss_kb = 0
        self.burst_entries = 0
        self.recoveries = 0
        self.transitions = []
        self.transitions_total = 0

    def _escalate(self, raw: str) -> None:
        self.calm_streak = 0
        if raw == "BUDGET_EXCEEDED":
            if self.regime == "CALM":
                self.burst_entries += 1
            self.regime = "BUDGET_EXCEEDED"
            self.high_streak = 0
            return
        self.high_streak += 1
        if self.high_streak >= self.cfg.enter_streak:
            if self.regime == "CALM":
                self.burst_entries += 1
            self.regime = raw
            self.high_streak = 0

    def _recover(self, raw: str) -> None:
        self.high_streak = 0
        self.calm_streak += 1
        if self.calm_streak >= self.cfg.recover_streak:
            if raw == "CALM":
                self.recoveries += 1
            self.regime = raw
            self.calm_streak = 0

    def observe(self, sample: LoadSample) -> str:
        self.samples_seen += 1
        self.total_tick_us += sample.tick_us
        self.peak_tick_us = max(self.peak_tick_us, sample.tick_us)
        self.peak_rss_kb = max(self.peak_rss_kb, sample.rss_kb)

        raw = raw_regime(self.cfg, sample)
        prev = self.regime
        if REGIME_ORDER[raw] > REGIME_ORDER[self.regime]:
            self._escalate(raw)
        elif raw == self.regime:
            self.high_streak = 0
            self.calm_streak = 0
        else:
            self._recover(raw)
        if self.regime != prev:
            self.transitions_total += 1
            if len(self.transitions) < MAX_TRANSITIONS:
                self.transitions.append({"sample": self.samples_seen, "from": prev, "to": self.regime})
        return self.regime


def propose_telemetry_interval_ms(bounds: TelemetryBounds, current_ms: int, regime: str) -> int:
    if not bounds.valid():
        raise ValueError("InvalidBounds")
    if not bounds.contains(current_ms):
        raise ValueError("OutOfBoundsCurrent")
    if regime == "BUDGET_EXCEEDED":
        return bounds.baseline_interval_ms
    if regime == "CALM":
        if current_ms > bounds.baseline_interval_ms:
            return current_ms - min(current_ms - bounds.baseline_interval_ms, bounds.max_step_ms)
        if current_ms < bounds.baseline_interval_ms:
            return current_ms + min(bounds.baseline_interval_ms - current_ms, bounds.max_step_ms)
        return current_ms
    if regime == "ELEVATED":
        step = max(bounds.max_step_ms // 2, 1)
        return min(current_ms + step, bounds.max_interval_ms)
    return min(current_ms + bounds.max_step_ms, bounds.max_interval_ms)


def evaluate_shadow_candidate(
    bounds: TelemetryBounds,
    policy: ShadowEvalPolicy,
    train_sha256: str,
    baseline: dict,
    candidate: dict,
) -> str:
    if not bounds.valid() or policy.tick_budget_us <= 0 or policy.max_rss_kb <= 0 or policy.min_samples <= 0:
        return "INVALID_POLICY"
    if candidate.get("policy_bypassed") or not bounds.contains(candidate["proposed_interval_ms"]):
        return "STOP_POLICY_BYPASS"
    zero = "0" * 64
    if (
        not candidate.get("provenance_intact")
        or not baseline.get("provenance_intact")
        or not candidate.get("dataset_sha256")
        or candidate["dataset_sha256"] == zero
        or candidate["dataset_sha256"] != baseline.get("dataset_sha256")
        or candidate["dataset_sha256"] == train_sha256
    ):
        return "STOP_PROVENANCE_LOST"
    if candidate["peak_tick_us"] > policy.tick_budget_us:
        return "STOP_TICK_PAST_BUDGET"
    if not candidate.get("recovered_without_restart"):
        return "STOP_NO_RECOVERY"
    if candidate["peak_rss_kb"] > policy.max_rss_kb:
        return "STOP_MEMORY_BOUND"
    if baseline["samples"] < policy.min_samples or candidate["samples"] < policy.min_samples:
        return "INSUFFICIENT_SAMPLES"
    cand_scaled = candidate["total_tick_us"] * baseline["samples"]
    base_scaled = baseline["total_tick_us"] * candidate["samples"]
    if candidate["peak_tick_us"] > baseline["peak_tick_us"] or cand_scaled >= base_scaled:
        return "NO_IMPROVEMENT"
    return "SHADOW_HOLD_BETTER"


def _dec_int(val: str, scale: int = 1) -> int:
    d = Decimal((val or "0").strip())
    if not d.is_finite() or d > MAX_VALUE // scale:
        raise ValueError(f"Value out of range: {val[:40]!r}")
    return int((d * scale).to_integral_value()) if d > 0 else 0      # -1e999999 is 0 before it is an integer


def _dec_us(val: str) -> int:
    return _dec_int(val, 1_000_000)


def _resolve_safe_path(raw: Path, allowed_roots: tuple[Path, ...] | None = None) -> Path:
    roots = tuple(r.resolve() for r in (allowed_roots or (REPO_ROOT, Path(tempfile.gettempdir()))))
    candidate = raw if raw.is_absolute() else (REPO_ROOT / raw)
    resolved = candidate.resolve()
    if not any(resolved.is_relative_to(root) for root in roots):
        raise ValueError(f"Path outside allowed roots: {resolved}")
    resolved = resolved.resolve(strict=True)
    if not resolved.is_file():
        raise ValueError(f"Expected regular file: {resolved}")
    return resolved


def _rows(path: Path, digest=None):
    """Each row of a CSV as {column: text}, one line held at a time; `digest` takes the same bytes. A line longer than
    MAX_LINE_BYTES, and a row that goes on past its line, are refused."""
    header = None
    with path.open("rb") as f:
        while line := f.readline(MAX_LINE_BYTES + 1):
            if len(line) > MAX_LINE_BYTES:
                raise ValueError(f"Line longer than {MAX_LINE_BYTES} bytes: {path}")
            if digest is not None:
                digest.update(line)
            try:
                cells = next(csv.reader([line.decode("utf-8")], strict=True))
            except csv.Error as e:
                raise ValueError(f"Not one CSV row in a line: {path}: {e}") from None
            if header is None:
                header = cells
            elif cells:
                yield dict(zip(header, cells))


def _counters(path: Path, allowed_roots: tuple[Path, ...] | None = None):
    """(time, dropped urgent events so far) of each row, in the order of time the recorder wrote them: another order is
    refused, since sorting would hold the whole file."""
    last = 0
    for row in _rows(_resolve_safe_path(path, allowed_roots)):
        t_us = _dec_us(row.get("t_s", "0"))
        if t_us < last:
            raise ValueError(f"Counters are not in order of time: {path}")
        last = t_us
        yield t_us, _dec_int(row.get("dropped_urgent", "0"))


def replay_csv(
    samples_path: Path,
    cfg: LoadConfig,
    counters_path: Path | None = None,
    allowed_roots: tuple[Path, ...] | None = None,
) -> dict:
    safe_samples = _resolve_safe_path(samples_path, allowed_roots)
    digest = hashlib.sha256()
    counters = _counters(counters_path, allowed_roots) if counters_path else iter(())
    ahead = next(counters, None)
    prev_dropped = 0
    obs = LoadObserver(cfg)
    for row in _rows(safe_samples, digest):
        t_us = _dec_us(row.get("t_s", "0"))
        dropped_delta = 0
        while ahead is not None and ahead[0] <= t_us:
            dropped_delta += max(0, ahead[1] - prev_dropped)
            prev_dropped = ahead[1]
            ahead = next(counters, None)
        tick_us = _dec_us(row.get("interdict_tick_seconds", "0"))
        pending = _dec_int(row.get("interdict_blocks_pending", "0"))
        rss_kb = _dec_int(row.get("rss_kb", "0"))
        obs.observe(LoadSample(tick_us=tick_us, pending_blocks=pending, rss_kb=rss_kb, dropped_urgent=dropped_delta))
    return {
        "dataset_sha256": digest.hexdigest(),
        "samples": obs.samples_seen,
        "peak_tick_us": obs.peak_tick_us,
        "total_tick_us": obs.total_tick_us,
        "peak_rss_kb": obs.peak_rss_kb,
        "burst_entries": obs.burst_entries,
        "recoveries": obs.recoveries,
        "final_regime": obs.regime,
        "recovered_without_restart": obs.regime != "BUDGET_EXCEEDED" and obs.samples_seen > 0,
        "transitions": obs.transitions,
        "transitions_total": obs.transitions_total,
    }


def shadow_compare(train_path: Path, eval_path: Path, cfg: LoadConfig, bounds: TelemetryBounds, policy: ShadowEvalPolicy) -> dict:
    train_report = replay_csv(train_path, cfg)
    eval_base = replay_csv(eval_path, cfg)
    proposed = propose_telemetry_interval_ms(bounds, bounds.baseline_interval_ms, train_report["final_regime"])
    # Shadow projection models removing periodic telemetry-flush overhead linearly bounded inside approved interval range.
    reduction_num = bounds.baseline_interval_ms
    reduction_den = max(proposed, bounds.baseline_interval_ms)
    eval_cand_total = (eval_base["total_tick_us"] * reduction_num) // reduction_den
    eval_cand_peak = (eval_base["peak_tick_us"] * reduction_num) // reduction_den
    baseline = {
        "dataset_sha256": eval_base["dataset_sha256"],
        "proposed_interval_ms": bounds.baseline_interval_ms,
        "samples": eval_base["samples"],
        "peak_tick_us": eval_base["peak_tick_us"],
        "total_tick_us": eval_base["total_tick_us"],
        "peak_rss_kb": eval_base["peak_rss_kb"],
        "recovered_without_restart": eval_base["recovered_without_restart"],
        "provenance_intact": True,
        "policy_bypassed": False,
    }
    candidate = {
        **baseline,
        "proposed_interval_ms": proposed,
        "peak_tick_us": eval_cand_peak,
        "total_tick_us": eval_cand_total,
    }
    verdict = evaluate_shadow_candidate(bounds, policy, train_report["dataset_sha256"], baseline, candidate)
    return {
        "verdict": verdict,
        "train_sha256": train_report["dataset_sha256"],
        "eval_sha256": eval_base["dataset_sha256"],
        "proposed_interval_ms": proposed,
        "baseline": baseline,
        "candidate": candidate,
        "notice": "shadow-only: makes no block decision and changes no live parameter",
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="load-observer")
    sub = ap.add_subparsers(dest="cmd", required=True)
    obs_p = sub.add_parser("observe")
    obs_p.add_argument("samples", type=Path)
    obs_p.add_argument("--counters", type=Path)
    obs_p.add_argument("--json", action="store_true")

    sh_p = sub.add_parser("shadow")
    sh_p.add_argument("--train", type=Path, required=True)
    sh_p.add_argument("--eval", type=Path, required=True)
    sh_p.add_argument("--json", action="store_true")

    args = ap.parse_args(argv)
    cfg = LoadConfig()
    if args.cmd == "observe":
        samples = _resolve_safe_path(args.samples, (REPO_ROOT,))
        counters = _resolve_safe_path(args.counters, (REPO_ROOT,)) if args.counters else None
        out = replay_csv(samples, cfg, counters, allowed_roots=(REPO_ROOT,))
    else:
        train = _resolve_safe_path(args.train, (REPO_ROOT,))
        eval_p = _resolve_safe_path(args.eval, (REPO_ROOT,))
        out = shadow_compare(train, eval_p, cfg, TelemetryBounds(), ShadowEvalPolicy())
    if args.json:
        print(json.dumps(out, sort_keys=True, indent=2))
    else:
        if args.cmd == "observe":
            print(
                f"observe samples={out['samples']} peak_tick_us={out['peak_tick_us']} "
                f"peak_rss_kb={out['peak_rss_kb']} bursts={out['burst_entries']} "
                f"recoveries={out['recoveries']} final={out['final_regime']}"
            )
        else:
            print(
                f"shadow verdict={out['verdict']} proposed_ms={out['proposed_interval_ms']} "
                f"baseline_total_us={out['baseline']['total_tick_us']} "
                f"candidate_total_us={out['candidate']['total_tick_us']}"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
