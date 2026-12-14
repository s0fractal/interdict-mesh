#!/usr/bin/env python3
"""Asymmetric fitness selection gate and grounding audit for interdict-mesh (ADR-0040).

    python3 scripts/fitness-gate.py classify --base MAIN --head HEAD [--enforce] [--json]
    python3 scripts/fitness-gate.py report [--json]

Strengthening (strictly adding witnesses with unchanged statements and preserved AST closures)
passes mechanically. Weakening (changing statement, dropping a witness, altering an existing
witness AST closure, or retiring a contract) is expensive and requires all five gates identically
for agents and owners alike: counterexample/exaptation, shadow record, multi-family quorum,
time-lock, and external anchor tracking.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_FAMILIES = {"claude": "anthropic", "codex": "openai", "antigravity": "google"}
DEFAULT_TIMELOCK_HOURS = 72
DEFAULT_MIN_FAMILIES = 2
DEFAULT_PROMOTION_STREAK = 5
DEFAULT_STAGE3_WEAKENINGS = 3
DEFAULT_STAGE3_GROUNDING = 0.50
WITNESS_PIN_SCRIPT = "witness-pin.py"
_EVENT_RANK = {"STRENGTHENING": 0, "PROMOTION": 1, "WEAKENING": 2}
REV_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./~^-]{0,119}\Z")
HEX40 = re.compile(r"[0-9a-f]{40}\Z")


def _load_witness_pin():
    spec = importlib.util.spec_from_file_location("witness_pin", ROOT / "scripts" / WITNESS_PIN_SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


WP = _load_witness_pin()


def _tier_of(contract: dict) -> str:
    if WP.provisional(contract):
        return "provisional"
    if WP.retired(contract):
        return "retired"
    return "active"


def _closure_map(tree_root: pathlib.Path, witness_names: set[str]) -> dict[str, list[str]]:
    if not witness_names:
        return {}
    rust_names = {w for w in witness_names if WP.RUST_TEST.fullmatch(w)}
    py_names = {w for w in witness_names if WP.PY_TEST.fullmatch(w)}
    prev_root = WP.ROOT
    WP.configure_root(tree_root)
    try:
        out: dict[str, list[str]] = {}
        if rust_names:
            out.update(WP.rust_closures(rust_names))
        if py_names:
            out.update(WP.py_closures(py_names))
        return out
    finally:
        WP.configure_root(prev_root)


def _preserved_witnesses(base_w: set[str], base_cl: dict, head_cl: dict) -> list[str]:
    return [f"closure_changed:{w}" for w in sorted(base_w) if base_cl.get(w) != head_cl.get(w)]


def _classify_new(head_contract: dict | None) -> tuple[str, list[str]]:
    if head_contract is None:
        return "UNCHANGED", []
    if WP.retired(head_contract):
        return "WEAKENING", ["new_retired_contract"]
    if not head_contract.get("witnesses"):
        return "WEAKENING", ["unwitnessed_contract"]
    if WP.provisional(head_contract):
        return "STRENGTHENING", ["new_provisional_witnessed_contract"]
    return "PROMOTION", ["new_active_contract"]


def _classify_existing(base_contract: dict, head_contract: dict,
                       base_closures: dict, head_closures: dict) -> tuple[str, list[str]]:
    bw = set(base_contract.get("witnesses") or ())
    hw = set(head_contract.get("witnesses") or ())
    b_tier, h_tier = _tier_of(base_contract), _tier_of(head_contract)
    same_closures = all(base_closures.get(w) == head_closures.get(w) for w in bw | hw)
    if (base_contract["statement"] == head_contract["statement"] and bw == hw
            and b_tier == h_tier and same_closures):
        return "UNCHANGED", []
    if WP.retired(head_contract):
        return "WEAKENING", ["retired_contract"]
    if WP.retired(base_contract):
        if (base_contract.get("retirement") or {}).get("mode") == "REFUTED":
            return "WEAKENING", ["revived_refuted_contract"]
        return "PROMOTION", ["revived_contract"]
    if head_contract["statement"] != base_contract["statement"]:
        return "WEAKENING", ["statement_changed"]

    reasons = [f"witness_dropped:{w}" for w in sorted(bw - hw)]
    reasons.extend(_preserved_witnesses(bw & hw, base_closures, head_closures))
    if reasons:
        return "WEAKENING", reasons
    if b_tier == "provisional" and h_tier == "active":
        return "PROMOTION", ["provisional_to_active"]
    if b_tier == "active" and h_tier == "provisional":
        return "WEAKENING", ["tier_demotion"]
    if len(hw) > len(bw):
        return "STRENGTHENING", [f"witnesses_added:{','.join(sorted(hw - bw))}"]
    return "WEAKENING", ["closure_changed"]


def classify_contract_delta(base_contract: dict | None, head_contract: dict | None,
                            base_closures: dict, head_closures: dict) -> tuple[str, list[str]]:
    """Classify one contract transition as UNCHANGED, STRENGTHENING, PROMOTION, or WEAKENING."""
    if base_contract is None:
        return _classify_new(head_contract)
    if head_contract is None:
        return "WEAKENING", ["removed_contract"]
    return _classify_existing(base_contract, head_contract, base_closures, head_closures)


def _assess_store(root: pathlib.Path) -> dict:
    """Assess `.warrant` under `.warrant/v3.json` using Warrant 3 so signatures, trust, and guards hold."""
    from warrant.engine import assess
    from warrant.store import Store

    doc = json.loads((root / ".warrant" / "v3.json").read_text())
    snap = Store(root / ".warrant").snapshot()
    return assess(snap, doc["trust"], doc["profile"])


def _challenge_passes_gate1(cid: str, ch: dict | None, author: str, store_recs: dict) -> bool:
    if not isinstance(ch, dict):
        return False
    challenger = (store_recs.get(cid) or {}).get("actor", "")
    if not challenger or challenger == author:
        return False
    reproduced = any(len(r) >= 2 and r[1] == "reproduces" for r in (ch.get("replays") or ()))
    return bool(ch.get("counted") or reproduced)


def _has_counterexample(head_record: dict, author: str, lineage_ids: set[str],
                        store_recs: dict, assessed_challenges: dict) -> bool:
    body = head_record.get("body") or {}
    ret = body.get("retirement") or {}
    if ret.get("mode") == "REFUTED" and ret.get("counterexamples"):
        return True
    dec = body.get("decision") or {}
    if isinstance(dec, dict) and isinstance(dec.get("counterexample_id"), str):
        ce_id = dec["counterexample_id"]
        return _challenge_passes_gate1(ce_id, assessed_challenges.get(ce_id), author, store_recs)
    return any(
        ch.get("target") in lineage_ids and _challenge_passes_gate1(cid, ch, author, store_recs)
        for cid, ch in assessed_challenges.items()
    )


def _has_shadow_evidence(head_record: dict, store_recs: dict) -> bool:
    refs = set(head_record.get("refs") or ())
    dec = (head_record.get("body") or {}).get("decision") or {}
    if isinstance(dec, dict) and isinstance(dec.get("shadow_ref"), str):
        refs.add(dec["shadow_ref"])
    for rid in refs:
        rec = store_recs.get(rid)
        if rec and rec.get("schema") == "shadow-verdict@1" and (rec.get("body") or {}).get("verdict") == "JUDGED":
            return True
    return False


def _has_external_anchor(head_record: dict, lineage_ids: set[str], accepted_by: list[str],
                         assessed_challenges: dict, ext_actors: set[str]) -> bool:
    ret = (head_record.get("body") or {}).get("retirement") or {}
    if ret.get("mode") == "REFUTED" and ret.get("counterexamples"):
        return True
    if any(ch.get("target") in lineage_ids and any(len(r) >= 2 and r[1] == "reproduces" for r in (ch.get("replays") or ()))
           for ch in assessed_challenges.values()):
        return True
    return any(a in ext_actors or a.startswith("checker sha256:") for a in accepted_by)


def _lineage_ids(head_id: str, store_recs: dict) -> set[str]:
    lineage_ids = {head_id}
    cur = store_recs[head_id].get("lineage")
    while cur and cur in store_recs and cur not in lineage_ids:
        lineage_ids.add(cur)
        cur = store_recs[cur].get("lineage")
    return lineage_ids


def evaluate_weakening(contract_id: str, head_id: str, store_recs: dict, *,
                       assessed: dict,
                       actor_families: dict[str, str] | None = None,
                       ext_actors: set[str] | None = None,
                       timelock_hours: int = DEFAULT_TIMELOCK_HOURS,
                       min_families: int = DEFAULT_MIN_FAMILIES,
                       now: int | None = None) -> dict:
    """Apply the 5 weakening gates identically regardless of whether author is agent or owner."""
    rec = store_recs[head_id]
    af = actor_families if actor_families is not None else dict(DEFAULT_FAMILIES)
    ext = ext_actors if ext_actors is not None else {"claims-checker"}
    author = rec.get("actor", "")
    lineage_ids = _lineage_ids(head_id, store_recs)

    ver_info = (assessed.get("versions") or {}).get(head_id) or {}
    accepted_by = [a for a in (ver_info.get("accepted_by") or ()) if isinstance(a, str)]
    assessed_challenges = assessed.get("challenges") or {}
    families = sorted({af.get(a, a) for a in accepted_by if a != author})

    now_ts = int(time.time()) if now is None else int(now)
    elapsed_hours = (now_ts - int(rec.get("at", 0))) / 3600.0
    counterexample = _has_counterexample(rec, author, lineage_ids, store_recs, assessed_challenges)
    shadow = _has_shadow_evidence(rec, store_recs)
    external = _has_external_anchor(rec, lineage_ids, accepted_by, assessed_challenges, ext)

    missing: list[str] = []
    if not counterexample:
        missing.append("counterexample_or_exaptation")
    if not shadow:
        missing.append("shadow_period")
    if len(families) < min_families:
        missing.append("multi_family_quorum")
    if elapsed_hours < timelock_hours:
        missing.append("time_lock")
    if not external:
        missing.append("external_anchor")

    return {
        "contract": contract_id,
        "version": head_id,
        "author": author,
        "passed": len(missing) == 0,
        "missing": missing,
        "families": families,
        "elapsed_hours": round(elapsed_hours, 2),
        "external_anchored": external,
    }


def evaluate_promotion(contract_id: str, head_id: str, store_recs: dict, *,
                       assessed: dict,
                       actor_families: dict[str, str] | None = None,
                       min_families: int = DEFAULT_MIN_FAMILIES,
                       streak: int = 0,
                       min_streak: int = DEFAULT_PROMOTION_STREAK) -> dict:
    """Evaluate ADR-0040 Stage 2 promotion eligibility: multi-family quorum plus monotonic streak."""
    rec = store_recs[head_id]
    af = actor_families if actor_families is not None else dict(DEFAULT_FAMILIES)
    author = rec.get("actor", "")
    author_family = af.get(author, author)
    ver_info = (assessed.get("versions") or {}).get(head_id) or {}
    accepted_by = [a for a in (ver_info.get("accepted_by") or ()) if isinstance(a, str)]
    families = sorted({af.get(a, a) for a in accepted_by if af.get(a, a) != author_family})

    missing: list[str] = []
    if len(families) < min_families:
        missing.append("multi_family_quorum")
    if streak < min_streak:
        missing.append("strengthening_streak")

    return {
        "contract": contract_id,
        "version": head_id,
        "author": author,
        "passed": len(missing) == 0,
        "missing": missing,
        "families": families,
        "streak": streak,
        "min_streak": min_streak,
    }


def _resolve_commit_oid(root: pathlib.Path, rev: str) -> str:
    if not isinstance(rev, str) or not REV_PATTERN.fullmatch(rev) or ".." in rev:
        raise ValueError(f"invalid git revision syntax: {rev!r}")
    out = subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", "--end-of-options", f"{rev}^{{commit}}"],
                         capture_output=True, text=True, check=True).stdout.strip()
    if not HEX40.fullmatch(out):
        raise ValueError(f"resolved commit is not 40-hex: {out!r}")
    return out


def _export_rev(root: pathlib.Path, rev: str, dest: pathlib.Path) -> None:
    oid = _resolve_commit_oid(root, rev)
    archive = subprocess.run(["git", "-C", str(root), "archive", "--format=tar", oid],
                             capture_output=True, check=True).stdout
    subprocess.run(["tar", "-xf", "-", "-C", str(dest)], input=archive, check=True)
    subprocess.run(["git", "-C", str(dest), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(dest), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(dest), "-c", "user.name=gate", "-c", "user.email=gate@local",
                    "commit", "-q", "-m", "snapshot"], check=True)


def _load_json_if(path: pathlib.Path) -> dict:
    return json.loads(path.read_text()) if path.is_file() else {}


def _merge_families(root: pathlib.Path) -> dict[str, str]:
    mcfg = _load_json_if(root / ".warrant" / "merge.json")
    return {**DEFAULT_FAMILIES, **(mcfg.get("actor_families") or {})}


def _ext_actors(root: pathlib.Path) -> set[str]:
    roles = (_load_json_if(root / ".warrant" / "v3.json").get("profile") or {}).get("roles") or {}
    return set(roles.get("replayer") or ()) | set(roles.get("claim/verifier") or ()) | {"claims-checker"}


def _evaluate_delta(cid: str, kind: str, reasons: list[str], *,
                    head_contracts: dict, head_recs: dict, head_assessed: dict,
                    af: dict[str, str], ext_actors: set[str], streak: int,
                    enforce: bool, check_promotions: bool, enforce_promotions: bool,
                    promotion_checks: list[dict], blocked: list[dict]) -> dict:
    row = {"contract": cid, "kind": kind, "reasons": reasons}
    if cid not in head_contracts:
        return row
    if kind == "WEAKENING":
        gate = evaluate_weakening(cid, head_contracts[cid]["version"], head_recs,
                                  assessed=head_assessed, actor_families=af, ext_actors=ext_actors)
        row["weakening_gate"] = gate
        if enforce and not gate["passed"]:
            blocked.append(gate)
    elif kind == "PROMOTION" and check_promotions:
        promo = evaluate_promotion(cid, head_contracts[cid]["version"], head_recs,
                                   assessed=head_assessed, actor_families=af, streak=streak)
        row["promotion_gate"] = promo
        promotion_checks.append(promo)
        if enforce_promotions and not promo["passed"]:
            blocked.append(promo)
    return row


def classify_revs(root: pathlib.Path, base_rev: str, head_rev: str, *, enforce: bool = False,
                  check_promotions: bool = True, enforce_promotions: bool = False) -> dict:
    """Compare all sokol-contract@1 lineages between `base_rev` and `head_rev`."""
    with tempfile.TemporaryDirectory() as td:
        bdir, hdir = pathlib.Path(td) / "base", pathlib.Path(td) / "head"
        bdir.mkdir()
        hdir.mkdir()
        _export_rev(root, base_rev, bdir)
        _export_rev(root, head_rev, hdir)
        base_contracts = WP.load_contracts(bdir)
        head_contracts = WP.load_contracts(hdir)
        head_recs = WP.store_records(hdir)
        base_cl = _closure_map(bdir, {w for c in base_contracts.values() for w in c.get("witnesses") or ()})
        head_cl = _closure_map(hdir, {w for c in head_contracts.values() for w in c.get("witnesses") or ()})
        deltas = {
            cid: classify_contract_delta(base_contracts.get(cid), head_contracts.get(cid), base_cl, head_cl)
            for cid in sorted(set(base_contracts) | set(head_contracts))
        }
        need_assess = any(
            cid in head_contracts and (kind == "WEAKENING" or (check_promotions and kind == "PROMOTION"))
            for cid, (kind, _) in deltas.items()
        )
        head_assessed = _assess_store(hdir) if need_assess else {"versions": {}, "challenges": {}}
        streak = strengthening_streak(hdir, head_assessed) if need_assess and check_promotions else 0

        rows: list[dict] = []
        blocked: list[dict] = []
        promotion_checks: list[dict] = []
        af, ext_actors = _merge_families(root), _ext_actors(hdir)
        for cid, (kind, reasons) in deltas.items():
            if kind == "UNCHANGED":
                continue
            rows.append(_evaluate_delta(
                cid, kind, reasons, head_contracts=head_contracts, head_recs=head_recs,
                head_assessed=head_assessed, af=af, ext_actors=ext_actors, streak=streak,
                enforce=enforce, check_promotions=check_promotions,
                enforce_promotions=enforce_promotions, promotion_checks=promotion_checks, blocked=blocked,
            ))
        return {"base": base_rev, "head": head_rev, "changes": rows,
                "promotion_checks": promotion_checks, "blocked": blocked, "ok": len(blocked) == 0}


def _contract_acceptors(assessed: dict) -> dict[str, list[str]]:
    by_target: dict[str, list[str]] = {}
    for vid, vinfo in (assessed.get("versions") or {}).items():
        acc = vinfo.get("accepted_by") or ()
        if acc:
            by_target[vid] = [a for a in acc if isinstance(a, str)]
    return by_target


def _evolution_paths(recs: dict, assessed: dict | None) -> list[list[str]]:
    if assessed and assessed.get("lineages"):
        paths = [lin["path"] for lin in assessed["lineages"].values()
                 if lin.get("schema") == WP.SCHEMA and lin.get("path")]
        if paths:
            return paths
    groups: dict[str, list[tuple[int, str]]] = {}
    for rid, rec in recs.items():
        if rec.get("kind") != "entity" or rec.get("schema") != WP.SCHEMA:
            continue
        root_id = rec.get("lineage") or rid
        groups.setdefault(root_id, []).append((int(rec.get("at", 0)), rid))
    return [[rid for _, rid in sorted(items)] for items in groups.values()]


def _evolution_counts(recs: dict, assessed: dict | None = None) -> tuple[int, int, int]:
    counts = {"STRENGTHENING": 0, "PROMOTION": 0, "WEAKENING": 0}
    for path in _evolution_paths(recs, assessed):
        for a_id, b_id in zip(path, path[1:]):
            if a_id in recs and b_id in recs:
                kind, _ = classify_contract_delta(recs[a_id]["body"], recs[b_id]["body"], {}, {})
                if kind in counts:
                    counts[kind] += 1
    return counts["STRENGTHENING"], counts["PROMOTION"], counts["WEAKENING"]


def _is_external_anchor(contract: dict, acc: list[str], ext_actors: set[str]) -> bool:
    if (contract.get("retirement") or {}).get("mode") == "REFUTED":
        return True
    return any(a in ext_actors or a.startswith("checker sha256:") for a in acc)


def _classify_contracts(contracts: dict, by_target: dict[str, list[str]],
                        ext_actors: set[str], owner_actors: set[str],
                        af: dict[str, str]) -> dict[str, int]:
    stats = {"external": 0, "owner": 0, "model_only": 0, "multi_family": 0, "single_family": 0}
    for contract in contracts.values():
        if WP.retired(contract):
            continue
        acc = by_target.get(contract["version"], [])
        if _is_external_anchor(contract, acc, ext_actors):
            stats["external"] += 1
        elif any(a in owner_actors for a in acc):
            stats["owner"] += 1
        else:
            stats["model_only"] += 1
        fams = {af.get(a, a) for a in acc}
        if len(fams) >= 2:
            stats["multi_family"] += 1
        elif fams:
            stats["single_family"] += 1
    return stats


def strengthening_streak(root: pathlib.Path, assessed: dict | None = None) -> int:
    """Count non-weakenings (`STRENGTHENING` + `PROMOTION`) after the last `WEAKENING` in the contract evolution log."""
    recs = WP.store_records(root)
    if assessed is None:
        assessed = _assess_store(root)
    events: list[tuple[int, int, str]] = []
    for path in _evolution_paths(recs, assessed):
        for a_id, b_id in zip(path, path[1:]):
            if a_id in recs and b_id in recs:
                kind, _ = classify_contract_delta(recs[a_id]["body"], recs[b_id]["body"], {}, {})
                if kind in _EVENT_RANK:
                    events.append((int(recs[b_id].get("at", 0)), _EVENT_RANK[kind], kind))
    streak = 0
    for _, _, kind in sorted(events):
        streak = 0 if kind == "WEAKENING" else streak + 1
    return streak


def _qualifying_weakenings(recs: dict, assessed: dict,
                           af: dict[str, str], ext_actors: set[str]) -> int:
    """Count historical weakening transitions that satisfy all 5 ADR-0040 gates."""
    count = 0
    for path in _evolution_paths(recs, assessed):
        for a_id, b_id in zip(path, path[1:]):
            if a_id not in recs or b_id not in recs:
                continue
            kind, _ = classify_contract_delta(recs[a_id]["body"], recs[b_id]["body"], {}, {})
            if kind != "WEAKENING":
                continue
            cid = str((recs[b_id].get("body") or {}).get("id") or "?")
            res = evaluate_weakening(cid, b_id, recs, assessed=assessed,
                                     actor_families=af, ext_actors=ext_actors)
            if res["passed"]:
                count += 1
    return count


def _stage1_status(mcfg: dict) -> dict:
    fuses = {tier: (mcfg.get(tier) or {}).get("fuse_hours") for tier in ("watched", "constitutional", "solo")}
    fuse_configured = all(isinstance(v, int) and v > 0 for v in fuses.values())
    pin_path = ROOT / "scripts" / WITNESS_PIN_SCRIPT
    witness_pin_wired = "fitness-gate.py" in pin_path.read_text() if pin_path.is_file() else False
    return {
        "classifier_ready": True,
        "witness_pin_wired": witness_pin_wired,
        "fuse_hours": fuses,
        "fuse_hours_configured": fuse_configured,
        "owner_paths": list(mcfg.get("owner_paths") or []),
        "ready": bool(witness_pin_wired and fuse_configured),
    }


def _stage2_status(rep: dict, streak: int, roles: dict, af: dict[str, str]) -> dict:
    distinct_families = sorted({af.get(a, a) for a in (roles.get("pr/acceptor") or [])})
    missing: list[str] = []
    if streak < DEFAULT_PROMOTION_STREAK:
        missing.append("strengthening_streak")
    if len(distinct_families) < DEFAULT_MIN_FAMILIES:
        missing.append("multi_family_quorum")
    return {
        "monotonic_total": rep["evolution"]["strengthenings"] + rep["evolution"]["promotions"],
        "streak": streak,
        "required_streak": DEFAULT_PROMOTION_STREAK,
        "distinct_families": distinct_families,
        "min_families": DEFAULT_MIN_FAMILIES,
        "ready": not missing,
        "missing": missing,
    }


def _stage3_status(rep: dict, qualifying: int) -> dict:
    ratio = rep["grounding"]["grounding_ratio"] or 0.0
    missing: list[str] = []
    if qualifying < DEFAULT_STAGE3_WEAKENINGS:
        missing.append("qualifying_weakenings")
    if ratio < DEFAULT_STAGE3_GROUNDING:
        missing.append("grounding_ratio")
    return {
        "qualifying_weakenings": qualifying,
        "required_weakenings": DEFAULT_STAGE3_WEAKENINGS,
        "grounding_ratio": ratio,
        "required_grounding_ratio": DEFAULT_STAGE3_GROUNDING,
        "ready": not missing,
        "missing": missing,
    }


def role_decay_status(root: pathlib.Path) -> dict:
    """Structured readiness report across ADR-0040 Stages 1, 2, and 3."""
    recs = WP.store_records(root)
    assessed = _assess_store(root)
    rep = grounding_report(root)
    mcfg = _load_json_if(root / ".warrant" / "merge.json")
    af = _merge_families(root)
    roles = (_load_json_if(root / ".warrant" / "v3.json").get("profile") or {}).get("roles") or {}
    ext_actors = _ext_actors(root)

    streak = strengthening_streak(root, assessed)
    qualifying = _qualifying_weakenings(recs, assessed, af, ext_actors)
    stage1 = _stage1_status(mcfg)
    stage2 = _stage2_status(rep, streak, roles, af)
    stage3 = _stage3_status(rep, qualifying)
    return {
        "stage1": stage1,
        "stage2": stage2,
        "stage3": stage3,
        "summary": (
            f"stage1={'ready' if stage1['ready'] else 'classifier_only'} "
            f"(fuse={'yes' if stage1['fuse_hours_configured'] else 'no'}, pin_wired={'yes' if stage1['witness_pin_wired'] else 'no'}); "
            f"stage2={'ready' if stage2['ready'] else 'waiting'} ({streak}/{DEFAULT_PROMOTION_STREAK}); "
            f"stage3={'ready' if stage3['ready'] else 'waiting'} ({qualifying}/{DEFAULT_STAGE3_WEAKENINGS}, "
            f"grounding={stage3['grounding_ratio']:.4f}/{DEFAULT_STAGE3_GROUNDING:.2f})"
        ),
        "does_not_establish": (
            "Role-decay readiness tracks recorded contract transitions and grounding_ratio under the current "
            "store; constitutional adoption still requires owner merge-gate activation (ADR-0040)."
        ),
    }


def grounding_report(root: pathlib.Path) -> dict:
    """Audit standing contracts, external grounding ratio, model-family diversity, and role-decay stages."""
    recs = WP.store_records(root)
    contracts = WP.load_contracts(root)
    assessed = _assess_store(root)
    af = _merge_families(root)
    roles = (_load_json_if(root / ".warrant" / "v3.json").get("profile") or {}).get("roles") or {}
    ext_actors = _ext_actors(root)
    owner_actors = set(roles.get("contract/owner") or ())

    by_target = _contract_acceptors(assessed)
    strengthenings, promotions, weakenings = _evolution_counts(recs, assessed)
    stats = _classify_contracts(contracts, by_target, ext_actors, owner_actors, af)

    active_count = sum(1 for c in contracts.values() if not WP.retired(c))
    provisional_count = sum(1 for c in contracts.values() if WP.provisional(c))
    ratio = round(stats["external"] / active_count, 4) if active_count else None
    stage2_progress = strengthenings + promotions
    stage2_met = stage2_progress >= 5
    return {
        "contracts": {"active": active_count, "provisional": provisional_count, "retired": len(contracts) - active_count},
        "grounding": {"external_anchored": stats["external"], "owner_signed": stats["owner"],
                      "model_only": stats["model_only"], "grounding_ratio": ratio},
        "families": {"multi_family": stats["multi_family"], "single_family": stats["single_family"]},
        "evolution": {"strengthenings": strengthenings, "promotions": promotions, "weakenings": weakenings},
        "role_decay": {
            "stage1_mechanical_strengthening": {"status": "classifier_only", "wired": False, "met": False},
            "stage2_quorum_promotion": {"status": "ready" if stage2_met else "waiting",
                                        "progress": stage2_progress, "target": 5, "met": stage2_met},
            "stage3_evidence_weakening": {"status": "waiting", "grounding_ratio": ratio, "target_ratio": 0.5, "met": False},
        },
    }


def _print_report(rep: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(rep, indent=2, sort_keys=True))
        return
    c, g, e, rd = rep["contracts"], rep["grounding"], rep["evolution"], rep["role_decay"]
    ratio = f"{g['grounding_ratio']:.4f}" if g["grounding_ratio"] is not None else "n/a"
    print(f"contracts: active={c['active']} provisional={c['provisional']} retired={c['retired']}")
    print(f"grounding: external={g['external_anchored']} owner={g['owner_signed']} model_only={g['model_only']} ratio={ratio}")
    print(f"evolution: strengthenings={e['strengthenings']} promotions={e['promotions']} weakenings={e['weakenings']}")
    print(f"role_decay: stage1={rd['stage1_mechanical_strengthening']['status']} "
          f"stage2={rd['stage2_quorum_promotion']['progress']}/{rd['stage2_quorum_promotion']['target']} "
          f"stage3={rd['stage3_evidence_weakening']['status']}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fitness-gate")
    sub = ap.add_subparsers(dest="cmd", required=True)
    cl = sub.add_parser("classify")
    cl.add_argument("--base", required=True)
    cl.add_argument("--head", default="HEAD")
    cl.add_argument("--enforce", action="store_true")
    cl.add_argument("--json", action="store_true")
    rp = sub.add_parser("report")
    rp.add_argument("--json", action="store_true")
    rd = sub.add_parser("role-decay")
    rd.add_argument("--json", action="store_true")
    cl.add_argument("--enforce-promotions", action="store_true")
    args = ap.parse_args(argv)
    if args.cmd == "report":
        _print_report(grounding_report(ROOT), args.json)
        return 0
    if args.cmd == "role-decay":
        st = role_decay_status(ROOT)
        print(json.dumps(st, indent=2, sort_keys=True) if args.json else st["summary"])
        return 0
    res = classify_revs(ROOT, args.base, args.head, enforce=args.enforce,
                        enforce_promotions=args.enforce_promotions)
    print(json.dumps(res, indent=2, sort_keys=True) if args.json else
          "\n".join(f"{r['kind']:14s} {r['contract']} ({','.join(r['reasons'])})" for r in res["changes"]))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
