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
REV_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./~^-]{0,119}\Z")
HEX40 = re.compile(r"[0-9a-f]{40}\Z")


def _load_witness_pin():
    spec = importlib.util.spec_from_file_location("witness_pin", ROOT / "scripts" / "witness-pin.py")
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
    if head_contract.get("witnesses"):
        return "STRENGTHENING", ["new_witnessed_contract"]
    return "WEAKENING", ["unwitnessed_contract"]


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
        return "STRENGTHENING", ["revived_contract"]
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


def _has_counterexample(head_record: dict, lineage_ids: set[str], store_recs: dict) -> bool:
    body = head_record.get("body") or {}
    ret = body.get("retirement") or {}
    if ret.get("mode") == "REFUTED" and ret.get("counterexamples"):
        return True
    dec = body.get("decision") or {}
    if isinstance(dec, dict) and dec.get("counterexample_id") in store_recs:
        return True
    return any(rec.get("kind") == "challenge" and (rec.get("body") or {}).get("target") in lineage_ids
               for rec in store_recs.values())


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


def _reproduced_replay(target_ids: set[str], store_recs: dict) -> bool:
    challenges = {rid for rid, r in store_recs.items()
                  if r.get("kind") == "challenge" and (r.get("body") or {}).get("target") in target_ids}
    for rec in store_recs.values():
        if rec.get("kind") != "attest":
            continue
        body = rec.get("body") or {}
        if body.get("target") in challenges and body.get("verdict") == "reproduces":
            return True
    return False


def evaluate_weakening(contract_id: str, head_id: str, store_recs: dict, *,
                       actor_families: dict[str, str] | None = None,
                       timelock_hours: int = DEFAULT_TIMELOCK_HOURS,
                       min_families: int = DEFAULT_MIN_FAMILIES,
                       now: int | None = None) -> dict:
    """Apply the 5 weakening gates identically regardless of whether author is agent or owner."""
    rec = store_recs[head_id]
    af = actor_families if actor_families is not None else dict(DEFAULT_FAMILIES)
    author = rec.get("actor", "")
    lineage_ids = {head_id}
    cur = rec.get("lineage")
    while cur and cur in store_recs and cur not in lineage_ids:
        lineage_ids.add(cur)
        cur = store_recs[cur].get("lineage")

    acceptors = [r["actor"] for r in store_recs.values()
                 if r.get("kind") == "attest" and (r.get("body") or {}).get("target") == head_id
                 and (r.get("body") or {}).get("verdict") == "accept"]
    families = sorted({af.get(a, a) for a in acceptors if a != author})

    now_ts = int(time.time()) if now is None else int(now)
    elapsed_hours = (now_ts - int(rec.get("at", 0))) / 3600.0
    counterexample = _has_counterexample(rec, lineage_ids, store_recs)
    shadow = _has_shadow_evidence(rec, store_recs)
    external = bool(((rec.get("body") or {}).get("retirement") or {}).get("mode") == "REFUTED"
                    or _reproduced_replay(lineage_ids, store_recs)
                    or shadow)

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


def classify_revs(root: pathlib.Path, base_rev: str, head_rev: str, *, enforce: bool = False) -> dict:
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
        bw = {w for c in base_contracts.values() for w in c.get("witnesses") or ()}
        hw = {w for c in head_contracts.values() for w in c.get("witnesses") or ()}
        base_cl = _closure_map(bdir, bw)
        head_cl = _closure_map(hdir, hw)
        af = _merge_families(root)

        rows: list[dict] = []
        blocked: list[dict] = []
        for cid in sorted(set(base_contracts) | set(head_contracts)):
            kind, reasons = classify_contract_delta(base_contracts.get(cid), head_contracts.get(cid), base_cl, head_cl)
            row = {"contract": cid, "kind": kind, "reasons": reasons}
            if kind == "WEAKENING" and cid in head_contracts:
                gate = evaluate_weakening(cid, head_contracts[cid]["version"], head_recs, actor_families=af)
                row["weakening_gate"] = gate
                if enforce and not gate["passed"]:
                    blocked.append(gate)
            if kind != "UNCHANGED":
                rows.append(row)
        return {"base": base_rev, "head": head_rev, "changes": rows, "blocked": blocked, "ok": len(blocked) == 0}


def _contract_acceptors(recs: dict) -> dict[str, list[str]]:
    by_target: dict[str, list[str]] = {}
    for rec in recs.values():
        if rec.get("kind") == "attest" and (rec.get("body") or {}).get("verdict") == "accept":
            by_target.setdefault((rec.get("body") or {}).get("target", ""), []).append(rec.get("actor", ""))
    return by_target


def _evolution_counts(recs: dict) -> tuple[int, int, int]:
    contract_recs = {rid: rec for rid, rec in recs.items()
                     if rec.get("kind") == "entity" and rec.get("schema") == WP.SCHEMA}
    children: dict[str, list[str]] = {}
    for rid, rec in contract_recs.items():
        if rec.get("lineage"):
            children.setdefault(rec["lineage"], []).append(rid)

    counts = {"STRENGTHENING": 0, "PROMOTION": 0, "WEAKENING": 0}
    for root_id in sorted(rid for rid, r in contract_recs.items() if r.get("lineage") is None):
        path = [root_id]
        while children.get(path[-1]):
            path.append(children[path[-1]][0])
        for a_id, b_id in zip(path, path[1:]):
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


def grounding_report(root: pathlib.Path) -> dict:
    """Audit standing contracts, external grounding ratio, model-family diversity, and role-decay stages."""
    recs = WP.store_records(root)
    contracts = WP.load_contracts(root)
    af = _merge_families(root)
    roles = (_load_json_if(root / ".warrant" / "v3.json").get("profile") or {}).get("roles") or {}
    ext_actors = set(roles.get("replayer") or ()) | {"claims-checker"}
    owner_actors = set(roles.get("contract/owner") or ())

    by_target = _contract_acceptors(recs)
    strengthenings, promotions, weakenings = _evolution_counts(recs)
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
            "stage1_mechanical_strengthening": {"status": "active", "met": True},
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
    args = ap.parse_args(argv)
    if args.cmd == "report":
        _print_report(grounding_report(ROOT), args.json)
        return 0
    res = classify_revs(ROOT, args.base, args.head, enforce=args.enforce)
    print(json.dumps(res, indent=2, sort_keys=True) if args.json else
          "\n".join(f"{r['kind']:14s} {r['contract']} ({','.join(r['reasons'])})" for r in res["changes"]))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
