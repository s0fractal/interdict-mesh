#!/usr/bin/env python3
"""The contract store under Warrant 3, in step with the tiers' SSH signatures (ADR-0033).

    contract-store.py check [--signers FILE] [--every-pin]   CI: the store as Warrant 3 assesses it
    contract-store.py carry --actor A --key SEED             after a signature: its acceptances, filed
    contract-store.py weakened --base REV --pr N             CI, a pull request: what it takes back needs a second family

scripts/witness-pin.py decides what the gate decides: it reads the lineages with the standard library
and refuses a leaf its tier's manifest does not pin. This file needs the pinned warrant-graph
(.github/warrant-requirements.txt) and is not part of the trust root: what it files is re-verified here
against the signatures, and nothing the gate decides reads it.
"""
import argparse
import hashlib
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import time

_spec = importlib.util.spec_from_file_location("witness_pin", pathlib.Path(__file__).resolve().parent / "witness-pin.py")
pin = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pin)
TIERS = ("owner", "provisional")


def signer(manifest, signature, signers, tier):
    """Whose signature a tier's manifest carries, as the actor its acceptances are filed by: `agent` where the agents'
    key signed (since ADR-0041 it signs the active tier too), `s0fractal` where only the owner's did, or None."""
    if pin.verify_manifest(manifest, signature, signers, "agent"):
        return "agent" if tier == "provisional" or pin.verify_manifest(manifest, signature, signers, "owner") else None
    return "s0fractal" if tier == "owner" and pin.verify_manifest(manifest, signature, signers, "owner") else None


def tier_manifests(signers):
    """[(tier, actor, manifest bytes, signature bytes)] of the tiers' manifests that verify under `signers`."""
    out = []
    for tier, manifest, signature in (("owner", pin.MANIFEST, pin.SIGNATURE), ("provisional", pin.PROVISIONAL, pin.PROVISIONAL_SIG)):
        actor = signer(manifest, signature, signers, tier)
        if actor:
            out.append((tier, actor, manifest.read_bytes(), signature.read_bytes()))
    return out


MAX_BLOB_BYTES = 1024 * 1024


def blob(name):
    """A blob of .warrant/blobs by its sha256, or None when it is absent, oversized or not those bytes."""
    if not isinstance(name, str) or len(name) != 64 or any(c not in '0123456789abcdef' for c in name):
        return None
    path = pin.ROOT / '.warrant/blobs' / name
    if path.is_symlink() or not path.is_file():
        return None
    with path.open('rb') as stream:
        data = stream.read(MAX_BLOB_BYTES + 1)
    return data if len(data) <= MAX_BLOB_BYTES and hashlib.sha256(data).hexdigest() == name else None


def carried_problems(signers: pathlib.Path) -> list:
    """Every acceptance `carry` filed, re-verified from the manifest and signature it names: the tier's SSH
    signature under `signers`, over a manifest that pins exactly the accepted version. The standard library
    alone, as in witness-pin.py: the base gate runs this check's witnesses without warrant-graph."""
    problems = []
    versions = pin.store_records(pin.ROOT)
    for i, r in sorted(versions.items()):
        if r['kind'] != 'attest' or not r['body'].get('carried'):
            continue
        tier = r['body'].get('tier')
        target = versions.get(r['body'].get('target'), {'body': {}})['body']
        m, s = blob(r['body'].get('manifest')), blob(r['body'].get('signature'))
        ok = tier in TIERS and m is not None and s is not None
        if ok:
            with tempfile.TemporaryDirectory() as tmp:
                pathlib.Path(tmp, 'm').write_bytes(m)
                pathlib.Path(tmp, 's').write_bytes(s)
                ok = signer(pathlib.Path(tmp, 'm'), pathlib.Path(tmp, 's'), signers, tier) == r['actor']
            ok = ok and json.loads(m).get(pin.CONTRACTS, {}).get(target.get('id')) == r['body']['target']
        if not ok:
            problems.append(f"acceptance {i[:12]} by {r['actor']}: no {tier} signature under {signers.name} pins its version")
    return problems


def check(signers: pathlib.Path, every_pin: bool = False) -> int:
    """The store as Warrant 3 assesses it under .warrant/v3.json (needs the pinned warrant-graph): canonical, no
    rejected line, no problem; every contract leaf accepted by its tier's signer (`carry` files that after a
    signature; with --every-pin, a push to main, a leaf still waiting is a failure); and every acceptance `carry`
    filed re-verified from the manifest and signature it names: the tier's SSH signature under `signers`,
    pinning exactly that version. The acceptances the migration derived from Git history are vouched for by its
    replay at the commit that added the store (ADR-0033)."""
    from warrant.engine import assess
    from warrant.store import Store
    doc = json.loads((pin.ROOT / '.warrant/v3.json').read_text())
    snap = Store(pin.ROOT / '.warrant').snapshot()
    rep = assess(snap, doc['trust'], doc['profile'])
    problems, notes = [], []
    if rep['problems'] or rep['rejected'] or not rep['canonical']:
        problems.append('store: ' + json.dumps({'problems': rep['problems'][:5], 'rejected': sorted(rep['rejected'])[:5],
                                                'canonical': rep['canonical']}))
    contracts = pin.load_contracts(pin.ROOT)
    for lin in rep['lineages'].values():
        if lin['schema'] == pin.SCHEMA and lin['leaf'] is not None and lin['effective'] != lin['leaf']:
            rid = snap.lines[lin['leaf']][0]['record']['body']['id']
            (problems if every_pin else notes).append(f"{rid}: its leaf version is not accepted in the store yet "
                                                      "(scripts/contract-store.py carry, after the tier's signature)")
    if sum(1 for lin in rep['lineages'].values() if lin['schema'] == pin.SCHEMA) != len(contracts):
        problems.append('store: a contract lineage the engine excludes or forks')
    problems += carried_problems(signers)
    for x in notes:
        print('note', x)
    for x in problems:
        print('FAIL', x)
    if not problems:
        print(f"ok   store: {len(snap.lines)} records, {len(contracts)} contract lineages, basis {rep['basis']}")
    return 1 if problems else 0


def carry(actor: str, key: str) -> int:
    """After a signer pinned new leaf versions (`sign`, `sign-provisional`): file the acceptance each
    pin means as an attest by whoever signed the manifest (`signer`: s0fractal or agent) in the store, unsigned in Warrant
    terms, with the manifest and signature as blobs, and vouch for them with one migration@1 attest by
    `actor` (a `migrator` in .warrant/v3.json). `check` re-verifies each from its blobs; the voucher
    only makes the store's own assessment agree with the signatures (ADR-0033)."""
    from warrant import jcs as C
    from warrant import records as R
    from warrant.repo import Repo, load_key
    recs = pin.store_records(pin.ROOT)
    done = {(r["actor"], r["body"]["target"]) for r in recs.values() if r["kind"] == "attest"}
    at = int(time.time())
    attests, blobs = [], []
    for tier, who, m, s in tier_manifests(pin.SIGNERS):
        for rid, v in sorted(json.loads(m).get(pin.CONTRACTS, {}).items()):
            if (who, v) in done or ("s0fractal", v) in done:
                continue
            if recs.get(v, {}).get("body", {}).get("id") != rid:
                print(f"FAIL {rid}: the {tier} manifest pins {v[:12]}, which is not a version of {rid} in the store")
                return 1
            body = {"target": v, "verdict": "accept", "tier": tier, "carried": True,
                    "manifest": hashlib.sha256(m).hexdigest(), "signature": hashlib.sha256(s).hexdigest()}
            attests.append(R.record("attest", who, at, body, refs=[v, body["manifest"], body["signature"]]))
            blobs += [m, s]
    if not attests:
        print("nothing to carry: every pinned leaf is accepted in the store")
        return 0
    repo = Repo(pin.ROOT)
    mapping = C.canon({"migration": "sokol-witness/carry@1", "map": [[R.rid(r), [r["body"]["manifest"], r["body"]["signature"]], []]
                                                                    for r in attests]})
    for data in blobs + [mapping]:
        repo.store.put_blob(data)
    repo.store.add_lines([R.line(r)[1] for r in attests])
    maph = hashlib.sha256(mapping).hexdigest()
    repo.file(actor, load_key(key, pin.ROOT), [R.record("attest", actor, at, {"target": maph, "verdict": "migrated",
                                                                          "records": len(attests)}, R.MIGRATION, refs=[maph])])
    print(f"carried {len(attests)} acceptance(s), vouched for by {actor}")
    return 0


def git(*args) -> bytes:
    return subprocess.run(["git", *args], cwd=pin.ROOT, capture_output=True, check=True).stdout


def at_commit(rev: str, path: str) -> bytes:
    """The bytes of `path` at commit `rev`, fetched from origin when a shallow checkout lacks that commit."""
    if len(rev) != 40 or any(c not in "0123456789abcdef" for c in rev):
        raise ValueError("a commit is named by its 40 hex digits")
    if subprocess.run(["git", "cat-file", "-e", rev + "^{commit}"], cwd=pin.ROOT, capture_output=True, check=False).returncode:
        git("fetch", "--quiet", "--no-tags", "--depth=1", "origin", rev)
    return git("show", f"{rev}:{path}")


def taken_back(base: dict, head: dict) -> list:
    """What the active pins of `base` held and those of `head` do not: a row, a witness, a statement or a body dropped
    or changed, and the checker, its signers or the build that decides how witnesses run. What `head` only adds is none."""
    gone = [f"the manifest's {field} is gone" for field in sorted(base) if not isinstance(head.get(field), type(base[field]))]
    if gone:
        return gone
    found = pin.compare(base, head, "base")[0]
    found += [f"witness {w} is no longer pinned" for w in sorted(base["witnesses"]) if w not in head["witnesses"]]
    found += [f"what witness {w} reaches is no longer pinned" for w in sorted(base.get(pin.CLOSURES) or {})
              if w not in head[pin.CLOSURES]]
    # Every other field is of an earlier rule, carried while a base's checker reads it, and `compare` reads none of
    # them: closures_v4 beside closures_v5 went by unread (antigravity on #207).
    read = {pin.ROWS, "witnesses", pin.CLOSURES, pin.CONTRACTS, pin.TRUST, pin.BUILD}
    found += [f"{field} (an earlier rule's pins) no longer holds {k}" for field in sorted(set(base) - read)
              if isinstance(base[field], dict) for k in sorted(base[field]) if head[field].get(k) != base[field][k]]
    for field, what in ((pin.TRUST, "the trust root"), (pin.BUILD, "the build configuration")):
        old, new = base.get(field) or {}, head.get(field) or {}
        found += [f"{what} changed: {k}" for k in sorted(set(old) | set(new)) if old.get(k) != new.get(k)]
    return found


def second_family(rep: dict, recs: dict, families: dict, pr: int, pins: bytes) -> list:
    """The actors whose accept of a head version of pull request `pr` counts here: a family other than that of the
    version's author, and a commit whose active pins are byte for byte those of this tree (a later commit of records,
    or of main taken in with the same pins, leaves the acceptance standing; new pins need a new one)."""
    out = set()
    for root, lineage in rep["lineages"].items():
        if lineage["schema"] != "pr-head@1" or recs[root]["body"].get("pr") != pr:
            continue
        for v in lineage["path"]:
            author, commit = families.get(recs[v]["actor"]), recs[v]["body"].get("commit")
            others = {a for a in (rep["versions"].get(v) or {}).get("accepted_by") or () if families.get(a, author) != author}
            if author and commit and others and at_commit(commit, "docs/witness-manifest.json") == pins:
                out |= others
    return sorted(out)


def owner_only(signers: str) -> bool:
    """Whether a signers file still leaves the active tier to the owner alone (before ADR-0041)."""
    return not any({"agent", "owner"} <= set(line.split()[0].split(",")) for line in signers.splitlines()
                   if line.strip() and not line.startswith("#"))


def weakened(base: str, pr: int) -> int:
    """On a pull request: what it takes back of the active pins at `base` needs an accept by a second model family
    (ADR-0041). The agents' key signs any manifest, so the signature alone tells no reader that anyone else looked;
    silence, which lets the merge gate merge an addition, never lets it merge a loss. Whose key counts, who may accept and
    of what family each is are the base's rules: a pull request that names its own accepter has none."""
    if owner_only(at_commit(base, ".github/witness-signers").decode()):
        print("ok   the base still asks the owner's signature for the active pins: that check decides")
        return 0
    pins = pin.MANIFEST.read_bytes()
    lost = taken_back(json.loads(at_commit(base, "docs/witness-manifest.json")), json.loads(pins))
    if not lost:
        print("ok   nothing pinned at the base is taken back")
        return 0
    for x in lost:
        print("note", x)
    from warrant.engine import assess
    from warrant.store import Store
    doc = json.loads(at_commit(base, ".warrant/v3.json"))
    rep = assess(Store(pin.ROOT / ".warrant").snapshot(), doc["trust"], doc["profile"])
    families = json.loads(at_commit(base, ".warrant/merge.json"))["actor_families"]
    who = second_family(rep, pin.store_records(pin.ROOT), families, pr, pins)
    if who:
        print(f"ok   {len(lost)} taken back, accepted by {', '.join(who)}")
        return 0
    print(f"FAIL {len(lost)} pinned item(s) changed or dropped: #{pr} waits for an accept by another model family of a head "
          "version with these pins")
    return 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=pathlib.Path)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--signers", type=pathlib.Path)
    c.add_argument("--every-pin", action="store_true")
    k = sub.add_parser("carry")
    k.add_argument("--actor", required=True)
    k.add_argument("--key", required=True)
    w = sub.add_parser("weakened")
    w.add_argument("--base", required=True)
    w.add_argument("--pr", type=int, required=True)
    a = ap.parse_args(argv)
    if a.root:
        pin.configure_root(a.root)
    if a.cmd == "check":
        return check(a.signers or pin.SIGNERS, a.every_pin)
    if a.cmd == "weakened":
        return weakened(a.base, a.pr)
    return carry(a.actor, a.key)


if __name__ == "__main__":
    sys.exit(main())
