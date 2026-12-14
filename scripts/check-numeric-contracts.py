#!/usr/bin/env python3
"""Check G5 bound-constant coverage across common/src and orchestrator/src (obligation 7a1a6196).

Every non-test scalar numeric or Duration `const` declared under `common/src/` or
`orchestrator/src/` must either be contracted in `orchestrator/src/numeric_contracts_tests.rs`
(with a matching entry in `docs/numeric-contracts.json`) or explicitly exempted in
`docs/numeric-contract-exemptions.json`.

    python3 scripts/check-numeric-contracts.py [--root DIR]
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

EXEMPTIONS_FORMAT = "interdict.numeric-contract-exemptions@1"
CONTRACTS_FORMAT = "interdict.numeric-contracts@1"
SCAN_ROOTS = ("common/src", "orchestrator/src")
CONTRACTS_TEST_REL = "orchestrator/src/numeric_contracts_tests.rs"
CONTRACTS_JSON_REL = "docs/numeric-contracts.json"
EXEMPTIONS_JSON_REL = "docs/numeric-contract-exemptions.json"

SCALAR_TYPES = frozenset({
    "usize", "u8", "u16", "u32", "u64", "u128",
    "isize", "i8", "i16", "i32", "i64", "i128",
    "f32", "f64",
    "Duration", "std::time::Duration", "core::time::Duration",
})

VALID_CATEGORIES = frozenset({
    "protocol-format",
    "bit-layout",
    "time-unit",
    "exit-code",
    "cli-display",
    "adapter-local",
    "internal-heuristic",
})

_CFG_TEST_RE = re.compile(
    r"#\[\s*cfg\s*\(\s*(?:test|kani|all\([^)]*\b(?:test|kani)\b[^)]*\))\s*\)\s*\]"
)
_CONST_RE = re.compile(r"\bconst\s+([A-Z][A-Z0-9_]*)\s*:\s*([^=;]+?)\s*=")
_NC_RE = re.compile(r'nc!\(\s*"([^"]+)"\s*,\s*([^)]+)\s*\)')


def _skip_raw_string(src: str, i: int) -> tuple[bool, int, str]:
    n = len(src)
    c = src[i]
    if c not in ("r", "b"):
        return False, i, ""
    if c == "b" and not (i + 1 < n and src[i + 1] == "r"):
        return False, i, ""
    j = i + (2 if c == "b" else 1)
    hashes = 0
    while j < n and src[j] == "#":
        hashes += 1
        j += 1
    if j >= n or src[j] != '"':
        return False, i, ""
    chunk = ['"']
    j += 1
    closing = "#" * hashes
    while j < n:
        if src[j] == '"' and src[j + 1:j + 1 + hashes] == closing:
            j += 1 + hashes
            break
        chunk.append("\n" if src[j] == "\n" else " ")
        j += 1
    chunk.append('"')
    return True, j, "".join(chunk)


def _skip_quoted_string(src: str, i: int) -> int:
    n = len(src)
    i += 1
    while i < n:
        if src[i] == "\\":
            i += 2
        elif src[i] == '"':
            return i + 1
        else:
            i += 1
    return i


def strip_comments_and_strings(src: str, preserve_strings: bool = False) -> str:
    """Replace Rust comments (and string/char contents unless `preserve_strings`) with whitespace."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            out.extend((" ", " "))
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    out.extend((" ", " "))
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    out.extend((" ", " "))
                    i += 2
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
            continue
        if not preserve_strings:
            matched, nxt, chunk = _skip_raw_string(src, i)
            if matched:
                out.append(chunk)
                i = nxt
                continue
            if c == '"' or (c == "b" and i + 1 < n and src[i + 1] == '"'):
                start = i + (1 if c == "b" else 0)
                end = _skip_quoted_string(src, start)
                if c == "b":
                    out.append(" ")
                out.append('"' + "".join("\n" if ch == "\n" else " " for ch in src[start + 1:max(start + 1, end - 1)]) + '"')
                i = end
                continue
            if c == "'" and i + 1 < n:
                if src[i + 1] == "\\":
                    k = i + 2
                    while k < n and src[k] not in ("'", "\n") and k - i < 12:
                        k += 1
                    if k < n and src[k] == "'":
                        out.extend([" "] * (k - i + 1))
                        i = k + 1
                        continue
                elif i + 2 < n and src[i + 2] == "'":
                    out.extend((" ", " ", " "))
                    i += 3
                    continue
        out.append(c)
        i += 1
    return "".join(out)


def strip_cfg_test_items(code: str) -> str:
    """Remove items/modules annotated with `#[cfg(test)]` or `#[cfg(kani)]` via balanced braces."""
    out: list[str] = []
    i = 0
    n = len(code)
    while i < n:
        m = _CFG_TEST_RE.match(code, i)
        if not m:
            out.append(code[i])
            i += 1
            continue
        j = m.end()
        depth = 0
        in_item = False
        while j < n:
            ch = code[j]
            if not in_item and code[j:j + 2] == "#[":
                b = 0
                while j < n:
                    if code[j] == "[":
                        b += 1
                    elif code[j] == "]":
                        b -= 1
                        if b == 0:
                            j += 1
                            break
                    j += 1
                continue
            if ch == "{":
                depth += 1
                in_item = True
            elif ch == "}":
                depth -= 1
                if depth == 0 and in_item:
                    j += 1
                    break
            elif ch == ";" and depth == 0:
                j += 1
                break
            j += 1
        out.append("\n" * code[i:j].count("\n"))
        i = j
    return "".join(out)


def discover_constants(root: pathlib.Path) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
    """Return `(non_test_consts, all_consts)` as sets of `(rel_path, const_name)`."""
    non_test: set[tuple[str, str]] = set()
    all_consts: set[tuple[str, str]] = set()
    for base in SCAN_ROOTS:
        base_dir = root / base
        if not base_dir.is_dir():
            continue
        for path in sorted(base_dir.rglob("*.rs")):
            rel = path.relative_to(root).as_posix()
            if rel.endswith("_tests.rs"):
                continue
            code = strip_comments_and_strings(path.read_text(encoding="utf-8"))
            for m in _CONST_RE.finditer(code):
                name = m.group(1)
                ty = " ".join(m.group(2).split())
                if ty in SCALAR_TYPES:
                    all_consts.add((rel, name))
            cleaned = strip_cfg_test_items(code)
            for m in _CONST_RE.finditer(cleaned):
                name = m.group(1)
                ty = " ".join(m.group(2).split())
                if ty in SCALAR_TYPES:
                    non_test.add((rel, name))
    return non_test, all_consts


def _super_parents(root: pathlib.Path) -> list[str]:
    parents = []
    for rel in ("orchestrator/src/main.rs", "orchestrator/src/lib.rs"):
        p = root / rel
        if p.is_file() and re.search(r"\bmod\s+numeric_contracts_tests\s*;", p.read_text(encoding="utf-8")):
            parents.append(rel)
    return parents


def _resolve_nc_path(root: pathlib.Path, rust_path: str, discovered: set[tuple[str, str]],
                     super_files: list[str]) -> tuple[tuple[str, str] | None, str | None]:
    parts = [p.strip() for p in " ".join(rust_path.split()).split("::") if p.strip()]
    if len(parts) < 2:
        return None, f"malformed path {rust_path!r}"
    ident = parts[-1]
    mod_parts = parts[:-1]
    candidates: list[str] = []
    if mod_parts == ["common"]:
        candidates = ["common/src/lib.rs"]
    elif len(mod_parts) == 2 and mod_parts[0] == "common":
        candidates = [f"common/src/{mod_parts[1]}.rs", f"common/src/{mod_parts[1]}/mod.rs"]
    elif mod_parts == ["super"]:
        candidates = super_files
    elif mod_parts[0] in ("crate", "orchestrator"):
        sub = mod_parts[1:]
        if not sub:
            candidates = ["orchestrator/src/main.rs", "orchestrator/src/lib.rs"]
        else:
            joined = "/".join(sub)
            candidates = [f"orchestrator/src/{joined}.rs", f"orchestrator/src/{joined}/mod.rs"]
    hits = [(cand, ident) for cand in candidates if (cand, ident) in discovered]
    if len(hits) != 1:
        return None, f"path {rust_path!r} resolved to {len(hits)} discovered constants ({hits})"
    return hits[0], None


def check_repository(root: pathlib.Path) -> tuple[list[str], str]:
    """Run all G5 bound-constant checks on `root`; return `(problems, summary_line)`."""
    problems: list[str] = []
    discovered, all_consts = discover_constants(root)
    if not discovered:
        return [f"no numeric constants discovered under {', '.join(SCAN_ROOTS)}"], ""

    tests_path = root / CONTRACTS_TEST_REL
    contracts_path = root / CONTRACTS_JSON_REL
    exemptions_path = root / EXEMPTIONS_JSON_REL
    for req in (tests_path, contracts_path, exemptions_path):
        if not req.is_file():
            problems.append(f"missing required file: {req.relative_to(root).as_posix()}")
    if problems:
        return problems, ""

    nc_text = strip_comments_and_strings(tests_path.read_text(encoding="utf-8"), preserve_strings=True)
    nc_entries = [(cid, " ".join(rp.split())) for cid, rp in _NC_RE.findall(nc_text)]
    if not nc_entries:
        problems.append(f"{CONTRACTS_TEST_REL} declared 0 nc! entries")

    try:
        contracts_doc = json.loads(contracts_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        return [f"{CONTRACTS_JSON_REL}: invalid JSON: {e}"], ""
    if contracts_doc.get("format") != CONTRACTS_FORMAT:
        problems.append(f"{CONTRACTS_JSON_REL}: unexpected format {contracts_doc.get('format')!r}")
    json_ids = {
        c.get("id")
        for g in contracts_doc.get("groups", [])
        for c in g.get("contracts", [])
    }
    rust_ids = {cid for cid, _ in nc_entries}
    for cid in sorted(rust_ids - json_ids):
        problems.append(f"contract {cid} in {CONTRACTS_TEST_REL} is missing from {CONTRACTS_JSON_REL}")
    for cid in sorted(json_ids - rust_ids):
        problems.append(f"contract {cid} in {CONTRACTS_JSON_REL} is missing from {CONTRACTS_TEST_REL}")

    super_files = _super_parents(root)
    contracted: dict[tuple[str, str], str] = {}
    for cid, rp in nc_entries:
        target, err = _resolve_nc_path(root, rp, all_consts, super_files)
        if err:
            problems.append(f"nc! {cid}: {err}")
            continue
        if target in contracted:
            problems.append(f"duplicate nc! mapping for {target[0]}:{target[1]} ({contracted[target]} and {cid})")
            continue
        contracted[target] = cid

    try:
        ex_doc = json.loads(exemptions_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        return problems + [f"{EXEMPTIONS_JSON_REL}: invalid JSON: {e}"], ""
    if ex_doc.get("format") != EXEMPTIONS_FORMAT:
        problems.append(f"{EXEMPTIONS_JSON_REL}: format must be {EXEMPTIONS_FORMAT!r}")
    raw_exemptions = ex_doc.get("exemptions")
    if not isinstance(raw_exemptions, list):
        return problems + [f"{EXEMPTIONS_JSON_REL}: `exemptions` must be a list"], ""

    exempted: set[tuple[str, str]] = set()
    order_keys: list[tuple[str, str]] = []
    for idx, entry in enumerate(raw_exemptions):
        if not isinstance(entry, dict):
            problems.append(f"{EXEMPTIONS_JSON_REL}[{idx}]: entry must be an object")
            continue
        rel = entry.get("path")
        name = entry.get("const")
        cat = entry.get("category")
        reason = entry.get("reason")
        if not isinstance(rel, str) or not isinstance(name, str) or not rel or not name:
            problems.append(f"{EXEMPTIONS_JSON_REL}[{idx}]: missing `path` or `const`")
            continue
        key = (rel, name)
        order_keys.append(key)
        if key in exempted:
            problems.append(f"duplicate exemption for {rel}:{name}")
        exempted.add(key)
        if not isinstance(cat, str) or cat not in VALID_CATEGORIES:
            problems.append(f"exemption {rel}:{name}: invalid category {cat!r}")
        if not isinstance(reason, str) or not reason.strip():
            problems.append(f"exemption {rel}:{name}: empty reason")
        if key in contracted:
            problems.append(f"constant {rel}:{name} is both contracted ({contracted[key]}) and exempted")
        if key not in discovered:
            problems.append(f"stale exemption {rel}:{name}: constant does not exist")

    if order_keys != sorted(order_keys):
        problems.append(f"{EXEMPTIONS_JSON_REL}: entries must be sorted by (path, const)")

    uncovered = sorted(discovered - set(contracted) - exempted)
    for rel, name in uncovered:
        problems.append(
            f"uncovered bound constant {rel}:{name}: add nc!(..., ...) to {CONTRACTS_TEST_REL} "
            f"+ {CONTRACTS_JSON_REL}, or record an exemption in {EXEMPTIONS_JSON_REL}"
        )

    summary = (
        f"ok   {len(discovered)} numeric constants checked "
        f"({len(set(contracted) & discovered)} contracted, {len(exempted)} exempted, 0 uncovered)"
    )
    return problems, summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    problems, summary = check_repository(args.root.resolve())
    if problems:
        for p in problems:
            print(f"FAIL {p}", file=sys.stderr)
        return 1
    print(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
