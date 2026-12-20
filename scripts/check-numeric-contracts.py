#!/usr/bin/env python3
"""Check G5 bound coverage across common/src and orchestrator/src (obligation 7a1a6196).

Every non-test `const` and `static` declared under `common/src/` or `orchestrator/src/` whose type is
more than words (`&str`, arrays of it, `()`), every command-line flag there that takes a number, and every number read from a
file the node never writes (a setting: the peers file), must either be contracted in `orchestrator/src/numeric_contracts_tests.rs`
(with a matching entry in `docs/numeric-contracts.json`) or explicitly exempted in
`docs/numeric-contract-exemptions.json`, which carries the number as the code declares it
(`value`): an exempted number changed in the code alone is a problem, as an uncovered one is.

    python3 scripts/check-numeric-contracts.py [--root DIR]
"""
from __future__ import annotations

import argparse
import ast
import json
import math
import pathlib
import re
import sys

EXEMPTIONS_FORMAT = "interdict.numeric-contract-exemptions@1"
CONTRACTS_FORMAT = "interdict.numeric-contracts@1"
SCAN_ROOTS = ("common/src", "ebpf/src", "orchestrator/src")
CONTRACTS_TEST_REL = "orchestrator/src/numeric_contracts_tests.rs"
CONTRACTS_JSON_REL = "docs/numeric-contracts.json"
EXEMPTIONS_JSON_REL = "docs/numeric-contract-exemptions.json"
NODE_REL = "orchestrator/src/main.rs"

# The scripts whose numbers decide whether a source may drop: they file, challenge and compile the shadow verdicts.
# Another script that names their formats is put here or there, so that the next one is not missed.
MODE_SCRIPTS = ("scripts/mode-compiler.py", "scripts/shadow-bridge.py", "scripts/source-challenge.py")
NOT_MODE_SCRIPTS = frozenset({"scripts/check-numeric-contracts.py", "scripts/fitness-gate.py"})  # this one; a release check
_MODE_FORMATS_RE = re.compile(r"shadow-verdict@|interdict-source-modes/|interdict-shadow-verdicts/")
MIRROR = "mirror"  # a second copy of a contracted number, which must be equal to it; `contract` names it
OPERATOR = "operator-input"  # a number a person gives by hand-written parsing; `contracts` names what it promises
DERIVED = "derived"  # made of a contracted number, which `contract` names
OVERRIDE = "per-peer-override"  # a setting of a bound another entry contracts, which `contract` names

VALID_CATEGORIES = frozenset({
    "protocol-format",
    "bit-layout",
    "time-unit",
    "exit-code",
    "access-mode",
    "cli-display",
    "adapter-local",
    "internal-heuristic",
    "identifier",
    "runtime-state",
    "record-field",
    MIRROR,
    DERIVED,
    OPERATOR,
    OVERRIDE,
})

# What lies past an exempted number that could be a bound. A number past which something is refused, closed, lost or
# marked has no word here: five challenges of goal G5 in a row found one such among the exemptions.
PAST = {"nothing", "shown", "later", "format"}
_JUDGED = frozenset({"cli-display", "adapter-local", "internal-heuristic"})
_BOUND_RE = re.compile(r"(?:^|_)(?:MAX|MIN|LIMIT|TIMEOUT|BUDGET|DEADLINE|CAP|CAPACITY)(?:_|$)")


def _past_problem(entry: dict, name: str, known: set[str], values: dict[str, str]) -> str | None:
    cat, cid = entry.get("category"), str(entry.get("contract"))
    if cat == MIRROR:
        mine, theirs = product(entry.get("value")), product(values.get(cid))
        return None if mine is not None and mine == theirs else f"{entry.get('value')!r} is not the number of {cid!r}, {values.get(cid)!r}"
    if cat == DERIVED:
        return None if cid in known else f"a derived number names the contract of what it is made of, not {cid!r}"
    if cat in _JUDGED or (cat not in ("bit-layout", "time-unit") and _BOUND_RE.search(name)):
        return None if entry.get("past") in PAST else (
            f"`past` says what lies past it, one of {sorted(PAST)}; if something is refused, closed, lost or marked there, "
            "it needs a contract")
    return None


def _check_past(entries: object, field: str, known: set[str], values: dict[str, str], problems: list[str]) -> None:
    """An exempted constant that could be a bound says what lies past it; a copy equals what it copies."""
    for entry in (e for e in (entries if isinstance(entries, list) else []) if isinstance(e, dict)):
        if why := _past_problem(entry, str(entry.get(field)), known, values):
            problems.append(f"exemption {entry.get('path')}:{entry.get(field)}: {why}")


# what only tests build: cfg(test) or cfg(all(test, ...)), never any(test, ...) or not(test)
_CFG_ATTR_RE = re.compile(r"#\[[ \t]*cfg[ \t]*\(([^()]*|[ \t]*all[ \t]*\([^()]*\)[ \t]*)\)[ \t]*\]")
_CFG_TOKEN_RE = re.compile(r"\b(?:test|kani)\b")
# An item, but not the type `fn(u8)` or `unsafe extern "C" fn(u8)`, which a tuple's field may begin with.
_ITEM_START_RE = re.compile(r"\s*(?:pub\b\s*(?:\([^)]*\)\s*)?)?(?!(?:(?:unsafe|extern)\b\s*|\"[^\"]*\"\s*)*fn\s*\()(?:(?:fn|struct|enum|impl|mod|use|const|static|type|trait|extern|unsafe|async|"
                            r"let)\b|union\s+\w|macro_rules\s*!)")
_ITEM_RE = re.compile(r"\b(?:const|static)\s+(?:mut\s+)?(?:r#)?([A-Za-z]\w*|_\w+)\s*:(?!:)")  # `const _` names nothing
_MACRO_ITEM_RE = re.compile(r"\b(?:const|static)\s+(?:mut\s+)?\$")
# Every other use of the two words: `*const T`, `&'static`, a function, a block, a closure, `const _: T`. Whatever is none of
# these and not read by the two patterns above is a problem, so that no form of a declaration is passed over in silence.
_NO_NAME_RE = re.compile(r"(?:(?<=\*)const|(?<=')static)\b|\b(?:const|static)\b(?=\s*(?:\{|\|\||\||_\s*:|(?:(?:async|unsafe|move|safe)\b\s*)*"
                         r"(?:extern\b\s*(?:\"[^\"]*\"\s*)?)?(?:fn\b|\|)))")
# Code from a file this check does not read.
_ELSEWHERE_RE = re.compile(r"\binclude\s*!|#\s*\[[^\]]*\bpath\s*=")
# A flag or a read type whose attribute is inside another: `#[cfg_attr(unix, derive(Deserialize))]`.
_HIDDEN_ATTR_RE = re.compile(r"#\s*\[\s*cfg_attr\b[^\]]*\b(?:Deserialize|arg|clap)\b")
_WORD_RE = re.compile(r"\b(?:const|static)\b")
_TEXT_RE = re.compile(r"\(\)|str|\[str(?:;.*)?\]", re.DOTALL)
_NUMERIC_TYPE_RE = re.compile(r"\b(?:[ui](?:8|16|32|64|128|size)|f32|f64|NonZero\w*|Duration)\b")
# What a flag may take besides a number. A type outside this list is a problem: an alias or a wrapper of a number
# would not read as one.
_PLAIN_FLAG_TYPES = frozenset({"Option", "Vec", "String", "bool", "std", "path", "PathBuf", "net", "SocketAddr",
                               "Enforce", "defense", "StormMode", "XdpMode"})
_FLAG_FIELD_RE = re.compile(r"\s*(?:pub(?:\([a-z]+\))?\s+)?([a-z_][a-z0-9_]*)\s*:\s*(.+)", re.DOTALL)
_FLAG_RE = re.compile(r'flag!\([ \t\r\n]*"([^"]+)"[ \t\r\n]*,[ \t\r\n]*args[ \t\r\n]*\.[ \t\r\n]*([a-z_0-9]+)')
_SETTING_RE = re.compile(r'setting!\([ \t\r\n]*"([^"]+)"[ \t\r\n]*,[ \t\r\n]*([A-Za-z0-9_]+)[ \t\r\n]*\.[ \t\r\n]*([a-z_0-9]+)')
_SCALAR_FIELD_RE = re.compile(r"(?:Option\s*<\s*)?(?:[ui](?:8|16|32|64|128|size)|f32|f64|(?:\w+::)*(?:NonZero\w*|Duration))\s*>?\s*\Z")
# A number read from text: the standard library's ways, and serde_json's of a value already read
_READ_RE = re.compile(r"(?:\.\s*|\bstr\s*::\s*)parse\b|\bfrom_str_radix\b|(?<!serde_json::)(?<!fn )\bfrom_str\b|\bas_(?:[ui](?:64|128)|f64)\b")
_READS_ADDRESS_RE = re.compile(r"\s*::\s*<\s*(?:\w+\s*::\s*)*(?:Ip(?:v[46])?Addr|SocketAddr(?:V[46])?|Ip(?:v[46])?Net)\s*>")
# A number in the code: not a part of a name or of a longer number, nor of a range's dots
_LITERAL_RE = re.compile(r"(?<!\w)(?:(?<!\.)|(?<=\.\.))(?:(0x[0-9a-fA-F_]+|0[bo][0-7_]+|[0-9][0-9_]*(?:\.[0-9][0-9_]*)?(?:[eE][+-]?[0-9_]+)?)"
                         r"(?:_?(?:[ui](?:8|16|32|64|128|size)|f(?:32|64)))?\b|([0-9]\w*))")
_FN_RE = re.compile(r"\bfn\s+(\w+)")
_PRODUCT_RE = re.compile(r"[0-9][0-9_]*(?:\s*\*\s*[0-9][0-9_]*)*")
_ARGUMENT_RE = re.compile(r'argument!\([ \t\r\n]*"([^"]+)"[ \t\r\n]*,[ \t\r\n]*([A-Za-z0-9_:]+)[ \t\r\n]*,[ \t\r\n]*([a-z_0-9]+)')
_NC_RE = re.compile(r'nc!\([ \t\r\n]*"([^"]+)"[ \t\r\n]*,([^)]+)\)')


def _skip_line_comment(src: str, i: int) -> tuple[int, str]:
    start = i
    n = len(src)
    while i < n and src[i] != "\n":
        i += 1
    return i, " " * (i - start)


def _skip_block_comment(src: str, i: int) -> tuple[int, list[str]]:
    depth = 1
    out = [" ", " "]
    i += 2
    n = len(src)
    while i < n and depth > 0:
        pair = src[i:i + 2]
        if pair == "/*":
            depth += 1
            out.extend((" ", " "))
            i += 2
        elif pair == "*/":
            depth -= 1
            out.extend((" ", " "))
            i += 2
        else:
            out.append("\n" if src[i] == "\n" else " ")
            i += 1
    return i, out


def _skip_raw_string(src: str, i: int) -> tuple[bool, int, str]:
    n = len(src)
    c = src[i]
    if c == "b" and src[i:i + 2] != "br":
        return False, i, ""
    if c not in ("r", "b"):
        return False, i, ""
    j = i + (2 if c == "b" else 1)
    hashes = 0
    while j < n and src[j] == "#":
        hashes += 1
        j += 1
    if j >= n or src[j] != '"':
        return False, i, ""
    chunk = [" " * (j - i), '"']
    j += 1
    closing = "#" * hashes
    while j < n:
        if src[j] == '"' and src[j + 1:j + 1 + hashes] == closing:
            j += 1 + hashes
            break
        chunk.append("\n" if src[j] == "\n" else " ")
        j += 1
    chunk.append('"' + " " * hashes)
    return True, j, "".join(chunk)


def _skip_quoted_string(src: str, i: int) -> tuple[int, str]:
    is_byte = src[i] == "b"
    start = i + (1 if is_byte else 0)
    pos = start + 1
    n = len(src)
    while pos < n:
        if src[pos] == "\\":
            pos += 2
        elif src[pos] == '"':
            pos += 1
            break
        else:
            pos += 1
    inner = "".join("\n" if ch == "\n" else " " for ch in src[start + 1:max(start + 1, pos - 1)])
    prefix = " " if is_byte else ""
    return pos, f'{prefix}"{inner}"'


def _skip_char_literal(src: str, i: int) -> tuple[bool, int, str]:
    n = len(src)
    if src[i] != "'" or i + 1 >= n:
        return False, i, ""
    if src[i + 1] == "\\":
        k = i + 2
        while k < n and src[k] not in ("'", "\n") and k - i < 12:
            k += 1
        if k < n and src[k] == "'":
            return True, k + 1, " " * (k + 1 - i)
        return False, i, ""
    if i + 2 < n and src[i + 2] == "'":
        return True, i + 3, "   "
    return False, i, ""


def _lex_step(src: str, i: int, preserve_strings: bool) -> tuple[int, str]:
    if src[i:i + 2] == "//":
        return _skip_line_comment(src, i)
    if src[i:i + 2] == "/*":
        pos, chunk = _skip_block_comment(src, i)
        return pos, "".join(chunk)
    matched, nxt, blank = _skip_raw_string(src, i)
    if not matched:
        if src[i] == '"' or src[i:i + 2] == 'b"':
            nxt, blank = _skip_quoted_string(src, i)
        else:
            matched, nxt, blank = _skip_char_literal(src, i)
            if not matched:
                return i + 1, src[i]
    return nxt, src[i:nxt] if preserve_strings else blank


def strip_comments_and_strings(src: str, preserve_strings: bool = False) -> str:
    """Replace Rust comments (and string/char contents unless `preserve_strings`) with whitespace,
    each character in its place, so an offset here is an offset in `src`."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        i, piece = _lex_step(src, i, preserve_strings)
        out.append(piece)
    return "".join(out)


def _skip_attr_brackets(code: str, j: int) -> int:
    b = 0
    n = len(code)
    while j < n:
        if code[j] == "[":
            b += 1
        elif code[j] == "]":
            b -= 1
            if b == 0:
                return j + 1
        j += 1
    return j


def _skip_cfg_item(code: str, j: int) -> int:
    """The end of what begins at `j`: an item or a `let` at its `;` or its block's `}`; anything else (a field, a variant, an
    argument, an arm) at its comma too. A comma between `<` and `>` ends it as well, since `<` may be a comparison: what is
    left over is then scanned as if it shipped, which can ask for too much and never for too little."""
    depth = 0
    in_item = False
    n = len(code)
    body = j
    while attr := re.match(r"\s*#(?=\[)", code[body:]):
        body = _skip_attr_brackets(code, body + attr.end())
    enders = ";" if _ITEM_START_RE.match(code, body) else ";,"
    while j < n:
        ch = code[j]
        if depth == 0 and not in_item and code[j:j + 2] == "#[":
            j = _skip_attr_brackets(code, j)
            continue
        change = (ch in "([{") - (ch in ")]}")
        if depth == 0 and (change < 0 or ch in enders):
            return j + (ch in enders)   # a closer here ends what holds it: a field, an argument or an arm without a comma
        depth += change
        in_item = in_item or (ch == "{" and depth == 1)
        j += 1
        if ch == "}" and depth == 0 and in_item:
            return j
    return j


def strip_cfg_test_items(code: str) -> str:
    """Remove items/modules annotated with `#[cfg(test)]` or `#[cfg(kani)]` via balanced braces;
    the rest keeps its place."""
    out: list[str] = []
    i = 0
    n = len(code)
    while i < n:
        m = _CFG_ATTR_RE.match(code, i)
        if m and _CFG_TOKEN_RE.search(m.group(1)):
            j = _skip_cfg_item(code, m.end())
            out.append("".join("\n" if ch == "\n" else " " for ch in code[i:j]))
            i = j
            continue
        out.append(code[i])
        i += 1
    return "".join(out)


class Declared(dict):
    """(rel_path, name) -> the number as declared; all of them, if the file declares the name again, which `again` holds."""

    def __init__(self) -> None:
        super().__init__()
        self.again: set[tuple[str, str]] = set()


def _declare(target: Declared, key: tuple[str, str], text: str) -> None:
    """Each declaration of one name in a file counts: `impl A { const N } impl B { const N }`. An exemption holds the value of
    every one; a contract speaks for one (`_sole`)."""
    text = " ".join(text.split())
    if key in target:
        target.again.add(key)
        text = f"{target[key]}; {text}"
    target[key] = text


def _sole(declared: Declared, key: tuple[str, str], cid: str, problems: list[str]) -> None:
    """A contract is of one declaration. A second of the same name in the file, in another module, type, function or cfg,
    would stand as contracted with a value nobody looked at (Codex on 391cdf5c9d14)."""
    if key in declared.again:
        problems.append(f"{cid}: {key[0]} declares {key[1]} more than once ({declared[key]}), and a contract is of one of them: "
                        "give the others names of their own")


def _until(code: str, i: int, stops: str, angles: bool) -> int:
    """Where the first of `stops` stands outside every bracket, or what closes the surrounding one; the end if neither does.
    `angles` for a type: `<` and `>` are brackets there, but not inside round, square or curly ones, where an expression
    compares and shifts: `[u8; 1 << 4]` (Codex on 06b7fca32839). `a<b>` inside those needs no count: no stop is read there."""
    depth = generic = 0
    while i < len(code):
        ch = code[i]
        if angles and code[i:i + 2] == "->":
            i += 2
            continue
        if depth == 0 and (ch in ")]}" or (generic == 0 and (ch in stops or (angles and ch == ">")))):
            return i
        depth += (ch in "([{") - (ch in ")]}")
        if angles and depth == 0:
            generic += (ch == "<") - (ch == ">")
        i += 1
    return i


def _is_text(declared: str) -> bool:
    """A type of words alone, or `()`: the one kind of constant that bounds nothing."""
    return _TEXT_RE.fullmatch(re.sub(r"'\w+|&|\bmut\b|\s", "", declared)) is not None


def _extract_consts(code: str, text: str, rel: str, target: Declared, problems: list[str]) -> None:
    """Every `const` and `static` with a value, whatever its type but words. A type is not judged by its name: an
    alias, a path, a line break or a struct kept a bound out of the list before (Codex on 603e06de64d7). `code` finds it, `text`, with its strings, says it."""
    for m in _ITEM_RE.finditer(code):
        eq = _until(code, m.end(), "=;,", angles=True)
        if code[eq:eq + 1] not in ("=", ";", ",", ">"):   # a value; none, in a trait or an extern block; a generic's
            problems.append(f"{rel}:{code.count(chr(10), 0, m.start()) + 1}: the type of {m.group(1)} cannot be read")
        elif code[eq] == "=" and not _is_text(code[m.end():eq]):
            _declare(target, (rel, m.group(1)), text[eq + 1:_until(code, eq + 1, ";", angles=False)])


def _test_files(sources: dict[str, str]) -> set[str]:
    """The `*_tests.rs` files every `mod` of which stands under `#[cfg(test)]`; the name alone excuses nothing."""
    built = {c: strip_cfg_test_items(c) for c in sources.values()}
    out = set()
    for rel in sources:
        if rel.endswith("_tests.rs"):
            mod = re.compile(rf"\bmod\s+{pathlib.PurePath(rel).stem}\s*;")
            if any(mod.search(c) for c in built) and not any(mod.search(c) for c in built.values()):
                out.add(rel)
    return out


def discover_constants(root: pathlib.Path, problems: list[str]) -> tuple[Declared, Declared, set[str]]:
    """Return `(non_test_consts, all_consts, test_files)`, each constant with its declared value."""
    texts = {path.relative_to(root).as_posix(): path.read_text(encoding="utf-8")
             for base in SCAN_ROOTS for path in sorted((root / base).rglob("*.rs"))}
    sources = {rel: strip_comments_and_strings(text) for rel, text in texts.items()}
    test_files = _test_files(sources)
    non_test = Declared()
    all_consts = Declared()
    for rel, code in sources.items():
        if rel in test_files:
            continue
        built = strip_cfg_test_items(code)
        text = strip_comments_and_strings(texts[rel], preserve_strings=True)
        _extract_consts(code, text, rel, all_consts, [])   # what only tests build need not be read
        _extract_consts(built, text, rel, non_test, problems)
        for m in _HIDDEN_ATTR_RE.finditer(built):
            problems.append(f"{rel}:{code.count(chr(10), 0, m.start()) + 1}: an attribute under a cfg_attr that this check reads "
                            "only when it stands alone")
        for m in _MACRO_ITEM_RE.finditer(built):
            problems.append(f"{rel}:{code.count(chr(10), 0, m.start()) + 1}: a macro that names constants; write them out, "
                            "so that each is contracted or exempted")
        for m in _ELSEWHERE_RE.finditer(built):
            problems.append(f"{rel}:{code.count(chr(10), 0, m.start()) + 1}: code from a file named here, which this check would "
                            "not read; give it a module of its own name")
        read = {m.start() for p in (_ITEM_RE, _MACRO_ITEM_RE, _NO_NAME_RE) for m in p.finditer(built)}
        for m in _WORD_RE.finditer(built):
            if m.start() not in read:
                problems.append(f"{rel}:{code.count(chr(10), 0, m.start()) + 1}: `{' '.join(code[m.start():m.start() + 60].split())}` "
                                "declares what this check cannot read; a constant's name is ASCII letters, digits and _")
    return non_test, all_consts, test_files


def _after_attributes(code: str, i: int) -> int:
    """The place after the attribute at `i` and those that follow it."""
    end = _skip_attr_brackets(code, i)
    while more := re.match(r"\s*#(?=\[)", code[end:]):
        end = _skip_attr_brackets(code, end + more.end())
    return end


def _read_flag(source: str, code: str, start: int, at: tuple[str, str], flags: Declared, problems: list[str]) -> None:
    """The flag whose attribute begins at `start`, into `flags`; or why it cannot be read, into `problems`."""
    rel, where = at
    end = _after_attributes(code, start)
    field = _FLAG_FIELD_RE.match(code[end:_until(code, end, ",", angles=True)])
    if not field:
        problems.append(f"{where}: an #[arg] whose field cannot be read")
    elif _NUMERIC_TYPE_RE.search(field.group(2)):
        if re.search(r"\blong\s*=", code[start:end]):
            problems.append(f"{where}: name the field as its flag; a numeric flag takes no `long = ...`")
        # the default is in the attribute, at times as a string: read there, not in the blanked code
        attrs = strip_comments_and_strings(source[start:end], preserve_strings=True)
        _declare(flags, (rel, "--" + field.group(1).replace("_", "-")), attrs)
    elif unknown := set(re.findall(r"\w+", field.group(2))) - _PLAIN_FLAG_TYPES:
        problems.append(f"{where}: is {', '.join(sorted(unknown))} a number? Write the number's own type, or add "
                        "the type to _PLAIN_FLAG_TYPES in scripts/check-numeric-contracts.py")


def discover_flags(root: pathlib.Path, test_files: set[str], problems: list[str]) -> Declared:
    """`(rel_path, --flag)` of every clap argument whose type holds a number, with its attribute's
    text, where its default is.

    The type decides, not the default, so a flag without one (`--peer-max-ttl`) is found too. What
    this cannot read is a problem, not a flag nobody looked at.
    """
    flags = Declared()
    for path in sorted((root / "orchestrator/src").rglob("*.rs")):
        rel = path.relative_to(root).as_posix()
        if rel in test_files:
            continue
        source = path.read_text(encoding="utf-8")
        code = strip_cfg_test_items(strip_comments_and_strings(source))
        for m in re.finditer(r"#\[(?:arg|clap)\b", code):
            where = f"{rel}:{code.count(chr(10), 0, m.start()) + 1}"
            _read_flag(source, code, m.start(), (rel, where), flags, problems)
    return flags


def _fields(body: str) -> list[str]:
    """The comma-separated parts of a struct's body, commas inside brackets left alone."""
    parts, start = [], 0
    while start < len(body):
        end = _until(body, start, ",", angles=True)
        parts.append(body[start:end])
        start = end + 1
    return [p for p in parts if p.strip()]


def _without_attributes(code: str) -> str:
    code = code.strip()
    while code.startswith("#["):
        code = code[_skip_attr_brackets(code, 0):].strip()
    return code


def _number_aliases(codes: list[str]) -> set[str]:
    """Every name some `type` gives a scalar number, through other such names too."""
    pairs = [m.groups() for c in codes for m in re.finditer(r"\btype\s+(\w+)\s*=([^;]+);", c)]
    names: set[str] = set()
    while more := {n for n, t in pairs if n not in names and _is_number(t, names)}:
        names |= more
    return names


def _is_number(declared: str, aliases: set[str]) -> bool:
    bare = "".join(declared.split()).removesuffix(",")
    if bare.startswith("Option<"):
        bare = bare[len("Option<"):].removesuffix(">")
    return _SCALAR_FIELD_RE.match(bare) is not None or bare.split("::")[-1] in aliases


def _read_numbers(code: str, start: int, where: str, aliases: set[str], problems: list[str]) -> list[str]:
    """`Struct.field` of every number in the type whose derive begins at `start`; what has no such name is a problem."""
    end = _after_attributes(code, start)
    close = _skip_cfg_item(code, end)
    item = re.match(r"\s*(?:pub(?:\([a-z]+\))?\s+)?struct\s+(\w+)\s*\{", code[end:])
    if not item:
        if _NUMERIC_TYPE_RE.search(code[end:close]):
            problems.append(f"{where}: a number is read here by no field's name; give it a struct with named fields")
        return []
    names = []
    for part in _fields(code[end + item.end():close - 1]):
        field = _FLAG_FIELD_RE.match(" ".join(_without_attributes(part).split()))
        if not field:
            problems.append(f"{where}: a field of {item.group(1)} that cannot be read")
        elif _is_number(field.group(2), aliases):
            names.append(f"{item.group(1)}.{field.group(1)}")
    return names


def discover_settings(root: pathlib.Path, test_files: set[str], problems: list[str]) -> set[tuple[str, str]]:
    """`(rel_path, Struct.field)` of every number in a type that is read and never written (serde's
    Deserialize without Serialize): what a person writes for the node, such as a peer's envelope.

    The derive decides, not a list of files, so the next such file is found too. What this cannot
    read by name is a problem.
    """
    settings: set[tuple[str, str]] = set()
    aliases = _number_aliases([strip_comments_and_strings(p.read_text(encoding="utf-8"))
                               for base in SCAN_ROOTS for p in sorted((root / base).rglob("*.rs"))])
    for path in sorted((root / "orchestrator/src").rglob("*.rs")):
        rel = path.relative_to(root).as_posix()
        if rel in test_files:
            continue
        code = strip_cfg_test_items(strip_comments_and_strings(path.read_text(encoding="utf-8")))
        for m in re.finditer(r"#\[derive\(([^)]*)\)\]", code):
            traits = {t.strip().split("::")[-1] for t in m.group(1).split(",")}
            if "Deserialize" not in traits or "Serialize" in traits:
                continue
            where = f"{rel}:{code.count(chr(10), 0, m.start()) + 1}"
            for name in _read_numbers(code, m.start(), where, aliases, problems):
                if (rel, name) in settings:
                    problems.append(f"{where}: a second {name} in this file; give its type a name of its own")
                settings.add((rel, name))
    return settings


def _function_at(code: str, at: int, starts: list[re.Match]) -> str:
    """The name of the innermost function whose body holds `at`; `-` outside every one."""
    for m in reversed(starts):
        if m.start() < at < _skip_cfg_item(code, m.start()):
            return m.group(1)
    return "-"


def discover_readings(root: pathlib.Path, test_files: set[str]) -> Declared:
    """`(rel_path, function)` of every function that makes a number of text, with how many times it does.

    clap's flags and a settings file's fields are found by their types; an argument, a variable of the
    environment or a field read by hand has neither, but it passes through one of these calls. An
    address named in the call is not a number. A number written out of digits by hand, or by another
    crate's reader, is not found.
    """
    counts: dict[tuple[str, str], int] = {}
    for base in SCAN_ROOTS:
        for path in sorted((root / base).rglob("*.rs")):
            rel = path.relative_to(root).as_posix()
            if rel in test_files:
                continue
            code = strip_cfg_test_items(strip_comments_and_strings(path.read_text(encoding="utf-8")))
            starts = list(_FN_RE.finditer(code))
            for m in _READ_RE.finditer(code):
                if not _READS_ADDRESS_RE.match(code, m.end()):
                    key = (rel, _function_at(code, m.start(), starts))
                    counts[key] = counts.get(key, 0) + 1
    out = Declared()
    for key, n in counts.items():
        _declare(out, key, f"{n} time{'s' if n > 1 else ''}")
    return out


def product(text: object) -> int | None:
    """The whole number a declaration such as `64 * 1024` gives; None for any other."""
    if not isinstance(text, str) or not _PRODUCT_RE.fullmatch(text.strip()):
        return None
    return math.prod(int(n) for n in text.replace("_", "").split("*"))


def _holds_a_number(node: ast.AST) -> bool:
    return any(isinstance(n, ast.Constant) and type(n.value) in (int, float) for n in ast.walk(node))


def discover_script_numbers(root: pathlib.Path, problems: list[str]) -> tuple[Declared, Declared]:
    """`(script, name)` of every module-level name and every command-line flag of MODE_SCRIPTS that holds or takes a
    number, with its value; and `(script, function)` of every function that calls int or float, with how many times."""
    for path in sorted((root / "scripts").glob("*.py")):
        rel = path.relative_to(root).as_posix()
        if (rel not in MODE_SCRIPTS and rel not in NOT_MODE_SCRIPTS and not path.name.startswith("test_")
                and _MODE_FORMATS_RE.search(path.read_text(encoding="utf-8"))):
            problems.append(f"{rel}: names the shadow verdicts or the source modes; list it in MODE_SCRIPTS of "
                            "scripts/check-numeric-contracts.py if it decides a source's mode, else in NOT_MODE_SCRIPTS")
    numbers, readings = Declared(), Declared()
    for rel in MODE_SCRIPTS:
        if not (root / rel).is_file():
            continue
        tree = ast.parse((root / rel).read_text(encoding="utf-8"))
        names: set[str] = set()     # those that hold a number, so that one made of another is found too
        for node in tree.body:
            value = getattr(node, "value", None)
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and value is not None and (
                    _holds_a_number(value) or any(isinstance(n, ast.Name) and n.id in names for n in ast.walk(value))):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for name in (n.id for t in targets for n in ast.walk(t) if isinstance(n, ast.Name)):
                    names.add(name)
                    _declare(numbers, (rel, name), ast.unparse(value))
        for call in (n for n in ast.walk(tree) if isinstance(n, ast.Call)):
            if isinstance(call.func, ast.Attribute) and call.func.attr == "add_argument":
                given = {k.arg: ast.unparse(k.value) for k in call.keywords}
                if given.get("type", "str") not in ("str", "Path") and call.args:
                    _declare(numbers, (rel, ast.literal_eval(call.args[0])),
                             ", ".join(f"{k}={v}" for k, v in given.items() if k in ("type", "default")))
        counts: dict[str, int] = {}

        def visit(node: ast.AST, where: str) -> None:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                where = node.name
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("int", "float"):
                counts[where] = counts.get(where, 0) + 1
            for child in ast.iter_child_nodes(node):
                visit(child, where)

        visit(tree, "-")
        for name, n in counts.items():
            _declare(readings, (rel, name), f"{n} time{'s' if n > 1 else ''}")
    return numbers, readings


def _check_scripts(ex_doc: dict, entries: list[tuple[str, str, str]], numbers: Declared, values: dict[str, str],
                   problems: list[str]) -> None:
    """Every number of the mode scripts has a contract or an exemption, and a copy equals what it copies."""
    contracted: dict[tuple[str, str], str] = {}
    for cid, rel, name in entries:
        if (rel, name) not in numbers:
            problems.append(f"{cid} script: {rel} has no number {name}")
        elif (rel, name) in contracted:
            problems.append(f"duplicate contract of {rel}:{name} ({contracted[(rel, name)]} and {cid})")
        contracted[(rel, name)] = cid
        _sole(numbers, (rel, name), f"{cid} script", problems)
        values[cid] = numbers.get((rel, name), "")
    exempted = _validate_exemptions(ex_doc, "script_exemptions", "name", numbers, contracted, problems)
    for rel, name in sorted(set(numbers) - set(contracted) - exempted):
        problems.append(f"uncovered number {rel}:{name}: name it as the `script` of a contract of {CONTRACTS_JSON_REL}, "
                        f"or record a script exemption in {EXEMPTIONS_JSON_REL}")


def _blank(code: str, start: int, end: int) -> str:
    return code[:start] + re.sub(r"[^\n]", " ", code[start:end]) + code[end:]


def _quoted(text: str) -> re.Pattern:
    """The quote as it may stand in the code: a formatter may break its line at any space."""
    return re.compile(r"\s*".join(re.escape(word) for word in text.split()))


def _unnamed(code: str, whole: str, quotes: list[str]) -> str:
    """The code without what is asked for elsewhere: declarations of constants, which are listed by their names;
    attributes, whose defaults are the flags'; and what contracts quote (found in `whole`, the code with its strings)."""
    for m in [*_ITEM_RE.finditer(code)]:
        code = _blank(code, m.start(), _until(code, m.end(), ";", angles=False))
    for m in [*re.finditer(r"#!?\[", code)]:
        code = _blank(code, m.start(), _until(code, m.end(), "]", angles=False))
    for hit in filter(None, (_quoted(quote).search(whole) for quote in quotes)):
        code = _blank(code, *hit.span())
    return code


_STEP_RE = re.compile(r"(?:[+\-]=?|_(?:add|sub)\(|\.\.=?|\[|\b(?:get|nth|skip)\()\s*$")     # what is before a step or an index
_OF_TIME_RE = re.compile(r"\bfrom_(?:secs|millis|micros|nanos|mins|hours)\w*\(\s*$")


def _plain(number: str, before: str, after: str) -> bool:
    """A number that decides nothing by itself, told by its place and not only by its size: a 0 that is no length of
    time, and a 1 that is a step or an index. Every other 1, and every 2, is asked for like any number."""
    if number in ("0", "0.0"):
        return not _OF_TIME_RE.search(before)
    return number in ("1", "1.0") and bool(_STEP_RE.search(before) or re.match(r"\s*(?:\.\.|\])", after))


def _numbers(code: str) -> list[tuple[int, str]]:
    """Every number in the code and where it stands, but for plain ones and the length in an array's type."""
    out = []
    for m in _LITERAL_RE.finditer(code):
        number = next(g for g in m.groups() if g)
        before = code[max(0, m.start() - 80):m.start()]
        if (not _plain(number.replace("_", ""), before, code[m.end():m.end() + 20])
                and not re.search(r"\[[^\[\];]*;\s*$", before)):
            out.append((m.start(), number))
    return out


def discover_in_place(root: pathlib.Path, test_files: set[str], quotes: list[tuple[str, str]]) -> Declared:
    """`(rel_path, function)` of every place with a number in the code itself, with those numbers in their order."""
    found: dict[tuple[str, str], list[str]] = {}
    for path in (p for base in SCAN_ROOTS for p in sorted((root / base).rglob("*.rs"))):
        rel = path.relative_to(root).as_posix()
        if rel in test_files:
            continue
        text = path.read_text(encoding="utf-8")
        code = strip_cfg_test_items(strip_comments_and_strings(text))
        whole = strip_cfg_test_items(strip_comments_and_strings(text, preserve_strings=True))
        starts = list(_FN_RE.finditer(code))
        for at, number in _numbers(_unnamed(code, whole, [quote for where, quote in quotes if where == rel])):
            found.setdefault((rel, _function_at(code, at, starts)), []).append(number)
    out = Declared()
    for key, numbers in found.items():
        _declare(out, key, ", ".join(numbers))
    return out


def _named_in_json(contracts_doc: dict, field: str, first: str, second: str, problems: list[str]) -> list[tuple[str, str, str]]:
    """`(id, file, what)` of every contract whose own entry says where its value stands: the code it `quotes`, or the
    number of a `script`."""
    out = []
    for c in (c for g in contracts_doc.get("groups", []) for c in g.get("contracts", []) if field in c):
        q = c[field]
        if isinstance(q, dict) and set(q) == {first, second} and all(isinstance(v, str) and v.strip() for v in q.values()):
            out.append((c.get("id"), q[first], q[second]))
        else:
            problems.append(f"{c.get('id')} {field}: give `{first}` and `{second}`, and nothing else")
    return out


def _check_quotes(root: pathlib.Path, test_files: set[str], entries: list[tuple[str, str, str]], consts: dict, flags: dict,
                   contracted: dict, contracted_flags: dict, problems: list[str]) -> None:
    """A contract may quote the code its value stands in, once in its file; a quote of a constant's or a flag's
    declaration is the contract of that constant or flag."""
    for cid, rel, text in entries:
        path = root / rel
        if not rel.startswith(tuple(f"{base}/" for base in SCAN_ROOTS)) or rel in test_files or not path.is_file():
            problems.append(f"{cid} quotes: {rel} is no shipped file this check scans")
            continue
        code = strip_cfg_test_items(strip_comments_and_strings(path.read_text(encoding="utf-8"), preserve_strings=True))
        if (n := len(_quoted(text).findall(code))) != 1:
            problems.append(f"{cid} quotes: {text!r} stands {n} times in {rel}, not once")
        if m := re.match(r"(?:pub(?:\([a-z]+\))?\s+)?(?:const|static)\s+(\w+)\s*:", text):
            key, where, held = (rel, m.group(1)), contracted, consts
        elif m := re.search(r"default_value.*\]\s*(\w+)\s*:", text, re.DOTALL):
            key, where, held = (rel, "--" + m.group(1).replace("_", "-")), contracted_flags, flags
        else:
            continue
        if key not in held:
            problems.append(f"{cid} quotes: {key[0]} has no numeric {key[1]}")
        elif key in where:
            problems.append(f"duplicate contract of {key[0]}:{key[1]} ({where[key]} and {cid})")
        where[key] = cid


def _check_operator_inputs(ex_doc: dict, argument_ids: list[str], known: set[str], problems: list[str]) -> None:
    """A reading of an operator's number names its contracts, and every contract of one is read somewhere."""
    named: set[str] = set()
    for entry in ex_doc.get("readings") or []:
        if isinstance(entry, dict) and entry.get("category") == OPERATOR:
            ids = entry.get("contracts")
            where = f"reading {entry.get('path')}:{entry.get('fn')}"
            if not isinstance(ids, list) or not ids:
                problems.append(f"{where}: an {OPERATOR} names its `contracts`")
                continue
            named.update(map(str, ids))
            problems.extend(f"{where}: no contract {cid!r}" for cid in ids if cid not in known)
    problems.extend(f"argument! {cid}: no reading in {EXEMPTIONS_JSON_REL} names it" for cid in argument_ids if cid not in named)


def _super_parents(root: pathlib.Path) -> list[str]:
    parents = []
    for rel in ("orchestrator/src/main.rs", "orchestrator/src/lib.rs"):
        p = root / rel
        if p.is_file() and re.search(r"\bmod[ \t]+numeric_contracts_tests[ \t]*;", p.read_text(encoding="utf-8")):
            parents.append(rel)
    return parents


def _nc_candidate_paths(mod_parts: list[str], super_files: list[str]) -> list[str]:
    if mod_parts == ["common"]:
        return ["common/src/lib.rs"]
    if len(mod_parts) == 2 and mod_parts[0] == "common":
        return [f"common/src/{mod_parts[1]}.rs", f"common/src/{mod_parts[1]}/mod.rs"]
    if mod_parts == ["super"]:
        return super_files
    if mod_parts[0] in ("crate", "orchestrator"):
        sub = mod_parts[1:]
        if not sub:
            return ["orchestrator/src/main.rs", "orchestrator/src/lib.rs"]
        joined = "/".join(sub)
        return [f"orchestrator/src/{joined}.rs", f"orchestrator/src/{joined}/mod.rs"]
    return []


def _resolve_nc_path(rust_path: str, discovered: Declared,
                     super_files: list[str]) -> tuple[tuple[str, str] | None, str | None]:
    parts = [p.strip() for p in " ".join(rust_path.split()).split("::") if p.strip()]
    if len(parts) < 2:
        return None, f"malformed path {rust_path!r}"
    ident = parts[-1]
    module = parts[:-2] if len(parts) > 2 and parts[-2][0].isupper() else parts[:-1]  # Type::CONST
    candidates = _nc_candidate_paths(module, super_files)
    hits = [(cand, ident) for cand in candidates if (cand, ident) in discovered]
    if len(hits) != 1:
        return None, f"path {rust_path!r} resolved to {len(hits)} discovered constants ({hits})"
    return hits[0], None


def _check_contract_ids(contracts_doc: dict, nc_entries: list[tuple[str, str]],
                        problems: list[str]) -> None:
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


def _resolve_contracts(root: pathlib.Path, nc_entries: list[tuple[str, str]],
                       all_consts: Declared,
                       problems: list[str]) -> dict[tuple[str, str], str]:
    super_files = _super_parents(root)
    contracted: dict[tuple[str, str], str] = {}
    for cid, rp in nc_entries:
        target, err = _resolve_nc_path(rp, all_consts, super_files)
        if err:
            problems.append(f"nc! {cid}: {err}")
        elif target in contracted:
            problems.append(f"duplicate nc! mapping for {target[0]}:{target[1]} ({contracted[target]} and {cid})")
        else:
            contracted[target] = cid
            _sole(all_consts, target, f"nc! {cid}", problems)
    return contracted


def _validate_exemption_entry(where: str, field: str, entry: object, discovered: Declared | set[tuple[str, str]],
                              contracted: dict[tuple[str, str], str],
                              exempted: set[tuple[str, str]],
                              order_keys: list[tuple[str, str]],
                              problems: list[str]) -> None:
    if not isinstance(entry, dict):
        problems.append(f"{where}: entry must be an object")
        return
    rel, name = entry.get("path"), entry.get(field)
    if not isinstance(rel, str) or not isinstance(name, str) or not rel or not name:
        problems.append(f"{where}: missing `path` or `{field}`")
        return
    key = (rel, name)
    order_keys.append(key)
    if key in exempted:
        problems.append(f"duplicate exemption for {rel}:{name}")
    exempted.add(key)
    cat, reason = entry.get("category"), entry.get("reason")
    if not isinstance(cat, str) or cat not in VALID_CATEGORIES:
        problems.append(f"exemption {rel}:{name}: invalid category {cat!r}")
    if not isinstance(reason, str) or not reason.strip():
        problems.append(f"exemption {rel}:{name}: empty reason")
    if key in contracted:
        problems.append(f"{field} {rel}:{name} is both contracted ({contracted[key]}) and exempted")
    if key not in discovered:
        problems.append(f"stale exemption {rel}:{name}: {field} does not exist")
    elif isinstance(discovered, dict) and entry.get("value") != discovered[key]:
        problems.append(f"exempted {field} {rel}:{name} is {discovered[key]!r} in the code and {entry.get('value')!r} in "
                        f"{EXEMPTIONS_JSON_REL}: a changed number is read again, and gets a contract if behaviour depends on it")


def _validate_exemptions(ex_doc: dict, listing: str, field: str, discovered: Declared | set[tuple[str, str]],
                         contracted: dict[tuple[str, str], str],
                         problems: list[str]) -> set[tuple[str, str]]:
    raw_exemptions = ex_doc.get(listing)
    if not isinstance(raw_exemptions, list):
        problems.append(f"{EXEMPTIONS_JSON_REL}: `{listing}` must be a list")
        return set()
    exempted: set[tuple[str, str]] = set()
    order_keys: list[tuple[str, str]] = []
    for idx, entry in enumerate(raw_exemptions):
        _validate_exemption_entry(f"{EXEMPTIONS_JSON_REL} {listing}[{idx}]", field, entry, discovered,
                                  contracted, exempted, order_keys, problems)
    if order_keys != sorted(order_keys):
        problems.append(f"{EXEMPTIONS_JSON_REL}: {listing} must be sorted by (path, {field})")
    return exempted


def _load_json(path: pathlib.Path, rel: str, problems: list[str]) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        problems.append(f"{rel}: invalid JSON: {e}")
        return None


def check_repository(root: pathlib.Path) -> tuple[list[str], str]:
    """Run all G5 bound-constant checks on `root`; return `(problems, summary_line)`."""
    problems: list[str] = []
    discovered, all_consts, test_files = discover_constants(root, problems)
    if not discovered:
        return [f"no numeric constants discovered under {', '.join(SCAN_ROOTS)}"], ""

    missing = [
        rel for rel in (CONTRACTS_TEST_REL, CONTRACTS_JSON_REL, EXEMPTIONS_JSON_REL)
        if not (root / rel).is_file()
    ]
    if missing:
        return [f"missing required file: {rel}" for rel in missing], ""

    nc_text = strip_comments_and_strings((root / CONTRACTS_TEST_REL).read_text(encoding="utf-8"), preserve_strings=True)
    nc_entries = [(cid, " ".join(rp.split())) for cid, rp in _NC_RE.findall(nc_text)]
    flag_entries = [(cid, "--" + field.replace("_", "-")) for cid, field in _FLAG_RE.findall(nc_text)]
    setting_entries = _SETTING_RE.findall(nc_text)
    argument_ids = [cid for cid, _, _ in _ARGUMENT_RE.findall(nc_text)]
    flags = discover_flags(root, test_files, problems)
    if not nc_entries:
        problems.append(f"{CONTRACTS_TEST_REL} declared 0 nc! entries")

    contracts_doc = _load_json(root / CONTRACTS_JSON_REL, CONTRACTS_JSON_REL, problems)
    ex_doc = _load_json(root / EXEMPTIONS_JSON_REL, EXEMPTIONS_JSON_REL, problems)
    if contracts_doc is None or ex_doc is None:
        return problems, ""

    quotes = _named_in_json(contracts_doc, "quotes", "file", "code", problems)
    script_entries = _named_in_json(contracts_doc, "script", "file", "name", problems)
    if ex_doc.get("format") != EXEMPTIONS_FORMAT:
        problems.append(f"{EXEMPTIONS_JSON_REL}: format must be {EXEMPTIONS_FORMAT!r}")
    _check_contract_ids(contracts_doc, nc_entries + flag_entries + [(cid, f) for cid, _, f in setting_entries]
                        + [(cid, "") for cid in argument_ids] + [(cid, name) for cid, _, name in script_entries]
                        + [(cid, text) for cid, _, text in quotes], problems)
    contracted = _resolve_contracts(root, nc_entries, all_consts, problems)
    contracted_flags: dict[tuple[str, str], str] = {}
    _check_quotes(root, test_files, quotes, all_consts, flags, contracted, contracted_flags, problems)
    exempted = _validate_exemptions(ex_doc, "exemptions", "const", discovered, contracted, problems)
    for cid, flag in flag_entries:
        key = (NODE_REL, flag)  # the list reads the node's own arguments
        if key not in flags:
            problems.append(f"flag! {cid}: {NODE_REL} has no numeric flag {flag}")
        elif key in contracted_flags:
            problems.append(f"duplicate flag! mapping for {flag} ({contracted_flags[key]} and {cid})")
        contracted_flags[key] = cid
        _sole(flags, key, f"flag! {cid}", problems)
    exempted_flags = _validate_exemptions(ex_doc, "flag_exemptions", "flag", flags, contracted_flags, problems)

    settings = discover_settings(root, test_files, problems)
    contracted_settings: dict[tuple[str, str], str] = {}
    for cid, struct, field in setting_entries:
        hits = [key for key in settings if key[1] == f"{struct}.{field}"]
        if len(hits) != 1:
            problems.append(f"setting! {cid}: {struct}.{field} is {len(hits)} numeric settings")
            continue
        if hits[0] in contracted_settings:
            problems.append(f"duplicate setting! mapping for {struct}.{field} ({contracted_settings[hits[0]]} and {cid})")
        contracted_settings[hits[0]] = cid
    exempted_settings = _validate_exemptions(ex_doc, "setting_exemptions", "setting", settings, contracted_settings, problems)
    known = {cid for cid, _ in nc_entries + flag_entries}
    for entry in ex_doc.get("setting_exemptions") or []:
        if isinstance(entry, dict) and entry.get("category") == OVERRIDE and entry.get("contract") not in known:
            problems.append(f"exemption {entry.get('path')}:{entry.get('setting')}: no contract {entry.get('contract')!r} of the bound it sets")

    script_numbers, script_readings = discover_script_numbers(root, problems)
    values = {cid: all_consts[key] for key, cid in contracted.items()}
    _check_scripts(ex_doc, script_entries, script_numbers, values, problems)
    for listing, field in (("exemptions", "const"), ("script_exemptions", "name")):
        _check_past(ex_doc.get(listing), field, known | set(values), values, problems)
    readings = discover_readings(root, test_files)
    readings.update(script_readings)
    listed = _validate_exemptions(ex_doc, "readings", "fn", readings, {}, problems)
    _check_operator_inputs(ex_doc, argument_ids, known | set(argument_ids), problems)
    in_place = discover_in_place(root, test_files, [(rel, text) for _, rel, text in quotes])
    explained = _validate_exemptions(ex_doc, "in_place", "fn", in_place, {}, problems)
    for rel, name in sorted(set(in_place) - explained):
        problems.append(
            f"numbers in the code of {rel}:{name}: {in_place[(rel, name)]}; quote one that decides something in "
            f"a contract of {CONTRACTS_JSON_REL} (`quotes`), and say in `in_place` of {EXEMPTIONS_JSON_REL} what the rest are"
        )
    for rel, name in sorted(set(readings) - listed):
        problems.append(
            f"unlisted reading of a number {rel}:{name}: say in `readings` of {EXEMPTIONS_JSON_REL} what it reads; "
            f"one an operator gives is an {OPERATOR} with a contract (argument!(...) in {CONTRACTS_TEST_REL})"
        )

    for rel, name in sorted(set(discovered) - set(contracted) - exempted):
        problems.append(
            f"uncovered bound constant {rel}:{name}: add nc!(..., ...) to {CONTRACTS_TEST_REL} "
            f"+ {CONTRACTS_JSON_REL}, or record an exemption in {EXEMPTIONS_JSON_REL}"
        )

    for rel, flag in sorted(set(flags) - set(contracted_flags) - exempted_flags):
        problems.append(
            f"uncovered numeric flag {rel}:{flag}: add flag!(..., args.…) to {CONTRACTS_TEST_REL} "
            f"+ {CONTRACTS_JSON_REL}, or record a flag exemption in {EXEMPTIONS_JSON_REL}"
        )

    for rel, name in sorted(settings - set(contracted_settings) - exempted_settings):
        problems.append(
            f"uncovered numeric setting {rel}:{name}: add setting!(..., {name}, ...) to {CONTRACTS_TEST_REL} "
            f"+ {CONTRACTS_JSON_REL}, or record a setting exemption in {EXEMPTIONS_JSON_REL}"
        )

    summary = (
        f"ok   {len(discovered)} numeric constants checked "
        f"({len(set(contracted) & set(discovered))} contracted, {len(exempted)} exempted, 0 uncovered), "
        f"{len(flags)} numeric flags ({len(contracted_flags)} contracted, {len(exempted_flags)} exempted), "
        f"{len(settings)} numeric settings ({len(contracted_settings)} contracted, {len(exempted_settings)} exempted), "
        f"{len(script_numbers)} numbers of the scripts that decide a source's mode ({len(script_entries)} contracted), "
        f"{len(readings)} functions that read a number from text ({len(argument_ids)} contracts of operator inputs), "
        f"{len(quotes)} contracts that quote the code, {len(in_place)} functions with other numbers in it"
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
