#!/usr/bin/env python3
"""Whether any file under DIR holds bytes of the key in KEYFILE, in a form a person could use.

usage: holds-key.py KEYFILE DIR      exit 0: none; 1: named on stdout; 2: could not look (no key, no file to read)

Looks for every run of 16 key bytes raw, in hex of either case and in base64. The rehearsal once asked grep: a newline byte in
the key cut the pattern in pieces (an empty one is in every file), and the shell drops zero bytes, so a real leak was missed.
"""
import base64
import pathlib
import sys

RUN = 16


def forms(key: bytes) -> list[tuple[str, set[bytes]]]:
    """Each way the key may be written, with the pieces any one of which gives 16 bytes of it away."""
    runs = {key[i:i + RUN] for i in range(len(key) - RUN + 1)}
    # base64 of a longer text holds the key's own letters at one of three offsets, the ends apart
    b64 = set()
    for lead in range(3):
        text = base64.b64encode(bytes(lead) + key).decode().rstrip("=")[4 if lead else 0:-1]
        b64 |= {text[i:i + 20].encode() for i in range(len(text) - 19)}
    return [("raw", runs), ("hex", {r.hex().encode() for r in runs}),
            ("base64", b64 | {t.replace(b"+", b"-").replace(b"/", b"_") for t in b64})]


def found(key: bytes, data: bytes) -> list[str]:
    names = []
    for name, pieces in forms(key):
        text, width = data.lower() if name == "hex" else data, len(next(iter(pieces)))
        if any(text[i:i + width] in pieces for i in range(len(text) - width + 1)):
            names.append(name)
    return names


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        key = pathlib.Path(argv[0]).read_bytes()
        files = [p for p in sorted(pathlib.Path(argv[1]).rglob("*")) if p.is_file()]
        if len(key) < RUN or not files:
            print(f"holds-key: a key of {len(key)} bytes, {len(files)} file(s): nothing was looked for", file=sys.stderr)
            return 2
        held = {p: found(key, p.read_bytes()) for p in files}
    except OSError as e:
        print(f"holds-key: {e}", file=sys.stderr)
        return 2
    for p, names in held.items():
        if names:
            print(f"{p}: {', '.join(names)}")
    return int(any(held.values()))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
