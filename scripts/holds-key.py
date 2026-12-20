#!/usr/bin/env python3
"""Whether a support bundle holds bytes of this node's key, in a form a person could use.

usage: holds-key.py < BUNDLE.tar.gz     exit 0: none; 1: named on stdout; 2: could not look (no key, no bundle, nothing in it)

Looks for every run of 16 key bytes raw, in hex of either case and in base64, in the whole archive: the files, their names and
what links point to. Nothing is unpacked and no link is followed. The rehearsal once asked grep: a newline byte in the key cut
the pattern in pieces (an empty one is in every file), and the shell drops zero bytes, so a real leak was missed.
"""
import base64
import gzip
import io
import pathlib
import sys
import tarfile

KEY = pathlib.Path("/var/lib/interdict/node.key")
RUN = 16


def forms(key: bytes) -> list[tuple[str, set[bytes]]]:
    """Each way the key may be written, with the pieces any one of which gives about 16 bytes of it away."""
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


def search(key: bytes, bundle: bytes) -> tuple[int, str]:
    """(the exit status, what to say)."""
    if len(key) < RUN:
        return 2, f"a key of {len(key)} bytes: nothing was looked for"
    try:
        whole = gzip.decompress(bundle)
        with tarfile.open(fileobj=io.BytesIO(whole)) as tar:
            files = [(m.name, tar.extractfile(m).read()) for m in tar if m.isreg()]
    except (OSError, EOFError, tarfile.TarError) as e:
        return 2, f"not a bundle that can be read: {e}"
    if not files:
        return 2, "a bundle with no file in it: nothing was looked for"
    held = found(key, whole)
    if not held:
        return 0, ""
    where = [f"{name}: {', '.join(forms_)}" for name, data in files if (forms_ := found(key, data))]
    return 1, "\n".join(where or [f"a name or a link in the archive: {', '.join(held)}"])


def main() -> int:
    try:
        status, said = search(KEY.read_bytes(), sys.stdin.buffer.read())
    except OSError as e:
        status, said = 2, str(e)
    if said:
        print(said)
    return status


if __name__ == "__main__":
    sys.exit(main())
