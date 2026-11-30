#!/usr/bin/env python3
"""The flags each code span cites, with the file that must declare them.

Reads code spans (one per line) on stdin and prints `FILE<TAB>--flag` for every `--flag` in a
span. FILE is the tracked script the span runs (`scripts/campaign.py --profile rc1`,
`drive.py --max-seconds 60`: its first word, after `VAR=value`, `sudo`, `env` and an
interpreter, resolved as a tracked path or the basename of exactly one tracked file); the flag
must then appear in that file. `-` means the span names no such file (a bare flag, one of the
node's binaries, cargo, gh, pip, a retired script): scripts/check-claims.sh checks it against
the binaries' own flags and its list of external ones, as before.

The check used to test every flag against the Rust binaries alone, so a measurement citing
its own driver's flag failed unless the flag was added to the external list (review
2026-11-30).

    printf '%s\\n' 'drive.py --max-seconds 60' | python3 scripts/span-flags.py
"""
import re
import subprocess
import sys
from pathlib import PurePosixPath

INTERPRETERS = {'python3', 'python', 'bash', 'sh'}
PREFIXES = {'sudo', 'env'}
FLAG = re.compile(r'(?:^|\s)(--[a-z][a-z0-9-]+)')


def tracked() -> tuple[set[str], dict[str, list[str]]]:
    files = subprocess.run(['git', 'ls-files'], capture_output=True, text=True,
                           check=True).stdout.split()
    by_name: dict[str, list[str]] = {}
    for f in files:
        by_name.setdefault(PurePosixPath(f).name, []).append(f)
    return set(files), by_name


def command(span: str) -> str | None:
    words = span.split()
    while words and (words[0] in PREFIXES or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*=\S*', words[0])):
        words = words[1:]
    if len(words) > 1 and words[0] in INTERPRETERS and not words[1].startswith('-'):
        words = words[1:]
    return words[0] if words else None


def owner(span: str, files: set[str], by_name: dict[str, list[str]]) -> str:
    word = command(span)
    if word is None or word.startswith('-'):
        return '-'
    path = word.removeprefix('./')
    if path in files:
        return path
    if '/' not in path and len(by_name.get(path, [])) == 1:
        return by_name[path][0]
    return '-'


def main() -> int:
    files, by_name = tracked()
    for span in sys.stdin.read().splitlines():
        flags = FLAG.findall(span)
        if not flags:
            continue
        file = owner(span, files, by_name)
        for flag in flags:
            print(f'{file}\t{flag}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
