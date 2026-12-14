#!/usr/bin/env bash
# What the documents cite as evidence or as an instruction must exist: a test named in an ADR's
# "Перевірка", a metric in the runbook, a command-line flag, an ADR number, a file path. A test
# renamed or removed leaves its claim standing with no evidence behind it; this makes that fail.
# Finding nothing to check fails too: an empty scope is not a pass.
#
# A cited test must be in the compiler's own list of tests (`cargo test -- --list`), which
# sees what macros generate (proptest!) and what is attached to what; a text search a few lines
# up from `fn name` accepted a plain helper defined just after a test. CI passes the list it
# made after the test step as SOKOL_TEST_LIST; without it the list is built here.
set -euo pipefail
cd "$(dirname "$0")/.."
DOCS=(README.md ARCHITECTURE.md ROADMAP.md AGENTS.md docs/*.md docs/adr/*.md docs/measurements/*/README.md)
EXTERNAL_FLAGS='--locked --bin --bins --in-diff --shard --list --release --quick --signers --every-pin --executed --retire --loss --because --retired --provisional --agent-key --root --approve --profile --answers --pr --require-hashes --no-deps'  # cargo, mutants, the local CI/contract/campaign tools, gh, warrant.review and pip
fail=0; n_tests=0; n_metrics=0; n_flags=0; n_adrs=0; n_paths=0
bad() { echo "FAIL $*"; fail=1; }
# shellcheck disable=SC2207  # paths in this tree have no spaces
SRC=($(git ls-files 'orchestrator/src/*.rs'))

metrics=$(grep -oE '"interdict_[a-z0-9_]+' orchestrator/src/metrics.rs | tr -d '"' | sort -u)
# Flags: fields of the clap Parser structs (not of any struct), plus the ones parsed by hand.
flags=$({ awk '/derive\(.*Parser/ {p = 1; next} p && /^}/ {p = 0} p && match($0, /^ +(pub )?[a-z][a-z0-9_]*:/) {
              f = substr($0, RSTART, RLENGTH); sub(/^ +(pub )?/, "", f); sub(/:$/, "", f); gsub(/_/, "-", f); print "--" f
          }' "${SRC[@]}"
          grep -rhoE '"--[a-z][a-z0-9-]+' orchestrator/src | tr -d '"'
          echo --help   # clap adds it; --version only where the command declares a version
          grep -lq 'version = ' "${SRC[@]}" && echo --version; } | sort -u)

# Code spans only: prose may use any words.
# shellcheck disable=SC2016  # the backticks are literal
spans=$(grep -ohE '`[^`]+`' "${DOCS[@]}" | tr -d '`')

# Metrics: any interdict_* name inside a code span (with labels or in an expression), not a path.
# sokol_ is the former prefix (ADR-0034): a measurement README keeps the name it measured and is
# checked as its interdict_ successor; anywhere else a sokol_ name is a stale citation.
# shellcheck disable=SC2016  # the backticks are literal
measured=$(grep -ohE '`[^`]+`' docs/measurements/*/README.md | tr -d '`')
# shellcheck disable=SC2016
current=$(for d in "${DOCS[@]}"; do [[ $d == docs/measurements/* ]] || grep -ohE '`[^`]+`' "$d"; done | tr -d '`')
for m in $(echo "$current" | grep -oE '(^|[^/a-z0-9_])sokol_[a-z0-9_]+' | grep -oE 'sokol_[a-z0-9_]+' | sort -u); do
    n_metrics=$((n_metrics + 1))
    bad "metric $m is cited under the former prefix; the node exports interdict_${m#sokol_} (ADR-0034)"
done
for m in $({ echo "$spans"; echo "$measured" | sed -E 's/(^|[^/a-z0-9_])sokol_/\1interdict_/g'; } |
           grep -oE '(^|[^/a-z0-9_])interdict_[a-z0-9_]+' | grep -oE 'interdict_[a-z0-9_]+' | sort -u); do
    n_metrics=$((n_metrics + 1))
    case "$m" in
        *_) grep -q "^$m" <<<"$metrics" || bad "metric family $m* is cited but none is exported" ;;
        *) grep -qx "$m" <<<"$metrics" || bad "metric $m is cited but not exported" ;;
    esac
done
# Tests: a whole code span that is a long snake_case name, found in the compiler's list.
if [ -n "${SOKOL_SKIP_TEST_NAMES:-}" ]; then
    # scripts/pre-push.sh on a machine that cannot build the Linux test list: cited test names
    # are left to CI, everything else (metrics, flags, ADRs, paths) is checked.
    test_list="skipped: test"
    echo "note cited test names not checked (SOKOL_SKIP_TEST_NAMES); CI checks them"
elif [ -n "${SOKOL_TEST_LIST:-}" ]; then
    test_list=$(cat "$SOKOL_TEST_LIST")
else
    test_list=$(cargo test --release --locked --lib --bins --tests -- --list --format terse)
fi
tests=$(echo "$test_list" | sed -n 's/: test$//p' | sed 's/.*:://' | sort -u)
[ -n "$tests" ] || bad "the test list names no test: nothing to check the cited tests against"
for id in $(echo "$spans" | grep -oxE '[a-z][a-z0-9]*(_[a-z0-9]+){3,}' | grep -vE '^(sokol|interdict)_' | sort -u); do
    n_tests=$((n_tests + 1))
    [ -n "${SOKOL_SKIP_TEST_NAMES:-}" ] || grep -qx -- "$id" <<<"$tests" || bad "test $id is cited but no test has that name"
done
# Kani proofs: a code span `<module>::proofs::<name>` (docs/VERIFICATION.md), a function with
# #[kani::proof] attached (Kani's own harnesses are not in the test list).
# shellcheck disable=SC2046  # paths in this tree have no spaces
proofs=$(python3 scripts/attached-fns.py '#[kani::proof]' $(git ls-files 'common/src/*.rs' 'orchestrator/src/*.rs') | sort -u)
for id in $(echo "$spans" | grep -oxE '[a-z_]+::proofs::[a-z0-9_]+' | sed 's/.*:://' | sort -u); do
    n_tests=$((n_tests + 1))
    grep -qx -- "$id" <<<"$proofs" || bad "proof $id is cited but no #[kani::proof] fn has that name"
done
# Flags: a span that runs a tracked script (`scripts/campaign.py --profile`, `drive.py --churn`)
# cites that script's flag, which must appear in it; any other flag is a binary's or an external
# tool's. SPAN_FLAGS reads spans on stdin and prints `FILE<TAB>--flag` per flag: FILE is the
# tracked script the span runs (its first word after VAR=value, sudo, env and an interpreter,
# as a tracked path or the basename of exactly one tracked file), `-` when it names none (a bare
# flag, a node binary, cargo, gh, pip, a retired script). It lives here, not in a file of its
# own: a new Python file beside the pinned scripts is an owner path for the merge gate.
# shellcheck disable=SC2016
SPAN_FLAGS='import re
import subprocess
import sys
from pathlib import PurePosixPath

INTERPRETERS = {'"'"'python3'"'"', '"'"'python'"'"', '"'"'bash'"'"', '"'"'sh'"'"'}
PREFIXES = {'"'"'sudo'"'"', '"'"'env'"'"'}
FLAG = re.compile(r'"'"'(?:^|\s)(--[a-z][a-z0-9-]+)'"'"')


def tracked() -> tuple[set[str], dict[str, list[str]]]:
    files = subprocess.run(['"'"'git'"'"', '"'"'ls-files'"'"'], capture_output=True, text=True,
                           check=True).stdout.split()
    by_name: dict[str, list[str]] = {}
    for f in files:
        by_name.setdefault(PurePosixPath(f).name, []).append(f)
    return set(files), by_name


def command(span: str) -> str | None:
    words = span.split()
    while words and (words[0] in PREFIXES or re.fullmatch(r'"'"'[A-Za-z_][A-Za-z0-9_]*=\S*'"'"', words[0])):
        words = words[1:]
    if len(words) > 1 and words[0] in INTERPRETERS and not words[1].startswith('"'"'-'"'"'):
        words = words[1:]
    return words[0] if words else None


def owner(span: str, files: set[str], by_name: dict[str, list[str]]) -> str:
    word = command(span)
    if word is None or word.startswith('"'"'-'"'"'):
        return '"'"'-'"'"'
    path = word.removeprefix('"'"'./'"'"')
    if path in files:
        return path
    if '"'"'/'"'"' not in path and len(by_name.get(path, [])) == 1:
        return by_name[path][0]
    return '"'"'-'"'"'


def main() -> int:
    files, by_name = tracked()
    for span in sys.stdin.read().splitlines():
        flags = FLAG.findall(span)
        if not flags:
            continue
        file = owner(span, files, by_name)
        for flag in flags:
            print(f'"'"'{file}\t{flag}'"'"')
    return 0


if __name__ == '"'"'__main__'"'"':
    sys.exit(main())
'

# The reader's failure is the check's failure, not "no flag cited" (review of #89).
span_flags=$(echo "$spans" | python3 -c "$SPAN_FLAGS") || bad "the flag reader (SPAN_FLAGS) failed"
[ -n "$span_flags" ] || bad "no flag found in the cited spans: the flag reader read nothing"
while IFS=$'\t' read -r owner f; do
    [ -n "$f" ] || continue
    n_flags=$((n_flags + 1))
    if [ "$owner" != - ]; then
        grep -qF -- "$f" "$owner" || bad "flag $f is cited for $owner, which does not declare it"
        continue
    fi
    grep -qx -- "$f" <<<"$flags" || grep -qw -- "$f" <<<"$EXTERNAL_FLAGS" || bad "flag $f is cited but no binary declares it"
done < <(sort -u <<<"$span_flags")
for a in $(grep -ohE 'ADR-0[0-9]{3}' "${DOCS[@]}" | sort -u); do
    n_adrs=$((n_adrs + 1))
    ls docs/adr/"${a#ADR-}"-*.md >/dev/null 2>&1 || bad "$a is cited but docs/adr has no such record"
done
# AGENTS.md: every rule under "Changing code" names what checks it, or says only review does.
# The checker's exit status decides, not only its lines: a checker that cannot run (a lost
# executable bit, a broken interpreter) fails this check too (review of #168).
rules_status=0
rules_out=$("${AGENTS_RULES_CHECK:-scripts/check-agents-rules.sh}" AGENTS.md 2>&1) || rules_status=$?
if [ "$rules_status" != 0 ]; then
    [ -n "$rules_out" ] || bad "the AGENTS.md rule check exited $rules_status without output"
    while IFS= read -r line; do
        [ -n "$line" ] && bad "${line#FAIL }"
    done <<<"$rules_out"
fi
# docs/RETIRED.md names retired paths on purpose (scripts/check-retired.sh checks it).
# shellcheck disable=SC2016
live_spans=$(for d in "${DOCS[@]}"; do [ "$d" = docs/RETIRED.md ] || grep -ohE '`[^`]+`' "$d"; done | tr -d '`')
# A path docs/RETIRED.md's retired-objects table lists (or one under a retired directory) is history
# an ADR may still name; check-retired.sh holds its bytes at the archive tag.
retired=$(awk '/<!-- retired-objects / {p = 1; next} p && /^\| `/ {print; next} p && !/^\|/ {p = 0}' docs/RETIRED.md |
    cut -d'|' -f2 | tr -d '` ')
for p in $(echo "$live_spans" | grep -oxE '(bench|scripts|deploy|demo|docs|common|orchestrator|ebpf|ai)/[A-Za-z0-9_./-]+' | sed 's/:[0-9]*$//' | sort -u); do
    n_paths=$((n_paths + 1))
    [ -e "$p" ] && continue
    gone=0
    for r in $retired; do case "${p%/}" in "$r" | "$r"/*) gone=1 ;; esac; done
    [ $gone = 1 ] || bad "path $p is cited but does not exist"
done

nc_status=0
nc_out=$(python3 scripts/check-numeric-contracts.py 2>&1) || nc_status=$?
if [[ "$nc_status" != 0 ]]; then
    [[ -n "$nc_out" ]] || bad "the numeric contracts checker exited $nc_status without output"
    while IFS= read -r line; do
        [[ -n "$line" ]] && bad "${line#FAIL }"
    done <<<"$nc_out"
fi

if [[ -f scripts/fitness-gate.py ]] && python3 -c 'import warrant' 2>/dev/null; then
    rd_status=0
    rd_out=$(python3 scripts/fitness-gate.py role-decay --json 2>&1 >/dev/null) || rd_status=$?
    if [[ "$rd_status" != 0 ]]; then
        bad "role-decay evaluator exited $rd_status: ${rd_out}"
    fi
fi

total=$((n_tests + n_metrics + n_flags + n_adrs + n_paths))
[ "$total" -gt 0 ] || { echo "FAIL nothing cited was found: the check has nothing to check"; exit 1; }
[ $fail = 0 ] && echo "ok   $n_tests tests, $n_metrics metrics, $n_flags flags, $n_adrs ADRs, $n_paths paths cited, all exist"
exit $fail
