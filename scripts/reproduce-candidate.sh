#!/usr/bin/env bash
# Build a candidate's programs again from its commit and compare them with the archive, byte for byte.
#
#   sudo scripts/reproduce-candidate.sh ARCHIVE SHA256 NEW_DIR
#
# The programs hold paths of the machine that built them (the registry's and the toolchain's under
# the home directory). So this shows the build, in a mount namespace of its own, the paths CI has:
# /home/runner and the checkout under it. Nothing outside NEW_DIR, the caller's Cargo caches and an
# empty /home/runner for the time of the run is written. Needs: Linux of the archive's architecture,
# rustup, bpf-linker, the C compiler of CI's image (Ubuntu 24.04).
# Exit 0: every program is the same. 1: one differs. 2: the question was not answered.
set -euo pipefail

refuse() { echo "NOT ANSWERED: $*" >&2; exit 2; }
trap 'refuse "line $LINENO failed"' ERR
[ $# -eq 3 ] || refuse "usage: sudo $0 ARCHIVE SHA256 NEW_DIR"
[ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] || refuse "run it with sudo from a user's shell"
repo=$(cd "$(dirname "$0")/.." && pwd)
archive=$(realpath "$1") digest=$2 out=$(realpath -m "$3")
[ ! -e "$out" ] || refuse "$out exists"
[ -z "$(ls -A /home/runner 2>/dev/null)" ] || refuse "/home/runner is in use on this host"
home=$(getent passwd "$SUDO_USER" | cut -d: -f6)

python3 -I "$repo/scripts/candidate.py" verify "$archive" --sha256 "$digest" > /dev/null
commit=$(tar -xzOf "$archive" candidate.json | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["source_commit"])')
sudo -u "$SUDO_USER" mkdir -p "$out/runner/.cargo" "$out/runner/.rustup" "$out/runner/work/interdict-mesh"
checkout=work/interdict-mesh/interdict-mesh
sudo -u "$SUDO_USER" git clone -q --no-checkout "$repo" "$out/runner/$checkout"
sudo -u "$SUDO_USER" git -C "$out/runner/$checkout" checkout -q --detach "$commit"

made=
[ -d /home/runner ] || { mkdir /home/runner; made=1; }
status=0
unshare -m bash -euc '
  mount --bind "$1/runner" /home/runner
  mount --bind "$2/.cargo" /home/runner/.cargo
  mount --bind "$2/.rustup" /home/runner/.rustup
  exec sudo -u "$3" env -i HOME=/home/runner PATH=/home/runner/.cargo/bin:/usr/local/bin:/usr/bin:/bin bash -euc "
    cd /home/runner/$4
    (cd ebpf && cargo build --release --locked)
    cargo build --release --locked"
' _ "$out" "$home" "$SUDO_USER" "$checkout" || status=$?
[ -z "$made" ] || rmdir /home/runner
[ "$status" = 0 ] || refuse "the build failed"

verdict=0
python3 -I - "$archive" "$out/runner/$checkout" <<'PY' || verdict=$?
import hashlib, json, pathlib, sys, tarfile
archive, root = sys.argv[1], pathlib.Path(sys.argv[2])
rows = [r for r in json.loads((root / 'deploy/candidate.json').read_text())['files'] if r['source'].startswith('binary:')]
differ = 0
with tarfile.open(archive) as tar:
    for row in rows:
        theirs = hashlib.sha256(tar.extractfile(row['path']).read()).hexdigest()
        ours = hashlib.sha256((root / 'target/release' / row['source'][7:]).read_bytes()).hexdigest()
        differ += theirs != ours
        print('same  ' if theirs == ours else 'DIFFER', ours, row['path'])
print(f'{len(rows) - differ} of {len(rows)} programs are the same')
sys.exit(3 if differ or not rows else 0)
PY
case $verdict in
  0) ;;
  3) exit 1 ;;
  *) refuse "the comparison failed" ;;
esac
