#!/bin/bash
# Run D: trim-paths in the release profile. Two builds from nothing, at two homes; expected: equal bytes, no builder's path inside.
set -u
H=/home/s0fractal.guest; R=$H/runs/repro; W=$H/repro-src
BINS="orchestrator monitor interdict-ctl interdict-suricata interdict-crowdsec interdict-fastnetmon-notify trident_trap"
cd $W
sudo -u s0fractal python3 - <<'PY'
s=open('Cargo.toml').read()
if 'trim-paths' not in s:
    s='cargo-features = ["trim-paths"]\n\n'+s.replace('strip = "debuginfo"\n','strip = "debuginfo"\ntrim-paths = "all"\n')
    open('Cargo.toml','w').write(s)
PY
rm -rf target
sudo -u s0fractal env HOME=$H PATH=$H/.cargo/bin:/usr/local/bin:/usr/bin:/bin bash -c '(cd ebpf && cargo build --release --locked 2>&1 | tail -1); cargo build --release --locked 2>&1 | tail -3'
(cd target/release && sha256sum $BINS) | tee $R/D1.sums; for b in $BINS; do echo "$b home paths: $(strings -a target/release/$b | grep -cE '/home/')"; done; strings -a target/release/orchestrator | grep -oE '/home/[^ ]{0,80}' | head -3
rm -rf target
unshare -m bash -c "
mount -t tmpfs tmpfs /mnt; mkdir -p /mnt/h/.cargo /mnt/h/.rustup /mnt/h/work/interdict-mesh/interdict-mesh
[ -d /home/runner ] || mkdir /home/runner; mount --bind /mnt/h /home/runner; chown s0fractal: /home/runner /home/runner/work -R
mount --bind $H/.cargo /home/runner/.cargo; mount --bind $H/.rustup /home/runner/.rustup; mount --bind $W /home/runner/work/interdict-mesh/interdict-mesh
sudo -u s0fractal env HOME=/home/runner CARGO_HOME=/home/runner/.cargo RUSTUP_HOME=/home/runner/.rustup PATH=/home/runner/.cargo/bin:/usr/local/bin:/usr/bin:/bin bash -c '
cd /home/runner/work/interdict-mesh/interdict-mesh && (cd ebpf && cargo build --release --locked 2>&1 | tail -1); cargo build --release --locked 2>&1 | tail -2; cargo test --release --locked --no-run 2>&1 | tail -1; sha256sum target/release/orchestrator; cargo build --release --locked 2>&1 | tail -1'
"
rmdir /home/runner 2>/dev/null; (cd target/release && sha256sum $BINS) | tee $R/D2.sums
cmp $R/D1.sums $R/D2.sums && echo "D1 = D2"; df -h / | tail -1
