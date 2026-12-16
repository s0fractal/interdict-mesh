#!/bin/bash
# root in the VM, after the campaign. run.sh COMMIT
set -u
C=$1; H=/home/s0fractal.guest; R=$H/runs/repro; W=$H/repro-src; mkdir -p $R; chown s0fractal: $R
U="sudo -u s0fractal -H"
[ -d $W ] || $U git clone -q /var/lib/sokol-campaigns/rc2-2612f8e/src $W 2>/dev/null || { $U git init -q $W; }
(cd $W; [ -e /tmp/im.bundle ] && $U git fetch -q /tmp/im.bundle refs/remotes/origin/main; $U git checkout -q --detach $C; $U git status --porcelain | head -3)
BINS="orchestrator monitor interdict-ctl interdict-suricata interdict-crowdsec interdict-fastnetmon-notify trident_trap"
sums() { (cd $1/target/release && sha256sum $BINS; cd ../bpfel-unknown-none/release && sha256sum ebpf-probe) >$R/$2.sums; }
$U bash -lc "cd $W && rm -rf target && (cd ebpf && cargo build --release --locked 2>&1 | tail -1) && cargo build --release --locked 2>&1 | tail -1; rustc -Vv; bpf-linker --version; ld --version | head -1; cc --version | head -1" >$R/A.log 2>&1
sums $W A; mkdir -p $R/A; cp $W/target/release/{orchestrator,monitor} $W/target/bpfel-unknown-none/release/ebpf-probe $R/A/
# B: the same user's cargo, rustup and checkout, seen where the runner has them.
unshare -m bash -c "
mount -t tmpfs tmpfs /mnt; mkdir -p /mnt/h/.cargo /mnt/h/.rustup /mnt/h/work/interdict-mesh/interdict-mesh
[ -d /home/runner ] || mkdir /home/runner; mount --bind /mnt/h /home/runner; chown s0fractal: /home/runner /home/runner/work -R
mount --bind $H/.cargo /home/runner/.cargo; mount --bind $H/.rustup /home/runner/.rustup; mount --bind $W /home/runner/work/interdict-mesh/interdict-mesh
sudo -u s0fractal env HOME=/home/runner CARGO_HOME=/home/runner/.cargo RUSTUP_HOME=/home/runner/.rustup PATH=/home/runner/.cargo/bin:/usr/local/bin:/usr/bin:/bin bash -c '
cd /home/runner/work/interdict-mesh/interdict-mesh && rm -rf target && (cd ebpf && cargo build --release --locked 2>&1 | tail -1) && cargo build --release --locked 2>&1 | tail -1; cargo -V; pwd'
" >$R/B.log 2>&1
sums $W B; mkdir -p $R/B; cp $W/target/release/{orchestrator,monitor} $W/target/bpfel-unknown-none/release/ebpf-probe $R/B/
rmdir /home/runner 2>/dev/null; cat $R/A.log $R/B.log $R/A.sums $R/B.sums
