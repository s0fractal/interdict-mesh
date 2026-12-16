#!/bin/bash
set -u
H=/home/s0fractal.guest; R=$H/runs/repro; W=$H/repro-src
BINS="orchestrator monitor interdict-ctl interdict-suricata interdict-crowdsec interdict-fastnetmon-notify trident_trap"
unshare -m bash -c "
mount -t tmpfs tmpfs /mnt; mkdir -p /mnt/h/.cargo /mnt/h/.rustup /mnt/h/work/interdict-mesh/interdict-mesh
[ -d /home/runner ] || mkdir /home/runner; mount --bind /mnt/h /home/runner; chown s0fractal: /home/runner /home/runner/work -R
mount --bind $H/.cargo /home/runner/.cargo; mount --bind $H/.rustup /home/runner/.rustup; mount --bind $W /home/runner/work/interdict-mesh/interdict-mesh
sudo -u s0fractal env HOME=/home/runner CARGO_HOME=/home/runner/.cargo RUSTUP_HOME=/home/runner/.rustup PATH=/home/runner/.cargo/bin:/usr/local/bin:/usr/bin:/bin bash -c '
cd /home/runner/work/interdict-mesh/interdict-mesh && cargo test --release --locked --no-run 2>&1 | tail -2'
"
rmdir /home/runner 2>/dev/null; cd $W/target/release && sha256sum $BINS | tee $R/C.sums; mkdir -p $R/C; cp orchestrator monitor $R/C/
echo "== CI"; cd /tmp/dist && sha256sum $BINS
