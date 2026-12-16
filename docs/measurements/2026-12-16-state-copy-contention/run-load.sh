#!/bin/bash
# Does the retraction tail at the bounds follow the host's load? (claude/state-timings) root in the VM.
set -u
H=/home/s0fractal.guest; R=$H/runs/timings; mkdir -p $R; cd $H/im-mc; U="sudo -u s0fractal -H bash -lc"
say() { echo "$(date +%T) $*" >>$R/progress.log; }
gauges() { while :; do for p in 9471 9472; do curl -s -m 2 http://127.0.0.1:$p/metrics | awk -v t="$(date +%s.%N)" -v p=$p '/^interdict_(state_(copy|write)_seconds|tick_seconds)/ {print t","p","$1","$2}'; done; sleep 0.5; done >$1; }
run() { say "$1 start"; gauges $R/$1-gauges.csv & local g=$!
  bash docs/measurements/2026-11-07-tick-at-every-bound/run-mesh.sh target/release/orchestrator $R/$1 600 16 >$R/$1.log 2>&1; say "$1 exit=$?"; kill $g
  find $R/$1 -type f -size +3M -delete; }
case $1 in
 build) $U "cd ~/im-mc && cargo test --locked -p orchestrator 2>&1 | grep -E 'test result|FAILED|panicked|^error' ; cargo clippy --locked -p orchestrator --all-targets -- -D warnings 2>&1 | tail -3; cargo build --release --locked 2>&1 | tail -1; target/release/orchestrator --version" >$R/build.txt 2>&1; say built;;
 *) run $1;;
esac
