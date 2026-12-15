#!/bin/bash
# Which build doubled the RSS at the claim bound? Same load (run-mesh.sh, hold 60 s), one build at a time.
set -u
R=/var/lib/sokol-campaigns/rc2-579a392; O=$R/rss; H=/home/s0fractal.guest; mkdir -p $O; cd $R/src
run() { # name binary [env...]
  local n=$1 b=$2; shift 2; echo "$(date -u +%T) $n $($b --version | tail -1) $*" >>$O/progress.log
  ( sleep 150; for id in 1 2; do p=$(pgrep -f -- "--node-id $id --state-file $O/$n/" | head -1); cat /proc/$p/smaps >$O/$n.smaps$id; grep -E 'Threads|VmRSS|VmHWM' /proc/$p/status >$O/$n.status$id; done ) &
  env "$@" bash docs/measurements/2026-11-07-tick-at-every-bound/run-mesh.sh $b $O/$n 60 16 >$O/$n.log 2>&1; echo "  exit=$?" >>$O/progress.log
  wait; rm -f $O/$n/*/events.sntl* $O/$n/*/node.log $O/$n/*/state.json; sleep 5
}
run cand $R/pkg/usr/local/bin/interdictd A=1
run local-e9e8857 $H/im-mc/target/release/orchestrator A=1
run dec04-6453c4d $H/.warrant/work/codex/99-6453c4d9e262/rh-a/orchestrator A=1
run rc1 /var/lib/sokol-campaigns/rc1-ee16318-pkg/usr/local/bin/interdictd A=1
run cand-arena2 $R/pkg/usr/local/bin/interdictd MALLOC_ARENA_MAX=2
echo ALL_DONE >>$O/progress.log
