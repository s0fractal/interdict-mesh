#!/bin/bash
# After the campaign on candidate 2612f8eb4ef76bf4f3c0c7da75b94273a3bf79de, one run at a time on the quiet host:
# rule 4's benches, the RC-2 condition of ADR-0031 (a running node at its bounds), rule 3's rehearsal.
# Waits for the campaign and stops if it did not pass.
set -u
R=/var/lib/sokol-campaigns/rc2-2612f8e; S=$R/src; B=$R/pkg/usr/local/bin; O=$R/after
RC1=/var/lib/sokol-campaigns/rc1-ee16318-pkg/usr/local/bin
mkdir -p $O/bench $O/rehearsal; cd $S
say() { echo "$(date -u +%FT%TZ) $*" >>$O/progress.log; }
status() { python3 -c "import json;print(json.load(open('$R/campaign/report.json'))['status'])"; }
say "waiting for the campaign"
while st=$(status 2>/dev/null || true); [ "$st" = RUNNING ] || [ -z "$st" ]; do sleep 30; done
say "campaign $(status)"
[ "$(status)" = LIMITED_PASS ] || { say "STOPPED: the campaign did not pass"; exit 1; }
sleep 60
[ "$(git rev-parse HEAD)" = 2612f8eb4ef76bf4f3c0c7da75b94273a3bf79de ] && [ -z "$(git status --porcelain)" ] || { say "STOPPED: not a clean checkout of the candidate's commit"; exit 1; }
sha256sum $B/interdictd $B/interdict-mon >$O/inputs.sha256
for spec in "reaction 3 20" "unblock 3 20" "recover 3" "restart 3 10" "restart 10 10"; do
  set -- $spec; name=$(echo $spec | tr " " "-"); say "$spec start"
  bash bench/mesh.sh $1 $B/interdictd $B/interdict-mon ${@:2} >$O/bench/$name.txt 2>&1; say "$spec exit=$?"
done
RESTART_CONTROL=1 bash bench/mesh.sh restart $B/interdictd $B/interdict-mon 3 3 >$O/bench/restart-control.txt 2>&1; say "restart-control exit=$?"
for d in "new-rc1 $B $RC1" "rc1-new $RC1 $B"; do      # A is installed, upgraded to B, rolled back to A
  set -- $d; W=$O/rehearsal/$1; mkdir -p $W/a $W/b
  cp $2/interdictd $W/a/orchestrator; cp $2/interdict-mon $W/a/monitor
  cp $3/interdictd $W/b/orchestrator; cp $3/interdict-mon $W/b/monitor
  sha256sum $W/a/* $W/b/* >$W/inputs.sha256; say "rehearsal $1 start"
  bash scripts/runbook-rehearsal.sh $W/a $W/b >$W/rehearsal.txt 2>&1; say "rehearsal $1 exit=$?"
done
say "bounds start"
bash docs/measurements/2026-11-07-tick-at-every-bound/run-mesh.sh $B/interdictd $O/bounds 1800 16 >$O/bounds.log 2>&1; say "bounds exit=$?"
say ALL_DONE
