#!/bin/bash
set -u
D=/var/lib/sokol-campaigns/growth-2dd2e49; B=/var/lib/sokol-campaigns/rc2-2dd2e49; mkdir -p $D/out; cd $B/src
eval "$(python3 -c "
import sys; sys.path.insert(0,'scripts'); sys.dont_write_bytecode=True
import campaign
for k,v in campaign.plateau_env().items(): print(f'export {k}={v}')")"
export BENCH_OUT=$D/out BENCH_SEED=1729
python3 $D/event-burst.py $D/out >$D/drive.txt 2>&1 &
bash bench/mesh.sh soak $B/pkg/usr/local/bin/interdictd $B/pkg/usr/local/bin/interdict-mon 3 ${MINUTES:-100} >$D/console.log 2>&1
echo "exit=$?" >>$D/console.log; wait; echo DONE >>$D/console.log
