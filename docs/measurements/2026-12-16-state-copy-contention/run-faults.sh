#!/bin/bash
# Why a copy has two lengths: page faults and kernel time of the copy thread, default malloc against one that keeps its memory. root in the VM.
set -u
H=/home/s0fractal.guest; R=$H/runs/faults; mkdir -p $R; cd $H/im-mc
say() { echo "$(date +%T) $*" >>$R/progress.log; }
sample() { python3 - "$1" <<'PY'
import glob,re,subprocess,sys,time,urllib.request
out=open(sys.argv[1],"w"); last={}
def tids():
    r={}
    for c in glob.glob("/proc/[0-9]*/task/[0-9]*/comm"):
        try: n=open(c).read().strip()
        except OSError: continue
        if n.startswith("interdict-"):
            p=c.split("/"); cmd=open(f"/proc/{p[2]}/cmdline").read()
            r[(9471 if "ima0" in cmd else 9472, n)]=f"/proc/{p[2]}/task/{p[4]}/stat"
    return r
T={}
while True:
    if len(T)<4: T=tids()
    for (port,name),f in T.items():
        try: s=open(f).read().rsplit(")",1)[1].split()
        except OSError: sys.exit()
        # minflt, utime, stime (ticks of 10 ms)
        print(time.time(),port,name,s[7],s[11],s[12],sep=",",file=out)
    for port in (9471,9472):
        try: m=urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics",timeout=2).read().decode()
        except OSError: continue
        for k in ("copy","write"):
            v=re.search(rf"^interdict_state_{k}_seconds (\S+)",m,re.M)
            if v: print(time.time(),port,k,v[1],0,0,sep=",",file=out)
    out.flush(); time.sleep(0.25)
PY
}
run() { n=$1; shift; say "$n start $*"; sample $R/$n.csv & local g=$!
  env "$@" bash docs/measurements/2026-11-07-tick-at-every-bound/run-mesh.sh target/release/orchestrator $R/$n 300 16 >$R/$n.log 2>&1; say "$n exit=$?"; kill $g 2>/dev/null
  find $R/$n -type f -size +3M -delete; }
for i in 1 2; do
 run default-$i A=1
 run keep-$i MALLOC_TRIM_THRESHOLD_=1073741824 MALLOC_TOP_PAD_=67108864
done
say ALL_DONE
