"""Raw gauges of the nine runs to copies.csv (every distinct copy and write seen) and runs.json; run from im-bundles/timings."""
import csv,json,statistics as st,sys
from pathlib import Path
out=Path(sys.argv[1]); w=csv.writer(open(out/"copies.csv","w"),lineterminator="\n"); w.writerow(["run","node","t_s","what","ms"]); S=[]
for root,ns in (("x/timings",("quiet-1","loaded","quiet-2")),("y/faults",("default-1","keep-1","default-2","keep-2","fixed-1","fixed-2"))):
    for n in ns:
        rows=[]
        if root[0]=="x":
            for l in open(f"{root}/{n}-gauges.csv"):
                p=l.strip().split(",")
                if len(p)==4 and p[2] in ("interdict_state_copy_seconds","interdict_state_write_seconds"): rows.append((float(p[0]),p[1],p[2].split("_")[2],float(p[3])))
        else:
            for l in open(f"{root}/{n}.csv"):
                p=l.strip().split(",")
                if len(p)==6 and p[2] in ("copy","write"): rows.append((float(p[0]),p[1],p[2],float(p[3])))
        t0=rows[0][0]
        for port,x in (("9471","a"),("9472","b")):
            got={}
            for k in ("copy","write"):
                last=None; g=[]
                for t,q,m,v in rows:
                    if q==port and m==k and v!=last and v>0:
                        last=v; w.writerow([n,x,round(t-t0,1),k,round(v*1000,1)])
                        if t-t0>110: g.append(v*1000)
                got[k]=g
            r=json.load(open(f"{root}/{n}/{x}/driven/latency.json"))["retract"]; tick=float([l for l in open(f"{root}/{n}/{x}/final-metrics.txt") if l.startswith("interdict_tick_seconds_max ")][0].split()[1])
            S.append({"run":n,"node":x,"copies":len(got["copy"]),"over_150ms":sum(v>150 for v in got["copy"]),"copy_ms_median":round(st.median(got["copy"])),"copy_ms_max":round(max(got["copy"])),"write_ms_median":round(st.median(got["write"])),"retractions":r["n"],"p50_s":round(r["p50"],2),"p99_s":round(r["p99"],2),"max_s":round(r["max"],2),"tick_max_s":round(tick,3)})
json.dump(S,open(out/"runs.json","w"),indent=1); 
for s in S: print("|",s["run"],s["node"],"|",s["over_150ms"],"/",s["copies"],"|",s["copy_ms_median"],"/",s["copy_ms_max"],"|",s["write_ms_median"],"|",s["p50_s"],"/",s["p99_s"],"|",s["tick_max_s"],"|")
