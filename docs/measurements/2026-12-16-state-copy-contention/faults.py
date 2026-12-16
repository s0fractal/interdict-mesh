"""Per distinct copy seen by the gauge: its length and the faults the copy thread took since the last one."""
import os,sys,collections
for n in sys.argv[2:]:
    p=os.path.join(sys.argv[1],n+".csv")
    if not os.path.exists(p) or not os.path.getsize(p): continue
    rows=[l.strip().split(",") for l in open(p)]; rows=[r for r in rows if len(r)==6]; t0=float(rows[0][0])
    for port in ("9471","9472"):
        th={"interdict-copy":[], "interdict-state":[]}; cp=[]
        for t,q,k,a,b,c in rows:
            if q!=port: continue
            if k in th: th[k].append((float(t)-t0,int(a),int(b)*10,int(c)*10))
            elif k=="copy" and (not cp or cp[-1][1]!=float(a)): cp.append((float(t)-t0,float(a)))
        T=th["interdict-copy"]; out=[]
        def at(t):
            best=T[0]
            for x in T:
                if x[0]<=t+0.05: best=x
                else: break
            return best
        for (t1,_),(t2,l) in zip(cp,cp[1:]):
            x,y=at(t1),at(t2); out.append((t2,1000*l,y[1]-x[1],y[2]-x[2],y[3]-x[3]))
        hold=[o for o in out if o[0]>110]
        for name,g in (("short <150ms",[o for o in hold if o[1]<150]),("long",[o for o in hold if o[1]>=150])):
            if g:
                m=lambda i: sorted(o[i] for o in g)[len(g)//2]
                print(f"{n} {port} {name:13} n={len(g):3} copy {m(1):4.0f} ms  faults {m(2):6d}  user {m(3):3d} ms  kernel {m(4):3d} ms")
