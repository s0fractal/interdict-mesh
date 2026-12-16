import re,sys,collections
for n in ("short","long1","long2"):
    R=[]
    cur=None
    for l in open(f"/home/s0fractal.guest/runs/faults/{n}.txt"):
        m=re.match(r"\s*(interdict-\w+)\s+(\d+\.\d+):\s+(.*)",l)
        if m: R.append((m[1],float(m[2]),m[3]))
    cop=[t for c,t,_ in R if c=="interdict-copy"]
    # bursts of the copy thread: gaps over 30 ms part them
    b=[]
    for t in cop:
        if b and t-b[-1][1]<0.03: b[-1][1]=t
        else: b.append([t,t])
    b=[x for x in b if x[1]-x[0]>0.02]
    W=[(t,s) for c,t,s in R if c=="interdict-state"]
    print("==",n,"copies",len(b),"lengths ms",[round(1000*(y-x)) for x,y in b])
    inn=[s for t,s in W if any(x<=t<=y for x,y in b)]
    tot=sum(y-x for x,y in b)
    def kind(s):
        if "kernel" in s or "[k" in s: return "kernel"
        if "libc" in s:
            return "lock" if "lll" in s else ("cfree" if "cfree" in s else "libc other")
        if "blake3" in s: return "hash"
        if "serde" in s or "format_escaped" in s: return "serialize"
        if "sort" in s or "quick" in s or "memcmp" in s: return "sort"
        if "drop" in s: return "drop"
        return "own other"
    print("  writer busy %.0f%% of the copies' time:"%(100*len(inn)/1999/tot), collections.Counter(map(kind,inn)).most_common())
    print("  copier:", collections.Counter(kind(s) for c,t,s in R if c=="interdict-copy").most_common())
    # the phases of the writer in the 2 ms before each copy starts and where the copy ends relative to them
    for x,y in b[:4]:
        seq=[]
        for t,s in W:
            if x-0.06<=t<=y+0.06:
                k=kind(s); seq.append("CcLhsodkx"[0] if k=="cfree" else {"libc other":"m","lock":"L","hash":"h","serialize":"j","sort":"s","drop":"d","kernel":"k","own other":"o"}[k] if k!="cfree" else "C")
        print("  ", "".join(seq[::4])[:150])
