"""event-burst.py OUT: beside a running `mesh.sh soak`: samples each node's memory every 30 s, and between FROM and TO seconds
sends RATE new-id signals a second to each node over one connection, on the soak's own 256 addresses."""
import glob, os, socket, sys, threading, time
OUT, FROM, TO, RATE, END = sys.argv[1], 2400, 4200, 50, 6120
work = None
while work is None:
    c = [d for d in glob.glob('/tmp/tmp.*') if os.path.exists(d + '/n3/ipc.sock')]
    work = c[0] if c else None; time.sleep(1)
def pids():
    out = {}
    for p in glob.glob('/proc/[0-9]*/cmdline'):
        try: a = open(p, 'rb').read().split(b'\0')
        except OSError: continue
        if a[0].endswith(b'interdictd'):
            for i in (1, 2, 3):
                if any(f'{work}/n{i}/'.encode() in x for x in a): out[i] = int(p.split('/')[2])
    return out
csv = open(OUT + '/soak.csv') if os.path.exists(OUT + '/soak.csv') else None
while not (os.path.exists(OUT + '/soak.csv') and sum(1 for _ in open(OUT + '/soak.csv')) > 1): time.sleep(1)
t0 = time.time(); P = pids(); sent = {1: 0, 2: 0, 3: 0}; answers = {1: {}, 2: {}, 3: {}}
print('work', work, 'pids', P, flush=True); assert len(P) == 3
def load(i):
    time.sleep(max(0, t0 + FROM - time.time()))
    s = socket.socket(socket.AF_UNIX); s.connect(f'{work}/n{i}/ipc.sock'); f = s.makefile('rb')
    def read():
        for l in f:
            k = ' '.join(l.decode(errors='replace').split()[:3])[:40]; answers[i][k] = answers[i].get(k, 0) + 1
    threading.Thread(target=read, daemon=True).start()
    while time.time() < t0 + TO:
        n = int((time.time() - t0 - FROM) * RATE) - sent[i]
        if n > 0:
            s.sendall(b''.join(b'SIGNAL#acc-%d-%d:soak|100.64.0.%d|-|soak\n' % (i, sent[i] + j, (sent[i] + j) % 256) for j in range(n))); sent[i] += n
        time.sleep(0.1)
    s.shutdown(socket.SHUT_WR); time.sleep(5)
for i in P: threading.Thread(target=load, args=(i,), daemon=True).start()
log = open(OUT + '/memory.csv', 'w', buffering=1); log.write('t_s,node,rss_kb,anon_kb,sent\n')
while time.time() < t0 + END:
    for i, p in P.items():
        try: m = {l.split(':')[0]: l.split()[1] for l in open(f'/proc/{p}/smaps_rollup').readlines()[1:]}
        except OSError: continue
        log.write(f"{time.time()-t0:.0f},{i},{m['Rss']},{m['Anonymous']},{sent[i]}\n")
    time.sleep(30)
print('sent', sent, 'answers', answers)
