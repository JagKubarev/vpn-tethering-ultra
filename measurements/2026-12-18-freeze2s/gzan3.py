import sys, statistics as st
# R k t var ip code size tconn tapp tstart ttotal port rc
rows = [l.split() for l in open(sys.argv[1], encoding='utf-8') if l.startswith('R ')]
full = int(sys.argv[2]) if len(sys.argv) > 2 else 8388608
order = []
d = {}
for r in rows:
    v = r[3]
    if v not in d: d[v] = []; order.append(v)
    d[v].append(r)
print('%-6s %4s %5s %5s %6s %8s %8s %8s' % ('var', 'n', 'full', 'cut', 'nores', 'TLS med', 'MB/s med', 'cut@MB'))
for v in order:
    n = len(d[v]); fu = cut = nr = 0; tls = []; sp = []; at = []
    for r in d[v]:
        code, size = r[5], int(r[6]); tapp, tst, tt = float(r[8]), float(r[9]), float(r[10]); rc = r[12]
        if tapp > 0: tls.append(tapp)
        if code == '206' and size >= full - 200000 and rc == '0':
            fu += 1; sp.append(size / 1e6 / max(tt - tst, 0.01))
        elif size > 0:
            cut += 1; at.append('%.1f' % (size / 1e6))
        else:
            nr += 1
    print('%-6s %4d %5d %5d %6d %8.2f %8.2f  %s' % (v, n, fu, cut, nr, st.median(tls) if tls else 0, st.median(sp) if sp else 0, ' '.join(at)))
