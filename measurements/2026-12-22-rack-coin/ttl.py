# Когда у потока меняется TTL пакетов сервера и сколько пакетов пропало на стыке (по IP ID). ttl.py файл.tsv (поля см. ttl.sh)
import sys, collections
F = collections.defaultdict(list)
for l in open(sys.argv[1], encoding='utf8'):
    p = l.rstrip('\n').split('\t'); F[p[0]].append(p)
for s, x in F.items():
    srv = [p for p in x if not p[2].startswith('10.') and p[3] and int(p[4], 16) and 'R' not in p[5]]
    if not srv: continue
    t0 = float(x[0][1]); out = []; prev = None
    for p in srv:
        if prev and p[3] != prev[3]:
            out.append(f"{prev[3]}→{p[3]} @{float(prev[1])-t0:.2f}–{float(p[1])-t0:.2f}с id+{(int(p[4],16)-int(prev[4],16))&0xffff} (получено {n} пак., до байта {int(prev[6])+int(prev[7])}, потом с {p[6]})")
        n = 1 if prev is None else n + 1; prev = p
    tot = sum(int(p[7]) for p in srv)
    lost = sum(max(0, ((int(b[4], 16) - int(a[4], 16)) & 0xffff) - 1) for a, b in zip(srv, srv[1:]) if ((int(b[4], 16) - int(a[4], 16)) & 0xffff) < 3000)
    print(f"{s:>3} {srv[0][2]:<15} КБ {tot>>10:>5} TTL {srv[0][3]:>3}; пропало по ID {lost:>4} из {len(srv)+lost}; {'; '.join(out[:5]) or 'TTL не менялся'}{' …всего смен %d' % len(out) if len(out) > 5 else ''}")
