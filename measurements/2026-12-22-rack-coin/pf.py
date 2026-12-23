# По каждой закачке из p*.txt+pcap: первый байт тела, последние новые данные, чем кончилось. pf.py имя... (имя.txt рядом, имя.tsv в каталоге $2)
import sys, collections
X, names = sys.argv[1], sys.argv[2:]; ph = '10.'
agg = collections.defaultdict(list)
for nm in names:
    import os
    here = os.path.dirname(os.path.abspath(sys.argv[0]))
    rows = [l.split() for l in open(f'{here}/{nm}.txt', encoding='utf8') if l.startswith('R ') and float(l.split()[6]) > 0]   # без TLS потока с запросом нет
    F = collections.OrderedDict()
    for l in open(f'{X}/{nm}.tsv'):
        p = l.rstrip('\n').split('\t'); F.setdefault(p[0], []).append(p)
    fl = []
    for x in F.values():
        srv = [(float(p[1]), int(p[5]) + int(p[4])) for p in x if not p[2].startswith(ph) and int(p[4] or 0)]
        if max([e for _, e in srv] or [0]) < 5000 and not any(e > 4900 for _, e in srv): continue
        # победитель гонки: телефон послал запрос (данные после ClientHello)
        if not any(p[2].startswith(ph) and 517 < int(p[5]) < 9999 and int(p[4]) > 30 for p in x): continue
        t0 = float(x[0][1]); top = 4987; new = []
        for t, e in srv:
            if e > top: top = e; new.append(t - t0)
        fl.append((t0, new, float(x[-1][1]) - t0, top))
    order = sorted(fl); ok = len(order) == len(rows)
    print(f'{nm}: закачек {len(rows)}, потоков {len(order)}' + ('' if ok else ' — НЕ СОВПАЛО'))
    for r, (t0, new, dur, top) in zip(rows, order):
        full = r[8] == '4194304'; f = new[0] if new else None; la = new[-1] if new else None
        end = 'полная' if full else ('тела нет' if not new else f'замолчал @{la:.2f}' if float(r[9]) - la > 2 else 'не успел')
        agg[r[2]].append(end.split(' @')[0]); print(f'  {r[1]} {r[2]:<14} тело с {f and round(f,2)}  последние {la and round(la,2)}  {top>>10:>5} КБ  {end}')
for v, x in agg.items(): print(v, dict(collections.Counter(x)))
