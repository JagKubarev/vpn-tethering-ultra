import re, sys, collections
res = collections.defaultdict(lambda: collections.defaultdict(lambda: [0, 0, []]))
warm = collections.Counter()
for l in open(sys.argv[1], encoding='utf-8'):
    m = re.match(r'(\S+) (\d+) (\S+) rr\d---sn-([^.]+)\S* \S+ обычный: (.*) \| большой: (.*)', l)
    if not m: continue
    t, k, v, cl, a, b = m.groups()
    for kind, s in (('обычный', a), ('большой', b)):
        s = s.strip()
        if not s: continue
        h = re.match(r'h(\d+) (.*)', s)
        if h: warm[(v, h.group(1))] += 1; s = h.group(2)
        f = s.split()
        r = res[(v, kind)][cl]; r[1] += 1
        if f[0] == '204': r[0] += 1; r[2].append(float(f[1]))
cls = sorted({c for d in res.values() for c in d})
print('| вариант | ClientHello | ' + ' | '.join(cls) + ' | всего | TLS, с |')
print('|' + '---|' * (len(cls) + 4))
for (v, kind), d in sorted(res.items(), key=lambda x: (x[0][1], x[0][0])):
    ok = sum(d[c][0] for c in cls); n = sum(d[c][1] for c in cls); ts = [x for c in cls for x in d[c][2]]
    print(f'| {v} | {kind} | ' + ' | '.join(f'{d[c][0]}/{d[c][1]}' for c in cls) + f' | **{ok}/{n}** | {sum(ts)/len(ts):.2f} |' if ts else ' | — |')
print('разогрев :80, коды:', dict(warm))
