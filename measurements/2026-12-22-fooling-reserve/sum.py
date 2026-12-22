# Итог fr.sh: открыто/попыток по вариантам и сайтам. python -I -X utf8 sum.py файл...
import sys, collections
from statistics import median
ok = collections.Counter(); al = collections.Counter(); tls = collections.defaultdict(list); rc = collections.Counter()
big = collections.Counter(); vs = []; ss = []; meta = []
for f in sys.argv[1:]:
    for l in open(f, encoding='utf8'):
        p = l.split()
        if not p: continue
        if p[0] in ('IP', 'Q'): meta.append(l.strip())
        if p[0] != 'R' or len(p) < 8: continue
        _, k, v, s, code, tc, ta, r = p
        if v not in vs: vs.append(v)
        if s not in ss: ss.append(s)
        good = float(ta) > 0 and code != '000'
        for key in ((v, s), (v, '*')): al[key] += 1; ok[key] += good
        big[(v, int(k) % 2, 'a')] += 1; big[(v, int(k) % 2, 'o')] += good
        if good: tls[v].append(float(ta) - float(tc))
        else: rc[(v, r)] += 1
print('вариант'.ljust(13), 'всего'.ljust(9), 'обыч'.ljust(7), 'больш'.ljust(7), 'TLS', ' '.join(s.replace('www.', '')[:9].ljust(9) for s in ss), 'коды провалов')
for v in vs:
    b = lambda x: f"{big[(v, x, 'o')]}/{big[(v, x, 'a')]}".ljust(7)
    print(v.ljust(13), f"{ok[(v,'*')]}/{al[(v,'*')]}".ljust(9), b(1), b(0), f"{median(tls[v]) if tls[v] else 0:.2f}",
          ' '.join(f"{ok[(v,s)]}/{al[(v,s)]}".ljust(9) for s in ss), ' '.join(f"rc{r}×{n}" for (x, r), n in rc.items() if x == v))
print('\n'.join(m for m in meta if m.startswith('Q')))
