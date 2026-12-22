# Полная докачка (BODY в fr.sh): обрывы и хвосты времени. python -I -X utf8 sumb.py файл...
import sys, collections
from math import comb
d = collections.defaultdict(list); bad = collections.defaultdict(collections.Counter)
for f in sys.argv[1:]:
    for l in open(f, encoding='utf8'):
        p = l.split()
        if len(p) < 11 or p[0] != 'R': continue
        v, s, code = p[2], p[3], p[4]; tc, ta, tf, tt, n = map(float, p[5:10]); r = p[10]
        d[v].append((s, r == '0' and code != '000', tc, ta, tf, tt))
        if r != '0': bad[v][(s, 'rc' + r, 'нет TLS' if ta == 0 else 'нет ответа' if tf == 0 else 'обрыв в теле')] += 1
q = lambda x, k: sorted(x)[min(len(x) - 1, int(len(x) * k))]
print('вариант     попыток провалов  первый байт от TCP: p50 p95 p99   всего: p50 p95 p99   дольше 3 с')
for v, x in d.items():
    g = [y for y in x if y[1]]; a = [y[4] - y[2] for y in g]; b = [y[5] for y in g]
    print(v.ljust(11), str(len(x)).ljust(7), str(len(x) - len(g)).ljust(9), ' '.join(f'{q(a, k):.2f}' for k in (.5, .95, .99)).rjust(34), ' '.join(f'{q(b, k):.2f}' for k in (.5, .95, .99)).rjust(23), str(sum(t > 3 for t in b)).rjust(8))
    for k, n in bad[v].items(): print('    ', *k, f'×{n}')
if len(d) == 2:
    (n1, f1), (n2, f2) = [(len(x), sum(not y[1] for y in x)) for x in d.values()]
    N, F = n1 + n2, f1 + f2; pr = lambda i: comb(n1, i) * comb(n2, F - i) / comb(N, F)
    print('точный критерий Фишера, p =', round(sum(pr(i) for i in range(F + 1) if i <= n1 and F - i <= n2 and pr(i) <= pr(f1) * 1.0000001), 3))
