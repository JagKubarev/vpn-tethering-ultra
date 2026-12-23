# Гонка: доля ответов и время до готового TLS от начала попытки (p50/p90/max); vtrace — сколько соединений открыто. sumr.py файл...
import sys, collections
t = collections.defaultdict(list); n = collections.Counter(); op = collections.defaultdict(list)
for f in sys.argv[1:]:
    for l in open(f, encoding='utf8'):
        p = l.split()
        if p[:1] == ['R'] and len(p) == 8:
            n[p[2]] += 1
            if p[4] == '204': t[p[2]].append(float(p[6]))
        if p[:1] == ['L']: op[p[1]].append(int(p[4]))
q = lambda x, k: x[min(len(x) - 1, int(len(x) * k))]
print('вариант        ответило     TLS p50  p90  max   соединений в среднем')
for v in n:
    x = sorted(t[v]) or [0]; print(v.ljust(14), f'{len(t[v])}/{n[v]} ({100 * len(t[v]) // n[v]}%)'.ljust(13), ' '.join(f'{y:.2f}' for y in (q(x, .5), q(x, .9), x[-1])), '  ', round(sum(op[v]) / len(op[v]), 1) if op[v] else 1)
