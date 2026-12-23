# Закачка 4 МБ со стойки. sumd.py файл...
import sys, collections
from statistics import median
d = collections.defaultdict(list)
for f in sys.argv[1:]:
    for l in open(f, encoding='utf8'):
        p = l.split()
        if p[:1] == ['R'] and len(p) == 11: d[p[2]].append((p[4], float(p[7]) * 8 / 1e6, int(p[8]), float(p[9]), p[10], float(p[6])))
print('вариант        полных   Мбит/с: медиана  мин–макс    4 МБ за    TLS    не докачано')
for v, x in d.items():
    g = [y for y in x if y[2] == 4194304]; s = [y[1] for y in g] or [0]
    print(v.ljust(14), f'{len(g)}/{len(x)}'.ljust(8), f'{median(s):.1f}'.rjust(12), f'{min(s):.1f}–{max(s):.1f}'.rjust(12), f'{median([y[3] for y in g] or [0]):.2f} с'.rjust(9), f'{median([y[5] for y in g] or [0]):.2f}'.rjust(6), '  ', ' '.join(f'код{y[0]}/rc{y[4]}/{y[2]>>10}К' for y in x if y not in g))
