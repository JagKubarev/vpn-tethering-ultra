# Итог по стойкам: 204/попыток отдельно для стоек Google и кэша оператора. python -I -X utf8 sumv.py файл...
import sys, collections
c = collections.defaultdict(lambda: [0, 0]); rc = collections.Counter(); vs = []; t = collections.defaultdict(list); rk = {}
for f in sys.argv[1:]:
    for l in open(f, encoding='utf8'):
        p = l.split()
        if len(p) < 8 or p[0] != 'R': continue
        _, k, v, ip, code, tc, ta, r = p
        if v not in vs: vs.append(v)
        g = 'кэш' if ip.startswith('188.') else 'стойки'; ok = code == '204'
        for key in ((v, g), (v, g, 'обычный' if int(k) % 2 else 'большой'), (v, ip)): c[key][0] += ok; c[key][1] += 1
        rk[ip] = 1
        if ok: t[v].append(float(ta) - float(tc))
        else: rc[(v, 'tls-ok' if float(ta) > 0 else 'нет-tls', r)] += 1
print('вариант           стойки   обычный  большой  кэш     TLS  провалы')
for v in vs:
    s = lambda *k: '/'.join(map(str, c[(v, *k)])).ljust(8)
    x = sorted(t[v]); print(v.ljust(17), s('стойки'), s('стойки', 'обычный'), s('стойки', 'большой'), s('кэш'), f"{x[len(x)//2] if x else 0:.2f}", ' '.join(f'{a}/rc{b}×{n}' for (y, a, b), n in rc.items() if y == v))
print('по адресам (все варианты):', ' '.join(f"{ip}={sum(c[(v, ip)][0] for v in vs)}/{sum(c[(v, ip)][1] for v in vs)}" for ip in rk))
