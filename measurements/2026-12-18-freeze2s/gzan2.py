# Разбор gzf2.txt: python -I -X utf8 gzan2.py gzf2_*.txt [--clen N]. Полная — весь диапазон; обрыв — 206 и часть тела.
import sys, collections
args = [a for a in sys.argv[1:] if not a.startswith('--')]; clen = 25044851
for a in sys.argv[1:]:
    if a.startswith('--clen='): clen = int(a[7:])
st = collections.defaultdict(collections.Counter); app = collections.defaultdict(list); order = []
for fn in args:
    for l in open(fn, encoding='utf-8'):
        f = l.split()
        if not f or f[0] != 'R' or len(f) < 13: continue
        k, v, ip = int(f[1]), f[3], f[4]; code, size = f[5], int(f[6]); ta = float(f[8]); rc = f[12]
        if v not in order: order.append(v)
        exp = min(8388608, clen - (k % 3) * 8388608)
        # --rc: полная — 206 и curl 0 (ролики разной длины); иначе — по clen кэша
        full = (rc == '0') if '--rc' in sys.argv else (size == exp)
        if code == '206' and full and size > 0: r = 'полная'
        elif code == '206' and size > 0: r = 'обрыв'
        elif code == '000' and ta == 0: r = 'TLS нет'
        elif code == '000': r = 'нет HTTP'
        else: r = code
        st[(v, ip)][r] += 1; st[(v, '*')][r] += 1
        if code == '206': app[v].append(ta)
for v in order:
    for key in sorted(k for k in st if k[0] == v):
        c = st[key]; n = sum(c.values())
        print('%-6s %-16s n=%3d полн=%3d обрыв=%3d %s' % (v, key[1], n, c['полная'], c['обрыв'], {k: x for k, x in c.items() if k not in ('полная', 'обрыв')}))
    a = sorted(app[v]); print('       TLS медиана %.2f с' % a[len(a) // 2] if a else '')
