# Разбор gzf.txt: python -I -X utf8 gzan.py gzf.txt [clen]. Полная — весь диапазон; обрыв — HTTP 206, часть тела, curl 28.
# t_body — сколько шло тело до обрыва (time_total - time_starttransfer, грубо; у обрыва это тайм-аут curl, поэтому
# «где оборвалось» по curl не видно — только сам факт)
import sys, collections
clen = int(sys.argv[2]) if len(sys.argv) > 2 else 25044851
st = collections.defaultdict(collections.Counter); app = collections.defaultdict(list); rounds = collections.defaultdict(dict)
for l in open(sys.argv[1], encoding='utf-8'):
    f = l.split()
    if not f or f[0] != 'R': continue
    k, v = int(f[1]), f[3]; code, size, tc, ta, ts, tt, port, rc = f[4], int(f[5]), *map(float, f[6:10]), f[10], f[11]
    exp = min(8388608, clen - (k % 3) * 8388608)
    if code == '206' and size == exp: r = 'полная'
    elif code == '206' and size > 0: r = 'обрыв'
    elif code == '206': r = '206 без тела'
    else: r = 'нет ответа (%s rc=%s)' % (code, rc)
    st[v][r] += 1; rounds[k][v] = r
    if code == '206': app[v].append(ta)
for v in ('v6', 'dec', 'dly'):
    n = sum(st[v].values()); a = sorted(app[v])
    print(v, n, dict(st[v]), 'TLS медиана %.2f с' % a[len(a) // 2] if a else '')
both = collections.Counter()
for k, d in rounds.items():
    both[tuple(d.get(v) == 'обрыв' for v in ('v6', 'dec', 'dly'))] += 1
print('круги (обрыв v6, dec, dly):', dict(both))
