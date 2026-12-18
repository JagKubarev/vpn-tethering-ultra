# Разбор qw.txt (qwatch.sh): зависания QUIC посреди ответа. Поток = адрес:порт. Зависание — после ≥20 КБ от сервера
# байты сервера не растут ≥GAP с, а телефон за это время отправил ≥2 пакета (запросы/повторы). Итог: ожил или кончился.
# python -I -X utf8 qw_an.py qw.txt [GAP]
import sys, collections
GAP = float(sys.argv[2]) if len(sys.argv) > 2 else 3.0
fl = collections.OrderedDict(); kind = {}
for l in open(sys.argv[1], encoding='utf-8'):
    f = l.split()
    if len(f) < 4: continue
    t, clk, k = float(f[0]), f[1], f[2]
    if k == 'X':
        fl.setdefault(f[3], []).append((t, clk, None)); continue
    if len(f) < 9: continue
    key = f[3] + ':' + f[4]; kind[key] = k
    fl.setdefault(key, []).append((t, clk, tuple(int(x) for x in f[5:9])))
st = collections.Counter(); ev = []
for key, s in fl.items():
    k = kind.get(key, '?'); pts = [x for x in s if x[2]]
    if not pts: continue
    st[k, 'потоков'] += 1
    last = pts[-1][2]
    if last[3] < 2000 and last[0] >= 5: st[k, 'мёртв с начала'] += 1; continue
    # точки, где менялись байты сервера
    i = 0
    while i < len(pts) - 1:
        t0, c0, v0 = pts[i]
        if v0[3] < 20000: i += 1; continue
        j = i + 1
        while j < len(pts) and pts[j][2][3] == v0[3]: j += 1
        # pts[i..j-1] — байты сервера не менялись
        tend = pts[j][0] if j < len(pts) else (s[-1][0] if s[-1][2] is None else pts[-1][0])
        sent = pts[j - 1][2][0] - v0[0]
        if tend - t0 >= GAP and sent >= 2:
            res = 'ожил' if j < len(pts) else ('закрыт' if s[-1][2] is None else 'до конца')
            ev.append((c0, k, key, round(tend - t0, 1), sent, v0[3] // 1024, res))
            st[k, 'зависаний ' + res] += 1
        i = j
for e in ev: print(*e)
print()
for (k, n), v in sorted(st.items()): print(k, n, v)
