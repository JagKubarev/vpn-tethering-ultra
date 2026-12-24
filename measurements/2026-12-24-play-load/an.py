# Разбор прогона: по pcap (заголовки, порт 443) — потоки, что привезли > 200 КБ, скорость, паузы, окно клиента; по .out — приложения.
# python -I -X utf8 an.py ФАЙЛ.pcap ФАЙЛ.out [имена стоек малого окна: файл с сетями]
import struct, sys, re, ipaddress, collections
raw = open(sys.argv[1], 'rb').read(); le = '<' if raw[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
ns = raw[:4] in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d'); link = struct.unpack(le + 'I', raw[20:24])[0]
nets = [ipaddress.ip_network(l.strip()) for l in open(sys.argv[3]) if '/' in l] if len(sys.argv) > 3 else []
F = {}; o = 24
while o + 16 <= len(raw):
    s, u, c, l = struct.unpack(le + 'IIII', raw[o:o+16]); p = raw[o+16:o+16+c]; o += 16 + c; t = s + u / (1e9 if ns else 1e6)
    i = {1: 14, 113: 16, 276: 20}.get(link, 0); p = p[i:]
    if len(p) < 28 or p[0] >> 4 != 4: continue
    h = (p[0] & 15) * 4; pr = p[9]; tot = struct.unpack('>H', p[2:4])[0]; sp, dp = struct.unpack('>HH', p[h:h+4]); sip, dip = p[12:16], p[16:20]
    down = sp == 443; k = (pr, sip if down else dip, dp if down else sp)
    f = F.setdefault(k, dict(t0=t, d=0, u=0, pts=[], win=[], sc=None, syn=0, end='', mx=0, re=0, np=0, rs=[]))
    if pr == 6:
        off = (p[h+12] >> 4) * 4; fl = p[h+13]; n = tot - h - off; w = struct.unpack('>H', p[h+14:h+16])[0]
        if fl & 2 and not down:
            f['syn'] += 1; q = p[h+20:h+off]; j = 0
            while j < len(q) and q[j]:
                if q[j] == 1: j += 1; continue
                if q[j] == 3: f['sc'] = q[j+2]
                j += max(2, q[j+1]) if j + 1 < len(q) else 2
        elif not down: f['win'].append(w << (f['sc'] or 0))
        if fl & 5: f['end'] += ('S' if down else 'K') + ('R' if fl & 4 else 'F')
        if down and n > 0:   # повторы: сервер шлёт заново то, что потерялось до телефона
            q = struct.unpack('>I', p[h+4:h+8])[0]; f['np'] += 1
            if f['mx'] and ((q - f['mx']) & 0xffffffff) > 0x7fffffff: f['re'] += 1
            else: f['mx'] = (q + n) & 0xffffffff
    else: n = tot - h - 8
    if down and n > 0: f['d'] += n; f['pts'].append((t, n))
    elif n > 0: f['u'] += n
F = {k: f for k, f in F.items()}
apps = [(m[1], int(m[3]), m[2], m[4]) for m in re.finditer(r'(\S+ \| (?:[^|\n]*\| )?)(поставлено|НЕ УСПЕЛО) за (\d+) с.*?\| (\d\d:\d\d:\d\d)', open(sys.argv[2], encoding='utf8').read())]
base = float(re.search(r'начало (\d+)', open(sys.argv[2], encoding='utf8').read())[1])
import datetime; tz = datetime.timezone(datetime.timedelta(hours=8)); day = datetime.datetime.fromtimestamp(base, tz).date()
hm = lambda t: datetime.datetime.fromtimestamp(t, tz).strftime('%H:%M:%S')
for name, sec, st, at in apps:
    a = datetime.datetime.combine(day, datetime.time.fromisoformat(at), tz).timestamp(); b = a + sec
    print(f'\n== {name}: {st} за {sec} с, с {at}')
    row = []
    for (pr, ip, port), f in F.items():
        pts = [x for x in f['pts'] if a - 1 <= x[0] <= b + 1]; d = sum(n for _, n in pts)
        ad = ipaddress.ip_address(ip)
        if d < 200000: continue
        dur = max(0.2, pts[-1][0] - pts[0][0]); gap = max([y[0] - x[0] for x, y in zip(pts, pts[1:])] or [0])
        w = sorted(f['win']); row.append((pts[0][0], f"  {'TCP' if pr == 6 else 'QUIC'} {ad}:{port} +{pts[0][0]-a:5.1f}…{pts[-1][0]-a:5.1f} с  {d/1e6:6.1f} МБ  {d*8/dur/1e6:5.1f} Мбит/с  пауза {gap:4.1f}" +
            (f"  окно {w[len(w)//2]//1024} КБ x{1 << (f['sc'] or 0)}  повторов {100*f['re']/max(1,f['np']):.0f}%" if pr == 6 and w else '') + (' СТОЙКА ОКНА' if any(ad in n for n in nets) else '') + ' ' + f['end'][:4]))
    for _, r in sorted(row): print(r)
    small = sum(1 for (pr, ip, port), f in F.items() if a <= f['t0'] <= b and f['d'] < 200000 and pr == 6 and f['syn'])
    print(f'  мелких TCP: {small}')
