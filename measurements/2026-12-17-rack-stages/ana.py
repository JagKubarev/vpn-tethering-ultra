# Разбор: по каждому видеосоединению телефона (TCP) — паузы в данных сервера и что было в паузе
import struct, sys, collections
W = sys.argv[1]
def pcap(fn):
    f = open(fn, 'rb'); h = f.read(24)
    le = h[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1'); e = '<' if le else '>'
    ns = h[:4] in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d'); lt = struct.unpack(e + 'I', h[20:24])[0]
    while True:
        r = f.read(16)
        if len(r) < 16: break
        s, us, cl, ol = struct.unpack(e + 'IIII', r); d = f.read(cl)
        off = {1: 14, 113: 16, 276: 20}.get(lt, 0)
        if lt == 1 and d[12:14] != b'\x08\x00': continue
        yield s + us / (1e9 if ns else 1e6), d[off:]
phone = set(); ctrows = collections.defaultdict(list)
for ln in open(W + '/ct.txt'):
    a = ln.split()
    if len(a) < 10 or a[1] != 'T': continue
    phone.add((a[2], a[3])); ctrows[(a[2], a[3])].append((float(a[0]), int(a[8]), int(a[9])))
fl = collections.defaultdict(list)
for t, ip in pcap(W + '/cap.pcap'):
    if len(ip) < 40 or ip[0] >> 4 != 4: continue
    ihl = (ip[0] & 15) * 4; tl = struct.unpack('>H', ip[2:4])[0]
    src = '.'.join(map(str, ip[12:16])); dst = '.'.join(map(str, ip[16:20]))
    tcp = ip[ihl:]; sp, dp = struct.unpack('>HH', tcp[:4]); seq, ack = struct.unpack('>II', tcp[4:12])
    doff = (tcp[12] >> 4) * 4; fl_ = tcp[13]; win = struct.unpack('>H', tcp[14:16])[0]
    pay = tl - ihl - doff
    if dp == 443: k = (str(sp), dst); dr = 'C'
    else: k = (str(dp), src); dr = 'S'
    fl[k].append((t, dr, pay, fl_, seq, ack, win))
marks = [l.split() for l in open(W + '/marks.txt')]
qoff = [float(m[1]) for m in marks if m[0] == 'QUICOFF']; qoff = qoff[0] if qoff else 1e18
GAP = float(sys.argv[2]) if len(sys.argv) > 2 else 2.0
res = []; tot = collections.Counter()
for k, pk in fl.items():
    if k not in phone: continue
    sb = sum(p[2] for p in pk if p[1] == 'S')
    ph = 'A' if pk[0][0] < qoff else 'B'
    tot[ph + ' conns'] += 1; tot[ph + ' MB'] += sb / 1e6
    if sb < 65536: continue
    # паузы в данных сервера: между двумя пакетами сервера с данными, при этом сервер «в середине ответа» —
    # клиент после последних данных не слал своих данных (запроса) до конца паузы
    last = None; lastc = None; got = 0
    for i, p in enumerate(pk):
        t, dr, pay, f, seq, ack, win = p
        if dr == 'S' and pay > 0:
            if last is not None and t - last[0] >= GAP:
                creq = any(q[1] == 'C' and q[2] > 0 and last[0] < q[0] < t for q in pk)
                spk = sum(1 for q in pk if q[1] == 'S' and last[0] < q[0] < t)   # пустых пакетов сервера в паузе
                cpk = sum(1 for q in pk if q[1] == 'C' and last[0] < q[0] < t)   # пакетов клиента в паузе (ACK, пустые ACK модуля)
                res.append((ph, k, round(last[0] - pk[0][0], 1), round(t - last[0], 1), got // 1024, last[2], creq, spk, cpk, 'resumed'))
            last = p; got += pay
        if dr == 'C' and pay > 0: lastc = p
    # конец: последние данные сервера и что было после
    if last is not None:
        end = pk[-1][0]
        tail = [q for q in pk if q[0] > last[0]]
        creq = any(q[1] == 'C' and q[2] > 0 for q in tail)
        fin = [q for q in tail if q[3] & 0x05]
        how = ('C' if fin[0][1] == 'C' else 'S') + ('RST' if fin[0][3] & 4 else 'FIN') if fin else 'open'
        dt = (fin[0][0] if fin else end) - last[0]
        res.append((ph, k, round(last[0] - pk[0][0], 1), round(dt, 1), got // 1024, last[2], creq, sum(1 for q in tail if q[1] == 'S' and q[0] < (fin[0][0] if fin else 1e18)), sum(1 for q in tail if q[1] == 'C' and q[0] < (fin[0][0] if fin else 1e18)), 'end:' + how))
print('итого:', dict(tot))
print('фаза conn          t_от_начала  пауза_с  КБ_до  посл_пак  запрос_в_паузе  пак_сервера  пак_клиента  итог')
for r in sorted(res, key=lambda r: (r[0], r[1])):
    if r[9] == 'resumed' or (r[3] >= GAP and not r[6]):
        print(r[0], '%s>%s' % (r[1][0], r[1][1]), *r[2:])
