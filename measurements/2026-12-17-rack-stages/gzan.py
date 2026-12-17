# по каждому curl стенда: дошёл ли ClientHello (сервер подтвердил) и пришли ли данные сервера
import struct, sys, collections
txt, pc = sys.argv[1], sys.argv[2]
f = open(pc, 'rb'); h = f.read(24); e = '<' if h[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
lt = struct.unpack(e + 'I', h[20:24])[0]; off = {1: 14, 113: 16, 276: 20}.get(lt, 0)
fl = collections.defaultdict(list)
while True:
    r = f.read(16)
    if len(r) < 16: break
    _, _, cl, _ = struct.unpack(e + 'IIII', r); d = f.read(cl)[off:]
    if len(d) < 40 or d[0] >> 4 != 4: continue
    ihl = (d[0] & 15) * 4; tl = struct.unpack('>H', d[2:4])[0]; t = d[ihl:]
    sp, dp = struct.unpack('>HH', t[:4]); seq, ack = struct.unpack('>II', t[4:12]); pay = tl - ihl - (t[12] >> 4) * 4; fg = t[13]
    if dp == 443: fl[sp].append(('C', seq, ack, pay, fg))
    else: fl[dp].append(('S', seq, ack, pay, fg))
def cls(port):
    pk = fl.get(port)
    if not pk: return 'nocap'
    syn = [p for p in pk if p[0] == 'C' and p[4] & 2]
    if not syn: return 'nosyn'
    isn = syn[0][1]
    chend = max([p[1] + p[3] for p in pk if p[0] == 'C' and p[3] > 0] or [isn + 1])
    sacked = max([(p[2] - isn) % 2**32 for p in pk if p[0] == 'S' and p[4] & 16] or [0])
    sdata = sum(p[3] for p in pk if p[0] == 'S')
    srst = any(p[0] == 'S' and p[4] & 4 for p in pk)
    if sdata > 0: return 'data'
    if srst: return 'rst'
    if sacked > 1: return 'acked'   # ClientHello принят, ответа нет — вторая ступень
    return 'silent'                 # ClientHello не подтверждён — первая ступень
res = collections.defaultdict(collections.Counter)
for l in open(txt, encoding='utf-8'):
    a = l.split()
    if not a or a[0] != 'R' or len(a) < 10: continue
    v, code, port = a[2], a[4], a[8]
    k = 'OK' if code == '204' else cls(int(port)) if port.isdigit() and port != '0' else 'noport'
    res[v][k] += 1
for v, c in res.items(): print(v, sum(c.values()), dict(c))
