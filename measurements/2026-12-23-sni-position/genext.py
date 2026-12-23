# ClientHello с именем на заданном по счёту месте среди расширений.
# Варианты: p<N> — перед именем ровно N расширений; a40 — имя первым, 40 пустых после (контроль длины);
# ok — имя первым, но разрешённое (контроль: сервер отвечает).
import ssl, struct, sys, os
out = sys.argv[1]
def hello(name):
    c = ssl.create_default_context(); c.set_alpn_protocols(['http/1.1'])
    i, o = ssl.MemoryBIO(), ssl.MemoryBIO(); s = c.wrap_bio(i, o, server_hostname=name)
    try: s.do_handshake()
    except ssl.SSLWantReadError: pass
    return o.read()
def split(d):
    p = 5 + 4 + 2 + 32; p += 1 + d[p]; p += 2 + struct.unpack('>H', d[p:p+2])[0]; p += 1 + d[p]
    n = struct.unpack('>H', d[p:p+2])[0]; q = p + 2; e = []
    while q < p + 2 + n:
        t, l = struct.unpack('>HH', d[q:q+4]); e.append((t, d[q:q+4+l])); q += 4 + l
    return d[5+4:p], e
def build(body, exts):
    x = b''.join(e for _, e in exts); b = body + struct.pack('>H', len(x)) + x
    h = b'\x01' + struct.pack('>I', len(b))[1:] + b
    return b'\x16\x03\x01' + struct.pack('>H', len(h)) + h
def dummy(i): t = 0x7a00 + i; return (t, struct.pack('>HH', t, 0))
def make(name, kind):
    body, e = split(hello(name)); sni = [x for x in e if x[0] == 0]; rest = [x for x in e if x[0] not in (0, 21)]
    if kind == 'ok': return build(body, sni + rest)
    if kind == 'a40': return build(body, sni + [dummy(i) for i in range(40)] + rest)
    n = int(kind[1:]); return build(body, [dummy(i) for i in range(n)] + sni + rest)
for name in ('www.facebook.com', 'discord.com'):
    for k in ('p0', 'p10', 'p15', 'p16', 'p20', 'p40', 'a40', 'ok'):
        d = make('example.com' if k == 'ok' else name, k)
        open(os.path.join(out, '%s_%s.bin' % (name.split('.')[-2], k)), 'wb').write(d); print(name, k, len(d))
