# scan.py q|w ИНТЕРФЕЙС IP ПОРТЫ ПАКЕТОВ/С ПОВТОРОВ [ФАЙЛ] — какие UDP-порты отвечают. Порты: 443,500 или 1-65535
# q — QUIC Initial из ФАЙЛА (mkq.py), порт жив = любой ответ; w — рукопожатие WireGuard ключом из конфига ФАЙЛ, жив = ответ на 92 Б
# d — как w, но сначала N пакетов мусора (ПОВТОРОВ=N; первый — QUIC Initial с ya.ru из ya.bin), потом 12 пингов 1.1.1.1 внутри туннеля:
#     «порт:попытка рукопожатия/ответов на пинг», «-» — рукопожатия нет за 6 попыток
import base64, hashlib, hmac, os, random, re, select, socket, struct, sys, time
mode, dev, ip, spec, pps, reps, fn = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], float(sys.argv[5]), int(sys.argv[6]), sys.argv[7]
ports = []
for p in spec.split(","):
    a, _, b = p.partition("-"); ports += range(int(a), int(b or a) + 1)
def x25519(k, u):
    P = 2**255 - 19; k = int.from_bytes(k, "little") & ~7 & (1 << 255) - 1 | 1 << 254; u = int.from_bytes(u, "little") & (1 << 255) - 1
    x2, z2, x3, z3, sw = 1, 0, u, 1, 0
    for t in range(254, -1, -1):
        b = k >> t & 1
        if sw ^ b: x2, x3, z2, z3 = x3, x2, z3, z2
        sw = b; A = x2 + z2; B = x2 - z2; AA = A * A % P; BB = B * B % P; E = AA - BB; DA = (x3 - z3) * A; CB = (x3 + z3) * B
        x3 = (DA + CB) ** 2 % P; z3 = u * (DA - CB) ** 2 % P; x2 = AA * BB % P; z2 = E * (AA + 121665 * E) % P
    if sw: x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")
def chacha(key, ctr, nonce):
    s = list(struct.unpack("<16I", b"expand 32-byte k" + key + struct.pack("<I", ctr) + nonce)); w = s[:]
    def q(a, b, c, d):
        for x, y, z, r in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            w[x] = w[x] + w[y] & 0xffffffff; v = w[z] ^ w[x]; w[z] = (v << r | v >> 32 - r) & 0xffffffff
    for _ in range(10):
        for a in ((0,4,8,12),(1,5,9,13),(2,6,10,14),(3,7,11,15),(0,5,10,15),(1,6,11,12),(2,7,8,13),(3,4,9,14)): q(*a)
    return struct.pack("<16I", *(a + b & 0xffffffff for a, b in zip(w, s)))
def seal(key, pt, ad, n=bytes(12)):
    ks = b"".join(chacha(key, i + 1, n) for i in range(-(-len(pt) // 64))); ct = bytes(a ^ b for a, b in zip(pt, ks)); o = chacha(key, 0, n)
    r = int.from_bytes(o[:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff; pad = lambda b: b + bytes(-len(b) % 16); a = 0
    m = pad(ad) + pad(ct) + struct.pack("<QQ", len(ad), len(ct))
    for i in range(0, len(m), 16): a = (a + int.from_bytes(m[i:i+16] + b"\1", "little")) * r % (2**130 - 5)
    return ct + ((a + int.from_bytes(o[16:32], "little")) % 2**128).to_bytes(16, "little")
H = lambda *b: hashlib.blake2s(b"".join(b)).digest(); M = lambda k, d: hmac.new(k, d, hashlib.blake2s).digest()
def kdf(ck, d, n):
    p = M(ck, d); o = [M(p, b"\1")]
    while len(o) < n: o.append(M(p, o[-1] + bytes([len(o) + 1])))
    return o
if mode in "wd":
    t = open(fn).read(); g = lambda k: base64.b64decode(re.search(k + r"\s*=\s*(\S+)", t)[1])
    priv, peer = g("PrivateKey"), g("PublicKey"); nine = b"\11" + bytes(31); eph = os.urandom(32); E = x25519(eph, nine)
    ck = H(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"); h = H(H(ck, b"WireGuard v1 zx2c4 Jason@zx2c4.com"), peer); h = H(h, E)
    ck, = kdf(ck, E, 1); ck, k = kdf(ck, x25519(eph, peer), 2); st = seal(k, x25519(priv, nine), h); h = H(h, st); ck, k = kdf(ck, x25519(priv, peer), 2); mk = H(b"mac1----", peer)
    def pkt(i):
        n = time.time_ns(); ts = struct.pack(">QI", 2**62 + 10 + n // 10**9, n % 10**9)
        c = seal(k, ts, h); b = struct.pack("<II", 1, i) + E + st + c; return b + hashlib.blake2s(b, key=mk, digest_size=16).digest() + bytes(16)
else:
    B = open(fn, "rb").read(); Q = [B[i:i+1200] for i in range(0, len(B), 1200)]; pkt = lambda i: Q[i % len(Q)]
if mode == "d":
    src = socket.inet_aton(re.search(r"Address\s*=\s*([\d.]+)", t)[1]); ya = open("ya.bin", "rb").read(); out = []
    def csum(b):
        x = sum(struct.unpack(f">{len(b)//2}H", b)); x = (x & 65535) + (x >> 16); return struct.pack(">H", ~(x + (x >> 16)) & 65535)
    def ping(q):
        i = b"\x08\0\0\0" + struct.pack(">HH", 4242, q) + bytes(200); i = i[:2] + csum(i) + i[4:]
        h4 = b"\x45\0" + struct.pack(">HHHBBH", 20 + len(i), q, 0, 64, 1, 0) + src + b"\1\1\1\1"; b = h4[:10] + csum(h4) + h4[12:] + i; return b + bytes(-len(b) % 16)
    def aead(key, ctr, pt):
        n = bytes(4) + struct.pack("<Q", ctr); return seal(key, pt, b"", n)
    random.shuffle(ports); t0 = time.time()
    for p in ports:
        res = "-"
        for a in range(1, int(os.environ.get("TRY", 6)) + 1):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, 25, dev.encode()); s.settimeout(0.6)
            for j in range(reps): s.sendto(ya[(k0 := random.randrange(len(ya) // 1200)) * 1200:(k0 + 1) * 1200] if j == 0 else os.urandom(random.randint(40, 120)), (ip, p)); time.sleep(0.003)
            s.sendto(pkt(random.getrandbits(31)), (ip, p)); r = None
            try:
                while not r:
                    d = s.recv(2048); r = d if d[0] == 2 and len(d) == 92 else None
            except OSError: s.close(); time.sleep(0.4); continue
            Er = r[12:44]; c, = kdf(ck, Er, 1); c, = kdf(c, x25519(eph, Er), 1); c, = kdf(c, x25519(priv, Er), 1); c = kdf(c, bytes(32), 3)[0]; snd = kdf(c, b"", 2)[0]; n = 0
            s.settimeout(0.01)
            for q in range(12):
                s.sendto(struct.pack("<I", 4) + r[4:8] + struct.pack("<Q", q) + aead(snd, q, ping(q)), (ip, p)); e = time.time() + 0.12
                while time.time() < e:
                    try: n += len(x := s.recv(2048)) > 200 and x[0] == 4
                    except OSError: pass
            e = time.time() + 0.7
            while time.time() < e and n < 12:
                try: n += len(x := s.recv(2048)) > 200 and x[0] == 4
                except OSError: pass
            res = f"{a}/{n}"; s.close(); break
        out.append((p, res))
    print(f"# {time.strftime('%T')} d {dev} {ip} мусор {reps}: портов {len(ports)}, {time.time()-t0:.0f} с"); print(" ".join(f"{p}:{r}" for p, r in sorted(out))); sys.exit()
got, sent, socks, denied = {}, {}, [], set()
def rx(wait):
    r, _, _ = select.select(socks, [], [], wait)
    for s in r:
        try: d, a = s.recvfrom(2048)
        except OSError: continue
        if a[0] == ip and (mode == "q" or d[0] == 2 and len(d) == 92): got[a[1]] = got.get(a[1], 0) + 1
t0 = time.time(); n = 0
for r in range(reps):
    random.shuffle(ports)
    for p in ports:
        if n % (len(Q) if mode == "q" else 1) == 0:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, 25, dev.encode()); s.setblocking(False); socks.append(s)
        while True:
            try: s.sendto(pkt(n), (ip, p)); break
            except BlockingIOError: rx(0.01)
            except PermissionError: denied.add(p); break
        n += 1; sent[p] = sent.get(p, 0) + 1; rx(0); d = t0 + n / pps - time.time()
        while d > 0: rx(d); d = t0 + n / pps - time.time()
e = time.time() + 3
while time.time() < e: rx(0.2)
print(f"# {time.strftime('%T')} {mode} {dev} {ip}: портов {len(ports)}, пакетов {n}, {time.time()-t0:.0f} с; отвечают {len(got)}")
print(" ".join(f"{p}:{got[p]}/{sent[p]}" for p in sorted(got)))
if denied: print("закрыты правилами телефона:", len(denied), *sorted(denied)[:40])
