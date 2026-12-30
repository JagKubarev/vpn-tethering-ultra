# dec.py ФАЙЛ.pcap — первые пакеты каждого потока: размер, тип, кадры CRYPTO (смещение:длина) и попало ли имя в них целиком
import struct, sys
from mkq import hm, exp
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
b = open(sys.argv[1], "rb").read(); lt = struct.unpack("<I", b[20:24])[0]; o = 24; F = {}
def vi(d, i): n = 1 << (d[i] >> 6); return int.from_bytes(d[i:i+n], "big") & (1 << 8*n-2) - 1, i + n
while o < len(b):
    t, u, n, _ = struct.unpack("<4I", b[o:o+16]); p = b[o+16:o+16+n]; o += 16 + n
    p = p[{1: 14, 113: 16, 101: 0, 276: 20, 12: 0}.get(lt, 0):]; h = (p[0] & 15) * 4; sp = struct.unpack(">H", p[h:h+2])[0]; d = p[h+8:]
    L = F.setdefault(sp, []); 
    if len(L) >= 6: continue
    if not d or d[0] & 0xf0 not in (0xc0,) : L.append(f"[{len(d)} Б тип {d[0]:02x}]" if d else "[пусто]"); continue
    dc = d[6:6+d[5]]; i = 6 + d[5]; i += 1 + d[i]; tl, i = vi(d, i); i += tl; ln, i = vi(d, i)
    sec = exp(hm(bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), dc), b"client in", 32); k, iv, hp = exp(sec, b"quic key", 16), exp(sec, b"quic iv", 12), exp(sec, b"quic hp", 16)
    m = Cipher(algorithms.AES(hp), modes.ECB()).encryptor().update(d[i+4:i+20]); f = d[0] ^ (m[0] & 15); pl = (f & 3) + 1; pn = bytes(x ^ y for x, y in zip(d[i:i+pl], m[1:]))
    try: x = AESGCM(k).decrypt(bytes(a ^ c for a, c in zip(iv, pn.rjust(12, b"\0"))), d[i+pl:i+ln], bytes([f]) + d[1:i] + pn)
    except Exception: L.append(f"[{len(d)} Б Initial, не тот ключ]"); continue
    j = 0; fr = []
    while j < len(x):
        if x[j] in (0, 1): j += 1; continue
        if x[j] != 6: fr.append(f"кадр {x[j]:02x}"); break
        a, j = vi(x, j + 1); c, j = vi(x, j); y = x[j:j+c]; j += c; fr.append(f"{a}:{c}" + ("(имя целиком)" if any(q in y for q in (b"ya.ru", b"www.google.com", b"mail.ru")) else ""))
    L.append(f"[{len(d)} Б CRYPTO {' '.join(fr)}]")
for s, L in F.items(): print(s, " ".join(L))
