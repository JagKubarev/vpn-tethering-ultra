# mkq.py ФАЙЛ N ИМЯ — N разных QUIC Initial (по 1200 Б, с этим именем) подряд, для scan.py
import os, struct, sys
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
def hm(k, m):
    h = hmac.HMAC(k, hashes.SHA256()); h.update(m); return h.finalize()
def exp(sec, label, n):
    l = b"tls13 " + label
    return hm(sec, struct.pack("!HB", n, len(l)) + l + b"\0\1")[:n]
def ext(t, b): return struct.pack("!HH", t, len(b)) + b
def v16(b): return struct.pack("!H", len(b)) + b
def hello(scid, name):
    pub = X25519PrivateKey.generate().public_key().public_bytes_raw()
    tp = b"".join(bytes([i, len(v)]) + v for i, v in [(1, b"\x80\0\x75\x30"), (4, b"\x80\x10\0\0"), (5, b"\x80\4\0\0"), (6, b"\x80\4\0\0"),
        (7, b"\x80\4\0\0"), (8, b"\x40\x64"), (9, b"\x40\x64"), (15, scid)])
    e = (ext(0, v16(b"\0" + v16(name))) + ext(10, v16(b"\0\x1d")) + ext(13, v16(bytes.fromhex("0403080404010503080505010806"))) +
         ext(16, v16(b"\2h3")) + ext(43, b"\2\3\4") + ext(45, b"\1\1") + ext(51, v16(b"\0\x1d" + v16(pub))) + ext(57, tp))
    b = b"\3\3" + os.urandom(32) + b"\0" + v16(b"\x13\1\x13\2\x13\3") + b"\1\0" + v16(e)
    return b"\1" + struct.pack("!I", len(b))[1:] + b
def initial(name):
    d, s = os.urandom(8), os.urandom(8)
    sec = exp(hm(bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), d), b"client in", 32)
    key, iv, hp = exp(sec, b"quic key", 16), exp(sec, b"quic iv", 12), exp(sec, b"quic hp", 16)
    ch = hello(s, name); pl = b"\6\0" + struct.pack("!H", 0x4000 | len(ch)) + ch
    hdr = b"\xc3\0\0\0\1" + bytes([8]) + d + bytes([8]) + s + b"\0"
    pl += bytes(1200 - len(hdr) - 2 - 4 - 16 - len(pl))
    hdr += struct.pack("!H", 0x4000 | (4 + len(pl) + 16)); pn = b"\0\0\0\0"
    ct = AESGCM(key).encrypt(iv, pl, hdr + pn)
    c = Cipher(algorithms.AES(hp), modes.ECB()).encryptor(); m = c.update(ct[:16])
    return bytes([hdr[0] ^ (m[0] & 15)]) + hdr[1:] + bytes(a ^ b for a, b in zip(pn, m[1:5])) + ct
if __name__ == "__main__":
    with open(sys.argv[1], "wb") as f:
        for _ in range(int(sys.argv[2])): f.write(initial(sys.argv[3].encode()))
