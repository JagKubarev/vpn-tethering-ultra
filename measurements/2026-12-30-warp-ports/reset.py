# reset.py ИНТЕРФЕЙС IP ФАЙЛ_QUIC ПОРТЫ СЦЕНАРИИ — можно ли сбить счёт «5 пакетов»: по сокету на вариант и порт. Буквы сценария:
# q — QUIC Initial, ждём ответ 0,25 с (1/.); j — мусор 100 Б, J — 10 мусорных, L — мусор 1200 Б, s — STUN, y — Initial с ya.ru с TTL 5 (до сервера не доходит),
# g — такой же с TTL 64, z — пустой пакет, t — q с TTL 5 (мусор на том же порту), w — пауза 10 с, W — 35 с, X — 130 с; a b c d — ya.ru с TTL 7 8 9 12;
# 1 2 3 4 5 — Initial с именем из n1.bin … (www.google.com, ozon.ru, vk.com, mail.ru, example.com)
import os, socket, struct, sys, threading, time
dev, ip, fn, P = sys.argv[1], sys.argv[2], sys.argv[3], [int(x) for x in sys.argv[4].split(",")]
rd = lambda f: [b[i:i+1200] for b in [open(f, "rb").read()] for i in range(0, len(b), 1200)]
Q, Y = rd(fn), rd("ya.bin"); S = sys.argv[5].split(",")
O = {}; lock = threading.Lock(); ctr = [os.getpid() % 100]
def run(v, p):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, 25, dev.encode()); r = ""
    def snd(b, ttl=64): s.setsockopt(0, 2, ttl); s.sendto(b, (ip, p)); time.sleep(0.01)
    for c in S[v]:
        if c in "qt":
            with lock: ctr[0] += 1; q = Q[ctr[0] % len(Q)]
            if c == "t": snd(q, 5); r += "t"; continue
            snd(q); e = time.time() + 0.3; ok = "."
            while (d := e - time.time()) > 0:
                s.settimeout(d)
                try: x = s.recv(2048)
                except OSError: break
                if x[6:14] == q[15:23]: ok = "1"
            r += ok; continue
        r += c
        if c == "w": time.sleep(10)
        elif c == "W": time.sleep(35)
        elif c == "X": time.sleep(130)
        elif c in "abcd": snd(Y[ctr[0] % len(Y)], (7, 8, 9, 12)["abcd".index(c)])
        elif c in "12345": snd(rd(f"n{c}.bin")[ctr[0] % 20])
        elif c in "yg": snd(Y[ctr[0] % len(Y)], 5 if c == "y" else 64)
        elif c == "s": snd(b"\0\1\0\0\x21\x12\xa4\x42" + os.urandom(12))
        elif c == "z": snd(b"")
        else: [snd(os.urandom(1200 if c == "L" else 100)) for _ in range(10 if c == "J" else 1)]
    O[v, p] = r
T = [threading.Thread(target=run, args=(v, p)) for v in range(len(S)) for p in P]
for t in T: t.start(); time.sleep(0.05)
for t in T: t.join()
print("#", time.strftime("%T"), dev, ip, *P)
for v in range(len(S)): print(f"{S[v]:16}", "  ".join(f"{O.get((v, p), 'сбой'):16}" for p in P))
