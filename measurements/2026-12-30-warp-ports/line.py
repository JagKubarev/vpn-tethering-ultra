# line.py ИНТЕРФЕЙС IP СЕКУНД ФАЙЛ_QUIC ПОРТЫ — раз в 0,5 с по QUIC Initial на каждый порт с нового сокета; строка на порт: 1 — ответ, . — тишина
import random, select, socket, sys, time
dev, ip, T, fn = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]; P = [int(x) for x in sys.argv[5].split(",")]
B = open(fn, "rb").read(); Q = [B[i:i+1200] for i in range(0, len(B), 1200)]; random.shuffle(Q); L = {}; R = {p: [] for p in P}; n = 0; t0 = time.time()
def rx(until):
    while (d := until - time.time()) > 0:
        for s in select.select(list(L), [], [], d)[0]:
            p, k = L.pop(s); R[p][k] = "1"; s.close()
print("#", time.strftime("%T"), dev, ip, flush=True)
for k in range(T * 2):
    for p in random.sample(P, len(P)):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, 25, dev.encode()); R[p].append("."); L[s] = (p, k)
        try: s.sendto(Q[n % len(Q)], (ip, p))
        except OSError: R[p][k] = "x"
        n += 1
    for s in [s for s, v in L.items() if v[1] < k - 5]: del L[s]; s.close()
    rx(t0 + (k + 1) / 2)
rx(time.time() + 2)
for p in P: r = "".join(R[p]); print(f"{p:5} {r.count('1'):3}/{len(r)} " + " ".join(r[i:i+20] for i in range(0, len(r), 20)))
