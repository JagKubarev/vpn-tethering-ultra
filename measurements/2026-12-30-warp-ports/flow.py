# flow.py ИНТЕРФЕЙС IP ФАЙЛ_QUIC ПОРТЫ N — N разных QUIC Initial подряд (раз в 0,25 с) с одного сокета на порт: на каком пакете поток глохнет
import socket, sys, threading, time
dev, ip, fn, P, N = sys.argv[1], sys.argv[2], sys.argv[3], [int(x) for x in sys.argv[4].split(",")], int(sys.argv[5])
B = open(fn, "rb").read(); Q = [B[i:i+1200] for i in range(0, len(B), 1200)]; O = {}
def run(j, p):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, 25, dev.encode()); r = ""
    for k in range(N):
        q = Q[(j * N + k) % len(Q)]; scid = q[15:23]; s.sendto(q, (ip, p)); e = time.time() + 0.25; ok = "."
        while (d := e - time.time()) > 0:
            s.settimeout(d)
            try: x = s.recv(2048)
            except OSError: break
            if x[6:14] == scid: ok = "1"
        r += ok
    O[p] = r
T = [threading.Thread(target=run, args=a) for a in enumerate(P)]; [t.start() for t in T]; [t.join() for t in T]
print("#", time.strftime("%T"), dev, ip, fn); [print(f"{p:5} {O[p]}") for p in P]
