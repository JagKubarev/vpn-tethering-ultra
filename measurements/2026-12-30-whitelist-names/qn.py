# qn.py ИНТЕРФЕЙС IP ПОРТ — на каждое имя один поток из 16 QUIC Initial, 8 в секунду: сколько пакетов получили ответ. Предел 5 — имя фильтру незнакомо
import socket,sys,select,time
dev,ip,port=sys.argv[1],sys.argv[2],int(sys.argv[3]); ns=open("q.txt").read().split(); B=open("q.bin","rb").read()
S=[]
for i,n in enumerate(ns):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setsockopt(1,25,dev.encode()); s.setblocking(False); S.append(s)
got=[set() for _ in ns]; dc={}
def rx(t):
    e=time.time()+t
    while True:
        r,_,_=select.select(S,[],[],max(0,e-time.time()))
        for s in r:
            try: d=s.recv(2048)
            except OSError: continue
            i=S.index(s); got[i].add(d[6:6+d[5]])   # DCID ответа = SCID нашего пакета
        if time.time()>=e: break
G=4; cur=0
for g in range(0,len(ns),14):                       # группами: иначе 55 имён х 1200 Б разом забили бы канал
    for k in range(16):
        for i in range(g,min(g+14,len(ns))):
            try: S[i].sendto(B[(i*16+k)*1200:(i*16+k+1)*1200],(ip,port))
            except OSError: pass
            rx(0.009)
    rx(0.8)
print("#",time.strftime("%T"),ip,port); print(" ".join(f"{n}:{len(x)}" for n,x in zip(ns,got)))
