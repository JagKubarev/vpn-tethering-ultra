# Гонка QUIC (проба): 127.0.0.1:(21000+i) -> стойка i. Пакеты клиента до первого ответа уходят с K портов, дальше — с ответившего.
import socket,select,sys,time
dev=sys.argv[1].encode(); K=int(sys.argv[2]); racks=sys.argv[3:]
L={}; S={}; C={}
for i,r in enumerate(racks):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('127.0.0.1',21000+i)); L[s]=r
end=time.time()+40
while time.time()<end:
    for s in select.select(list(L)+list(S),[],[],1)[0]:
        try:
            if s in L:
                b,a=s.recvfrom(2048); k=(s,a)
                if k not in C:
                    v=[]
                    for _ in range(K):
                        o=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); o.setsockopt(socket.SOL_SOCKET,25,dev); o.connect((L[s],443)); S[o]=k; v.append(o)
                    C[k]=[v,None,time.time()]
                c=C[k]
                for o in ([c[1]] if c[1] else c[0]):
                    try: o.send(b)
                    except OSError: pass
            else:
                b=s.recv(2048); k=S[s]; c=C[k]
                if c[1] is None:
                    c[1]=s; print('R',L[k[0]],'порт №',c[0].index(s)+1,'за %d мс'%((time.time()-c[2])*1000),flush=True)
                if c[1] is s: k[0].sendto(b,k[1])
        except OSError: pass
