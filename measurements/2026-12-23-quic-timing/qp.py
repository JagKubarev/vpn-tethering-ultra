# qp.py ИНТЕРФЕЙС ИНИТ.bin ПОДДЕЛКА.bin КРУГОВ ПАУЗА ВАРИАНТЫ СТОЙКИ… — ответит ли стойка на настоящий QUIC Initial (первая ступень).
# Подделку шлём сами с того же порта перед настоящим. Вариант: порты_какDCID_шагмс_задержкамс_размер, например 1s_0_0_0, 8d_40_0_0, 8s_r150_0_0
# (s — всем портам один Initial, d — каждому свой; rN — случайный шаг 0..N; задержка между подделкой и настоящим, x — без подделки)
import sys,socket,time,random,select,struct
W,ini,fk,N,GAP=sys.argv[1],sys.argv[2],sys.argv[3],int(sys.argv[4]),float(sys.argv[5]); V=sys.argv[6].split(','); R=sys.argv[7:]
def load(f):
    b=open(f,'rb').read(); o=[]; p=0
    while p<len(b): n=struct.unpack('>H',b[p:p+2])[0]; o.append(b[p+2:p+2+n]); p+=2+n
    return o
# каждый Initial — один раз за всё время: стойка помнит номера соединений. Размер 2 — ClientHello в двух датаграммах
I=load(ini+'/one.bin'); I2=load(ini+'/two.bin'); PS=ini+'/pos'
try: ii=int(open(PS).read())
except Exception: ii=0
F=open(fk,'rb').read(); q=[]; info={}; t0=time.time()+0.6; T=t0
for k in range(N):
    for r in R:
        vs=V[:]; random.shuffle(vs)
        for j,v in enumerate(vs):
            a,st,dl,sz=v.split('_'); n=int(a[:-1]); at=T+j*0.03; base=ii; ii+=1
            for m in range(n):
                u=base if a[-1]=='s' or not m else ii; ii+= a[-1]=='d' and m>0; d=I[u]; d2=None
                if m: at+= random.random()*int(st[1:])/1000 if st[0]=='r' else int(st)/1000
                s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setsockopt(1,25,W.encode()+b'\0'); s.setblocking(False); s.connect((r,443))
                info[s]=[k,v,r,m,0,0,0]; z=int(sz)
                if z==2: d,d2=I2[2*u],I2[2*u+1]; z=0
                if z>len(d): d=d+random.randbytes(z-len(d))
                if dl!='x':
                    for _ in range(3): q.append((at,s,F))
                    q.append((at+int(dl)/1000+1e-6,s,d))
                    if d2: q.append((at+int(dl)/1000+2e-6,s,d2))
                else:
                    q.append((at,s,d))
                    if d2: q.append((at+1e-6,s,d2))
        T+=GAP
open(PS,'w').write(str(ii)); q.sort(key=lambda x:x[0]); err=0; end=q[-1][0]+2.5; ep=select.epoll(); fd={}
for s in info: ep.register(s,1); fd[s.fileno()]=s
i=0
while time.time()<end:
    t=time.time()
    while i<len(q) and q[i][0]<=t:
        _,s,d=q[i]; i+=1
        try: s.send(d); info[s][4]=time.time()
        except OSError as e: err+=1; last=e
    for f,_ in ep.poll(max(0,min(0.05,(q[i][0]-time.time()) if i<len(q) else 0.05))):
        s=fd[f]
        try:
            while 1:
                n=len(s.recv(2048)); x=info[s]
                if not x[5]: x[5]=time.time()
                x[6]+=n
        except OSError: pass
print('# использовано Initial',ii,'из',len(I),'ошибок отправки',err,last if err else '')
for x in info.values(): print('P',x[0],x[1],x[2],x[3],int((x[5]-x[4])*1000) if x[5] else -1,x[6])
