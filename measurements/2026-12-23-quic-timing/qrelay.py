# qrelay.py ИНТЕРФЕЙС КАТАЛОГ ПОДДЕЛКА.bin СЕКУНД СТОЙКИ… — 127.0.0.1:(21000 + 20*режим + стойка). Режим 0: один порт; 1: 8 портов, один Initial (как vtqrace);
# 2: разведка — 8 портов со своими Initial (свой DCID у каждого), настоящий Initial приложения — только через порт, который ответил
import sys,socket,time,select,struct
W,D,fk,LIFE=sys.argv[1].encode()+b'\0',sys.argv[2],sys.argv[3],float(sys.argv[4]); R=sys.argv[5:]; F=open(fk,'rb').read()
b=open(D+'/one.bin','rb').read(); I=[]; p=0
while p<len(b): n=struct.unpack('>H',b[p:p+2])[0]; I.append(b[p+2:p+2+n]); p+=2+n
pos=int(open(D+'/pos').read()); open(D+'/pos','w').write(str(pos+900)); x=I[0]; q=6+x[5]; PSC=x[q+1:q+1+x[q]]
ep=select.epoll(); L={}; UP={}; C={}
for m in range(3):
    for i,r in enumerate(R):
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setblocking(False); s.bind(('127.0.0.1',21000+20*m+i)); L[s.fileno()]=(s,m,r); ep.register(s,1)
def new(r,c):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setsockopt(1,25,W); s.setblocking(False); s.connect((r,443)); UP[s.fileno()]=(s,c); ep.register(s,1); c['v'].append(s)
    for _ in range(3): s.send(F)
    return s
def tx(s,d):
    try: s.send(d)
    except OSError: pass
end=time.time()+LIFE
while time.time()<end:
    for f,_ in ep.poll(1):
        try:
            if f in L:
                s,m,r=L[f]
                while 1:
                    d,a=s.recvfrom(2048); c=C.get((f,a))
                    if not c:
                        c=C[(f,a)]=dict(n=0,l=s,a=a,v=[],w=None,q=[],t=time.time(),m=m,r=r,ans=0)
                        for _ in range([1,8,8][m]):
                            u=new(r,c)
                            if m==2: tx(u,I[pos]); pos+=1
                    if c['w']: tx(c['w'],d)
                    elif m==2: c['q'].append(d)
                    else:
                        for u in c['v']: tx(u,d)
                    if not c['n']: c['n']=1; print('S',c['m'],int((time.time()-c['t'])*1000),flush=True)
            elif f in UP:
                s,c=UP[f]
                while 1:
                    d=s.recv(2048)
                    if not c['w']:
                        c['w']=s; print('R',c['m'],c['r'],'порт найден за',int((time.time()-c['t'])*1000),flush=True)
                        for d2 in c['q']: tx(s,d2)
                    if c['w'] is not s or (d[0]&0x80 and d[6:6+d[5]]==PSC): continue
                    c['l'].sendto(d,c['a'])
        except OSError: pass
