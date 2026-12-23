# send.py ИНТЕРФЕЙС пакеты.bin подделка.bin ПАУЗА адреса… — каждая попытка со своего порта; строка: вариант адрес датаграмм_ответа первая_длина мс
import sys,socket,struct,time,select
W,f,fk,G=sys.argv[1:4]+[float(sys.argv[4])]; R=sys.argv[5:]; b=open(f,'rb').read(); p=0; I=[]; F=open(fk,'rb').read()
while p<len(b):
    n=b[p]; v=b[p+1:p+1+n].decode(); p+=1+n; m=b[p]; p+=1; l=[]
    for _ in range(m): n=struct.unpack('>H',b[p:p+2])[0]; l.append(b[p+2:p+2+n]); p+=2+n
    I.append((v,l))
NV=len({v for v,_ in I}); Q=[]; S={}; i=0; t0=time.time(); end=t0+G*len(I)+3
while time.time()<end:
    if i<len(I) and time.time()>=t0+i*G:
        v,l=I[i]; r=R[i//NV%len(R)]; i+=1; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setsockopt(1,25,W.encode()+b'\0'); s.connect((r,443)); s.setblocking(False); S[s]=[v,r,[],time.time(),0,0]
        try:
            if v=='бол_подделка' or ':' in v:
                s.setsockopt(0,2,int(v.split(':')[1]) if ':' in v else 9)
                for _ in range(int(v.split(":")[2]) if v.count(":")>1 else 3): s.send(F)
                s.setsockopt(0,2,64)
            ms=float(v.split('@')[1])/1000 if '@' in v else 0
            for j,x in enumerate([] if v[:4]=='толь' else l):
                if j and ms: Q.append((time.time()+ms*j,s,x))
                else: s.send(x)
        except OSError as e: S[s][5]=e.errno
    for q in [q for q in Q if q[0]<=time.time()]:
        Q.remove(q)
        try: q[1].send(q[2])
        except OSError as e: S[q[1]][5]=e.errno
    for s in select.select(list(S),[],[],0.02)[0]:
        try:
            n=len(s.recv(2048)); S[s][4]=S[s][4] or time.time(); S[s][2].append(n)
        except OSError as e: S[s][5]=e.errno
for v,r,l,t,a,e in S.values(): print('P',v,r,len(l),l[0] if l else 0,int((a-t)*1000) if a else -1,'err',e)
