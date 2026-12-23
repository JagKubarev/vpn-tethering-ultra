# api.py каталог — TCP/UDP 443 телефона: запросы (пачка данных клиента) без ответа сервера дольше 1,5 с, по адресам; сводка по серверам
import sys,struct,socket,collections
D=sys.argv[1]; b=open(D+'/c.pcap','rb').read(); lt=struct.unpack('<I',b[20:24])[0]; p=24; off={1:14,113:16,276:20,101:0,12:0}[lt]; F=collections.defaultdict(list)
sw=[(float(l.split()[1]),l.split()[2]) for l in open(D+'/marks') if l[0]=='S']; me=None; cnt=collections.Counter()
while p+16<=len(b):
    s,u,c,n=struct.unpack('<IIII',b[p:p+16]); d=b[p+16+off:p+16+c]; p+=16+c
    if len(d)<28 or d[0]>>4!=4: continue
    h=(d[0]&15)*4; tl=struct.unpack('>H',d[2:4])[0]; a,z=socket.inet_ntoa(d[12:16]),socket.inet_ntoa(d[16:20]); sp,dp=struct.unpack('>HH',d[h:h+4]); o=dp==443; ts=s+u/1e6
    k=(d[9],sp if o else dp,z if o else a)
    if d[9]==6: th=(d[h+12]>>4)*4; F[k].append((ts,o,tl-h-th,d[h+13],struct.unpack('>I',d[h+4:h+8])[0],d[8]))
    elif d[9]==17: F[k].append((ts,o,tl-h-8,0,0,d[8]))
G=('142.25','172.217','173.194','74.125','192.178','216.58','216.239','209.85','64.233','108.177','188.170','35.','34.','130.211','107.178','142.251')
def at(t):
    r=[n for x,n in sw if x<=t]; return f"#{r[-1]}+{t-[x for x,n in sw if x<=t][-1]:.1f}" if r else '-'
print('адрес             прот  соед  без данных от сервера  принято КБ')
S=collections.defaultdict(lambda:[0,0,0])
for k,e in F.items():
    if not k[2].startswith(G): continue
    x=S[(k[2],k[0])]; x[0]+=1; rx=sum(n for _,o,n,*_ in e if not o and n>0); x[1]+=rx==0; x[2]+=rx
for (a,pr),x in sorted(S.items(),key=lambda q:-q[1][0])[:45]: print(f"{a:17} {'tcp' if pr==6 else 'udp'} {x[0]:5} {x[1]:5} {x[2]//1024:8}")
print('--- молчание дольше 1,5 с после данных клиента')
R=[]
for k,e in F.items():
    if not k[2].startswith(G): continue
    lastrx=None; pend=None; sz=0; first=e[0][0]; got=0; seen=set()
    for ts,o,n,fl,sq,ttl in e+[(e[-1][0]+0.001,False,1,0,0,0)]:
        if o and n>(1 if k[0]==6 else 60):
            if k[0]==6 and sq in seen: continue
            seen.add(sq)
            if pend is None: pend=ts; sz=0; idle=ts-(lastrx or ts)
            sz+=n
        elif not o and n>0:
            if pend is not None and ts-pend>1.5: R.append((pend,at(pend),k[2],'tcp' if k[0]==6 else 'udp',k[1],f'клиент {sz} Б',f'ждал {ts-pend:.1f} с'+(' (до конца)' if ts>e[-1][0] else ''),f'до того простой {idle:.0f} с, принято {got//1024} КБ'))
            pend=None; lastrx=ts; got+=n
for r in sorted(R): print(*r[1:],sep='  ')
