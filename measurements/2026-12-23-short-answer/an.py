# an.py каталог — каждый разрыв «запрос без ответа» из журнала против пакетов: ответил ли сервер после последнего запроса
import sys,struct,re,glob,collections,time,os
D=sys.argv[1]; V=len(sys.argv)>2
F=collections.defaultdict(list); first=last=None
for f in sorted(glob.glob(D+'/sa.pcap*')):
    b=open(f,'rb').read(); e='<' if b[:4]==b'\xd4\xc3\xb2\xa1' else '>'; p=24
    while p+16<=len(b):
        s,u,c,o=struct.unpack(e+'IIII',b[p:p+16]); d=b[p+16:p+16+c]; p+=16+c
        if len(d)<60 or d[0:2]!=b'\x08\x00': continue
        ifi=struct.unpack('>I',d[4:8])[0]; ip=d[20:]
        if ip[0]>>4!=4 or ip[9]!=6: continue
        h=(ip[0]&15)*4; tl=struct.unpack('>H',ip[2:4])[0]; t=ip[h:]
        if len(t)<20: continue
        sp,dp,sq,ak=struct.unpack('>HHII',t[:12]); th=(t[12]>>4)*4; n=tl-h-th; fl=t[13]; pl=t[th:]
        a='.'.join(map(str,ip[12:16])); z='.'.join(map(str,ip[16:20])); ts=s+u/1e6
        first=first or ts; last=ts
        out=dp==443; k=(a,sp,z) if out else (z,dp,a)
        F[k].append((ts,out,n,fl,sq,ak,ip[8],pl[:5],ifi))
day=time.localtime(first); base=time.mktime((day.tm_year,day.tm_mon,day.tm_mday,0,0,0,0,0,-1))
def hm(t): return time.strftime('%H:%M:%S',time.localtime(t))+f'.{int(t%1*10)}'
print('запись',hm(first),'—',hm(last),'потоков',len(F))
kill=[]
for l in open(D+'/run.log',encoding='utf-8',errors='replace'):
    m=re.match(r'\[(\d+):(\d+):(\d+)\] YouTube: ([\d.]+) — (запрос без ответа|запрос подтверждён|видео замолчало|простаивающее)(.*)',l)
    if m:
        T=base+int(m[1])*3600+int(m[2])*60+int(m[3])
        if first<=T<=last+3: kill.append((T,m[4],m[5],m[6]))
print('разрывов в журнале за запись',len(kill))
used=set(); C=collections.Counter()
def tl(k):   # строка событий: > клиент, < сервер, только новые данные; время от первого пакета
    ev=F[k]; t0=ev[0][0]; hs=0; hc=None; r=[]; isn=None
    for ts,out,n,fl,sq,ak,ttl,pl,i in ev:
        if fl&2 and out: isn=sq; continue
        if fl&4: r.append((ts,'R' if out else 'r',0)); continue
        if fl&1: r.append((ts,'F' if out else 'f',0))
        if n<=0: continue
        rel=(sq-(isn or sq))&0xffffffff
        if out:
            if isn is not None and rel>1<<30: continue      # подделка со сдвигом seq
            r.append((ts,'>',n))
        else: r.append((ts,'<',n))
    return t0,r
for T,ip,kind,rest in kill:
    c=[k for k in F if k[2]==ip and k not in used and any(o and f&4 and -4<=ts-T<=3 for ts,o,n,f,*_ in F[k])]
    if not c: C['поток не найден']+=1; print(hm(T),ip,kind,'поток не найден'); continue
    m=re.search(r'от сервера (\d+)',rest); B=int(m[1]) if m else 0
    def err(k):
        s=sum(1 for e in F[k] if not e[1]); y=sum(e[2]+52 for e in F[k] if not e[1]); return abs(y-B)
    k=min(c,key=err); used.add(k); t0,r=tl(k)
    rst=min(ts for ts,o,n,f,*_ in F[k] if o and f&4 and -4<=ts-T<=3)
    dat=[x for x in r if x[1] in '<>' and x[0]<rst]
    # последний запрос — последняя пачка клиента; ответ — данные сервера после неё
    lc=max((x[0] for x in dat if x[1]=='>'),default=0); ls=max((x[0] for x in dat if x[1]=='<'),default=0)
    g=[]
    for ts,w,n in dat:
        if g and g[-1][1]==w and ts-g[-1][3]<1.0: g[-1][2]+=n; g[-1][3]=ts
        else: g.append([ts,w,n,ts])
    v='ОТВЕТИЛ' if ls>lc else 'молчал'
    C[v]+=1
    print(hm(T),ip,v,'| от сервера',B,'|',' '.join(f'{w}{n}@{ts-t0:.2f}' for ts,w,n,_ in g),f'R@{rst-t0:.2f}')
print(dict(C))
