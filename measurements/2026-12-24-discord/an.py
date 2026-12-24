# an.py КАТАЛОГ — по каждому соединению приложения: имя, SYN, первый ответ на ClientHello, байты, тишина, повторы
import sys,struct,collections,re
d=sys.argv[1]; P=set()
for l in open(d+'/ports',encoding='utf8',errors='ignore'):
    f=l.split()
    if len(f)==3: P.add((f[0],int(f[1].rsplit(':',1)[1]),f[2].rsplit(':',1)[0]))
b=open(d+'/a.pcap','rb').read(); lt=struct.unpack('<I',b[20:24])[0]; ns=b[:4]==b'\x4d\x3c\xb2\xa1'; o=24; F={}; dns={}; T0=None
def ip(x): return '.'.join(map(str,x))
def dn(m,i):
    r=[]; e=None
    while m[i]:
        if m[i]&192==192: e=e or i+2; i=(m[i]&63)<<8|m[i+1]; continue
        r.append(m[i+1:i+1+m[i]].decode('latin1')); i+=1+m[i]
    return '.'.join(r),e or i+1
def sni(x):
    for m in re.finditer(rb'\0\0(..)(..)\0(..)([a-z0-9.\-]{4,80})',x,re.S):
        n=int.from_bytes(m[3],'big')
        if n<=len(m[4]) and int.from_bytes(m[2],'big')==n+3: return m[4][:n].decode()
while o+16<=len(b):
    s,u,c,L=struct.unpack('<IIII',b[o:o+16]); t=s+u/(1e9 if ns else 1e6); p=b[o+16:o+16+c]; o+=16+c
    if lt==1: p=p[14:]
    elif lt==113: p=p[16:]
    elif lt==276: p=p[20:]
    if len(p)<28 or p[0]>>4!=4: continue
    T0=T0 or t; h=(p[0]&15)*4; tot=int.from_bytes(p[2:4],'big'); S,D=ip(p[12:16]),ip(p[16:20]); a,z=struct.unpack('>HH',p[h:h+4]); pr={6:'tcp',17:'udp'}.get(p[9])
    if not pr: continue
    out=(z in(443,80,53) and a>1023) or (pr=='udp' and a not in(443,80,53) and S.startswith('10.')); k=(pr,a,D) if out else (pr,z,S)
    if 53 in(a,z): continue
    f=F.setdefault(k,dict(ev=[],seg={},isn=None,names=collections.Counter()))
    if pr=='tcp':
        q,ak=struct.unpack('>II',p[h+4:h+12]); th=(p[h+12]>>4)*4; fl=p[h+13]; n=tot-h-th; f['ev'].append((t-T0,out,fl,q,ak,n));
        if out and fl&2: f['isn']=q
        if out and n>0 and f['isn'] is not None:
            r=(q-f['isn']-1)&0xffffffff
            if r<4000: f['seg'].setdefault(r,[]).append(p[h+th:])
    else: f['ev'].append((t-T0,out,0,0,0,tot-h-8))
BY=len(sys.argv)>2  # второй аргумент: приложение идёт через AdGuard — узнавать по адресам серверов, а не по портам
A={x[2] for x in P}
R=[]
for k,f in F.items():
    if k not in P and not (BY and k[2] in A): continue
    e=f['ev']; tcp=k[0]=='tcp'; nm='?'
    if tcp:
        x=bytearray(4000)
        for r in sorted(f['seg']):
            for y in f['seg'][r][-1:]: x[r:r+len(y)]=y
        nm=sni(bytes(x)) or '?'
    g=dict(k=k,nm=nm,t0=e[0][0],syn=None,first=None,down=sum(v[5] for v in e if not v[1]),up=sum(v[5] for v in e if v[1]),rst=sum(1 for v in e if not v[1] and v[2]&4),old=tcp and not any(v[1] and v[2]&2 for v in e))
    if tcp and not g['old']:
        s=[v[0] for v in e if v[1] and v[2]&2]; a=[v[0] for v in e if not v[1] and v[2]&18==18]; g['nsyn']=len(s)
        if a: g['syn']=a[0]-s[0]
    u=[v[0] for v in e if v[1] and v[5]>0]; r=[v[0] for v in e if not v[1] and v[5]>0]
    if u: g['ch']=u[0]; g['first']=next((x-u[0] for x in r if x>u[0]),None)
    # тишина: данные приложения ушли, а от сервера за это время ничего (кроме конца записи)
    m=0; w=None; at=0
    for v in e:
        if v[1] and v[5]>0: w=w or v[0]
        elif not v[1] and (v[5]>0 or not tcp or v[2]&16):
            if w and v[0]-w>m: m=v[0]-w; at=w
            w=None
    g['gap']=m; g['gat']=at; g['open']=w; g['last']=e[-1][0]; R.append(g)
R.sort(key=lambda g:g['t0']); end=max(v[0] for f in F.values() for v in f['ev'])
H=collections.defaultdict(list)
for g in R: H[(g['nm'] if g['nm']!='?' else '')+' '+g['k'][2]+' '+g['k'][0]].append(g)
ms=lambda v:'—' if v is None else f'{v*1000:.0f}'
print(f'запись {end:.0f} с, соединений приложения {len(R)}, пришло {sum(g["down"] for g in R)/1e6:.1f} МБ')
for n,G in sorted(H.items(),key=lambda x:-sum(g['down'] for g in x[1])):
    N=[g for g in G if not g['old']]; na=[g for g in N if g['first'] is None]
    print(f"{n:62} соед {len(G):2} без ответа {len(na)} | SYN {'/'.join(ms(g['syn']) for g in N[:4])} | ответ {'/'.join(ms(g['first']) for g in N[:4])} | {sum(g['down'] for g in G)/1e3:.0f} КБ | худшая тишина {max(g['gap'] for g in G):.1f} с | RST {sum(g['rst'] for g in G)}")
