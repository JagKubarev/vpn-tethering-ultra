# соединения малого окна: каждый запрос клиента (>90 Б) — с каким окном ушёл и ответил ли сервер за 1,9 с
import sys,struct,collections as C,ipaddress
d=open(sys.argv[1],'rb').read(); link=struct.unpack('<I',d[20:24])[0]; off={1:14,101:0,12:0,113:16,276:20}.get(link,0); o=24; F={}
while o+16<=len(d):
    ts,us,cl,ol=struct.unpack('<IIII',d[o:o+16]); p=d[o+16+off:o+16+cl]; o+=16+cl
    if len(p)<40 or p[0]>>4!=4 or p[9]!=6: continue
    h=(p[0]&15)*4; tl=struct.unpack('>H',p[2:4])[0]; t=p[h:]; sp,dp,sq,ak=struct.unpack('>HHII',t[:12]); th=(t[12]>>4)*4; win=struct.unpack('>H',t[14:16])[0]; out=dp==443
    F.setdefault((p[16:20],sp) if out else (p[12:16],dp),[]).append((ts+us/1e6,out,sq,ak,t[13],win,tl-h-th,t[20:th],t[th:th+3].hex()))
L={}; R=C.Counter(); te=max(v[-1][0] for v in F.values())
for k,v in F.items():
    syn=next((x for x in v if x[1] and x[4]&2),None); sa=next((x for x in v if not x[1] and x[4]&18==18),None)
    if not syn or not sa: continue
    m='малое' if b'\x03\x03\x01' in syn[7] else 'обычное'; b=(sa[2]+1)&0xffffffff; seen=set(); nr=0; prev=None; fin=False
    for i,x in enumerate(v):
        ra=(x[3]-b)&0xffffffff
        if not(x[1] and x[6]>0 and 1000<ra<1<<28) or x[2] in seen: continue
        seen.add(x[2])
        if x[6]<=90 and nr==0: fin=x[0]; continue
        if prev and prev[3]==x[3]: continue      # продолжение того же запроса
        prev=x; nr+=1
        if te-x[0]<2: continue
        cut=next((y[0] for y in v if y[1] and y[4]&4 and y[0]>x[0]),1e18)
        a=[y for y in v if not y[1] and y[6]>0 and y[0]>x[0] and ((y[2]-x[3])&0xffffffff)<1<<28]
        r='ответил' if a and a[0][0]-x[0]<1.9 else 'МОЛЧИТ' if cut-x[0]>1.5 else 'закрыто раньше'
        key=(m,'запрос 1' if nr==1 else 'запрос 2+ до 32К' if ra<32768 else 'запрос 2+ дальше','после паузы' if nr==1 and fin and x[0]-fin>.05 else 'сразу' if nr==1 else '','окно %s'%(x[5] if x[5]<9 else 'полное'),r); R[key]+=1; L.setdefault((m,key[1],key[3]),[]).append(a[0][0]-x[0]) if r=='ответил' else None
        if r=='МОЛЧИТ': print(ipaddress.ip_address(k[0]),key,'через %.2f с после конца рукопожатия'%(x[0]-fin if fin else -1),'байт от сервера до запроса',ra)
for x in sorted(R.items()): print(x)
for k,v in sorted(L.items()): v.sort(); print('ответ через, медиана / 90 %',k,'%.2f / %.2f'%(v[len(v)//2],v[int(len(v)*.9)]))
