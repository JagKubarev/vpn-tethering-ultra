# frag.py ДАМП — сколько IP-фрагментов ушло и на сколько пакетов; дальнейшее подтверждение сервера по портам
import struct,sys,collections as C
d=open(sys.argv[1],'rb').read(); lt=struct.unpack('<I',d[20:24])[0]; p=24; F=C.defaultdict(list); A=C.defaultdict(int); I={}
while p+16<=len(d):
    ts,us,n,_=struct.unpack('<4I',d[p:p+16]); b=d[p+16:p+16+n]; p+=16+n
    b=b[{1:14,113:16,276:20}.get(lt,0):]
    if len(b)<20 or b[0]>>4!=4: continue
    dst='.'.join(map(str,b[16:20])); src='.'.join(map(str,b[12:16])); off=struct.unpack('>H',b[6:8])[0]; idn=struct.unpack('>H',b[4:6])[0]
    if off&0x3fff: F[(dst,idn)].append(struct.unpack('>H',b[2:4])[0]-20)
    h=(b[0]&15)*4
    if off&0x1fff==0 and len(b)>=h+20:
        sp,dp,sq,ak=struct.unpack('>HHII',b[h:h+12])
        if dp==443 and b[h+13]&2: I[sp]=(sq,dst)
        if sp==443 and dp in I: A[dp]=max(A[dp],(ak-I[dp][0]-1)&0xffffffff if (ak-I[dp][0])&0xffffffff<1<<20 else 0)
c=C.Counter((k[0],max(v),len(v)) for k,v in F.items())
print('канал',lt); [print(k[0],'кусок',k[1],'кусков в пакете',k[2],'пакетов',n) for k,n in sorted(c.items())]
g=C.defaultdict(list)
for sp,a in sorted(A.items()): g[(I[sp][1],(sp-41000)//1000)].append(a)
for k,v in sorted(g.items()): print(k[0],'дорожка',k[1],'подтверждено',sorted(C.Counter(v).items()))
