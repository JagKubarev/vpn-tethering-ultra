# pc.py ДАМП [адрес] [порт_от порт_до] [-v] — по каждому соединению: сколько отправлено и получено, где обрыв
import sys,struct,collections as C
f=open(sys.argv[1],'rb').read(); e='<' if f[:4] in(b'\xd4\xc3\xb2\xa1',b'\x4d\x3c\xb2\xa1') else '>'
lt=struct.unpack(e+'I',f[20:24])[0]; off={1:14,101:0,12:0,113:16,276:20,519:0}.get(lt,0)
ip=sys.argv[2] if len(sys.argv)>2 else ''; lo=int(sys.argv[3]) if len(sys.argv)>3 else 0; hi=int(sys.argv[4]) if len(sys.argv)>4 else 65535; v='-v' in sys.argv
i=24; F=C.OrderedDict(); sock=lambda b:'.'.join(map(str,b))
while i+16<=len(f):
    s,u,c,l=struct.unpack(e+'4I',f[i:i+16]); p=f[i+16+off:i+16+c]; i+=16+c
    if len(p)<40 or p[0]>>4!=4 or p[9]!=6: continue
    h=(p[0]&15)*4; tl=struct.unpack('>H',p[2:4])[0]; t=p[h:]
    sp,dp,sq,ak=struct.unpack('>HHII',t[:12]); d=(t[12]>>4)*4; fl=t[13]; win=struct.unpack('>H',t[14:16])[0]; n=tl-h-d
    sack=[];ts=None;o=20
    while o<d and o<len(t):
        k=t[o]
        if k==0:break
        if k==1:o+=1;continue
        L=t[o+1]
        if k==5: sack=[struct.unpack('>II',t[o+2+8*j:o+10+8*j]) for j in range((L-2)//8)]
        if k==8: ts=struct.unpack('>II',t[o+2:o+10])
        o+=L or 1
    out=lo<=sp<=hi and 41000<=sp<45000; k=(sp,sock(p[16:20])) if out else (dp,sock(p[12:16]))
    F.setdefault(k,[]).append((s+u/1e6,out,sq,ak,n,fl,win,p[8],sack,ts,t[d:d+8]))
for k,P in F.items():
    if (ip and k[1]!=ip) or not lo<=k[0]<=hi: continue
    t0=P[0][0]; isn=next((x[2] for x in P if x[1] and x[5]&2),None); irs=next((x[2] for x in P if not x[1] and x[5]&2),None)
    if isn is None: continue
    r=lambda a,b:(a-b-1)&0xffffffff if b is not None else -1
    I=[x for x in P if not x[1]]; O=[x for x in P if x[1]]
    gi=max([r(x[2],irs)+x[4] for x in I if x[4]>0 and r(x[2],irs)<1<<30] or [0]); ackin=max([r(x[3],isn) for x in I if x[5]&16 and r(x[3],isn)<1<<30] or [0]); goa=max([r(x[3],irs) for x in O if x[5]&16 and r(x[3],irs)<1<<30] or [0])
    li=max([x[0] for x in I] or [t0])-t0
    print('%d %-15s пришло до %d, мы подтвердили %d, нам подтвердили %d, посл. входящий %.2f с, конец %.2f с, rst вх=%d'%(k[0],k[1],gi,goa,ackin,li,P[-1][0]-t0,sum(1 for x in I if x[5]&4)))
    if v:
        for x in P: print('  %.3f %s seq %d+%d ack %d fl %02x win %d ttl %d %s %s'%(x[0]-t0,'>' if x[1] else '   <',r(x[2],isn if x[1] else irs),x[4],r(x[3],irs if x[1] else isn),x[5],x[6],x[7],['%d-%d'%(r(a,irs if x[1] else isn),r(b,irs if x[1] else isn)) for a,b in x[8]] or '',x[10].hex() if x[4]else ''))
