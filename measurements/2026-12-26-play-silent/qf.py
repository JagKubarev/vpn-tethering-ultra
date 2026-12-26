# Соединения с серверами Google по записи tcpdump: когда начались, первый ответ, сколько принято. Файлы qrc.pcap и qrd.pcap — в папке P.
import struct,re,datetime
import sys
P=sys.argv[1]+'/'
F={}
def rd(f):
    b=open(P+f,'rb').read(); lt=struct.unpack('<I',b[20:24])[0]; o=24
    ns=b[:4]==b'\x4d\x3c\xb2\xa1'
    while o+16<=len(b):
        s,u,c,l=struct.unpack('<IIII',b[o:o+16]); p=b[o+16:o+16+c]; o+=16+c
        if lt==1: p=p[14:]
        elif lt==113: p=p[16:]
        elif lt==276: p=p[20:]
        if len(p)<28 or p[0]>>4!=4: continue
        h=(p[0]&15)*4; t=s+u/(1e9 if ns else 1e6); L=struct.unpack('>H',p[2:4])[0]; sp,dp=struct.unpack('>HH',p[h:h+4])
        a='.'.join(map(str,p[12:16])); d='.'.join(map(str,p[16:20])); pr=p[9]
        out=dp==443; k=(pr,d if out else a,sp if out else dp)
        x=F.setdefault(k,dict(t=t,out=0,inn=0,first=None,synack=None,big=0,last=t,sni=None,req=None))
        x['t']=min(x['t'],t); x['last']=max(x['last'],t)
        if pr==6:
            th=(p[h+12]>>4)*4; n=L-h-th
            if not out and p[h+13]&18==18: x['synack']=t
            if not out and n>0 and (x['first'] is None or t<x['first']): x['first']=t
            if out and n>0:
                m=re.search(rb'(r+\d*-*[a-z0-9.-]*\.gvt1\.com|[a-z0-9-]+\.(?:c\.pack\.google|googlevideo|play\.googleapis)\.com)',p[h+th:])
                if m: x['sni']=m[1].decode()
        else:
            n=L-h-8
            if not out and n>0 and (x['first'] is None or t<x['first']): x['first']=t
        x['out' if out else 'inn']+=max(n,0)
rd('qrc.pcap'); rd('qrd.pcap')
for k,x in sorted(F.items(),key=lambda q:q[1]['t']):
    if k[0]==17 and x['inn']<3000 and x['out']<6000: continue
    f=lambda v:'-' if v is None else '%.2f'%(v-x['t'])
    print(datetime.datetime.fromtimestamp(x['t']).strftime('%M:%S.%f')[:9],'TCP ' if k[0]==6 else 'QUIC',k[1],k[2],'synack',f(x['synack']),'данные',f(x['first']),'длит %.1f'%(x['last']-x['t']),'принято %.2f МБ'%(x['inn']/1e6),x['sni'] or '')
