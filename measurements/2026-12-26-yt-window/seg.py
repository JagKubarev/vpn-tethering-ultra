# размер кусков сервера по MSS в SYN телефона: python seg.py файл.pcap
import sys,struct,collections as C
d=open(sys.argv[1],'rb').read(); link=struct.unpack('<I',d[20:24])[0]; o=24; F={}
off={1:14,101:0,12:0,113:16,276:20}.get(link,0)
while o+16<=len(d):
    ts,us,cl,ol=struct.unpack('<IIII',d[o:o+16]); p=d[o+16+off:o+16+cl]; o+=16+cl
    if len(p)<40 or p[0]>>4!=4 or p[9]!=6: continue
    h=(p[0]&15)*4; tl=struct.unpack('>H',p[2:4])[0]; t=p[h:]; sp,dp,sq,ak=struct.unpack('>HHII',t[:12]); th=(t[12]>>4)*4; fl=t[13]; win=struct.unpack('>H',t[14:16])[0]; n=tl-h-th
    out=dp==443; k=(p[16:20],sp) if out else (p[12:16],dp); f=F.setdefault(k,dict(mss=None,srv=[],isn=None,ws=None,thw=set()))
    if out and fl&2:
        q=t[20:th]; i=0
        while i<len(q) and q[i]:
            if q[i]==1: i+=1; continue
            if q[i]==2: f['mss']=struct.unpack('>H',q[i+2:i+4])[0]
            if q[i]==3: f['ws']=q[i+2]
            if i+1>=len(q) or q[i+1]<2: break
            i+=q[i+1]
    if not out and fl&2: f['isn']=sq+1; q=t[20:th]; f['sopt']=q.hex()
    if not out and n>0 and f['isn'] is not None: f['srv'].append(((sq-f['isn'])&0xffffffff,n,th,ts+us/1e6,t[th:th+4].hex()))
G=C.defaultdict(list)
for f in F.values(): G[(f['mss'],f['ws'])].append(f)
for k,v in sorted(G.items(),key=lambda x:str(x[0])):
    a=[f for f in v if any(r==0 for r,*_ in f['srv'])]; first=C.Counter(next(n for r,n,*_ in f['srv'] if r==0) for f in a); al=C.Counter(n for f in v for r,n,*_ in f['srv']); cnt=sorted(len(f['srv']) for f in a); syn=C.Counter(f['srv'][0][4] for f in a if f['srv'][0][0]==0)
    # потерянная голова: первое, что дошло, не с начала потока
    late=sum(1 for f in v if f['srv'] and f['srv'][0][0]!=0)
    print('MSS',k[0],'масштаб',k[1],'соединений',len(v),'с началом ответа',len(a),'первый кусок',first.most_common(4),'все куски',al.most_common(5),'пакетов ответа',cnt[len(cnt)//2] if cnt else 0,'голова потеряна, хвост пришёл',late,syn.most_common(2))
