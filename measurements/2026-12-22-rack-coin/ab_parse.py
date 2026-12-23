import struct,sys,collections,time,ipaddress,os
B=os.environ['TEMP']+'/ab/'
modes=[(int(a),b) for a,b in (l.split() for l in open(B+'modes'))]
nets=[ipaddress.ip_network(l.strip()) for l in open(B+'st') if '/' in l and l[0].isdigit()]
def rd(fn):
    d=open(B+fn,'rb').read(); e='<' if d[:4] in(b'\xd4\xc3\xb2\xa1',b'\x4d\x3c\xb2\xa1') else '>'
    lt=struct.unpack(e+'I',d[20:24])[0]; h={1:14,113:16,276:20}.get(lt,0); o=24
    while o+16<=len(d):
        s,u,c,l=struct.unpack(e+'IIII',d[o:o+16]); p=d[o+16+h:o+16+c]; o+=16+c
        if len(p)<40 or p[0]>>4!=4: continue
        il=(p[0]&15)*4; t=p[il:]; tl=struct.unpack('>H',p[2:4])[0]
        sp,dp,sq,ak=struct.unpack('>HHII',t[:12]); th=(t[12]>>4)*4; out=dp==443
        yield s+u/1e6,out,(sp if out else dp),'.'.join(map(str,p[16:20] if out else p[12:16])),t[13],sq,ak,tl-il-th,t[20:th],t[th:]
F={}
for x in rd('h.pcap'):
    ts,out,pt,ip,fl,sq,ak,ln,op,pl=x; k=(pt,ip)
    if out and fl&2 and not fl&16:
        ws=None;i=0
        while i<len(op):
            if op[i]==1:i+=1;continue
            if op[i]==0 or i+1>=len(op) or op[i+1]<2:break
            if op[i]==3:ws=op[i+2]
            i+=op[i+1]
        if k in F and F[k]['isn']!=sq: F[(k,F[k]['t0'])]=F.pop(k)
        F.setdefault(k,dict(t0=ts,isn=sq,ws=ws,p=[],ip=ip,rs=None))
    f=F.get(k)
    if not f: continue
    if not out and fl&2: f['rs']=sq
    r=(sq-(f['isn'] if out else (f['rs'] or 0))-1)&0xffffffff
    f['p'].append((ts-f['t0'],out,fl,r,(ak-((f['rs'] or 0) if out else f['isn'])-1)&0xffffffff,ln))
T=lambda t:time.strftime('%H:%M:%S',time.gmtime(t+28800))
R=[]
for f in F.values():
    if not any(ipaddress.ip_address(f['ip']) in n for n in nets): continue
    f['mode']='race' if f['ws'] and f['ws']>1 else 'okno'
    ins=[p for p in f['p'] if not p[1] and p[5]>0]; outs=[p for p in f['p'] if p[1] and p[5]>0 and p[3]<1<<28]
    f['rx']=max([p[3]+p[5] for p in ins if p[3]<1<<30] or [0]); f['tx']=max([p[3]+p[5] for p in outs] or [0])
    f['ans']=bool(ins); f['ld']=ins[-1][0] if ins else -1
    # новые (не повтор) байты клиента после последних данных сервера
    m=0; q=None
    for p in outs:
        n=p[3]+p[5]
        if n>m:
            if p[0]>f['ld'] and n-m>0: q=q or [p[0],0]; q[1]+=n-m
            m=n
    f['q']=q; f['ack']=max([p[4] for p in f['p'] if not p[1] and p[2]&16 and p[4]<1<<28] or [0])
    f['li']=max([p[0] for p in f['p'] if not p[1]] or [-1]); f['end']=next((p[0] for p in f['p'] if p[2]&5 and p[1]),f['p'][-1][0]); f['srvend']=any(p[2]&5 for p in f['p'] if not p[1])
    R.append(f)
R.sort(key=lambda f:f['t0'])
if __name__=='__main__':
    S=collections.defaultdict(collections.Counter)
    for f in R:
        s=S[f['mode']]; s['tcp']+=1
        if not f['ans']: s['без ответа']+=1; continue
        s['ответ']+=1; s['rxMB']+=f['rx']/1e6
        dead=f['q'] and f['q'][1]>80 and f['end']-f['q'][0]>=1.0 and not f['srvend']
        f['dead']=dead
        if dead: s['заглохло']+=1; s['подтв' if f['ack']>=f['tx'] else 'неподтв']+=1
        if f['rx']>300000: s['>300К']+=1
    for m in S: print(m,{k:(round(v,1)) for k,v in S[m].items()})
    print(len(R))
    for f in R:
        if f['ans']: print(T(f['t0']),f['mode'],f['ip'],'rx',f['rx'],'tx',f['tx'],'ack',f['ack'],'посл.данные +%.1f'%f['ld'],'запрос '+('+%.1f %dБ'%tuple(f['q']) if f['q'] else '-'),'посл.вход +%.1f'%f['li'],'конец +%.1f'%f['end'],'ЗАГЛОХ' if f['dead'] else '')
