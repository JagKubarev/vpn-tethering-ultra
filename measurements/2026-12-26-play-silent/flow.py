# Разбор sil.pcap: молчащие соединения. python -I -X utf8 flow.py файл [адрес[:порт]] — без адреса сводка, с адресом пакеты
import struct,sys,datetime
f=open(sys.argv[1],'rb').read(); lt=struct.unpack('<I',f[20:24])[0]&0xffff; o=24; F={}
while o+16<=len(f):
    s,us,cl,ln=struct.unpack('<IIII',f[o:o+16]); d=f[o+16:o+16+cl]; o+=16+cl
    d=d[{113:16,276:20,1:14}.get(lt,0):]
    if len(d)<40 or d[0]>>4!=4 or d[9]!=6: continue
    h=(d[0]&15)*4; tl=struct.unpack('>H',d[2:4])[0]; t=d[h:]; sp,dp,sq,ak=struct.unpack('>HHII',t[:12]); th=(t[12]>>4)*4; fl=t[13]; w=struct.unpack('>H',t[14:16])[0]; n=tl-h-th
    a,b='.'.join(map(str,d[12:16])),'.'.join(map(str,d[16:20])); out=dp==443; k=(b,sp) if out else (a,dp)
    ts=None; op=t[20:th]; i=0; sack=''
    while i<len(op):
        if op[i]==0: break
        if op[i]==1: i+=1; continue
        if i+1>=len(op) or op[i+1]<2: break
        if op[i]==8: ts=struct.unpack('>II',op[i+2:i+10])
        if op[i]==5: sack='sack'
        i+=op[i+1]
    F.setdefault(k,[]).append((s+us/1e6,out,sq,ak,fl,w,n,ts,d[8],sack))
sel=sys.argv[2] if len(sys.argv)>2 else ''
hm=lambda t:datetime.datetime.fromtimestamp(t,datetime.timezone(datetime.timedelta(hours=8))).strftime('%H:%M:%S.%f')[:-3]
for k,v in sorted(F.items(),key=lambda x:x[1][0][0]):
    c0=next((p[2] for p in v if p[1] and p[4]&2 and not p[4]&16),None); s0=next((p[2] for p in v if not p[1] and p[4]&18==18),None)
    if c0 is None or s0 is None: 
        if not sel: print(hm(v[0][0]),k,'без рукопожатия в записи, пакетов',len(v))
        continue
    rc=lambda x:(x-c0)&0xffffffff; rs=lambda x:(x-s0)&0xffffffff
    if sel and sel in f'{k[0]}:{k[1]}':
        print('==',k)
        for p in v:
            print(hm(p[0]),'->' if p[1] else '   <-',('S' if p[4]&2 else '')+('F' if p[4]&1 else '')+('R' if p[4]&4 else '')+('P' if p[4]&8 else ''),'seq',(rc if p[1] else rs)(p[2]),'ack',(rs if p[1] else rc)(p[3]) if p[4]&16 else '-','дл',p[6],'окно',p[5],'ttl',p[8],p[9],'ts',p[7][0] if p[7] else '-')
    elif not sel:
        big=1<<28; cs=max([rc(p[2])+p[6] for p in v if p[1] and rc(p[2])<big and p[8]>40] or [0]); ca=max([rc(p[3]) for p in v if not p[1] and p[4]&16 and rc(p[3])<big] or [0])
        got=max([rs(p[2])+p[6] for p in v if not p[1] and p[6] and rs(p[2])<big] or [0]); adv=max([rs(p[2]) for p in v if not p[1] and rs(p[2])<big] or [0])
        lastd=max([p[0] for p in v if not p[1] and p[6]] or [v[0][0]])
        print(hm(v[0][0]),f'{k[0]}:{k[1]}'.ljust(22),f'длит {v[-1][0]-v[0][0]:5.1f} отпр {cs} подтв {ca} получ {got} сервер_seq {adv} хвост тишины {v[-1][0]-lastd:4.1f}','RST' if any(p[4]&4 for p in v) else '')
