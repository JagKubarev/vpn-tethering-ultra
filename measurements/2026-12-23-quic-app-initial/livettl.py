# livettl.py запись.pcap… — подделки QUIC модуля в живой записи: TTL и ответил ли сервер (≥3 датаграмм), по сетям и TTL. Длины — по заголовкам, snaplen любой
import sys,struct,collections
C={}
for fn in sys.argv[1:]:
    d=open(fn,'rb').read(); h={1:14,113:16,276:20,12:0,101:0}[struct.unpack('<I',d[20:24])[0]&0xffff]; o=24; f0=fn
    while o+16<=len(d):
        c=struct.unpack('<I',d[o+8:o+12])[0]; p=d[o+16+h:o+16+c]; o+=16+c
        if len(p)<40 or p[0]>>4!=4 or p[9]!=17: continue
        q=(p[0]&15)*4; sp,dp,L=struct.unpack('>HHH',p[q:q+6]); L-=8
        if dp==443: k=(f0,p[12:16],sp,p[16:20]); e=C.setdefault(k,[[],0,0,0]); b=p[q+8:]
        elif sp==443:
            k=(f0,p[16:20],dp,p[12:16])
            if k in C: C[k][1]+=1; C[k][2]+=L
            continue
        else: continue
        if p[8]<60 and b and b[0]&0x80: e[0].append(p[8])
        elif b and b[0]&0x80: e[3]+=1
T=collections.defaultdict(lambda:[0,0]); A=collections.defaultdict(lambda:[0,0,set()])
for (f,_,sp,ip),(t,n,by,own) in C.items():
    if not own: continue
    g='кэш МТС' if ip[:2]==b'\xd4\xbc' else 'Google'; k=(g,'/'.join(map(str,sorted(set(t)))) or 'без подделки'); T[k][0]+=1; T[k][1]+=n>2
    a=A[(g,'.'.join(map(str,ip)))]; a[0]+=1; a[1]+=n>2; a[2]|=set(t)
for k,v in sorted(T.items()): print(k[0],'TTL',k[1],f'ответили {v[1]}/{v[0]}')
print('хуже всего:',*(f"{k[1]} TTL {sorted(v[2])} {v[1]}/{v[0]}" for k,v in sorted(A.items(),key=lambda x:x[1][1]/x[1][0])[:16] if v[1]<v[0]),sep='\n  ')
