import struct,sys,collections,time
for f in sys.argv[1:]:
    b=open(f,'rb').read(); lt=struct.unpack('<I',b[20:24])[0]; o=24; K=collections.OrderedDict()
    while o+16<=len(b):
        s,us,cl,ln=struct.unpack('<IIII',b[o:o+16]); p=b[o+16:o+16+cl]; o+=16+cl; t=s+us/1e6
        p={113:p[16:],1:p[14:]}.get(lt,p)
        if len(p)<40 or p[0]>>4!=4 or p[9]!=6: continue
        ih=(p[0]&15)*4; src='.'.join(map(str,p[12:16])); dst='.'.join(map(str,p[16:20])); sp,dp,seq=struct.unpack('>HHI',p[ih:ih+8]); th=(p[ih+12]>>4)*4; fl=p[ih+13]
        L=struct.unpack('>H',p[2:4])[0]-ih-th; d=p[ih+th:]
        c=dp in(443,5222,80); k=(dst,dp,sp) if c else (src,sp,dp)
        x=K.setdefault(k,dict(t=t,up=0,dn=0,out=[],ra=None,la=None,r='',syn=0,sa=0))
        if fl&2: x['syn' if c else 'sa']+=1
        if fl&4: x['r']+= 'R' if c else 'r'
        if L>0:
            if c: x['up']+=L; x['out'].append((t,seq,L,d[:14]))
            else:
                x['dn']+=L; x['ra']=x['ra'] or t; x['la']=t
    print('--',f[-8:],'тип',lt,'потоков',len(K))
    for k,x in K.items():
        if x['t']<1798218385: continue
        fb=[(q[3],q[2]) for q in x['out'][:4]]; tls=bool(fb) and any(q[0][:1]==b'\x16' for q in fb)
        if tls and x['dn']>0 and k[1]==443 and '-a' not in sys.argv: x['tls']=1
        print(time.strftime('%H:%M:%S',time.gmtime(x['t']+28800)),f"{k[0]}:{k[1]}",'syn',x['syn'],'sa',x['sa'],'к_серв',x['up'],'от_серв',x['dn'],'жило %.0f'%((x['la'] or x['t'])-x['t']),x['r'][:3],'TLS' if tls else ' | '.join(a.hex()+f"({n})" for a,n in fb))
