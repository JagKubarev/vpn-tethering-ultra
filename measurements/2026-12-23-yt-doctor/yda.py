# yda.py каталог — разбор одного прогона yd.sh: старт видео по кадрам, разрывы модуля против пакетов, молчавшие запросы YouTube по видам, связь
import sys,struct,socket,collections,re,subprocess,time,os,bisect
D=sys.argv[1]; mk=[l.split() for l in open(D+'/marks',encoding='utf-8')]; sw=[(float(x[1]),x[2]) for x in mk if x[0]=='S']; info=open(D+'/info',encoding='utf-8').read(); mode=info.split()[1]
me=re.search(r'адрес ([\d.]+)',info)[1]
def pcap(f):
    b=open(f,'rb').read(); lt=struct.unpack('<I',b[20:24])[0]; of={1:14,113:16,276:20,101:0,12:0}[lt]; p=24
    while p+16<=len(b):
        s,u,c,n=struct.unpack('<IIII',b[p:p+16]); d=b[p+16+of:p+16+c]; p+=16+c
        if len(d)>=28 and d[0]>>4==4: yield s+u/1e6,d
# имена по ответам DNS
N={}
def nm(b,p,k=0):
    o=[]
    while p<len(b) and k<20:
        n=b[p]
        if n==0: return '.'.join(o),p+1
        if n>=192: return '.'.join(o+[nm(b,((n&63)<<8)|b[p+1],k+1)[0]]),p+2
        o.append(b[p+1:p+1+n].decode('latin1')); p+=n+1; k+=1
    return '.'.join(o),p
for t,d in pcap(D+'/d.pcap'):
    h=(d[0]&15)*4
    if d[9]!=17: continue
    b=d[h+8:]
    try:
        if not b[2]&128: continue
        q,an=struct.unpack('>HH',b[4:8]); p=12; name=''
        for _ in range(q): name,p=nm(b,p); p+=4
        for _ in range(an):
            _,p=nm(b,p); ty,_,_,l=struct.unpack('>HHIH',b[p:p+10]); p+=10
            if ty==1: N.setdefault(socket.inet_ntoa(b[p:p+4]),name.lower())
            p+=l
    except Exception: pass
yp=set()
for l in open(D+'/ss.txt'):
    m=re.search(r':(\d+) \S*?([\d.]+):443',l)
    if m: yp.add((int(m[1]),m[2]))
mark={}
for l in open(D+'/ct.txt'):
    m=re.search(r' (tcp|udp) .*?src=(\S+) dst=(\S+) sport=(\d+) dport=443.* mark=(\d+)',l)
    if m and m[2]==me: mark[(6 if m[1]=='tcp' else 17,int(m[4]),m[3])]=int(m[5])
G=[(socket.inet_aton(a),n) for a,n in ()]
F=collections.defaultdict(list)
for ts,d in pcap(D+'/c.pcap'):
    h=(d[0]&15)*4; tl=struct.unpack('>H',d[2:4])[0]; sp,dp=struct.unpack('>HH',d[h:h+4]); o=dp==443; ip=socket.inet_ntoa(d[16:20] if o else d[12:16]); k=(d[9],sp if o else dp,ip)
    if d[9]==6:
        sq,ak=struct.unpack('>II',d[h+4:h+12]); th=(d[h+12]>>4)*4; F[k].append((ts,o,tl-h-th,d[h+13],sq,ak))
    elif d[9]==17: F[k].append((ts,o,tl-h-8,0,0,0))
def kind(k):
    n=N.get(k[2],''); m=mark.get(k,0)
    if n.endswith('googlevideo.com') or m>>28&1: return 'видео'
    if 'googleapis' in n or n.endswith('youtube.com'): return 'API'
    if 'ytimg' in n or 'ggpht' in n or 'googleusercontent' in n: return 'картинки'
    return 'другое'
isyt=lambda k:(k[1],k[2]) in yp or kind(k) in('видео','API','картинки')
def at(t):
    r=[x for x in sw if x[0]<=t]; return f'#{r[-1][1]}+{t-r[-1][0]:.1f}' if r else 'до'
hm=lambda t:time.strftime('%H:%M:%S',time.localtime(t))
print('=====',mode,re.search(r'net_label=(.*)',info)[1] if 'net_label' in info else '','|',re.search(r'zapret2_strategy=(.*)',info)[1])
P=[l.split() for l in open(D+'/ping.txt',encoding='utf-8')]; r=sorted(float(x[1]) for x in P if x[1]!='нет'); print(f'связь: пингов {len(P)}, без ответа {len(P)-len(r)}, медиана {r[len(r)//2]:.0f} мс, худший {r[-1]:.0f} мс' if r else 'пинг не мерили')
K=[l.split() for l in open(D+'/cpu.txt')] if os.path.exists(D+'/cpu.txt') else []
if len(K)>1:
    u=[int(x) for x in K[0][4:]]; v=[int(x) for x in K[-1][4:]]; w=[b-a for a,b in zip(u,v)]; print(f'процессор занят {100-100*(w[3]+w[4])/sum(w[:8]):.0f} %, очередь {K[-1][1]}')
# --- запросы без ответа
def runs(k):   # пачки клиента и когда на них ответили
    isn=None; seen=0; cur=None; out=[]; lrx=None
    for ts,o,n,fl,sq,ak in F[k]:
        if k[0]==6:
            if o and fl&2: isn=sq; seen=0; continue
            if o and n>1:
                rel=(sq-isn-1)&0xffffffff if isn is not None else None
                if rel is not None and (rel>1<<30 or rel+n<=seen): 
                    if cur: cur[4]+=1
                    continue
                if rel is not None: seen=rel+n
        if o and n>(1 if k[0]==6 else 45):
            if cur is None and k[0]==6 and n<=100: continue   # служебное TLS/HTTP2 (74 Б и меньше) — не запрос, ответа на него не бывает
            if cur is None: cur=[ts,None,0,ts-(lrx or ts),0,ts]; out.append(cur)
            cur[2]+=n; cur[5]=ts
        elif not o and n>0 and (k[0]==6 or cur is None or ts-cur[5]>.015):   # QUIC: любой пакет сервера после запроса — ответ (подтверждение)
            if cur: cur[1]=ts; cur=None
            lrx=ts
    return out
T=collections.defaultdict(lambda:[0,0,0,0,[]]); bad=[]
for k in F:
    if not isyt(k): continue
    c=kind(k); a=T[(c,'tcp' if k[0]==6 else 'quic')]; a[0]+=1; rx=sum(e[2] for e in F[k] if not e[1]); a[1]+=rx==0; a[2]+=rx; end=F[k][-1][0]
    for q in runs(k):
        w=(q[1] or end)-q[0]
        if q[1]: a[4].append(w)
        if w>1.5: a[3]+=1; bad.append((q[0],c,k,q[2],w,q[1] is None,q[3],q[4]))
print('вид      путь  соед  пустых  принято КБ  ждали>1,5с  ответ: медиана / 95%')
for (c,p),a in sorted(T.items()):
    w=sorted(a[4]); print(f"{c:8} {p:5} {a[0]:4} {a[1]:6} {a[2]//1024:10} {a[3]:10}   "+(f'{w[len(w)//2]*1000:.0f} / {w[int(len(w)*.95)]*1000:.0f} мс' if w else '-'))
for t,c,k,sz,w,fin,idle,rep in sorted(bad)[:40]: print(' ',hm(t),at(t),c,'tcp' if k[0]==6 else 'quic',k[2],N.get(k[2],'?')[:44],f'запрос {sz} Б ждал {w:.1f} с'+(' и не дождался' if fin else ''),f'(простой до него {idle:.0f} с, повторов {rep})')
# --- разрывы модуля
day=time.localtime(sw[0][0]); base=time.mktime((day.tm_year,day.tm_mon,day.tm_mday,0,0,0,0,0,-1)); C=collections.Counter(); used=set()
for l in open(D+'/vpn_tether.log',encoding='utf-8',errors='replace'):
    m=re.match(r'\[(\d+):(\d+):(\d+)\] (YouTube|Play): ([\d.]+) — (.*)',l)
    if not m: continue
    t=base+int(m[1])*3600+int(m[2])*60+int(m[3]); ip=m[5]; tx=m[6].strip()
    if 'рву' not in tx: print('  модуль',hm(t),ip,N.get(ip,'?')[:40],tx[:90]); C['прочее']+=1; continue
    B=int((re.search(r'от сервера (\d+)',tx) or [0,0])[1]); c=[k for k in F if k[0]==6 and k[2]==ip and k not in used and any(e[1] and e[3]&4 and -4<=e[0]-t<=3 for e in F[k])]
    if not c: C['поток не найден']+=1; print('  разрыв',hm(t),ip,'поток не найден |',tx[:70]); continue
    k=min(c,key=lambda k:abs(sum(e[2]+52 for e in F[k] if not e[1])-B)); used.add(k); rst=min(e[0] for e in F[k] if e[1] and e[3]&4 and -4<=e[0]-t<=3)
    dt=[e for e in F[k] if e[2]>0 and e[0]<rst]; lc=max((e[0] for e in dt if e[1]),default=0); ls=max((e[0] for e in dt if not e[1]),default=0); late=any(not e[1] and e[2]>0 and e[0]>rst for e in F[k])
    v='ЛОЖНЫЙ' if ls>lc else 'РАНО (ответ пришёл после)' if late else 'верный'; C[v]+=1
    print('  разрыв',hm(t),at(t),ip,v,f'клиент молчал {rst-lc:.1f} с, сервер {rst-ls:.1f} с |',tx[:80])
print('разрывы модуля:',dict(C) or 'не было')
for f in('vpn_tether_ytrace.log','race.log'):
    L=open(D+'/'+f,encoding='utf-8').read().splitlines(); print(f,len(L),'строк, без ответа',sum(' ответило 0 ' in x or ' ответил 0 ' in x for x in L))
# --- что говорит сам плеер (бета YouTube пишет в logcat)
if os.path.exists(D+'/log.txt'):
    ev=[]
    for l in open(D+'/log.txt',encoding='utf-8',errors='replace'):
        m=re.match(r'\s*([\d.]+)\s+\d+\s+\d+ \w (YT\S*)\s*: (.*)',l)
        if m: ev.append((float(m[1]),m[2],m[3]))
    O=0; bad=0
    for i,(t,n) in enumerate(sw):
        z=sw[i+1][0]-.3 if i+1<len(sw) else 9e18; w=[e for e in ev if t-.3<=e[0]<z]; f=lambda s:next((e[0]-t for e in w if s in e[2]),None)
        on,er,pl=f('loadOnesieVideo'),next((e[0]-t for e in w if e[1]=='YT.onesie' and 'error' in e[2]),None),f('onPlaying('); O+=on is not None; bad+=er is not None; g=lambda x:'—' if x is None else f'{x:+.1f} с'
        print(f"  плеер #{n}: быстрый запуск {g(on)}, его ошибка {g(er)}, играет {g(pl)}, буферизаций {sum('onBuffering(' in e[2] for e in w)}"+''.join(f' | {e[2][:90]}' for e in w if e[1]=='YT.onesie' and 'net.read' not in e[2]))
    print(f'быстрых запусков {O}, с ошибкой {bad}')
# --- экран
try:
    import numpy as np; from PIL import Image,ImageDraw
    rec=float(mk[0][1])+0.35; W,H,Q=304,660,5; raw=subprocess.run(['ffmpeg','-v','error','-i',D+'/s.mp4','-vf',f'fps={Q},scale={W}:{H}','-f','rawvideo','-pix_fmt','rgb24','-'],capture_output=True).stdout
    V=np.frombuffer(raw,np.uint8).reshape(-1,H,W,3); y0,y1=(60,230) if mode=='video' else (60,520); g=V[:,y0:y1,20:250].astype(np.int16).mean(3); d=np.r_[0,np.abs(np.diff(g,axis=0)).mean((1,2))]
    OF={'calm':[.8,2,3.5,5,7],'jerk':[.8,1.8,3,4.2],'video':[1.5,4,8,12,16,22],'cold':[1,2.5,4,6,9,12]}[mode]; im=Image.new('RGB',(len(OF)*102,len(sw)*0+ ((len(sw)+1)//2)*245 if 0 else 245*((len(sw)+1)//2)),'white') if 0 else Image.new('RGB',(2*len(OF)*102+10,245*((len(sw)+1)//2)),'white'); dr=ImageDraw.Draw(im)
    for i,(t,n) in enumerate(sw):
        a=int((t-rec+0.7)*Q); b=min(int(((sw[i+1][0] if i+1<len(sw) else t+OF[-1]+.6)-rec-.4)*Q),len(V)); x=d[a:b]>0.25; st=next((j for j in range(len(x)) if x[j:j+3].sum()>=3),None)
        # самая долгая остановка картинки после старта
        lo=mx=0
        for q in (x[st:] if st is not None else []): lo=0 if q else lo+1; mx=max(mx,lo)
        print(f"  экран #{n} {hm(t)} движение {'НЕТ' if st is None else 'с %.1f с'%(.7+st/Q)}, самая долгая остановка {mx/Q:.1f} с")
        X,Y=(i%2)*(len(OF)*102+10),(i//2)*245; dr.text((X+2,Y+3),f"#{n} "+('NO' if st is None else f'{.7+st/Q:.1f}'),fill='red')
        for j,o in enumerate(OF): im.paste(Image.fromarray(V[min(int((t-rec+o)*Q),len(V)-1)]).resize((100,217)),(X+j*102,Y+20))
    im.save(D+'/sheet.png')
except Exception as e: print('экран не разобран:',repr(e))
