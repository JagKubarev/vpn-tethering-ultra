# call.py КАТАЛОГ — голосовые UDP-потоки приложения: сервер, рукопожатие, темп, паузы, потери входящего RTP по номерам
import sys,struct,collections
d=sys.argv[1]; ports=set()
for l in open(d+'/ports',encoding='utf8',errors='ignore'):
    f=l.split()
    if len(f)==4 and f[1]=='udp': ports.add(int(f[2].rsplit(':',1)[1]))
b=open(d+'/a.pcap','rb').read(); lt=struct.unpack('<I',b[20:24])[0]; o=24; F=collections.OrderedDict(); T0=None
ip=lambda x:'.'.join(map(str,x))
while o+16<=len(b):
    s,u,c,L=struct.unpack('<IIII',b[o:o+16]); t=s+u/1e6; p=b[o+16:o+16+c]; o+=16+c
    p=p[{1:14,113:16,276:20}.get(lt,0):]
    if len(p)<28 or p[0]>>4!=4 or p[9]!=17: continue
    T0=T0 or t; h=(p[0]&15)*4; a,z=struct.unpack('>HH',p[h:h+4]); S,D=ip(p[12:16]),ip(p[16:20]); n=int.from_bytes(p[2:4],'big')-h-8
    if 443 in(a,z) or 53 in(a,z): continue
    out=S.startswith('10.'); k=(a,D,z) if out else (z,S,a)
    if k[0] in ports: F.setdefault(k,[]).append((t-T0,out,n,p[h+8:h+48],p[8]))
for k,v in F.items():
    if len(v)<3: continue
    O=[x for x in v if x[1]]; I=[x for x in v if not x[1]]; dur=v[-1][0]-v[0][0]; R=collections.defaultdict(list)
    for x in I:
        q=x[3]
        if len(q)>=12 and q[0]>>6==2 and not 192<=q[1]<=223: R[int.from_bytes(q[8:12],'big')].append((x[0],int.from_bytes(q[2:4],'big'),q[1]&127,x[2]))
    g=max(((y[0]-x[0],x[0]) for x,y in zip(I,I[1:])),default=(0,0))
    fi=I[0][0]-O[0][0] if I and O else None
    print(f"{k[1]}:{k[2]} с {v[0][0]:.0f}-й с, {dur:.0f} с | до 1-го ответа {'—' if fi is None else f'{fi*1000:.0f} мс'} | ушло {len(O)} пак {sum(x[2] for x in O)/1e3:.0f} КБ, пришло {len(I)} пак {sum(x[2] for x in I)/1e3:.0f} КБ | худшая пауза входящего {g[0]:.1f} с")
    print('    начало: '+' '.join(f"{x[0]-v[0][0]:.2f}{'>' if x[1] else '<'}{x[2]}{'/ttl'+str(x[4]) if x[1] and x[4]<60 else ''}:{x[3][:4].hex()}" for x in v[:14]))
    for s,q in sorted(R.items(),key=lambda x:-len(x[1])):
        if len(q)<50: continue
        e=0; hi=q[0][1]; seen={q[0][1]}; late=0
        for x in q[1:]:
            dl=(x[1]-hi+32768)%65536-32768
            if dl>0: e+=dl; hi=x[1]
            else: late+=1
        ex=e+1; got=len(q)-0; gp=max(y[0]-x[0] for x,y in zip(q,q[1:]))
        print(f"    поток {s&0xffff:04x} тип {q[0][2]}: {len(q)} из {ex} пакетов, потеряно {max(0,ex-got)} ({100*max(0,ex-got)/ex:.2f} %), не по порядку {late}, {sum(x[3] for x in q)*8/1e3/max(.1,q[-1][0]-q[0][0]):.0f} кбит/с, {q[-1][0]-q[0][0]:.0f} с, худшая пауза {gp:.2f} с")
