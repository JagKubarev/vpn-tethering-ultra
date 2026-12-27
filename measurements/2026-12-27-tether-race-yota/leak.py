# python -I -X utf8 leak.py ПАПКА — по секундам: что ушло с rmnet (к стойкам TCP/UDP, посторонние M/m, DNS, пинг) рядом с режимом и действиями; кому принадлежат сокеты
import sys,re,collections as C
d=sys.argv[1]; rd=lambda f:open(d+'/'+f,encoding='utf8',errors='replace').read().replace('\r','').splitlines()
st=[l.split() for l in rd('st')]; st=[(float(x[0]),' '.join(x[1:])) for x in st if len(x)>2]; T0=st[0][0]
P=C.defaultdict(C.Counter); syn=C.defaultdict(C.Counter); K='стTCP стUDP M m DNS пинг'.split()
for l in rd('pcap.txt'):
    m=re.match(r'(\d+\.\d+) IP (10\.[\d.]+?)(?:\.\d+)? > ([\d.]+?)(?:\.(\d+))?: (.*)',l)
    if not m: continue
    t,_,b,p,r=m.groups(); s=int(float(t)-T0); u='UDP' in r or 'quic' in r.lower()
    if b=='143.198.248.7': k='M'
    elif b=='104.18.27.120': k='m'
    elif 'vtlk' in l or b.startswith('8.8.4.4'): k='DNS'
    elif 'ICMP' in r: k='пинг' if b=='1.0.0.1' else None
    elif p=='443': k='стUDP' if u else 'стTCP'
    else: k=None
    if k: P[s][k]+=1; syn[s][k]+='[S]' in r
A=[]
for l in rd('act'):
    m=re.match(r'(\d+\.\d+) (.*)',l); A.append((float(m[1])-T0,m[2]) if m else (0,l))
L=C.defaultdict(list)
for l in rd('lc.out'):
    x=l.split()
    if len(x)>2: L[int(float(x[0])-T0)].append(x[1]+('+' if x[2] in('204','400','530','200','301') or (x[1] in 'Dd' and int(x[2])>0) or (x[1]=='P' and x[2]=='0') else '-'))
for s in range(int(st[-1][0]-T0)+1):
    z=[v for t,v in st if s<=t-T0<s+1]; print(f"{s:3}",' '.join(f"{k}:{P[s][k]}"+(f"({syn[s][k]}syn)" if syn[s][k] else '') for k in K if P[s][k]).ljust(52),'|',(z[-1] if z else '').replace('туннель','tun'),'|',' '.join(sorted(L[s])),'|',' '.join(f"{t:.1f}:{a}" for t,a in A if s<=t<s+1))
# итог: пакеты наружу, пока стоит kill-switch (guard≥1, от первого такого замера до последнего подряд), кроме закрывающих FIN/RST без данных
W=[];
for t,v in st:
    g='guard=0' not in v
    if g and (not W or W[-1][1] is not None): W.append([t,None])
    elif not g and W and W[-1][1] is None: W[-1][1]=t
for a,b in W:
    b=(b or st[-1][0])-0.7; n=0; ex=[]; last={}
    for l in rd('pcap.txt'):
        m=re.match(r'(\d+\.\d+) IP (10\.[\d.]+?)(?:\.\d+)? > ([\d.]+?)(?:\.(\d+))?: (.*)',l)
        if not m or not a<=float(m[1])<=b: continue
        if m[3].startswith('10.209.') or 'unreachable' in m[5]: continue   # входящий; отказ порта от телефона серверу, данных клиента нет
        if re.search(r'Flags \[(F|R)[.P]*\].*length 0',m[5]) or 'Flags [R' in m[5]: continue
        n+=1; ex.append(f"{float(m[1])-T0:.2f} > {m[3]}.{m[4]} {m[5][:70]}")
    print(f"kill-switch стоит {a-T0:.1f}–{b-T0:.1f}: не закрывающих пакетов наружу {n}"); print('\n'.join('   '+x for x in ex[:12]))
