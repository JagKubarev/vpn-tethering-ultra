# wl.py ПАПКА — по секундам: пакеты наружу мимо warp0/warp1 (новые соединения и прочие), состояние, пробы
import re,sys,collections as C
R=sys.argv[1]; rd=lambda f:open(f'{R}/{f}',encoding='utf8',errors='replace').read().splitlines()
st=[l.split(' ',1) for l in rd('st')]; t0=float(st[0][0]); out=C.defaultdict(C.Counter); ex=[]
name=lambda a:'TG' if a.startswith(('149.154.','91.108.')) else 'Proton' if a.startswith(('185.70.','63.181.')) else 'тел' if a.startswith('143.198') else 'СВОЙ' if a.startswith('СВОЙ') else 'DNS' if a.endswith('.53') else None
for l in rd('pcap.txt'):
    m=re.match(r'(\d+\.\d+) (\S+) +Out IP (\S+) > (\S+): (.*)',l)
    if not m or re.match(r'(warp|lo$|tun|wlan2|dummy|rmnet_ipa|\?)',m[2]): continue
    k=name(m[4]); s=int(float(m[1])-t0)
    if not k: continue
    if k=='DNS':
        if 'vtlk' not in m[5]: continue
        k='DNS клиента'
    new='[S]' in m[5]; out[s][k+(' SYN' if new else '')]+=1
    if new or k in('СВОЙ','DNS клиента') or 'UDP' in m[5] or 'ICMP' in m[5]: ex.append(f'{float(m[1])-t0:6.2f} {m[2]} > {m[4]} {m[5][:60]}')
pr=C.defaultdict(list)
for f in('wc.out','ph'):
    for l in rd(f):
        p=l.split()
        if len(p)<3: continue
        ok={'D':p[2]!='0','d':p[2]!='0','i':p[2]=='0'}.get(p[1],p[2] not in('000','')); pr[int(float(p[0])-t0)].append(p[1]+('+' if ok else '-'))
act={int(float(l.split()[0])-t0):l.split(' ',1)[1] for l in rd('act') if l}
S={int(float(a)-t0):b for a,b in st}
for s in range(int(float(st[-1][0])-t0)+1): print(f'{s:3d} {" ".join(f"{k}:{v}" for k,v in out[s].items()):34s}| {S.get(s,""):s} | {" ".join(sorted(pr[s]))} | {act.get(s,"")}')
print('мимо туннеля, новые/UDP/ICMP:',len(ex)); print('\n'.join(ex[:25]))
ips=C.Counter(l.split()[3] for l in rd('wc.out') if ' n ' in l and len(l.split())>3); print('адреса account.proton.me:',dict(ips))
