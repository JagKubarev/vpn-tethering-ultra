# Разбор syn-ttl.sh: python -I -X utf8 syn-ttl.py <файл> — на каком TTL кто ответил на SYN и на пинг
import re,sys
v,d=open(sys.argv[1],encoding='utf8',errors='replace').read().replace('\r','').split('==\n',1)
port={int(l.split()[1]):int(l.split()[2])-100 for l in v.splitlines() if l.startswith('vt_syn')}
AL='149.154.167.51 149.154.175.50 91.108.56.130 1.1.1.1 185.15.59.224'.split(); H={}
def put(k,a,t,r): H.setdefault((k,a),{}).setdefault(t,set()).add(r)
for e in re.split(r'\n(?=\d\d:\d\d:\d\d)',d):
    m=re.search(r'([\d.]+) > [\d.]+: ICMP time exceeded',e)
    if m:
        s=re.search(r'\.(\d+) > ([\d.]+)\.443:',e); g=re.search(r'proto ICMP \(1\), length (\d+)\)\n\s+[\d.]+ > ([\d.]+): ICMP echo request',e.split('time exceeded',1)[1])
        if s and int(s[1]) in port: put('SYN',s[2],port[int(s[1])],m[1])
        elif g and 130<=int(g[1])<=144: put('пинг',g[2],int(g[1])-128,m[1])
        continue
    m=re.search(r'([\d.]+)\.443 > [\d.]+\.(\d+): Flags \[S\.\]',e)
    if m and int(m[2]) in port: put('SYN',m[1],port[int(m[2])],'ОТВЕТ')
    m=re.search(r'length (\d+)\)\n\s+([\d.]+) > [\d.]+: ICMP echo reply',e)
    if m and 130<=int(m[1])<=144: put('пинг',m[2],int(m[1])-128,'ОТВЕТ')
for a in AL:
    for k in ('SYN','пинг'): h=H.get((k,a),{}); print(a,k,' '.join(f"{t}={'/'.join(sorted(h[t])) if t in h else '-'}" for t in range(2,17)))
