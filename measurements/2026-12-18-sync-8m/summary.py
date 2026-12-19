"""Offline, time-aligned summary of the four parallel transfers."""
import csv
from collections import Counter
from datetime import datetime, timezone, timedelta
from itertools import combinations
from pathlib import Path
from statistics import median

root = Path(__file__).resolve().parent
ips = ['173.194.151.69','74.125.110.166','173.194.164.210','188.170.166.77']
rounds = {}
total = 0
for file in sorted(root.glob('results*.csv')):
    with file.open(encoding='utf-8-sig') as f:
        for r in csv.DictReader(f):
            key = file.stem[7:] + r['round']
            group = rounds.setdefault(key,{})
            ip = r['ip']
            assert ip in ips and ip not in group
            size = int(r['bytes'])
            total += size
            status = r['code']
            if status == '000':
                status = 'wait' if float(r['tls']) else 'pre'
            if status == '206':
                assert r['remote']==ip and r['mime'].startswith('video/') and int(r['win1'])>0
                age = float(r['last'])-float(r['syn'])-float(r['connect'])
                quiet = float(r['total'])-float(r['connect'])-age
                r['age'] = age
                if not size:
                    status = 'empty'
                elif size==8388608 and r['rc']=='0':
                    status = 'full'
                elif r['rc']=='28' and quiet>6:
                    status = 'stall'
                else:
                    status = 'other'
            r['outcome']=status
            group[ip]=r
for k,g in list(rounds.items()):
    if len(g)!=4 or any(not r['syn'] or int(r['queued'])<=0 for r in g.values()):
        print('unverified',k)
        del rounds[k]
print('MiB',total/2**20)
gaps=[]
matrix=[]
for k,g in rounds.items():
    syn = [float(g[ip]['syn']) for ip in ips]
    skew = (max(syn)-min(syn))*1000
    gaps.append(skew)
    start = datetime.fromtimestamp(min(syn),timezone(timedelta(hours=8))).strftime('%H:%M:%S')
    cells = [r['outcome']+(' %.3f'%r['age'] if 'age' in r else '') for r in (g[ip] for ip in ips)]
    matrix.append([k,start,round(skew,3),*cells])
    print(*matrix[-1])
with (root/'rounds.csv').open('w',newline='') as f:
    w=csv.writer(f)
    w.writerow(['round','UTC+8','skew_ms',*ips])
    w.writerows(matrix)
print('skew ms',min(gaps),median(gaps),max(gaps))
for ip in ips:
    print(ip,Counter(g[ip]['outcome'] for g in rounds.values()))
for a,b in combinations(ips,2):
    c=Counter((g[a]['outcome'],g[b]['outcome']) for g in rounds.values()
              if all(g[ip]['outcome'] in ('full','stall') for ip in (a,b)))
    print(a,b,c)
print('racks with body per round',Counter(sum(g[ip]['outcome'] in ('full','stall') for ip in ips[:3]) for g in rounds.values()))
print('zero windows',sum(int(r['win0']) for g in rounds.values() for r in g.values()))
