"""Compare simultaneous transfers to a single YOTA cache, Python 3."""
import csv
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
from math import comb
from pathlib import Path
from statistics import median

root = Path(__file__).resolve().parent
groups = defaultdict(dict)
for path in sorted(root.glob('results*.csv')):
    with path.open(encoding='utf-8-sig') as f:
        for r in csv.DictReader(f):
            key = path.stem[7:] + r['round']
            mode = r['mode']
            assert mode not in groups[key]
            groups[key][mode] = r
            size = int(r['bytes'])
            status = r['code']
            if status == '000':
                status = 'http_wait' if float(r['tls']) else 'handshake'
            if not r['syn'] or int(r['queued'])<=0:
                status = 'unverified'
            elif status == '206':
                assert r['ip']==r['remote']=='188.170.166.77' and r['http']=='1.1'
                assert r['mime']=='video/mp4' and int(r['port'])>0
                assert (int(r['win1'])>0)==(mode=='ramp')
                age = float(r['last'])-float(r['syn'])-float(r['connect'])
                r['age'] = age
                assert (age>2.3)==(int(r['after23'])>0)
                if not size:
                    status = 'empty'
                elif size==8388608 and r['rc']=='0':
                    status = 'full'
                elif r['rc']=='28' and float(r['total'])-age-float(r['connect'])>6:
                    status = 'stall'
                else:
                    status = 'other'
            r['status'] = status

paired = Counter()
skew = []
complete = []
rows = []
for k,g in groups.items():
    a,b=g['v6'],g['ramp']
    assert (a['film'],a['offset'])==(b['film'],b['offset'])
    gap=None
    if a['syn'] and b['syn']:
        assert a['port']!=b['port']
        gap=round(abs(float(a['syn'])-float(b['syn']))*1000,3)
        skew.append(gap)
    state=(a['status'],b['status'])
    paired[state]+=1
    if state==('full','full'):
        complete.append((float(a['total']),float(b['total'])))
    ts=datetime.fromtimestamp(int(a['epoch']),timezone(timedelta(hours=8)))
    values=[k,ts.strftime('%H:%M:%S'),gap,int(a['offset'])//1048576]
    for r in (a,b):
        values.extend([r['status'],round(r.get('age',0),3) if 'age' in r else '',int(r['bytes'])])
    rows.append(values)
    print(*values)
with (root/'pairs.csv').open('w',newline='') as f:
    w=csv.writer(f)
    w.writerow('pair,start_UTC+8,skew_ms,offset_MiB,v6,v6_age_s,v6_bytes,ramp,ramp_age_s,ramp_bytes'.split(','))
    w.writerows(rows)
print('pairs v6 / ramp',paired)
if skew: print('SYN skew ms',min(skew),median(skew),max(skew))
for mode in ('v6','ramp'):
    rs=[g[mode] for g in groups.values()]
    print(mode,Counter(r['status'] for r in rs),'MiB',sum(int(r['bytes']) for r in rs)/2**20,
          'win1',Counter(r['win1'] for r in rs),'win0',sum(int(r['win0']) for r in rs))
    print('full before 2.3',sum(r['status']=='full' and r['age']<=2.3 for r in rs))
    print('stall ages',[round(r['age'],3) for r in rs if r['status']=='stall'])
if complete:
    print('median times, v6 faster',*[median(v) for v in zip(*complete)],sum(a<b for a,b in complete))
x,y=paired['full','stall'],paired['stall','full']
if x+y:
    print('exact paired p (independent pairs assumed)',min(1,2*sum(comb(x+y,i) for i in range(min(x,y)+1))/2**(x+y)))
