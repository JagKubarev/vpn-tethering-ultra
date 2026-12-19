"""Read only aggregate, URL-free TCP measurements."""
import csv
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median
from datetime import datetime, timedelta, timezone

root = Path(__file__).resolve().parent
groups = defaultdict(list)
pairs = defaultdict(dict)
bad = []
all_rows = []
for file in sorted(root.glob('results*.csv')):
    with file.open(encoding='utf-8-sig') as f:
        for r in csv.DictReader(f):
            ip, mode = r['ip'], r['mode']
            key = file.stem, r['round'], ip, r['film'], r['offset']
            assert mode not in pairs[key]
            all_rows.append(r)
            size = int(r['bytes'])
            status = r['code']
            if status == '000':
                status = 'no_http' if float(r['tls']) else ('no_tls' if float(r['connect']) else 'no_tcp')
            if status == '206':
                assert r['http']=='1.1' and r['mime'] in ('video/mp4','video/webm')
                assert r['remote']==ip and int(r['queued'])>0 and int(r['port'])>0
                if not size:
                    status = 'empty'
                elif not r['syn'] or not r['last'] or (int(r['win1'])>0)!=(mode=='ramp'):
                    bad.append((key, mode))
                    status = 'unverified'
                else:
                    r['age'] = float(r['last'])-float(r['syn'])-float(r['connect'])
                    r['silence'] = float(r['total'])-float(r['connect'])-r['age']
                    assert (r['age']>2)==(int(r['after2'])>0)
                    assert (r['age']>2.3)==(int(r['after23'])>0)
                    if r['rc']=='0' and size==8388608:
                        status='full'
                    elif r['rc']=='28' and r['silence']>6:
                        status='stall'
                    else:
                        status='other'
            r['status']=status
            pairs[key][mode]=r

# On the chosen link include every round, including intermittent redirects.
selected = {'173.194.151.69':'Y-rmzh0PI3c', '173.194.160.163':'398_R6MlUcmOul8',
            '74.125.110.166':'WhWc3b3KhnY', '74.125.111.131':'397_bnNDZLE8ORQ',
            '173.194.164.210':'R6MlUcmOul8'}
for key, p in pairs.items():
    assert set(p)=={'ramp','v6'}
    if key[3]!=selected[key[2]]:
        print('excluded',key,[r['status'] for r in p.values()])
        continue
    for mode,r in p.items():
        for name in [r['ip'],'all']:
            groups[name,mode].append(r)

print('raw',len(all_rows),'MiB',round(sum(int(r['bytes']) for r in all_rows)/2**20,2),'bad',bad)
for when in (min(int(r['epoch']) for r in all_rows),max(int(r['epoch'])+float(r['total']) for r in all_rows)):
    print(datetime.fromtimestamp(when,timezone(timedelta(hours=8))))
for key,rows in sorted(groups.items()):
    data=[r for r in rows if 'age' in r]
    stalled=[r for r in data if r['status']=='stall']
    print(*key,len(rows),Counter(r['status'] for r in rows),'body',len(data),
          'after 2, 2.3, 3',*[sum(r['age']>t for r in data) for t in (2,2.3,3)])
    if key[0]=='all':
        print('stall ages', sorted(round(r['age'],3) for r in stalled))
        print('near 2',sum(1.9<=r['age']<=2.3 for r in stalled),'zero',sum(int(r['win0']) for r in data))
        if data:
            print('median MiB',median(int(r['bytes']) for r in data)/2**20)
        print('full ages', [round(r['age'],3) for r in data if r['status']=='full'])
print('paired bodies',Counter((p['v6']['status'],p['ramp']['status']) for p in pairs.values()
    if p['v6']['film']==selected[p['v6']['ip']] and all('age' in r for r in p.values())))
for mode in ('v6','ramp'):
    group = groups['all',mode]
    assert len({(r['ip'],r['round']) for r in group})==len(group)==50
    print(mode, 'matched MiB', sum(int(r['bytes']) for r in group)/2**20)
    print('before/after break',Counter(('before' if int(r['epoch'])<1797594000 else 'after', r['status']) for r in group))
