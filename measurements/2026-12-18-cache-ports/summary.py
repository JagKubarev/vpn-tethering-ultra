"""Compare the same local ports, profiles and byte ranges, without external dependencies."""
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone, timedelta
from pathlib import Path
from statistics import median

root = Path(__file__).resolve().parent
def load(path):
    with path.open(encoding='utf-8-sig') as f:
        return list(csv.DictReader(f))

def outcome(r):
    if r['code'] != '206' or not int(r['bytes']):
        return 'no_body'
    if r['rc']=='0' and int(r['bytes'])==8388608:
        return 'full'
    if r['rc']=='28' and float(r['total'])-float(r['last'])+float(r['syn'])>6:
        return 'stall'
    return 'other'

def age(r):
    if r['last'] and r['syn']:
        return round(float(r['last'])-float(r['syn'])-float(r['connect']),4)
    return ''

def clock(t):
    return datetime.fromtimestamp(float(t), timezone(timedelta(hours=8))).strftime('%H:%M:%S')

original = load(root.parent/'2026-12-18-cache-pairs'/'resultsA.csv')
by_key = {(r['round'],r['mode']):r for r in original}
assert len(by_key)==len({r['port'] for r in original})==40
rows=load(root/'resultsB.csv')
groups=defaultdict(Counter)
pairs=defaultdict(dict)
gaps=[]
summary=[]
for r in rows:
    old=by_key[r['round'],r['mode']]
    assert all(r[k]==old[k] for k in ('film','ip','offset'))
    valid=(r['port']==old['port'] and r['syn'] and r['remote']==r['ip']
           and int(r['queued'])>0 and (int(r['win1'])>0)==(r['mode']=='ramp'))
    before,after=outcome(old),outcome(r) if valid else 'unverified'
    for key in ('all',r['mode']):
        groups[key][before,after]+=1
    pair=pairs[r['round']]
    assert r['mode'] not in pair
    pair[r['mode']]=r
    summary.append([r['round'],r['mode'],old['port'],r['port'],clock(r['epoch']),before,after,
                    age(old),age(r),old['bytes'],r['bytes']])
    if before!='full' or after!='full':
        print(*summary[-1])
for pair in pairs.values():
    if len(pair)==2 and all(x['syn'] for x in pair.values()):
        gaps.append(1000*abs(float(pair['v6']['syn'])-float(pair['ramp']['syn'])))
with (root/'comparison.csv').open('w',newline='') as f:
    w=csv.writer(f)
    w.writerow('original_pair,mode,expected_port,actual_port,start_UTC+8,original,repeat,original_age_s,repeat_age_s,original_bytes,repeat_bytes'.split(','))
    w.writerows(summary)
for key,c in groups.items():
    print(key,c)
print('skew ms',min(gaps),median(gaps),max(gaps))
print('MiB',sum(int(r['bytes']) for r in rows)/2**20,'start/end',clock(rows[0]['epoch']),
      clock(max(float(r['epoch'])+float(r['total']) for r in rows)))
print('win1',Counter((r['mode'],r['win1']) for r in rows),'win0',sum(int(r['win0']) for r in rows))
print('pairs',Counter((outcome(p['v6']),outcome(p['ramp'])) for p in pairs.values() if len(p)==2))
print('full before 2.3',sum(age(r)<2.3 for r in rows if outcome(r)=='full' and r['syn']))
assert len(rows)==40 and len(pairs)==20
