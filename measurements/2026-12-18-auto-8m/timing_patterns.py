"""Offline comparison of completed downloads and post-206 timeouts."""
import csv
from collections import Counter
from datetime import datetime, timedelta, timezone
from itertools import combinations, groupby, product
from pathlib import Path

root = Path(__file__).resolve().parent
data = []
for f in sorted(root.glob('results*.csv')):
    with f.open() as file:
        for r in csv.DictReader(file):
            if r['code'] != '206' or not int(r['bytes']):
                continue
            full = int(r['bytes']) == 8388608 and r['rc'] == '0'
            assert full or r['rc'] == '28'
            data.append((int(r['epoch']), r['ip'], r['mode'], int(r['round']), full, f.stem))
data.sort()
assert len(data)==44
print('first in pair, completed', Counter((m, (n%2==1)==(m=='v6'), y)
                                         for t,ip,m,n,y,f in data))
a = [r for r in data if r[-1]=='resultsA']
def local(row):
    return datetime.fromtimestamp(row[0],timezone(timedelta(hours=8))).strftime('%H:%M:%S')
for result, group in groupby(a,key=lambda r:r[4]):
    g=list(group)
    print(local(g[0]),local(g[-1]),result,len(g),len(set(r[1] for r in g)))
print('adjacent different IP',Counter((u[4],v[4]) for u,v in zip(a,a[1:]) if u[1]!=v[1]))
ips=sorted(set(r[1] for r in a))
assert len(ips)==3
counts=[Counter(r[3]-1 for r in a if r[1]==ip and r[4]) for ip in ips]
def score(shifts):
    return sum(counts[i][(k+shifts[i])%10]*counts[j][(k+shifts[j])%10]
               for i,j in combinations(range(3),2) for k in range(10))
actual=score((0,0,0))
scores=[score((0,x,y)) for x,y in product(range(0,10,2),repeat=2)]
print('same-round pairs across IPs',actual,'at least as high',sum(z>=actual for z in scores),'of',len(scores))
