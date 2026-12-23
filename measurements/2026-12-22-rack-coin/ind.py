# Независимы ли одновременные соединения к одной стойке? Берём рабочие варианты одного круга и адреса.
import collections
from math import comb
from itertools import combinations
g=collections.defaultdict(list)
for f in 'v1','v2','v3':
    for l in open(f'measurements/2026-12-22-fooling-reserve/{f}.txt',encoding='utf8'):
        p=l.split()
        if p[:1]!=['R'] or p[3].startswith('188') or p[2] in('g_back_seq','g_ts_seq','g_up5000_seq'): continue
        g[(f,p[1],p[3])].append(p[4]=='204')
for f in 'v1','v2','v3':
    G=[v for k,v in g.items() if k[0]==f]; n=len(G[0]); P=sum(map(sum,G))/sum(map(len,G))
    c=collections.Counter(sum(v) for v in G)
    print(f,'групп',len(G),'по',n,'доля',round(P,2)); print('  удачных: факт/ожидание при независимости', {k:(c[k],round(len(G)*comb(n,k)*P**k*(1-P)**(n-k),1)) for k in range(n+1)})
for m in 1,2,3,4:
    ok=tot=0
    for v in g.values():
        for s in combinations(v,m): tot+=1; ok+=any(s)
    print('хоть одно из',m,'ответило:',round(ok/tot,3))
