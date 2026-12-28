import collections as C,sys
R=C.defaultdict(lambda:C.defaultdict(str));T=C.defaultdict(lambda:[0,0])
for f in sys.argv[1:]:
    for l in open(f,encoding='utf-8'):
        q=l.split()
        if len(q)>=9 and q[2]=='nm':
            ok=q[4]!='000';R[q[8]][q[1]]+='1' if ok else '.';T[q[1]][0]+=ok;T[q[1]][1]+=1
        else:print(l.rstrip()[:160])
print({k:'%d/%d'%tuple(v) for k,v in T.items()})
for a in sorted(R):
    d=R[a]
    if any('.' in d[k] for k in d if k!='без') or '1' in d['без']:print(a,dict(d))
