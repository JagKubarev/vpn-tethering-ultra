import sys, collections, statistics as st
for f in sys.argv[1:]:
    T=collections.defaultdict(list); V=[];K=[]
    for l in open(f,encoding='utf8',errors='replace'):
        p=l.split()
        if l[0]=='#' or len(p)<8: continue
        v,k=p[0],p[1]+' '+p[2]; ok=p[4]!='000'; T[v,k].append((ok,float(p[6])))
        if v not in V: V.append(v)
        if k not in K: K.append(k)
    V.sort(); print(f'\n{f:32}'+''.join(f'{v:>7}' for v in V))
    for k in sorted(K): print(f'{k:32}'+''.join(f"{sum(o for o,_ in T[v,k])}/{len(T[v,k])}".rjust(7) for v in V))
    print(f"{'TLS медиана, с':32}"+''.join(f"{st.median([t for (a,k),x in T.items() if a==v for o,t in x if o] or [0]):7.2f}" for v in V))
