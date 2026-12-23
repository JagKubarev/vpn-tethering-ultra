import sys,collections
A=collections.defaultdict(lambda:[0,0,0,0]); G=collections.defaultdict(list); K=collections.defaultdict(lambda:[0,0])
for f in sys.argv[1:]:
    for l in open(f,encoding='utf-8',errors='replace'):
        if l[0]=='#': print(l.strip())
        p=l.split()
        if len(p)!=7 or p[0]!='P': continue
        G[(f,p[1],p[2],p[3])].append((int(p[4]),int(p[5])))
for (f,k,v,r),l in G.items():
    a=A[v]; a[0]+=1; h=[m for m,t in l if t>=0]; a[1]+=bool(h); a[2]+=len(l); a[3]+=len(h); K[r][0]+=bool(h); K[r][1]+=1
for v in sorted(A): a=A[v]; print(f'{v:14} попыток {a[0]:3} открылось {a[1]:3} ({100*a[1]//a[0]}%)  портов {a[2]:4} ответило {a[3]:3} ({100*a[3]/a[2]:.0f}%)')
print({r:f'{x[0]}/{x[1]}' for r,x in K.items()})
