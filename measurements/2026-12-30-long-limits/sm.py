import sys,collections as C
d=C.OrderedDict()
for l in open(sys.argv[1],encoding='utf8'):
    p=l.split()
    if not p or p[0]=='#' or len(p)<8: 
        if p: print(l.strip())
        continue
    k=(p[2],p[3],p[1]); d.setdefault(k,C.defaultdict(list))[p[0]].append((p[4],p[6],p[7],p[8],p[9]))
for k,v in d.items():
    print('%-18s %-16s %-7s'%k,' | '.join('%s %d/%d %s'%(n,sum(x[0]!='000' for x in r),len(r),' '.join('%s,%s'%(x[0],x[3][3:]) for x in r)) for n,r in sorted(v.items())))
