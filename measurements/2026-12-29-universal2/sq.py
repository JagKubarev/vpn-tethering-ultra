import collections,sys
d=collections.OrderedDict()
for s in open(sys.argv[1],encoding='utf8'):
    if s[0]=='#': print(s.strip()[:150]); continue
    a=s.split()
    if len(a)>2 and a[2] in '01': x=d.setdefault(a[0],{}).setdefault(a[1],[0,0]); x[0]+=int(a[2]); x[1]+=1
for k,v in d.items(): print('%-9s'%k,*(f'{p}: {v[p][0]}/{v[p][1]} ' for p in sorted(v)))
