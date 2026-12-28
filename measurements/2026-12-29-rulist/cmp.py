import collections as C,sys
for f in sys.argv[1:]:
    D=C.defaultdict(lambda:C.defaultdict(list))
    for l in open(f,encoding='utf-8'):
        if l[0]=='#': print(f,l.strip())
        p=l.rstrip().split('|',2)
        if len(p)==3: D[p[0]][p[1]].append(p[2])
    G=lambda h:'google.com' in h or 'youtube' in h
    for a in D:
        o=[x[0] for h in D[a] if not G(h) for x in D[a][h]]; g=[x[0] for h in D[a] if G(h) for x in D[a][h]]
        print(f'{a:9} целиком {o.count("3")} заглохли {o.count("1")+o.count("2")} ничего {o.count("0")} | Google {g.count("3")}/{len(g)}')
    A=list(D)
    for h in D[A[0]]:
        t={a:D[a][h][0][0] if D[a][h] else '-' for a in A if a!='голый'}
        if not G(h) and set(t.values())!={'3'}: print('  ',h,t)
