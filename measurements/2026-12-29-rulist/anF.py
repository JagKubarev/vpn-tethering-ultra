import collections as C,sys
D=C.defaultdict(lambda:C.defaultdict(list))
for l in open(sys.argv[1],encoding='utf-8'):
    if l[0]=='#' or l.count('|')<2: continue
    p=l.rstrip().split('|',2); D[p[1]][p[0]].append(p[2])
def f(x):
    if x.startswith('3/3'): return 'ОК'
    if 'TLS' in x: return 'тлс'
    return x[0]+'из3'
A=list(dict.fromkeys(k for h in D for k in D[h]))
print('сайт',A)
for h in D: print(f'{h:34}',' | '.join(','.join(f(x) for x in D[h][a]) for a in A))
for a in A: print(a,'хотя бы раз целиком',sum(any(x.startswith('3/3') for x in D[h][a]) for h in D),'из',len(D))
