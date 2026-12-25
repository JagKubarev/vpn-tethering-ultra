import sys,collections
R=collections.defaultdict(str); T=collections.defaultdict(list); G=[]; H=[]
for l in open(sys.argv[1],encoding='utf8'):
    p=l.split()
    if not p or p[0]!='S':
        if p: print(l.strip()[:150])
        continue
    p+=['000','rc?','0'][len(p)-4:] if len(p)<7 else []
    h=p[2].split(':')[0]+('/2' if '153.119' in p[2] else ''); ok=p[4]!='000'
    if p[1] not in G: G.append(p[1])
    if h not in H: H.append(h)
    R[p[1],h]+='#' if ok else '.'
    if ok: T[p[1]].append(float(p[6]))
print(f"{'':20}"+' '.join(f'{h[:14]:14}' for h in H)+'  всего   медиана')
for g in sorted(G):
    a=''.join(R[g,h] for h in H); t=sorted(T[g]); print(f'{g:20}'+' '.join(f'{R[g,h][-14:]:14}' for h in H)+f"  {a.count('#')}/{len(a)}  {t[len(t)//2] if t else 0:.2f} с")
