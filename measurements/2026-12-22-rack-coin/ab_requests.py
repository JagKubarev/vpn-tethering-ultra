import os; exec(open(os.environ['TEMP']+'/ab.py',encoding='utf-8').read().split("if __name__=='__main__':")[0])
Q=[]
for f in R:
    if not f['ans']: continue
    # пачки новых байт клиента, между которыми нет данных сервера
    m=0; b=[]; cur=None
    for p in f['p']:
        n=p[3]+p[5]
        if p[1] and p[5] and p[3]<1<<28 and n>m:
            if cur is None: cur=[p[0],0]; b.append([cur,0,None,0])
            cur[1]+=n-m; m=n
        elif not p[1] and p[5] and b:
            b[-1][1]+=p[5]; b[-1][2]=b[-1][2] or p[0]; cur=None
        elif not p[1] and b and p[2]&16 and p[4]>=m: b[-1][3]=1
    for i,(c,rx,t,a) in enumerate(b[1:]):   # b[0] = ClientHello
        if c[1]<150: continue
        if not rx and f['end']-c[0]<1: continue   # бросили раньше секунды — не считаем
        Q.append((f['mode'],f['ip'],c[1],rx,a,c[0]))
S=collections.defaultdict(lambda:[0,0,0])
def bk(n): return '<1К' if n<1000 else '1-3К' if n<3000 else '3-6К' if n<6000 else '>6К'
for m,ip,n,rx,a,t in Q:
    for k in ((m,bk(n)),('СТОЙКА '+ip,bk(n)) ):
        s=S[k]; s[1]+=1; s[0]+=rx>0; s[2]+=(rx==0 and a)
for k in sorted(S): print(*k,'ответ %d/%d, без ответа но подтверждён %d'%tuple(S[k]))
print('=====')
RL=collections.defaultdict(list)
for l in open(B+'rl'):
    a=l.split()
    if len(a)>=8 and a[0].isdigit(): RL[a[1]].append(int(a[0]))
def md(t):
    m='?'
    for a,b in modes:
        if t>=a: m=b
    return m
C2=collections.defaultdict(lambda:[0,0]); D2=collections.defaultdict(lambda:[0,0]); L=[]
for f in R:
    real='окно' if f['mode']=='okno' else ('гонка' if any(-1.5<=x-f['t0']<=4.5 for x in RL.get(f['ip'],[])) else 'без лечения')
    f['real']=real
fr={}
for f in R: fr[(f['ip'],f['t0'])]=f
for f in R:
    if not f['ans']: continue
    m=0;b=[];cur=None
    for p in f['p']:
        n=p[3]+p[5]
        if p[1] and p[5] and p[3]<1<<28 and n>m:
            if cur is None: cur=[p[0],0]; b.append([cur,0])
            cur[1]+=n-m; m=n
        elif not p[1] and p[5] and b: b[-1][1]+=p[5]; cur=None
    for c,rx in b[1:]:
        if c[1]<150 or (not rx and f['end']-c[0]<1): continue
        big=c[1]>=3000; s=(C2 if big else D2)[f['real']]; s[1]+=1; s[0]+=rx>0
        if big: L.append((f['t0']+c[0],md(f['t0']),f['real'],f['ip'],c[1],rx))
print('видео',dict(C2)); print('мелкие',dict(D2))
for x in sorted(L): print(T(x[0]),*x[1:])
