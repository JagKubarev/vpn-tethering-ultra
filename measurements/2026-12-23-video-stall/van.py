# van.py файл — первый кусок (300 КБ) и второй (200 КБ) целиком, по способам и видам серверов
import sys,re,collections
A=collections.defaultdict(lambda:[0,0,0,0,0,[]]); B=collections.defaultdict(lambda:collections.defaultdict(str)); X=collections.Counter()
for l in open(sys.argv[1],encoding='utf-8'):
    if not l.startswith('R '): continue
    p=l.split(None,5); v,a,ls=p[2],p[3],p[4]; q=[x.split() for x in (p[5] if len(p)>5 else '').strip().split(';') if x.strip()]
    kind='кэш' if a.startswith('188.') else 'список' if ls=='список' else 'обычная'
    r=A[(kind,v)]; r[0]+=1; tls=bool(q) and float(q[0][2])>0
    ok1=bool(q) and q[0][0]=='200' and int(q[0][1])>=290000; ok2=ok1 and len(q)>1 and q[1][0]=='200' and int(q[1][1])>=190000
    mid=sum(1 for x in q if x[0]=='200' and 0<int(x[1])<190000)
    r[1]+=tls; r[2]+=ok1; r[3]+=ok2; r[4]+=mid
    if ok1: r[5].append(float(q[0][4]))
    B[a][v]+='2' if ok2 else '1' if ok1 else 'м' if mid else 'т' if tls else '.'
    for x in q: X[(v,x[0])]+=1
for k in sorted(A):
    r=A[k]; t=sorted(r[5]); print(f"{k[0]:8} {k[1]:5} попыток {r[0]:3} TLS {r[1]:3} первый кусок {r[2]:3} оба {r[3]:3} обрыв посреди {r[4]} медиана {t[len(t)//2] if t else '-'}")
print('2 оба, 1 только первый, м обрыв посреди, т TLS и тишина, . нет TLS')
for a in B: print(f'{a:16}',dict(B[a]))
print(dict(X))
