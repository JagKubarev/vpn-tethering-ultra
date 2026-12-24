# switch.py КАТАЛОГ — смены порта раз в 60 с (что было на старом перед уходом, дыра в звуке) и вид потерь видео
import sys,io,contextlib,os
with contextlib.redirect_stdout(io.StringIO()): exec(open(os.path.join(os.path.dirname(__file__),'call.py'),encoding='utf8').read())
rtp=lambda x:len(x[3])>=12 and x[3][0]>>6==2 and not 192<=x[3][1]<=223
S={}
for k,v in F.items():
    if v[-1][0]-v[0][0]>3: S.setdefault(k[1:],[]).append((k[0],v))
for srv,L in S.items():
    for (p1,a),(p2,b) in zip(L,L[1:]):
        if b[0][0]-a[-1][0]>3: continue
        t=b[0][0]; ai=[x for x in a if not x[1]]; ao=[x for x in a if x[1]]; bi=[x for x in b if not x[1]]
        fr=next((x[0] for x in bi if rtp(x) and x[3][1]&127==120),None); la=max((x[0] for x in ai if rtp(x) and x[3][1]&127==120),default=None)
        al=sorted((x[0],int.from_bytes(x[3][2:4],'big')) for x in ai+bi if rtp(x) and x[3][1]&127==120 and abs(x[0]-t)<4)
        g=max((y[0]-x[0] for x,y in zip(al,al[1:])),default=0); sq={q for _,q in al}; lost=(max(sq)-min(sq)+1-len(sq)) if sq else -1
        print(f"{srv[0]} {t:.1f}-я с: старый порт жил {t-a[0][0]:.2f} с, вход. за последнюю 1 с {sum(1 for x in ai if t-1<x[0]<=t)} пак, старый последний вход {ai[-1][0]-t:+.2f}, выход {ao[-1][0]-t:+.2f}; звук: последний на старом {la-t if la else 0:+.2f}, первый на новом {fr-t if fr else 0:+.2f}, дыра {g*1000:.0f} мс, потеряно за ±4 с {lost}")
print('--- видео: длины провалов по номерам, размер пакета до провала')
import collections
for k,v in F.items():
    q=[(x[0],int.from_bytes(x[3][2:4],'big'),x[2]) for x in v if not x[1] and rtp(x) and x[3][1]&127==103]
    if len(q)<500: continue
    r=collections.Counter(); w=collections.Counter(); n=collections.Counter()
    for x,y in zip(q,q[1:]):
        dl=(y[1]-x[1])&65535
        if 1<dl<1000: r[min(dl-1,20)]+=1
    per=collections.Counter(int(x[0]-q[0][0])//10 for x in q); lo=collections.Counter()
    for x,y in zip(q,q[1:]):
        dl=(y[1]-x[1])&65535
        if 1<dl<1000: lo[int(x[0]-q[0][0])//10]+=dl-1
    print(k[1],f"с {q[0][0]:.0f}-й с, провалы (длина:раз) {dict(sorted(r.items()))}; потери по 10 с: {[f'{100*lo[i]/(per[i]+lo[i]):.0f}%' for i in sorted(per)]}, средний размер {sum(x[2] for x in q)/len(q):.0f}")
