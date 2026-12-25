# TTL ответов сервера: рукопожатие / данные после запроса. python -I -X utf8 ttl.py файл.pcap
import subprocess,sys,re,collections,os
sys.argv=[sys.argv[0],sys.argv[1]]; src=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'flow.py'),encoding='utf8').read().split("sel=sys")[0]; exec(src)
C=collections.Counter(); per=collections.defaultdict(collections.Counter)
for k,v in F.items():
    c0=next((p[2] for p in v if p[1] and p[4]&2),None); s0=next((p[2] for p in v if not p[1] and p[4]&18==18),None)
    if c0 is None or s0 is None: continue
    hs=next(p[8] for p in v if not p[1] and p[4]&18==18); req=None
    for p in v:   # запрос: данные клиента после первых данных сервера
        if p[1] and p[6] and ((p[3]-s0)&0xffffffff)>3000: req=p[0]; ackn=((p[3]-s0)&0xffffffff); break
    if req is None: continue
    d=[p for p in v if not p[1] and p[6] and p[0]>req and ((p[2]-s0)&0xffffffff)>=ackn]
    t=collections.Counter(p[8] for p in d); tot=sum(p[6] for p in d)
    kind='молчит' if tot==0 else ('короткий' if tot<20000 else 'большой'); tr='тот же TTL' if not d or set(t)=={hs} else 'другой TTL'
    if tot==0: tr=''
    C[(kind,tr)]+=1; per[k[0]][kind+' '+(f'{hs}->{"/".join(map(str,sorted(t)))}' if d else str(hs))]+=1
for k,n in C.most_common(): print(*k,n)
for a in sorted(per): print(a,dict(per[a]))
