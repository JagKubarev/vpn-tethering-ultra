# same.py КАТАЛОГ — сравнение: код ответа, наличие адресов, сети; контроль — тот же сервер против себя в другом круге
import sys,json,os,collections
d=sys.argv[1]; N=open(d+'/names').read().split()
def load(a,t,r):
    o=[]
    for l in open(f'{d}/out.{a}.{t}.{r}',encoding='utf8'):
        l=l.strip()
        if not l: continue
        try: j=json.loads(l)
        except Exception: o.append(None); continue
        o.append((j['question'][0]['name'] if 'question' in j else j['Question'][0]['name'].rstrip('.'),j['Status'],frozenset(x['data'] for x in j.get('Answer',[]) if x['type'] in(1,28,65))))
    return {x[0]:x[1:] for x in o if x}
net=lambda s,t:frozenset('.'.join(x.split('.')[:2]) if t=='A' else ':'.join(x.split(':')[:2]) if t=='AAAA' else x for x in s)
def cmp(p,q,t):
    c=collections.Counter(); bad=[]
    for n in N:
        if n not in p or n not in q: c['нет ответа']+=1; continue
        a,b=p[n],q[n]
        if a[0]!=b[0]: c['РАЗНЫЙ КОД']+=1; bad.append((n,a[0],b[0]))
        elif bool(a[1])!=bool(b[1]): c['ПУСТО/НЕ ПУСТО']+=1; bad.append((n,len(a[1]),len(b[1])))
        elif a[1]==b[1]: c['те же']+=1
        elif net(a[1],t)&net(b[1],t): c['другие адреса той же сети']+=1
        else: c['другая сеть']+=1; bad.append((n,sorted(a[1])[:2],sorted(b[1])[:2]))
    return c,bad
for t in('A','AAAA','HTTPS'):
    P={(a,r):load(a,t,r) for a in('8.8.8.8','8.8.4.4') for r in(1,2,3)}
    for lab,prs in(('88 против 44',[(('8.8.8.8',r),('8.8.4.4',r)) for r in(1,2,3)]),('88 против 88',[(('8.8.8.8',1),('8.8.8.8',2)),(('8.8.8.8',2),('8.8.8.8',3)),(('8.8.8.8',1),('8.8.8.8',3))]),('44 против 44',[(('8.8.4.4',1),('8.8.4.4',2)),(('8.8.4.4',2),('8.8.4.4',3)),(('8.8.4.4',1),('8.8.4.4',3))])):
        s=collections.Counter(); B=[]
        for x,y in prs: c,b=cmp(P[x],P[y],t); s+=c; B+=b
        print(t,lab,dict(s));
        for b in B[:12]: print('    ',*b)
