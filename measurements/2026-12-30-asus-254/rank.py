import sys,collections
F=sys.argv[1:]; R={}
G={'имя (CF)':('rutracker.org','discord.com','x.com'),'Google':('www.youtube.com','redirector.googlevideo.com'),'Insta/BBC':('www.instagram.com','www.bbc.com'),'IP':('dns.magicdns.ru',)}
V=[]
for f in F:
    for l in open(f,encoding='utf8',errors='replace'):
        p=l.split()
        if l[0]=='#' or len(p)<8: continue
        g='отправка' if p[1]=='up' else next(k for k,v in G.items() if p[2] in v)
        c=R.setdefault((p[0],f),collections.defaultdict(lambda:[0,0]))
        for k in (g,'всё'): c[k][0]+=p[4]!='000'; c[k][1]+=1
        if p[0] not in V: V.append(p[0])
K=list(G)[:2]+['отправка']+list(G)[2:]+['всё']
def s(v): return sum(R[v,f]['всё'][0]/R[v,f]['всё'][1] for f in F if (v,f) in R)
for v in sorted(V,key=s,reverse=True):
    print(f'{v:11}'+' | '.join(' '.join(f"{R[v,f][k][0]}/{R[v,f][k][1]}".rjust(5) for k in K) if (v,f) in R else '—' for f in F))
print(K)
