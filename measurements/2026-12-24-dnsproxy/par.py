# par.py ADB SERIAL — 25 с: раз в секунду всем четырём (par.sh) имя за рубежом, имя .ru и имя Meta
import sys,time,threading,random
A=sys.argv[:]; sys.argv=[A[0],A[1],A[2],'0']; src=open(__file__.replace('par.py','freeze.py'),encoding='utf8').read().replace("def q(port,t=10):\n    n=f'w{random.randrange(10**9)}.wikipedia.org'","def q(port,n,t=15):\n    n=n"); exec(src)
V={5471:'сразу, один без SYN    ',5472:'сразу, один молчит     ',5475:'имя, всё живо          ',5476:'сразу, всё живо        '}
for p in V: subprocess.run(adb+['forward',f'tcp:{p}',f'tcp:{p}'],capture_output=True)
G='github.com reddit.com pypi.org apple.com spotify.com discord.com x.com netflix.com nvidia.com mozilla.org kernel.org debian.org python.org gitlab.com medium.com'.split(); Y='ya.ru mail.ru vk.ru ozon.ru avito.ru rbc.ru lenta.ru habr.ru sberbank.ru gosuslugi.ru wildberries.ru rutube.ru kinopoisk.ru dns-shop.ru hh.ru'.split(); F='www.facebook.com www.instagram.com graph.facebook.com web.whatsapp.com i.instagram.com'.split()
t0=time.time(); R={(p,k):[] for p in V for k in 'мир ру мета'.split()}; T=[]
for i in range(25):
    for k,n in (('мир',G[i%15]),('ру',Y[i%15]),('мета',F[i%5])):
        for p in V: t=threading.Thread(target=lambda p=p,k=k,n=n:R[p,k].append(q(p,n))); t.start(); T.append(t)
    time.sleep(max(0,t0+i+1-time.time()))
[t.join() for t in T]
for p in V: print(V[p]+' | '.join(f"{k} {sum(o for d,o in R[p,k])}/25 медиана {sorted(d for d,o in R[p,k])[12]*1000:.0f} худш. {max(d for d,o in R[p,k])*1000:.0f} мс" for k in 'мир ру мета'.split()))
