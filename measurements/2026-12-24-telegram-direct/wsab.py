# Вперемешку: имя × (4410 — без обхода, 4411 — через обход модуля). python wsab.py домены.txt кругов
import sys, subprocess, random, time, os
from concurrent.futures import ThreadPoolExecutor
doms=[x.strip() for x in open(sys.argv[1]) if x.strip()]; N=int(sys.argv[2]); here=os.path.dirname(os.path.abspath(__file__))
J=[(p,dc) for p in (4410,4411) for dc in (1,2,3,4,5,203)]+[(4410,0),(4411,0)]; T0=time.time(); res=[]
def one(j):
    p,dc,d=j; t=time.time()-T0
    host=f'kws{dc}.{doms[d]}' if dc else 'www.cloudflare.com'
    try: o=subprocess.run([sys.executable,'-X','utf8',here+'/wsq.py',str(p),host,str(dc)],capture_output=True,text=True,encoding='utf8',timeout=10).stdout.strip()
    except subprocess.TimeoutExpired: o='тайм-аут'
    # у контроля сайт не WebSocket: любой ответ HTTP = прошло
    ok='resPQ OK' in o or (dc==0 and 'HTTP/1.1' in o); return (t,p,dc,d,ok,o)
L=[]
for r in range(N):
    q=[(p,dc,random.randrange(6)) for p,dc in J]; random.shuffle(q); L+=q
with ThreadPoolExecutor(5) as ex:
    fs=[]
    for j in L: fs.append(ex.submit(one,j)); time.sleep(0.5)
    res=[f.result() for f in fs]
for t,p,dc,d,ok,o in sorted(res): print(f'{t:5.1f} {p} dc{dc} д{d+1} {"OK" if ok else "--"} {o[-70:]}')
for p in (4410,4411): print(p,' '.join(f"dc{dc} {sum(x[4] for x in res if x[1]==p and x[2]==dc)}/{sum(1 for x in res if x[1]==p and x[2]==dc)}" for dc in (0,1,2,3,4,5,203)))
