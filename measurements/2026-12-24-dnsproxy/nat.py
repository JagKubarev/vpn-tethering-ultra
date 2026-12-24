# nat.py ADB SERIAL СЕКУНД — обе версии (run2.sh) спрашиваем новое имя одновременно, паузы 1–20 с; кто и когда молчал дольше 1 с
import sys,time,random,threading
A=sys.argv[:]; S=int(A[3]); sys.argv=[A[0],A[1],A[2],'0']; exec(open(__file__.replace('nat.py','freeze.py'),encoding='utf8').read())
t0=time.time(); R={p:[] for p in V}; e=t0+S; n=0
while time.time()<e:
    T=[threading.Thread(target=one,args=(p,t0,R)) for p in V]; [t.start() for t in T]; [t.join() for t in T]; time.sleep(random.choice((1,1,2,3,5,10,20)))
for p in V:
    r=R[p]; d=sorted(x[1] for x in r); print(f"{V[p]} запросов {len(r)}, без ответа {sum(not x[2] for x in r)}, дольше 1 с {sum(x>1 for x in d)}, дольше 4 с {sum(x>4 for x in d)}, медиана {d[len(d)//2]*1000:.0f} мс, 95% {d[int(len(d)*.95)]*1000:.0f} | "+' '.join(f'{time.strftime("%H:%M:%S",time.localtime(t0+a))}→{x:.1f}' for a,x,o in r if x>1 or not o))
