# two.py ADB SERIAL — раз в секунду новое имя каждому из four (two.sh), 25 с
import sys,time,threading
A=sys.argv[:]; sys.argv=[A[0],A[1],A[2],'0']; exec(open(__file__.replace('two.py','freeze.py'),encoding='utf8').read())
V={5471:'имя, первый не отвечает на SYN  ',5475:'оба сразу, один без SYN          ',5472:'имя, первый принял TCP и молчит  ',5476:'оба сразу, один принял и молчит  '}
for p in V: subprocess.run(adb+['forward',f'tcp:{p}',f'tcp:{p}'],capture_output=True)
t0=time.time(); R={p:[] for p in V}; T=[]
for i in range(25):
    for p in V: t=threading.Thread(target=lambda p=p:(lambda a,r:R[p].append((a,*r)))(time.time()-t0,q(p,15))); t.start(); T.append(t)
    time.sleep(max(0,t0+i+1-time.time()))
[t.join() for t in T]
for p in V: r=sorted(R[p]); print(f"{V[p]} ответов {sum(x[2] for x in r)}/25, за 4 с {sum(x[2] and x[1]<4 for x in r)}/25 | "+' '.join(f'{d:.1f}' if o else f'x{d:.0f}' for a,d,o in r))
