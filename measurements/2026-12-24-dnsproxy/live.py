import sys,time,random,socket,struct,subprocess,threading
adb=[sys.argv[1],'-s',sys.argv[2]]; port=int(sys.argv[3]); N=int(sys.argv[4])
subprocess.run(adb+['forward',f'tcp:{port}','tcp:5354'],capture_output=True)
def q(n,t=14):
    b=struct.pack('>HHHHHH',7,0x100,1,0,0,0)+b''.join(bytes([len(x)])+x.encode() for x in n.split('.'))+b'\0\0\1\0\1'; t0=time.time()
    try:
        s=socket.create_connection(('127.0.0.1',port),t); s.settimeout(t); s.sendall(struct.pack('>H',len(b))+b); r=s.recv(4096);
        if len(r)<3: r+=s.recv(4096)
        return time.time()-t0,len(r)>14 and r[5]&15 in(0,3)
    except Exception: return time.time()-t0,False
R={'мир':[],'ру':[]}; T=[]
def go(k,n): R[k].append(q(n))
for i in range(N):
    for k,n in(('мир',f'w{random.randrange(10**9)}.wikipedia.org'),('ру',f'w{random.randrange(10**9)}.ya.ru')):
        t=threading.Thread(target=go,args=(k,n)); t.start(); T.append(t)
    time.sleep(1)
[t.join() for t in T]
for k,v in R.items(): d=sorted(x for x,o in v); print(f'{k}: ответов {sum(o for x,o in v)}/{N}, медиана {d[N//2]*1000:.0f}, худший {d[-1]*1000:.0f} мс')
