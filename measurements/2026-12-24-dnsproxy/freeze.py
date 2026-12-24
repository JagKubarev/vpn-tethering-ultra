# freeze.py ADB SERIAL [КРУГОВ] — глушит уже открытые соединения dnsproxy (входящее DROP по локальному порту; новые живы) и раз в секунду спрашивает новое имя
import socket,struct,random,threading,time,sys,subprocess,re
adb=[sys.argv[1],'-s',sys.argv[2]]; V={5471:'старый',5472:'новый '}
def sh(c): return subprocess.run(adb+['shell',"su -c '"+c+"'"],capture_output=True,text=True,encoding='utf8',errors='replace').stdout
for p in V: subprocess.run(adb+['forward',f'tcp:{p}',f'tcp:{p}'],capture_output=True)
def q(port,t=10):
    n=f'w{random.randrange(10**9)}.wikipedia.org'; m=struct.pack('>HHHHHH',7,0x100,1,0,0,0)+b''.join(bytes([len(x)])+x.encode() for x in n.split('.'))+b'\0'+struct.pack('>HH',1,1); a=time.time()
    try:
        s=socket.create_connection(('127.0.0.1',port),t); s.settimeout(t); s.sendall(struct.pack('>H',len(m))+m); b=s.recv(4096); s.close(); return time.time()-a,len(b)>5 and b[5]&15 in (0,3)
    except OSError: return time.time()-a,False
def one(p,t0,R): a=time.time()-t0; d,ok=q(p); R[p].append((a,d,ok))
for k in range(int(sys.argv[3]) if len(sys.argv)>3 else 1):
    for p in V:
        T=[threading.Thread(target=q,args=(p,)) for _ in range(6)]; [t.start() for t in T]; [t.join() for t in T]
    pid={p:sh(f'pgrep -f "p {p} " | tail -n 1').strip() for p in V}; ss=sh('ss -tnp'); L={p:sorted({m[1] for l in ss.splitlines() if f'pid={pid[p]},' in l and (m:=re.search(r':(\d+)\s+\S*(?:8\.8\.8\.8|8\.8\.4\.4)\S*:443',l))}) for p in V}
    print(f'круг {k+1}: соединений '+', '.join(f'{V[p]} {len(L[p])}' for p in V)); sh('; '.join(f'iptables -A VTFRZ -p tcp --dport {x} -j DROP' for p in V for x in L[p]) or 'true')
    t0=time.time(); R={p:[] for p in V}; T=[]
    for i in range(32):
        for p in V: t=threading.Thread(target=one,args=(p,t0,R)); t.start(); T.append(t)
        time.sleep(max(0,t0+i+1-time.time()))
    [t.join() for t in T]; sh('iptables -F VTFRZ')
    for p in V: r=sorted(R[p]); bad=[f'{a:.0f}с({d:.1f})' for a,d,o in r if not o]; slow=[f'{a:.0f}с→{d:.1f}' for a,d,o in r if o and d>1]; print(f"  {V[p]} без ответа {len(bad)}/32 {' '.join(bad)} | медленно {' '.join(slow)}")
