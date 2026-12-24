# dp.py ADB SERIAL — DNS по TCP через adb forward к двум версиям (dp.sh) вперемешку; молчащий сервер — здесь, порт 9443 (adb reverse). python -u
import socket,struct,random,threading,time,sys,statistics as st,subprocess
adb=[sys.argv[1],'-s',sys.argv[2]]
for p in (5461,5462,5463,5464): subprocess.run(adb+['forward',f'tcp:{p}',f'tcp:{p}'],capture_output=True)
opened=[0]; live=set(); L=threading.Lock()
def srv():
    s=socket.socket(); s.bind(('127.0.0.1',9443)); s.listen(200)
    while 1:
        c,_=s.accept(); threading.Thread(target=hold,args=(c,),daemon=True).start()
def hold(c):
    with L: opened[0]+=1; live.add(c)
    try:
        while c.recv(4096): pass
    except OSError: pass
    with L: live.discard(c)
    c.close()
threading.Thread(target=srv,daemon=True).start(); subprocess.run(adb+['reverse','tcp:9443','tcp:9443'],capture_output=True)
def q(port,name,t=9,qt=1):
    i=random.randrange(65536); m=struct.pack('>HHHHHH',i,0x100,1,0,0,0)+b''.join(bytes([len(x)])+x.encode() for x in name.split('.'))+b'\0'+struct.pack('>HH',qt,1); a=time.time()
    try:
        s=socket.create_connection(('127.0.0.1',port),t); s.settimeout(t); s.sendall(struct.pack('>H',len(m))+m); b=b''
        while len(b)<2 or len(b)<2+struct.unpack('>H',b[:2])[0]:
            x=s.recv(4096)
            if not x: return None,'обрыв'
            b+=x
        s.close(); return time.time()-a,('ok' if b[5]&15==0 and struct.unpack('>H',b[8:10])[0] else f'rcode{b[5]&15}/{struct.unpack(">H",b[8:10])[0]}')
    except Exception as e: return None,type(e).__name__
N="ya.ru vk.com mail.ru habr.com www.google.com youtube.com i.ytimg.com www.facebook.com www.instagram.com web.whatsapp.com graph.facebook.com github.com githubassets.com discord.com x.com rutracker.org www.reddit.com pypi.org www.apple.com store.steampowered.com ozon.ru gosuslugi.ru 4pda.to t.me chatgpt.com claude.ai grok.com www.netflix.com spotify.com soundcloud.com".split()
def show(t,R):
    for p in sorted(R):
        ok=[x for x,s in R[p] if s=='ok']; bad={}
        for x,s in R[p]:
            if s!='ok': bad[s]=bad.get(s,0)+1
        print(f"{t} {'старый' if p%2 else 'новый '} ответ {len(ok)}/{len(R[p])} медиана {st.median(ok)*1000 if ok else 0:.0f} мс, 90% {sorted(ok)[int(len(ok)*.9)]*1000 if ok else 0:.0f} мс {bad or ''}")
q(5461,'ya.ru'); q(5462,'ya.ru')
for t in ('первый раз','из кэша'):
    R={5461:[],5462:[]}
    for n in N:
        for p in random.sample((5461,5462),2): R[p].append(q(p,n))
    show(t,R)
R={5461:[],5462:[]}   # пачка: 60 разных имён разом
def one(p,n): r=q(p,n); L.acquire(); R[p].append(r); L.release()
for p in (5461,5462):
    T=[threading.Thread(target=one,args=(p,f'w{random.randrange(10**9)}.wikipedia.org' if k%2 else random.choice(N))) for k in range(60)]; [x.start() for x in T]; [x.join() for x in T]
for p in R: R[p]=[(x,'ok' if s.startswith('rcode3') or s=='ok' else s) for x,s in R[p]]
show('пачка 60',R)
if len(sys.argv)>3: sys.exit()   # третий аргумент — без части с молчащим сервером
for p in (5463,5464):   # молчащий сервер: 3 по одному, потом 30 разом; сколько соединений открыто и сколько висит
    o0=opened[0]; R={p:[q(p,n) for n in N[:3]]}; show('молчит, по одному',R); R={p:[]}
    T=[threading.Thread(target=one,args=(p,n)) for n in N]; [x.start() for x in T]; [x.join() for x in T]; show('молчит, 30 разом',R); a=len(live); time.sleep(5); print(f"   соединений к молчащему {opened[0]-o0}, висит сразу {a}, через 5 с {len(live)}")
