# heal.py ADB SERIAL — основной DoH молчит ~10 с (30 запросов разом), потом оживает (здесь, порт 9443 → 8.8.8.8): через сколько ответит dnsproxy (dp.sh, 5463/5464)
import socket,struct,random,threading,time,sys,statistics as st,subprocess
adb=[sys.argv[1],'-s',sys.argv[2]]
for p in (5463,5464): subprocess.run(adb+['forward',f'tcp:{p}',f'tcp:{p}'],capture_output=True)
PT=9443; opened=[0]; live=set(); L=threading.Lock()
alive=[False]
def srv():
    s=socket.socket(); s.bind(('127.0.0.1',PT)); s.listen(200)
    while 1:
        c,_=s.accept(); threading.Thread(target=hold,args=(c,),daemon=True).start()
def pipe(a,b):
    try:
        while (x:=a.recv(16384)): b.sendall(x)
    except OSError: pass
    for x in (a,b):
        try: x.close()
        except OSError: pass
def hold(c):   # ожил — новые соединения ведём к настоящему 8.8.8.8; старые так и молчат
    with L: opened[0]+=1; live.add(c)
    if alive[0]:
        try: u=socket.create_connection(('8.8.8.8',443),5)
        except OSError: c.close(); return
        threading.Thread(target=pipe,args=(u,c),daemon=True).start(); pipe(c,u); return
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
def one(p,n): r=q(p,n,12); L.acquire(); R[p].append(r); L.release()
for p in (5463,5464):
    alive[0]=False; R={p:[]}; T=[threading.Thread(target=one,args=(p,n)) for n in N]; [x.start() for x in T]; [x.join() for x in T]
    show('молчит, 30 разом',R); alive[0]=True; o0=opened[0]; t0=time.time(); R={p:[]}
    for n in ['www.wikipedia.org','www.mozilla.org','www.python.org','www.debian.org','www.kernel.org']:
        r=q(p,n,10); R[p].append(r); print(f"   ожил {time.time()-t0:4.1f} с: {n} {r[1]} {(r[0] or 0)*1000:.0f} мс, новых соединений {opened[0]-o0}")
    show('после оживления',R)
