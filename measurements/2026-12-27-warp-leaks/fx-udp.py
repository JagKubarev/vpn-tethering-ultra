import os,socket,ssl,struct,sys,time,re
CA,ROOT=sys.argv[1],'/data/adb/vpn_tether_fx/'; hosts=sys.argv[2:]
raw=open(ROOT+'pass.jwt').read(); m=re.search(r'[\w-]+\.[\w-]+\.[\w-]+',raw); tok=m.group() if m else ''; print('пропуск есть:',bool(tok))
def i7(n,p,f):
    if n<(1<<p)-1: return bytes([f|n])
    o=[f|((1<<p)-1)]; n-=(1<<p)-1
    while n>127: o.append(n&127|128); n>>=7
    return bytes(o+[n])
st=lambda s:i7(len(s),7,0)+s
hd=lambda k,v:b'\x00'+st(k.encode())+st(v.encode())
fr=lambda t,f,sid,p:len(p).to_bytes(3,'big')+bytes([t,f])+sid.to_bytes(4,'big')+p
vi=lambda n:bytes([n]) if n<64 else (n|0x4000).to_bytes(2,'big')
class C:
    def __init__(z,h):
        c=ssl.create_default_context(cafile=CA); c.set_alpn_protocols(['h2']); z.i=ssl.MemoryBIO(); z.o=ssl.MemoryBIO(); z.t=c.wrap_bio(z.i,z.o,server_hostname=h)
        z.r=socket.create_connection((IP,2499),8); z.r.settimeout(2.5); z.r.setsockopt(6,1,1); first=True
        while True:
            try: z.t.do_handshake(); z.fl(); break
            except ssl.SSLWantReadError:
                p=z.o.read()
                if first and p:
                    k=p.index(h.encode())+len(h)//2; first=False
                    for q in(p[5:k],p[k:]): z.r.sendall(p[:3]+len(q).to_bytes(2,'big')+q)
                elif p: z.r.sendall(p)
                d=z.r.recv(65536)
                if not d: raise OSError('закрыто в рукопожатии')
                z.i.write(d)
    def fl(z):
        p=z.o.read()
        if p: z.r.sendall(p)
    def sendall(z,p): z.t.write(p); z.fl()
    def recv(z,n):
        while True:
            try: return z.t.read(n)
            except ssl.SSLWantReadError:
                z.fl(); d=z.r.recv(65536)
                if not d: return b''
                z.i.write(d)
    def close(z): z.r.close()
def conn(h):
    s=C(h); s.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'+fr(4,0,0,b'')); return s
def frames(s,sec):
    b=b''; e=time.time()+min(sec,2.5)
    while time.time()<e:
        while len(b)>=9 and len(b)>=9+int.from_bytes(b[:3],'big'):
            n=int.from_bytes(b[:3],'big'); yield b[3],b[4],int.from_bytes(b[5:9],'big')&0x7fffffff,b[9:9+n]; b=b[9+n:]
        try: x=s.recv(65536)
        except (TimeoutError,socket.timeout): return
        if not x: print('   сервер закрыл соединение'); return
        b+=x
q=b'\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01'
def try_(s,sid,name,hs,data):
    s.sendall(fr(1,4,sid,b''.join(hd(k,v) for k,v in hs)))
    for t,f,i,p in frames(s,6):
        if t==4 and not f&1:
            S={struct.unpack('>H',p[k:k+2])[0]:struct.unpack('>I',p[k+2:k+6])[0] for k in range(0,len(p),6)}; s.sendall(fr(4,1,0,b''))
        elif t==1: print('  ',name,'ответ, начало заголовков',p[:6].hex(),'конец потока' if f&1 else ''); 
        elif t==0: print('  ',name,'данные',len(p),p[:60]); return
        elif t==3: print('  ',name,'сброс, код',int.from_bytes(p,'big')); return
        elif t==7: print('  ',name,'GOAWAY код',int.from_bytes(p[4:8],'big'),p[8:80]); return
        if t==1 and data and not f&1: s.sendall(fr(0,0,sid,data)); data=None
        if t==1 and f&1: return
    print('  ',name,'дальше тишина')
A=('proxy-authorization','Bearer '+tok)
IP=hosts.pop(0); os.setgroups([3003]); os.setgid(3991); h=hosts[0]; stun=b'\0\1\0\0\x21\x12\xa4\x42'+os.urandom(12); ntp=b'\x1b'+b'\0'*47
T=[l.split() for l in open('/data/local/tmp/ut.txt')]
for nm,ip,port in T:
    d=stun if 'stun' in nm else ntp if 'ntp' in nm else q if port=='53' else os.urandom(1200)
    try:
        s=conn(h); try_(s,1,nm+' :'+port,[(':method','CONNECT'),(':protocol','connect-udp'),(':scheme','https'),(':authority',h+':2499'),(':path','/.well-known/masque/udp/'+ip+'/'+port+'/'),('capsule-protocol','?1'),A],b'\0'+vi(len(d)+1)+b'\0'+d); s.close()
    except Exception as e: print(nm,repr(e)[:150])
