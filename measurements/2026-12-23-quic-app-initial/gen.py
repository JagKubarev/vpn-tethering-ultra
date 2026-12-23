# gen.py запись.pcap КРУГОВ выход.bin [имя] — раскладки ClientHello приложения по пакетам Initial (свежие DCID и random в каждом)
import sys,struct,os,random; sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); from frames import *
d=open(sys.argv[1],'rb').read(); N=int(sys.argv[2]); NAME=(sys.argv[4] if len(sys.argv)>4 else 'youtubei.googleapis.com').encode(); o=24; h={113:16,276:20,1:14}.get(struct.unpack('<I',d[20:24])[0],0); fl={}
while o+16<=len(d):
    c=struct.unpack('<I',d[o+8:o+12])[0]; p=d[o+16+h:o+16+c]; o+=16+c
    if len(p)<60 or p[0]>>4!=4 or p[9]!=17 or p[8]<60: continue
    q=(p[0]&15)*4; b=p[q+8:]
    if p[q+2:q+4]!=b'\1\xbb' or b[1:5]!=b'\0\0\0\1' or (b[0]>>4)&3: continue
    k=(p[q:q+2],p[16:20]); f=fl.setdefault(k,[b[6:6+b[5]],{},b[6+b[5]]]); r=dec(b,f[0])
    if r[2]:
        for a,x,y in frames(r[2]):
            if a=='CR': f[1].setdefault(x,y)
def exts(ch):
    p=38; p+=1+ch[p]; p+=2+int.from_bytes(ch[p:p+2],'big'); p+=1+ch[p]; q=p+2; L=[]
    while q+4<=len(ch): t,l=struct.unpack('>HH',ch[q:q+4]); L.append((t,ch[q+4:q+4+l])); q+=4+l
    return ch[:p],L
def build(head,L,name,last=False):
    e=[(0,struct.pack('>HBH',len(name)+3,0,len(name))+name) if t==0 else (t,x) for t,x in L]
    if last: e=[x for x in e if x[0]!=0]+[x for x in e if x[0]==0]
    e=b''.join(struct.pack('>HH',t,len(x))+x for t,x in e); b=head[4:]+struct.pack('>H',len(e))+e; return b'\1'+len(b).to_bytes(3,'big')+b
big=small=None
for f in fl.values():
    if not f[1]: continue
    ch=bytearray(max(x+len(y) for x,y in f[1].items()))
    for x,y in f[1].items(): ch[x:x+len(y)]=y
    ch=bytes(ch)
    if ch[0]!=1 or int.from_bytes(ch[1:4],'big')+4!=len(ch): continue
    hd,L=exts(ch); t=[x[0] for x in L]
    if 41 in t or f[2]: continue            # без возобновления сессии и с пустым SCID
    nm=sni(ch)[1]
    if len(ch)>1700 and 'youtubei' in nm: big=(hd,L)
def slim(t,x):                              # без постквантового ключа 0x11ec
    if t==51:
        q=2; r=b''
        while q<len(x): g,l=struct.unpack('>HH',x[q:q+4]); r+=b'' if g==0x11ec else x[q:q+4+l]; q+=4+l
        return struct.pack('>H',len(r))+r
    if t==10: r=b''.join(x[i:i+2] for i in range(2,len(x),2) if x[i:i+2]!=b'\x11\xec'); return struct.pack('>H',len(r))+r
    return x
small=(big[0],[(t,slim(t,x)) for t,x in big[1]])
print('исходные: большой',bool(big),'малый',bool(small))
def cr(o,x): return b'\6'+struct.pack('>HH',0x4000|o,0x4000|len(x))+x
def pkt(dc,pn,pl,size=1250):
    k,iv,hp=keys(dc); hd=bytes([0xc3])+b'\0\0\0\1'+bytes([len(dc)])+dc+b'\0\0'; L=size-len(hd)-2; hd+=struct.pack('>H',0x4000|L)+struct.pack('>I',pn)
    assert len(pl)<=L-20,(len(pl),L); ct=AESGCM(k).encrypt((int.from_bytes(iv,'big')^pn).to_bytes(12,'big'),pl+b'\0'*(L-20-len(pl)),hd); p=len(hd)-4
    e=Cipher(algorithms.AES(hp),modes.ECB()).encryptor(); m=e.update(ct[:16]); return bytes([hd[0]^(m[0]&15)])+hd[1:p]+bytes(x^y for x,y in zip(hd[p:],m[1:]))+ct
PING=b'\1'
def lay(v,c):
    v=v.split('@')[0]
    if v[:4]=='подд' or v[:4]=='толь': v='бол_подделка'       # подд:TTL — подделка с этим TTL; только:TTL — одна подделка (не отвечает ли сервер на неё)
    a,n=sni(c); m=a+len(n)//2; E=len(c); z=1100
    if v=='мал_1пакет': return [cr(0,c)]
    if v=='мал_имя_во_2': return [cr(0,c[:a-9]),cr(a-9,c[a-9:])]
    if v in('бол_подряд','бол_чужое_имя','бол_подделка'): return [cr(0,c[:z]),cr(z,c[z:])]           # имя целиком во втором, первый кадр — начало ClientHello
    if v=='бол_PING': return [PING+cr(0,c[:z]),PING+cr(z,c[z:])]
    if v=='бол_имя_в_1': return [cr(0,c[:200])+cr(E-850,c[E-850:]),cr(200,c[200:E-850])]
    if v=='бол_PING_имя_в_1': return [PING+cr(E-850,c[E-850:])+cr(0,c[:200]),PING+cr(200,c[200:E-850])]
    if v in('бол_разрез','бол_PING_разрез'):       # имя режется пополам между пакетами: хвост с его второй половиной и начало — в первом
        g=PING if 'PING' in v else b''; return [g+cr(0,c[:600])+cr(m,c[m:]),g+cr(600,c[600:m])]
V=['мал_1пакет','мал_имя_во_2','бол_подряд','бол_PING','бол_имя_в_1','бол_PING_имя_в_1','бол_разрез','бол_PING_разрез','бол_чужое_имя','бол_подделка']
if os.environ.get('V'): V=os.environ['V'].split()     # вариант@мс — пауза между пакетами
out=open(sys.argv[3],'wb'); R=[]
for i in range(N):
    vs=V[:]; random.shuffle(vs)
    for v in vs:
        hd,L=(small if v[:3]=='мал' else big); L=L[:]; hd=hd[:6]+os.urandom(32)+hd[38:]
        # имя ставим ближе к концу (после ключей), как бывает у приложения; для разреза — так, чтобы половины не влезали вместе
        L=[x for x in L if x[0]!=0]; at=len(L)-2; L.insert(at,(0,b''))
        c=build(hd,L,b'www.google.com' if v=='бол_чужое_имя' else NAME); dc=os.urandom(8); p=[pkt(dc,j,x) for j,x in enumerate(lay(v,c))]
        if i==0:
            g={}
            for x in p:
                for a,q,y in frames(dec(x,dc)[2]):
                    if a=='CR': g[q]=y
            assert b''.join(g[q] for q in sorted(g))==c,v; a,n=sni(c); print(f'{v:18} ClientHello {len(c)}, имя {n} с {a};',' || '.join(' '.join(z if z!='CR' else f'CR[{q}..{q+len(y)}]' for z,q,y in frames(dec(x,dc)[2])[:4] ) for x in p))
        w=v.encode(); out.write(bytes([len(w)])+w+bytes([len(p)])+b''.join(struct.pack('>H',len(x))+x for x in p))
