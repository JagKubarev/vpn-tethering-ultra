# quicsni.py ШАБЛОН ВЫХОД ИМЯ — QUIC Initial v1 с другим именем: расшифровать, заменить SNI, зашифровать (длина та же)
import sys,struct,hmac,hashlib
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
def ext(s,i): return hmac.new(s,i,hashlib.sha256).digest()
def exl(k,l,n):
    l=b'tls13 '+l; info=struct.pack('>HB',n,len(l))+l+b'\0'; o=t=b'';c=1
    while len(o)<n: t=hmac.new(k,t+info+bytes([c]),hashlib.sha256).digest(); o+=t; c+=1
    return o[:n]
def vi(b,p):
    n=1<<(b[p]>>6); v=int.from_bytes(b[p:p+n],'big')&((1<<(8*n-2))-1); return v,p+n
def ev(v): return bytes([v]) if v<64 else struct.pack('>H',v|0x4000)
def parse(d):
    p=5; dl=d[p]; dc=d[p+1:p+1+dl]; p+=1+dl; p+=1+d[p]; tl,p=vi(d,p); p+=tl; ln,p=vi(d,p)
    s=exl(ext(bytes.fromhex('38762cf7f55934b34d179ae6a4c80cadccbb7f0a'),dc),b'client in',32)
    k,iv,hp=exl(s,b'quic key',16),exl(s,b'quic iv',12),exl(s,b'quic hp',16)
    return p,ln,k,iv,hp
def mask(hp,x):
    e=Cipher(algorithms.AES(hp),modes.ECB()).encryptor(); return e.update(x)
def dec(d):
    p,ln,k,iv,hp=parse(d); m=mask(hp,d[p+4:p+20]); h=bytearray(d[:p]); h[0]^=m[0]&15; n=(h[0]&3)+1
    pn=bytes(a^b for a,b in zip(d[p:p+n],m[1:])); h+=pn; non=(int.from_bytes(iv,'big')^int.from_bytes(pn,'big')).to_bytes(12,'big')
    return bytes(h),n,AESGCM(k).decrypt(non,d[p+n:p+ln],bytes(h)),d[p+ln:]
def crypto(pl):
    p=0; c={}
    while p<len(pl):
        t=pl[p]
        if t in(0,1): p+=1; continue
        assert t==6,t
        o,p=vi(pl,p+1); l,p=vi(pl,p); c[o]=pl[p:p+l]; p+=l
    b=b''
    for o in sorted(c): assert o==len(b); b+=c[o]
    return b
def sni(ch):
    p=4+2+32; p+=1+ch[p]; p+=2+int.from_bytes(ch[p:p+2],'big'); p+=1+ch[p]; e=p; p+=2
    while p<len(ch):
        t,l=struct.unpack('>HH',ch[p:p+4])
        if t==0: return e,p,l
        p+=4+l
d=open(sys.argv[1],'rb').read(); h,n,pl,tail=dec(d); ch=crypto(pl); e,p,l=sni(ch); old=ch[p+9:p+4+l]
if len(sys.argv)<4: print(old.decode(),len(d),len(tail)); sys.exit()
nm=sys.argv[3].encode(); x=struct.pack('>HHHBH',0,len(nm)+5,len(nm)+3,0,len(nm))+nm
c2=ch[:p]+x+ch[p+4+l:]; dl=len(c2)-len(ch); c2=bytearray(c2); c2[1:4]=(len(c2)-4).to_bytes(3,'big'); c2[e:e+2]=(int.from_bytes(ch[e:e+2],'big')+dl).to_bytes(2,'big')
q=b'\x06\0'+ev(len(c2))+bytes(c2); assert len(q)<=len(pl); q+=bytes(len(pl)-len(q))
P,ln,k,iv,hp=parse(d); pn=h[P:]; non=(int.from_bytes(iv,'big')^int.from_bytes(pn,'big')).to_bytes(12,'big'); ct=AESGCM(k).encrypt(non,q,h)
o=bytearray(h+ct); m=mask(hp,bytes(o[P+4:P+20])); o[0]^=m[0]&15
for i in range(n): o[P+i]^=m[1+i]
o+=tail; assert len(o)==len(d); open(sys.argv[2],'wb').write(o); _,_,z,_=dec(bytes(o)); e,p,l=sni(crypto(z)); print('->',crypto(z)[p+9:p+4+l].decode(),len(o))
