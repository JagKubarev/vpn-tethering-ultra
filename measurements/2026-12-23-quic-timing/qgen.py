# qgen.py ini.bin N one.bin two.bin — из пойманного Initial делает N новых: свой DCID и client random. two: ClientHello в двух датаграммах по 1200 Б (разрез внутри SNI)
import sys,struct,os,hmac,hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
def xl(sec,lab,n):
    lab=b'tls13 '+lab; return hmac.new(sec,struct.pack('>HB',n,len(lab))+lab+b'\0'+b'\1',hashlib.sha256).digest()[:n]
def keys(dcid):
    s=hmac.new(bytes.fromhex('38762cf7f55934b34d179ae6a4c80cadccbb7f0a'),dcid,hashlib.sha256).digest(); c=xl(s,b'client in',32)
    return xl(c,b'quic key',16),xl(c,b'quic iv',12),xl(c,b'quic hp',16)
def hpm(k,s): e=Cipher(algorithms.AES(k),modes.ECB()).encryptor(); return e.update(s)
def rv(b,p): n=1<<(b[p]>>6); return int.from_bytes(b[p:p+n],'big')&((1<<(8*n-2))-1),p+n
def nonce(iv,pn): return (int.from_bytes(iv,'big')^pn).to_bytes(12,'big')
def dec(b):
    assert b[1:5]==b'\0\0\0\1',b[1:5]; p=5; n=b[p]; dc=b[p+1:p+1+n]; p+=1+n; n=b[p]; sc=b[p+1:p+1+n]; p+=1+n
    t,p=rv(b,p); p+=t; L,p=rv(b,p); k,iv,hp=keys(dc); m=hpm(hp,b[p+4:p+20]); f=b[0]^(m[0]&15); pl=(f&3)+1
    pnb=bytes(x^y for x,y in zip(b[p:p+pl],m[1:])); h=bytes([f])+b[1:p]+pnb; pt=AESGCM(k).decrypt(nonce(iv,int.from_bytes(pnb,'big')),b[p+pl:p+L],h)
    cr={}; q=0
    while q<len(pt):
        if pt[q] in(0,1): q+=1; continue
        assert pt[q]==6,pt[q]; o,q=rv(pt,q+1); l,q=rv(pt,q); cr[o]=pt[q:q+l]; q+=l
    return sc,b''.join(cr[o] for o in sorted(cr))
def enc(dc,sc,pn,off,ch,size=1200):
    k,iv,hp=keys(dc); hd=bytes([0xc3])+b'\0\0\0\1'+bytes([len(dc)])+dc+bytes([len(sc)])+sc+b'\0'
    L=size-len(hd)-2; hd+=struct.pack('>H',0x4000|L)+struct.pack('>I',pn); fr=b'\6'+struct.pack('>HH',0x4000|off,0x4000|len(ch))+ch
    ct=AESGCM(k).encrypt(nonce(iv,pn),fr+b'\0'*(L-4-16-len(fr)),hd); p=len(hd)-4; m=hpm(hp,ct[:16])
    return bytes([hd[0]^(m[0]&15)])+hd[1:p]+bytes(x^y for x,y in zip(hd[p:],m[1:]))+ct
b=open(sys.argv[1],'rb').read(); n=struct.unpack('>H',b[:2])[0]; sc,ch=dec(b[2:2+n]); need=int.from_bytes(ch[1:4],'big')+4; sni=ch.find(b'googlevideo')
print('ClientHello',len(ch),'полный' if len(ch)==need else f'НЕПОЛНЫЙ из {need}','SNI на',sni,'SCID',len(sc)); assert len(ch)==need and sni>0
one=open(sys.argv[3],'wb'); two=open(sys.argv[4],'wb')
for i in range(int(sys.argv[2])):
    dc=os.urandom(18); c=ch[:6]+os.urandom(32)+ch[38:]; w=lambda f,d: f.write(struct.pack('>H',len(d))+d)
    d=enc(dc,sc,0,0,c); w(one,d)
    if i==0: assert dec(d)==(sc,c)
    dc=os.urandom(18); w(two,enc(dc,sc,0,0,c[:sni+4])); w(two,enc(dc,sc,1,sni+4,c[sni+4:]))
