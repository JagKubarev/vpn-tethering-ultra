# frames.py запись.pcap — как приложение режет ClientHello в QUIC Initial: кадры по порядку, где лежит имя.
# Ключи Initial выводятся из DCID первого пакета клиента. Подделки nfqws в той же записи — отдельной строкой (имя другое, TTL меньше)
import sys,struct,collections,hmac,hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
def xl(s,l,n): l=b'tls13 '+l; return hmac.new(s,struct.pack('>HB',n,len(l))+l+b'\0\1',hashlib.sha256).digest()[:n]
def keys(d):
    s=hmac.new(bytes.fromhex('38762cf7f55934b34d179ae6a4c80cadccbb7f0a'),d,hashlib.sha256).digest(); c=xl(s,b'client in',32); return xl(c,b'quic key',16),xl(c,b'quic iv',12),xl(c,b'quic hp',16)
def rv(b,p): n=1<<(b[p]>>6); return int.from_bytes(b[p:p+n],'big')&((1<<(8*n-2))-1),p+n
def dec(b,first):
    p=5; n=b[p]; dc=b[p+1:p+1+n]; p+=1+n; n=b[p]; p+=1+n; t,p=rv(b,p); p+=t; L,p=rv(b,p)
    for d in dict.fromkeys((first,dc)):
        k,iv,hp=keys(d); e=Cipher(algorithms.AES(hp),modes.ECB()).encryptor(); m=e.update(b[p+4:p+20]); f=b[0]^(m[0]&15); pl=(f&3)+1
        pn=bytes(x^y for x,y in zip(b[p:p+pl],m[1:]))
        try: return dc,int.from_bytes(pn,'big'),AESGCM(k).decrypt((int.from_bytes(iv,'big')^int.from_bytes(pn,'big')).to_bytes(12,'big'),b[p+pl:p+L],bytes([f])+b[1:p]+pn),p+L
        except Exception: pass
    return dc,None,None,p+L
def frames(pt):
    o=[]; q=0
    while q<len(pt):
        t=pt[q]
        if t==0:
            a=q
            while q<len(pt) and pt[q]==0: q+=1
            o.append(('PAD',q-a,b''))
        elif t==1: o.append(('PING',1,b'')); q+=1
        elif t==6: a,q=rv(pt,q+1); l,q=rv(pt,q); o.append(('CR',a,pt[q:q+l])); q+=l
        elif t in(2,3):
            q+=1; _,q=rv(pt,q); _,q=rv(pt,q); c,q=rv(pt,q); _,q=rv(pt,q)
            for _ in range(2*c+(3 if t==3 else 0)): _,q=rv(pt,q)
            o.append(('ACK',0,b''))
        else: o.append((f'x{t:02x}',0,b'')); break
    return o
def sni(ch):
    # ServerName: тип 0, длина расширения, списка, имени
    try:
        p=4+2+32; p+=1+ch[p]; p+=2+int.from_bytes(ch[p:p+2],'big'); p+=1+ch[p]; e=p+2+int.from_bytes(ch[p:p+2],'big'); p+=2
        while p+4<=min(e,len(ch)):
            t,l=struct.unpack('>HH',ch[p:p+4])
            if t==0: return p+9,ch[p+9:p+4+l].decode('ascii','replace')
            p+=4+l
    except Exception: pass
    return -1,'?'
if __name__=='__main__':
    d=open(sys.argv[1],'rb').read(); e='<' if d[:4] in(b'\xd4\xc3\xb2\xa1',b'\x4d\x3c\xb2\xa1') else '>'
    h={1:14,113:16,276:20,12:0,101:0,228:0}.get(struct.unpack(e+'I',d[20:24])[0],0); o=24; F=collections.OrderedDict(); fk=collections.Counter(); v=collections.Counter()
    while o+16<=len(d):
        s,u,c=struct.unpack(e+'III',d[o:o+12]); p=d[o+16+h:o+16+c]; o+=16+c
        if len(p)<40 or p[0]>>4!=4 or p[9]!=17: continue
        q=(p[0]&15)*4; sp,dp=struct.unpack('>HH',p[q:q+4]); b=p[q+8:]
        if dp!=443 or len(b)<50: continue
        v[b[1:5].hex()]+=1
        if b[1:5]!=b'\0\0\0\1' or (b[0]>>4)&3: continue
        k=(sp,p[16:20]); f=F.setdefault(k,{'t':s+u/1e6,'dc':collections.OrderedDict()})
        n=b[5]; dc=b[6:6+n]; f['dc'].setdefault(dc,[]).append((s+u/1e6,p[8],len(b),b))
    print('версии длинных заголовков',dict(v)); kinds=collections.Counter(); ex={}
    for (sp,ip),f in F.items():
        first=None
        for dc,l in f['dc'].items():
            pk=[]; cr={}
            for t,ttl,n,b in l:
                _,pn,pt,_=dec(b,first or dc)
                if pt is None: continue
                fr=frames(pt); pk.append((t,ttl,n,pn,fr))
                for a,x,y in fr:
                    if a=='CR': cr.setdefault(x,y)
            if not cr: continue
            need=0; ch=bytearray()
            tot=max(x+len(y) for x,y in cr.items()); ch=bytearray(tot); have=bytearray(tot)
            for x,y in cr.items(): ch[x:x+len(y)]=y; have[x:x+len(y)]=b'\1'*len(y)
            a,name=sni(bytes(ch)); need=int.from_bytes(ch[1:4],'big')+4
            if l[0][1]<60: fk[(name,l[0][1])]+=len(l); continue
            first=first or dc; u=collections.OrderedDict((pn,(t,n,fr)) for t,_,n,pn,fr in reversed(pk)); u=sorted(u.items(),key=lambda x:x[0])
            ps=[pn for pn,(_,_,fr) in u if any(z=='CR' and x<a+len(name) and x+len(y)>a for z,x,y in fr)]
            whole=any(z=='CR' and x<=a and x+len(y)>=a+len(name) for _,(_,_,fr) in u for z,x,y in fr)
            f0=u[0][1][2][0][0]; crn=[sum(z=='CR' for z,_,_ in fr) for _,(_,_,fr) in u]
            dom=name if len(name)<26 else '*.'+name.split('.',1)[1]
            kk=(dom,f'ClientHello {need//100*100}+',f'пакетов {len(u)}',f'первый кадр {f0}',f'имя в пакетах {[u.index(z)+1 for z in u if z[0] in ps]}','имя одним куском' if whole else 'ИМЯ РАЗРЕЗАНО', 'полный' if all(have[:need]) and need<=tot else 'не весь пойман'); kinds[kk]+=1
            ex.setdefault((dom,f0,whole),(ip,need,a,name,u))
    for k,n in kinds.most_common(40): print(n,' | '.join(k))
    print('подделки (имя, TTL): пакетов',dict(fk))
    for (dom,f0,w),(ip,need,a,name,u) in list(ex.items())[:7]:
        print('\nпример',dom,'длина',need,'имя с',a,'по',a+len(name))
        for pn,(t,n,fr) in u[:4]: print('  пакет',pn,n,'Б:',' '.join(z if z in('PING','ACK') else f'PAD{x}' if z=='PAD' else f'CR[{x}..{x+len(y)}]' for z,x,y in fr)[:420])
