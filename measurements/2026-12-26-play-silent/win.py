# Молчащие и живые соединения по окну первого ClientHello: python -I -X utf8 win.py файл.pcap — окно, прошло ли рукопожатие, пришли ли данные после запроса
import sys,os,collections
src=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'flow.py'),encoding='utf8').read().split("sel=sys")[0]; exec(src)
C=collections.Counter(); 
for k,v in F.items():
    if not k[0].startswith(('74.125.','173.194.')): continue
    c0=next((p[2] for p in v if p[1] and p[4]&2),None); s0=next((p[2] for p in v if not p[1] and p[4]&18==18),None)
    if c0 is None or s0 is None: C['нет SYN-ACK']+=1; continue
    ch=next((p for p in v if p[1] and p[6]>150),None)
    if not ch: C['ClientHello не послан']+=1; continue
    w='окно 1' if ch[5]==1 else 'полное окно'
    rel=lambda x:(x-s0)&0xffffffff
    got=max([rel(p[2])+p[6] for p in v if not p[1] and p[6] and rel(p[2])<1<<28] or [0])
    rq=next((p for p in v if p[1] and p[6] and rel(p[3])>3000),None); rst=next((p for p in v if p[1] and p[4]&4),None)
    if got<3000: st='нет ответа рукопожатия'+(', закрыто за %s'%('<1 с' if rst and rst[0]-ch[0]<1 else '≥1 с') if rst else '')
    elif not rq: st='рукопожатие есть, запроса нет'
    else:
        a=rel(rq[3]); d=[p for p in v if not p[1] and p[6] and rel(p[2])>=a]
        ack=any(not p[1] and p[4]&16 and ((p[3]-c0)&0xffffffff)>=((rq[2]-c0)&0xffffffff)+rq[6] for p in v)
        st='ОТВЕТ НА ЗАПРОС' if d else ('МОЛЧИТ, запрос подтверждён' if ack else 'МОЛЧИТ, запрос не подтверждён')
    C[w+' | '+st]+=1
for x,n in sorted(C.items()): print(n,x)
