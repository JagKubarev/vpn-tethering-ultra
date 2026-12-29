# по каждому соединению сырой пробы: порт, первые байты, сколько отправили, сколько сервер подтвердил, что ответил
import subprocess,sys,re
src=open('pc.py',encoding='utf8').read().replace("sp,dp,sq,ak=struct.unpack('>HHII',t[:12]);","sp,dp,sq,ak=struct.unpack('>HHII',t[:12]); P22.add(1);").replace('41000<=sp<45000','sp>1024').replace("sock(p[16:20]))","sock(p[16:20])+':%d'%dp)").replace("sock(p[12:16]))","sock(p[12:16])+':%d'%sp)").replace("i=24; F","P22=set(); i=24; F")
sys.argv=['x',sys.argv[1],'','0','65535','-v']; import io,contextlib
b=io.StringIO()
with contextlib.redirect_stdout(b): exec(src)
R=[]
for t in re.split(r'\n(?=\d)',b.getvalue()):
    L=t.split('\n'); m=re.match(r'\d+ (\S+)\s+пришло до (\d+), мы подтвердили \d+, нам подтвердили (\d+)',L[0])
    if not m: continue
    d=[x for x in L[1:] if '>' in x and not re.search(r'\+0 ack',x)]; s=max([sum(map(int,re.search(r'seq (\d+)\+(\d+)',x).groups())) for x in d if int(re.search(r'seq (\d+)',x)[1])<1<<30] or [0])
    f=[x for x in L[1:] if '<' in x and re.search(r'fl (01|11|04|14|19)',x)]
    R.append((m[1],d[0].split()[-1] if d else '-',s,int(m[3]),int(m[2]),'fin/rst' if f else ''))
for r in sorted(R): print('%-22s первые %-17s отправлено %5d подтверждено %5d ответ %5d %s'%r)
