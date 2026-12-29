# сколько пакетов и байт прошло до замирания (Cloudflare)
import re,subprocess,sys
o=subprocess.run([sys.executable,'pc.py',sys.argv[1],sys.argv[2],*(sys.argv[3:5] or ['42000','42999']),'-v'],capture_output=True).stdout.decode('utf8')
for b in re.split(r'\n(?=\d)',o):
    L=b.split('\n'); 
    if len(L)<5: continue
    r=[x for x in L[1:] if '<' in x]; d=[x for x in r if not re.search(r'\+0 ack',x)]; last=float(r[-1].split()[0])
    u=[x for x in L[1:] if '>' in x and float(x.split()[0])<=last]
    print(L[0][:60],'| вх',len(r),'с данными',len(d),'исх до замирания',len(u),'всего',len(r)+len(u))
