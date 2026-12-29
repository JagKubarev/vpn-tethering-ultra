# pause.py ДАМП АДРЕС — соединения, где после тишины >8 с пошли данные: длина тишины, где началось, сколько подтверждено, сколько пакетов ответа
import re,subprocess,sys,collections as C
o=subprocess.run([sys.executable,'pc.py',sys.argv[1],sys.argv[2],'41000','44999','-v'],capture_output=True).stdout.decode('utf8'); D=C.defaultdict(list)
N={'41':'П3','42':'hello','43':'synhello','44':'rstsynh'}
for b in re.split(r'\n(?=\d)',o):
    L=[x for x in b.split('\n')[1:] if x.strip()]; T=[(float(x.split()[0]),'>' in x[:14],x) for x in L]
    for i in range(1,len(T)):
        if T[i][0]-T[i-1][0]>8 and T[i][1] and re.search(r'\+[1-9]',T[i][2]) and T[i][0]>9:
            R=T[i:]; d=[tuple(map(int,re.search(r'seq (\d+)\+(\d+)',x).groups())) for t,u,x in R if u and re.search(r'\+[1-9]',x)]
            st=min(a for a,n in d); ak=max([int(re.search(r'ack (\d+)',x)[1]) for t,u,x in R if not u and int(re.search(r'ack (\d+)',x)[1])<1<<30] or [0])
            D[(round((T[i][0]-T[i-1][0])/5)*5,N[b[:2]])].append('с %d подтв %s'%(st,ak or 'ничего')); break
for k,v in sorted(D.items()): print('тишина ~%d с'%k[0],k[1],'|',';  '.join(v))
