import re,glob,sys,collections as C
ml=[]
for l in open('mod.log',encoding='utf8',errors='replace'):
    m=re.match(r'\[(\d\d):(\d\d):(\d\d)\] (.*)',l)
    if m: ml.append((int(m[1])*3600+int(m[2])*60+int(m[3]),m[4]))
T=C.defaultdict(C.Counter)
for d in sorted(glob.glob(sys.argv[1]+'/*-[rde]')):
    W=[float(x.split()[1]) for x in open(d+'/marks')]; a=(int(W[0])+28800)%86400-6; b=(int(W[-1])+28800)%86400+5; q=d[-1]; c=C.Counter(); ex=[]
    for t,x in ml:
        if a<=t<=b and x.startswith('YouTube'):
            k='молчит на запрос' if 'без ответа' in x else 'середина ответа' if 'посреди' in x else 'отказ/ClientHello' if 'ClientHello' in x or 'рукопож' in x else 'в список' if 'малое окно на' in x else 'прочее'; c[k]+=1; ex.append(x[9:150])
    T[q]+=c; T[q]['с']+=b-a; print('==',d,dict(c)); [print('   ',e) for e in ex if q in 'de']
for q in T: print(q,dict(T[q]))
