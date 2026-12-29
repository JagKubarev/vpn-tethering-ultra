# maps.py ДАМП АДРЕС — что ушло мусором (7a) и что из этого пришло (SACK), до какого байта подтверждено
import re,subprocess,sys,collections as C
o=subprocess.run([sys.executable,'pc.py',sys.argv[1],sys.argv[2],'42000','44999','-v'],capture_output=True).stdout.decode('utf8'); D=C.Counter()
for b in re.split(r'\n(?=\d)',o):
    L=b.split('\n'); z=[]; f=None
    for x in L[1:]:
        g=re.search(r'> seq (\d+)\+(\d+) ack',x)
        if g and '7a7a7a7a' in x: z.append('%s+%s'%g.groups())
        elif g and z and f is None and int(g[2])>0: f='после'
        elif g and int(g[2])>0 and not z: f=None; last='%s+%s'%g.groups()
    if not z: continue
    ak=max([int(re.search(r'ack (\d+)',x)[1]) for x in L[1:] if '<' in x and int(re.search(r'ack (\d+)',x)[1])<1<<30] or [0])
    s=set(y for x in L[1:] if '<' in x for y in re.findall(r"'(\d+-\d+)'",x))
    D[(' '.join(z),'заполнение '+(f or 'до'),'дошли: '+(' '.join(sorted(s)) or 'нет'),'подтв %d'%ak)]+=1
for k,n in sorted(D.items()): print(n,'×',' | '.join(k))
