import sys,collections as c
for f in sys.argv[1:]:
    t=c.defaultdict(lambda:c.defaultdict(list)); 
    for l in open(f,encoding='utf-8'):
        if l[0]=='#': print(l.strip()); continue
        q=l.rstrip().split('|',3)
        if len(q)==4: t[q[0]][q[1]].append(q[3][:1])
    print(f,'заход: сайтов открылось целиком (3 запроса из 3) | открылись хотя бы раз | ни разу')
    for n in t:
        v=t[n].values(); k=max(map(len,v))
        print(f'{n:15}',*[sum(len(x)>i and x[i]=="3" for x in v) for i in range(k)],'|',sum('3' in x for x in v),'|',sum('3' not in x for x in v),'из',len(v))
