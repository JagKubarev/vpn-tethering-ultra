# открыто = есть код и ответ дошёл до конца; «з» — ответ начался и завис; «т» — TLS есть, ответа нет
import sys,collections
for fn in sys.argv[1:]:
    d=collections.OrderedDict(); cols=[]; R=[]
    for s in open(fn,encoding='utf8'):
        if s[0]=='#': print(fn,s.strip()[:120]); continue
        a=s.split()
        if len(a)==8: R.append(a)
    TM=max([float(a[7]) for a in R if a[4]=='000'] or [9])//.5*.5
    for a in R:
        c=a[1]+' '+a[2][:14]
        if c not in cols: cols.append(c)
        x=d.setdefault(a[0],{}).setdefault(c,[0,0,0,0]); x[1]+=1; ok=a[4]!='000'; end=float(a[7])<TM
        x[0]+=ok and end; x[2]+=ok and not end; x[3]+=(not ok) and float(a[6])>0
    print('%-9s'%'', ' | '.join(cols))
    for k,v in d.items(): print('%-9s'%k,' | '.join(('%d/%d'%tuple(v[c][:2])+('з%d'%v[c][2] if v[c][2] else '')+('т%d'%v[c][3] if v[c][3] else '') if c in v else '-').center(len(c)) for c in cols))
