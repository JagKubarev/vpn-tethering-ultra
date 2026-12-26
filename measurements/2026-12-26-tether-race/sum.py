import sys,statistics as st
R={}
for l in open(sys.argv[1]):
    f=l.split()
    if len(f)<8: continue
    R.setdefault(f[1],[]).append([int(f[3]),int(f[4])]+[float(x) for x in f[5:8]])
q=lambda a,p:sorted(a)[min(len(a)-1,int(len(a)*p))]
for v in ('tcp','race','quic','qrace'):
    r=R.get(v)
    if not r: continue
    ok=[x for x in r if x[0]]; t=[x[2] for x in ok if x[2]]; full=[x for x in ok if x[0]==206]
    d=[x[1]*8/1e6/max(x[4]-x[3],.01) for x in full]
    print(f"{v:6} ответ {len(ok)}/{len(r)}  TLS медиана {st.median(t):.2f} 90% {q(t,.9):.2f} макс {max(t):.2f} дольше1с {sum(x>1 for x in t)}  кусков {len(full)} скорость медиана {st.median(d) if d else 0:.1f} Мбит/с  всего медиана {st.median([x[4] for x in full]) if full else 0:.2f} с")
