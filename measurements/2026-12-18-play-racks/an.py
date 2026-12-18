import sys,re,collections
lines=open(sys.argv[1],encoding='utf-8').read().split('\n')
t=None; seen=collections.OrderedDict()
def sec(s): h,m,x=map(int,s.split(':')); return h*3600+m*60+x
for i,l in enumerate(lines):
    if l.startswith('T '): t=l.split()[1]; continue
    if not l.startswith('tcp'): continue
    f=l.split(); peer=f[5].replace('[::ffff:','').replace(']','').rsplit(':',1)[0]; lp=f[4].rsplit(':',1)[1]
    who=re.search(r'users:\(\("([^"]+)"',l); who=who.group(1) if who else '?'
    info=lines[i+1] if i+1<len(lines) else ''
    m=re.search(r'bytes_received:(\d+)',info); br=int(m.group(1)) if m else 0
    k=(peer,lp)
    if k not in seen: seen[k]={'t0':t,'pts':[],'who':who}
    seen[k]['pts'].append((t,br))
    r=re.search(r' rtt:([\d.]+)',info); seen[k]['rtt']=r.group(1) if r else ''
tot=0; per=collections.Counter()
for k,v in seen.items():
    p=v['pts']; b=p[-1][1]; tot+=b
    if b<100000: continue
    dur=max(1,sec(p[-1][0])-sec(p[0][0])); mx=0; lt=sec(p[0][0]); lb=p[0][1]
    for tt,bb in p:
        if bb>lb: lb=bb; lt=sec(tt)
        mx=max(mx,sec(tt)-lt)
    print(v['t0'],p[-1][0],v['who'],k[0],'%.2f МБ'%(b/1e6),'%.1f Мбит/с'%(b*8/1e6/dur),'стоял до',mx,'с','rtt',v['rtt'])
ts=[sec(l.split()[1]) for l in lines if l.startswith('T ')]
print('всего по TCP %.1f МБ за %d с'%(tot/1e6, ts[-1]-ts[0]))
