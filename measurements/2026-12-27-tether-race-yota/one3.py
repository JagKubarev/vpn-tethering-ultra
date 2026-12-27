import sys,re,glob,os,statistics as st
# старт ролика (листание -> onPlaying), остановки посреди ролика (onBuffering после старта -> onPlaying), недоступные (плеер их не грузит)
A={}
P=(('load','loadOnesieVideo\\('),('lv','\\.loadVideo\\('),('next','playNextInQueue\\('),('play','onPlaying\\('),('buf','onBuffering\\('),('stop','onStopped\\('),('seek','onSeek|onPausedSeeking'),('err','net.read error|Fatal error occurred during Onesie'))
for d in sorted(x for r in sys.argv[1:] for x in glob.glob(r+'/*-[012]')):
    ev=[]
    for l in open(d+'/logcat.txt',encoding='utf8',errors='replace'):
        if not re.match(r'\s*\d{10}\.',l): continue
        for k,r in P:
            if re.search(r,l): ev.append((float(l.split()[0]),k)); break
    if not ev or not os.path.exists(d+'/marks'): continue
    W=[float(x.split()[1]) for x in open(d+'/marks')]; W.append(max(W[-1]+4.3,ev[-1][0]+.2)); out=[]; hold=[]
    for i in range(len(W)-1):
        a,b=W[i]-.1,W[i+1]-.1; e=[x for x in ev if a<=x[0]<b]; p=[t for t,k in e if k=='play']
        if not p:
            out.append('недоступен' if not any(k in('lv','next','buf') for t,k in e) else 'СТОИТ'); continue
        out.append(round(max(0,p[0]-W[i]),1)); s=None
        for t,k in e:
            if t<=p[0]+.3: continue
            if k=='buf' and s is None: s=t
            elif k in('play','stop') and s is not None: hold.append(round(t-s,1)); s=None
        if s is not None: hold.append(round(b-s,1))
    q=d[-1]; A.setdefault(q,[[],[],0,0]); A[q][0]+=out; A[q][1]+=hold; rd=lambda f,k:[l for l in open(d+'/'+f) if k in l] if os.path.exists(d+'/'+f) else []
    g,r,lg=rd('qrace',' портов '),rd('race','открыто'),rd('log','рву соединение'); A[q][2]+=len(g); A[q][3]+=len(r)
    print(d,' '.join(map(str,out)),'| остановки',hold,'| срывов onesie',sum(k=='err' for t,k in ev),'| QUIC',len(g),'пустых',sum(' ответил 0 ' in l for l in g),'| TCP',len(r),'пустых',sum(' ответило 0 ' in l for l in r))
for q,(o,h,g,r) in sorted(A.items()):
    v=[x for x in o if not isinstance(x,str)]; print(f"режим {q}: роликов {len(o)-o.count('недоступен')}, стоят {o.count('СТОИТ')}, старт медиана {st.median(v):.2f} худший {max(v)}, дольше 2 с {sum(x>2 for x in v)}; остановок {sum(x>=.5 for x in h)}, всего {sum(h):.1f} с; гонок QUIC {g}, TCP {r}")
