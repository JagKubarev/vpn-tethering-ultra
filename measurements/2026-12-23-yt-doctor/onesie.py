# onesie.py каталог… — «быстрый запуск» YouTube: пачка ~10 КБ на видеосервер сразу после свайпа. Ответил ли он или через ~4 с приложение
# ушло запасным путём (~8 КБ на youtubei). Адрес видеосервера — по имени из DNS, метке или сети (пачки к одному адресу 8–14 КБ)
import sys,runpy,io,contextlib,collections
for D in sys.argv[1:]:
    sys.argv=['x',D]; b=io.StringIO()
    with contextlib.redirect_stdout(b): g=runpy.run_path('measurements/2026-12-23-yt-doctor/yda.py',run_name='m')
    F,N,sw=g['F'],g['N'],g['sw']; scr={x.split()[1]:x.split('движение ')[1].split(',')[0] for x in b.getvalue().splitlines() if x.startswith('  экран #')}
    api=lambda k:'youtubei' in N.get(k[2],'') or k[2].startswith('172.217.11'); gv=lambda k:'googlevideo' in N.get(k[2],'') or k[2].startswith('188.234.130.')
    print('==',D.replace('\\','/').split('/')[-1])
    def burst(k,a,z):  # пачки клиента: (начало, байт, ответ за 1 с после, за 4 с)
        o=[]
        for e in F[k]:
            if e[1] and e[2]>60 and a<=e[0]<z:
                if o and e[0]-o[-1][2]<.12: o[-1][1]+=e[2]; o[-1][2]=e[0]
                else: o.append([e[0],e[2],e[0]])
        return [(t,n,sum(x[2] for x in F[k] if not x[1] and u<x[0]<u+1),sum(x[2] for x in F[k] if not x[1] and u<x[0]<u+3.7)) for t,n,u in o]
    for i,(t,n) in enumerate(sw):
        z=sw[i+1][0]-.5 if i+1<len(sw) else t+7
        on=[(k,)+x for k in F if gv(k) for x in burst(k,t-.5,t+1) if 8000<x[1]<18000]; fb=[(k,)+x for k in F if api(k) for x in burst(k,t+.3,z) if 7000<x[1]<10500]
        print(f"#{n} экран: {scr.get('#'+n,'?'):18}",'быстрый запуск:',' '.join(f"{'quic' if k[0]==17 else 'tcp'}:{k[1]} {k[2]} {x-t:+.1f}с {s}Б → {r1}Б/1с {r4//1024}КБ/3,7с" for k,x,s,r1,r4 in on) or '—','| запасной youtubei:',' '.join(f'{x-t:+.1f}с {s}Б→{r4}Б' for k,x,s,r1,r4 in fb) or '—')
