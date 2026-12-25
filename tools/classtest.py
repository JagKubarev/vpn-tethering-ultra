# Разбор classtest.sh: python -I -X utf8 classtest.py файл [файл…] — таблица «приём × сайт» и класс сети
import sys, collections as C
for f in sys.argv[1:]:
    R = C.defaultdict(lambda: C.defaultdict(list)); fz = []; order = []; print('=====', f)
    for l in open(f, encoding='utf8', errors='replace'):
        p = l.split()
        if p[:1] == ['R'] and len(p) == 4: R[p[1]][p[2]].append(p[3]); (p[2] in order or p[2] in '-ya.ru') or order.append(p[2])
        elif p[:1] == ['F']: fz.append(l.strip()[2:])
        elif p[:1] and p[0] in ('СЕТЬ', 'ERR', 'КОНЕЦ', 'АДРЕСА'): print(l.strip())
    blocked = [s for s in order if 'ok' not in R['0_без_обхода'][s]]
    print('закрыты без обхода:', ' '.join(f"{s}({'/'.join(sorted(set(R['0_без_обхода'][s])))}; чужое имя: {'/'.join(sorted(set(R['0_чужое_имя'][s])))})" for s in blocked) or 'ни один', '| контроль ya.ru', f"{R['0_контроль']['ya.ru'].count('ok')}/{len(R['0_контроль']['ya.ru'])}")
    print('приём'.ljust(24), *[s[:12].ljust(13) for s in order], 'закрытых открыто')
    tot = {}
    for t in sorted(R):
        if t[0] == '0': continue
        c = [R[t][s] for s in order]; n = sum(x == 'ok' for s in blocked for x in R[t][s]); m = sum(x != 'нет_tcp' for s in blocked for x in R[t][s])  # нет_tcp — адрес не ответил, приём ни при чём; tot[t] = (n, m)
        print(t.ljust(24), *[(f"{x.count('ok')}/{len(x)}" + (' ' + C.Counter(y for y in x if y != 'ok').most_common(1)[0][0] if x.count('ok') < len(x) else '')).ljust(13) for x in c], f"{n}/{m}", *[k for k in R[t].get('-', [])])
    print('загрузка 100 КБ:', ' | '.join(fz))
