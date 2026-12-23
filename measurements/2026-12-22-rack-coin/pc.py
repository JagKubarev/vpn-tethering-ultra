# Разбор закачек из pcap (вывод tshark -T fields): по каждому потоку — когда шли данные, паузы, что было после последних. pc.py файл.tsv
import sys, collections
F = collections.defaultdict(list)
for l in open(sys.argv[1], encoding='utf8'):
    p = l.rstrip('\n').split('\t')
    F[p[0]].append((float(p[1]), p[2], int(p[3]), int(p[4] or 0), int(p[5] or 0), int(p[6] or 0), p[7], p[8]))
phone = ('10.', '100.')
for s, x in F.items():
    srv = [a for a in x if not a[1].startswith(phone)]; me = [a for a in x if a[1].startswith(phone)]
    d = [a for a in srv if a[3]]; 
    if sum(a[3] for a in d) < 60000: continue
    t0 = x[0][0]; ch = [a[0] - t0 for a in me if a[3] > 200][:1]; end = max(a[4] + a[3] for a in d)
    new = []; top = 0; holes = 0
    for a in d:
        e = a[4] + a[3]
        if e > top:
            if top and a[4] > top: holes += 1
            top = e; new.append(a[0] - t0)
    gaps = sorted(((b - a, a) for a, b in zip(new, new[1:])), reverse=True)[:3]
    last = new[-1]; la = [a for a in srv if a[0] - t0 > last + .001]; lm = [a for a in me if a[0] - t0 > last + .001]
    ack = max(a[5] for a in me if a[5]); sk = sum(1 for a in me if a[7])
    sec = collections.Counter(int(a[0] - t0) for a in d for _ in range(a[3]))
    print(f"поток {s} порт {x[0][2]} сервер {srv[0][1]}: данные {end/1024:.0f} КБ, CH {ch}, первые {new[0]:.2f}, последние новые {last:.2f}, конец {x[-1][0]-t0:.2f}")
    print('   КБ по секундам:', ' '.join(f'{sec[i]>>10}' for i in range(int(x[-1][0] - t0) + 1)), '| паузы:', ' '.join(f'{g:.2f}с@{a:.2f}' for g, a in gaps), f'| дыр {holes}, ACK с SACK {sk}')
    print(f'   после последних новых: от сервера {len(la)} пак. (данных {sum(1 for a in la if a[3])}), от телефона {len(lm)}; не подтверждено {end-ack}')
