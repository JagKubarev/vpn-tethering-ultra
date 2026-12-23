# TLS и первый байт ответа HTTP от начала попытки, пауза между ними. sumt.py файл...   (R круг вариант адрес код TCP TLS TTFB rc)
import sys, collections
d = collections.defaultdict(list); n = collections.Counter(); tls = collections.Counter()
for f in sys.argv[1:]:
    for l in open(f, encoding='utf8'):
        p = l.split()
        if p[:1] == ['R'] and len(p) == 9:
            n[p[2]] += 1; tls[p[2]] += float(p[6]) > 0
            if p[4] == '204': d[p[2]].append((float(p[6]), float(p[7])))
q = lambda x, k: sorted(x)[min(len(x) - 1, int(len(x) * k))]
print('вариант        TLS готов  ответ     | TLS p50 p90 | ответ p50 p90 max | пауза TLS→ответ >0,3 с')
for v in n:
    x = d[v] or [(0, 0)]; a = [i[0] for i in x]; b = [i[1] for i in x]
    print(v.ljust(14), f'{tls[v]}/{n[v]}'.ljust(10), f'{len(d[v])}/{n[v]}'.ljust(9), '|', f'{q(a,.5):.2f} {q(a,.9):.2f} | {q(b,.5):.2f} {q(b,.9):.2f} {max(b):.2f} |', f'{sum(j - i > .3 for i, j in x)}/{len(d[v])}')
