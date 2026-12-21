import sys, re, collections
# сводка wsf.txt: вариант × кластер — ответов из попыток (обычный + большой ClientHello), среднее время TLS у ответивших
ok = collections.defaultdict(int); n = collections.defaultdict(int); t = collections.defaultdict(float)
rx = re.compile(r'^\S+ (\d+) (\S+) rr\d---sn-(\S+)\.googlevideo\.com \S+ обычный: (.*) \| большой: (.*)$')
vs, cs = [], []
for line in open(sys.argv[1], encoding='utf-8'):
    m = rx.match(line.strip())
    if not m: continue
    _, v, c, a, b = m.groups()
    if v not in vs: vs.append(v)
    if c not in cs: cs.append(c)
    for r in (a, b):
        f = r.split()
        if len(f) < 4: continue
        for k in ((v, c), (v, '*')):
            n[k] += 1
            if f[0] == '204' and f[3] == '0':
                ok[k] += 1; t[k] += float(f[1])
print('| вариант | ' + ' | '.join(cs) + ' | всего |')
print('|---' * (len(cs) + 2) + '|')
for v in vs:
    row = []
    for c in cs + ['*']:
        k = (v, c)
        row.append('%d/%d%s' % (ok[k], n[k], (', %.2f с' % (t[k] / ok[k])) if ok[k] else ''))
    print('| %s | %s |' % (v, ' | '.join(row)))
