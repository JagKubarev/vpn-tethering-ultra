import sys, collections
# geovar.txt: «круг сервер d|w R ключ|состояние|имя|…» -> по серверу: работает сервисов по кругам напрямую и через WARP,
# какие сервисы меняли состояние от круга к кругу
st = collections.defaultdict(dict)   # (сервер, режим, сервис) -> {круг: состояние}
srv, err, tm = [], collections.defaultdict(list), {}
for line in open(sys.argv[1], encoding='utf-8'):
    f = line.rstrip('\n').split(' ', 3)
    if len(f) < 4 or not f[0].isdigit(): continue
    k, h, m, rest = int(f[0]), f[1], f[2], f[3]
    if h not in srv: srv.append(h)
    if m == 'T': tm.setdefault(h, []).append(rest); continue
    if rest.startswith('ERR'): err[(h, m)].append('%d:%s' % (k, rest[4:40])); continue
    if not rest.startswith('R '): continue
    p = rest[2:].split('|')
    if p[0] in ('vpn', 'via', 'gid'): continue
    st[(h, m, p[2] if len(p) > 2 and p[2] else p[0])][k] = p[1]
rounds = sorted({k for v in st.values() for k in v}) or [1, 2, 3]
print('| сервер | напрямую по кругам | через WARP по кругам | скачут напрямую | скачут через WARP |')
print('|---|---|---|---|---|')
for h in srv:
    cells = []
    for m in ('d', 'w'):
        svc = [s for (hh, mm, s) in st if hh == h and mm == m]
        cnt = []
        for k in rounds:
            ok = sum(1 for s in svc if st[(h, m, s)].get(k) == 'ok')
            cnt.append('%d/%d' % (ok, len(svc)) if svc else '—')
        cells.append(' '.join(cnt) + (' ERR ' + ','.join(err[(h, m)]) if err[(h, m)] else ''))
    for m in ('d', 'w'):
        fl = [s for (hh, mm, s) in st if hh == h and mm == m and len(set(st[(h, m, s)].values())) > 1]
        cells.append(', '.join(fl) or '—')
    print('| %s | %s |' % (h, ' | '.join(cells)))
print()
print('время, с:', '; '.join('%s %s' % (h, '/'.join(tm.get(h, []))) for h in srv))
