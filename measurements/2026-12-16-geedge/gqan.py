import sys, re, statistics
# Итог gq.txt: по фазам — 5-минутные корзины (провалы / всего по меткам), медиана t_appconnect удачных,
# первый «штраф» — 2 провала проб к фронтам (G, V, Vc) за 10 мин.
rows, ph_start = [], {}
for ln in open(sys.argv[1], encoding='utf-8', errors='replace'):
    m = re.match(r'--- фаза (\w) (\d\d:\d\d:\d\d) wan', ln)
    if m:
        ph_start[m.group(1)] = m.group(2); continue
    m = re.match(r'(\d\d):(\d\d):(\d\d) (\w) (G|V|Vc|Y) (\S+) (\d{3}) (\S+) (\S+) (\d+)', ln)
    if m:
        h, mi, s, ph, tag, ip, code, tc, ta, rc = m.groups()
        t = int(h) * 3600 + int(mi) * 60 + int(s)
        rows.append((ph, t, tag, ip, float(ta) > 0 and rc == '0', float(ta), rc))
def sec(x):
    h, m, s = map(int, x.split(':')); return h * 3600 + m * 60 + s
for ph in dict.fromkeys(r[0] for r in rows):
    rr = [r for r in rows if r[0] == ph]
    t0 = sec(ph_start.get(ph, '00:00:00'))
    fix = lambda t: t + 86400 if t < t0 - 3600 else t
    print('=== фаза', ph, 'с', ph_start.get(ph))
    tags = ['G', 'V', 'Vc', 'Y']
    print('мин   ' + ' '.join('%-9s' % t for t in tags))
    nb = (max(fix(r[1]) for r in rr) - t0) // 300 + 1
    for b in range(nb):
        cell = []
        for tg in tags:
            x = [r for r in rr if r[2] == tg and (fix(r[1]) - t0) // 300 == b]
            cell.append('%d/%d' % (sum(not r[4] for r in x), len(x)) if x else '-')
        print('%-5d ' % (b * 5) + ' '.join('%-9s' % c for c in cell))
    for tg in tags:
        ok = [r[5] for r in rr if r[2] == tg and r[4]]
        if ok: print('  %s: удачных %d, медиана TLS %.0f мс' % (tg, len(ok), 1000 * statistics.median(ok)))
    fails = sorted(fix(r[1]) for r in rr if r[2] in ('G', 'V', 'Vc') and not r[4])
    pen = next((b for a, b in zip(fails, fails[1:]) if b - a <= 600), None)
    print('  первый штраф (2 провала за 10 мин):', 'нет' if pen is None else '%d мин от начала' % ((pen - t0) // 60))
    rcs = {}
    for r in rr:
        if not r[4]: rcs[r[2] + ' rc' + r[6]] = rcs.get(r[2] + ' rc' + r[6], 0) + 1
    if rcs: print('  провалы:', rcs)
