# Таблица: стойка × круг — сколько из K попыток дали 204 без окна; в списке малого окна ли /28 в этот круг
import sys, glob, re, ipaddress, collections
L = sys.argv[1]
rounds = {int(l.split()[0]): l.split()[2] for l in open(L + '/rounds.txt') if l[0].isdigit()}
tab = collections.defaultdict(dict); inl = collections.defaultdict(dict)
for r in sorted(rounds):
    nets = []
    try: nets = [ipaddress.ip_network(x.strip()) for x in open(f'{L}/list.{r}') if '/' in x and not x.startswith('0.0.0.0')]
    except OSError: pass
    c = collections.Counter(); n = collections.Counter()
    for l in open(f'{L}/gz.{r}.txt', encoding='utf-8'):
        a = l.split()
        if a and a[0] == 'R': n[a[3]] += 1; c[a[3]] += a[4] == '204'
    for ip in n:
        tab[ip][r] = f'{c[ip]}/{n[ip]}'; inl[ip][r] = any(ipaddress.ip_address(ip) in x for x in nets)
print('стойка          ' + ' '.join(f'{rounds[r][:5]:>5}' for r in sorted(rounds)))
for ip in sorted(tab, key=lambda s: tuple(map(int, s.split('.')))):
    print(f'{ip:16}' + ' '.join(f"{tab[ip].get(r, '  -'):>4}{'*' if inl[ip].get(r) else ' '}" for r in sorted(rounds)))
print('* — /28 в списке малого окна в этот круг')
