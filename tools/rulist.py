#!/usr/bin/env python3
"""Российские сети IPv4 для «Российские сайты напрямую» — готовый файл для iptables-restore (module/warp/ru-ipv4.rules).

python tools/rulist.py delegated-ripencc-extended-latest > module/warp/ru-ipv4.rules
Источник: https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest (страна, на которую выдан блок).
Цепочка VPN_RU (module/lib/ru.sh) делится по первому числу адреса, большие части — ещё по /12: пакет проходит не больше
нескольких сотен правил, а не все 9 тысяч. Готовый файл, а не разбор на телефоне: на MT6580 awk делал его 5 с.
Из списка вычтены сети Telegram, Google и общих CDN (module/warp/*.txt): их путь выбирают группы WARP.
"""
import ipaddress as ip, pathlib, sys

root = pathlib.Path(__file__).resolve().parent.parent / "module" / "warp"
ru, date = [], ""
for line in open(sys.argv[1], encoding="ascii", errors="replace"):
    f = line.rstrip("\n").split("|")
    if len(f) > 6 and f[0] == "2" or f[0].startswith("2."):
        date = f[5] if len(f) > 5 else date
    if len(f) > 6 and f[1] == "RU" and f[2] == "ipv4" and f[6] in ("allocated", "assigned"):
        a = ip.IPv4Address(f[3])
        ru += ip.summarize_address_range(a, a + int(f[4]) - 1)
cut = []
for name in ("telegram.txt", "google-ipv4.txt", "cdn-ipv4.txt"):
    for w in (root / name).read_text(encoding="utf-8").split():
        try:
            cut.append(ip.IPv4Network(w, strict=False))
        except ValueError:
            pass
nets = list(ip.collapse_addresses(ru))
for c in cut:
    out = []
    for n in nets:
        if c.supernet_of(n):
            continue
        out += n.address_exclude(c) if n.supernet_of(c) else [n]
    nets = out
nets = sorted(ip.collapse_addresses(nets))
sys.stdout.reconfigure(newline="\n", encoding="utf-8")
MARK = "CONNMARK --set-xmark 0x80000000/0x80000000"   # RU_CTMARK в module/lib/ru.sh
SPLIT = 40
by8 = {}
for n in nets:
    assert 12 <= n.prefixlen, n
    by8.setdefault(int(n.network_address) >> 24, []).append(n)
chains, rules = ["VPN_RU"], []
for a, part in by8.items():
    chains.append(f"VPN_RU_{a}")
    rules.append(f"-A VPN_RU -d {a}.0.0.0/8 -g VPN_RU_{a}")
    if len(part) <= SPLIT:
        rules += [f"-A VPN_RU_{a} -d {n} -j {MARK}" for n in part]
        continue
    by12 = {}
    for n in part:
        by12.setdefault(int(n.network_address) >> 20 & 15, []).append(n)
    for b, sub in by12.items():
        chains.append(f"VPN_RU_{a}_{b}")
        rules.append(f"-A VPN_RU_{a} -d {a}.{b * 16}.0.0/12 -g VPN_RU_{a}_{b}")
        rules += [f"-A VPN_RU_{a}_{b} -d {n} -j {MARK}" for n in sub]
print(f"# Сети IPv4, выданные России (RIPE NCC, {date}), сетей: {len(nets)}; собирает tools/rulist.py")
print("*mangle")
print("\n".join(f":{c} - [0:0]" for c in chains))
print("\n".join(rules))
print("COMMIT")
