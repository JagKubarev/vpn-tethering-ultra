# Proton напрямую с vt_soft_crck_v6_long. YOTA, 13T, 30.12.2026, 15:18–15:21

Из 4 попыток подряд на адрес: TLS прошёл. «Мимо» — та же сеть без обхода, WARP — MASQUE, выход DE (`pr.sh`, `pr2.sh`, вывод `r1.txt`, `r2.txt`).

| Что | С обходом | Мимо обхода | WARP |
|---|---|---|---|
| Сайты и API, 11 имён: proton.me, account, account-api, mail-api, drive, calendar, pass, vpn-api, protonvpn.com, account.protonvpn.com, api.protonvpn.ch | 44/44 | 0/44 | 44/44 |
| mail.proton.me (185.70.42.37), два прогона | 0/8 | 0/8 | 8/8 |
| 15 бесплатных серверов VPN, TLS на 443 по адресу | 0/60 | 0/60 | 52/60 |
| Контроль: ya.ru | 4/4 | 4/4 | 4/4 |

TCP к серверам VPN встаёт у 11 из 15 (`http://адрес:443`; у https время соединения без TLS = 0 — в `r1.txt` это не «TCP закрыт»).
Не проверено: чем mail.proton.me отличается от соседей по сети; WireGuard (23.12 напрямую 0 из 116); другие операторы.
Вывод: сайты Proton обходу по силам, веб-почта и сам Proton VPN — через WARP.
