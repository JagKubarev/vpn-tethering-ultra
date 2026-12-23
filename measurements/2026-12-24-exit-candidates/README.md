# Кандидаты в запасной выход. YOTA, 24.12.2026, 00:45

TLS со своим именем напрямую (группа 3970, с обходом модуля), 2 раза, и через WARP (`h.sh`, `h.lst`). Аккаунтов не заводили.

- Облака напрямую 2/2: Google (www, script.google.com, script.googleusercontent.com), workers.dev, pages.dev, vercel.app, netlify.app, deno.com,
  onrender.com, run.app, huggingface.co, Fastly, AWS. Нет: nextjs.vercel.app. azure.microsoft.com — TLS есть, ответа нет.
- Tor: snowflake-broker.torproject.net и 1098762253.rsc.cdn77.org (вход Snowflake) отвечают; сам Snowflake не проверялся.
- VPN: сайты и API чаще открыты (hide.me, Mullvad, TunnelBear, Aloha, Browsec, Planet VPN, nthLink, Lantern). Закрыты напрямую и живы через WARP:
  api.windscribe.com, client.hola.org, free-nl-v4.hideservers.net (бесплатный сервер hide.me). Открытый сайт не значит, что живы серверы.
- edge.microsoft.com напрямую закрыт; открытого клиента Edge Secure Network не нашли.
- Фронт Google (имя www.google.com, Host script.google.com): 404 на несуществующий скрипт, 3 из 3 — дошло ли до script.google.com, по этому не видно.

## VPN браузера Edge (Secure Network), разбор без запуска

- Работает на Cloudflare Privacy Proxy (документация Cloudflare): HTTP CONNECT по HTTP/2 и HTTP/3, вход — токены Privacy Pass.
- Строки `msedge.dll` 159.0.4402.78: права `v1.edge-vpn-client.microsoft.com/EdgeVPN.TokenGeneration`, путь `vpntokenservice/api/v1/`, `rsabpss-2048`,
  `ms_privacy_proxy`. Адреса прокси и сервиса токенов готовыми строками не нашлись — вероятно, приходят с сервера. В коде на GitHub упоминаний нет.
- Справка Microsoft: личный аккаунт, 5 ГБ в месяц, есть не во всех регионах; адрес выхода — похожий, из того же региона, страну выбрать нельзя.
- login.live.com и login.microsoftonline.com с телефона напрямую: ошибка TLS (по одной пробе, с WARP не сравнивали).
- `proxy.g2.fastly-masque.net:2498` в том же файле — Private AI из Chromium (Google), к VPN Edge не относится.

## Серверы Firefox VPN на других адресах Fastly (`ff.sh`, 00:51)

Имя muc139.m1.fastly-masque.net, порт 2499, с проверкой сертификата. В 23.235.42.0/24 отвечают и адреса не из списка Mozilla (.41, .77, .200, .254) —
напрямую и через WARP; вне подсети — 0 из 11 и там и там; порт 443 — чужой сертификат или отказ. Блок одного адреса обходится соседним, блок всей /24 — нет.
Все 34 имени из списка Mozilla указывают в эту подсеть. Идея и карта адресов — armanlife/arman-vpn-client (код не брали).
