# DoH-серверы: что работает, что умерло

Сводка замеров с 30.10 по 21.12.2026, в основном YOTA (13T), часть — Дом.ру и МТС. Состояние серверов меняется
за часы: «мёртв» значит «был мёртв в такой-то день», а не навсегда. Перед добавлением сервера в список —
`webctl.sh geocheck <адрес>` (проверка гео в WebUI) и, если его режут по имени, проверка через обход.

Обозначения: **прокси** — гео-DoH отдаёт для ChatGPT/Gemini/Claude свой адрес (SNI-прокси за рубежом);
**настоящие адреса** — прокси нет, сервис видит Россию; `loc=` — страна выхода по `/cdn-cgi/trace`.

## 1. Обычные DoH (основной и запасные, без гео)

| Сервер | Где у нас | Состояние |
|---|---|---|
| `https://dns.google/dns-query` | основной по умолчанию, Meta (ECS), DNS через VPN | работает; `https://8.8.4.4/dns-query` тоже, ECS работает |
| `https://dns.adguard-dns.com/dns-query` | запасной; у Kubarev основной | работает |
| `https://cloudflare-dns.com/dns-query` | запасной, DNS через VPN | с 18.11 YOTA резала по имени, 23.12 напрямую 28/28; `1.1.1.1` по адресу — 200 |
| `https://1.1.1.1/dns-query`, `https://8.8.8.8/dns-query` | последние запасные (с 23.12), bootstrap | по адресу, без SNI: 23.12 YOTA 20/20 и 20/20; обход их не трогает (1.1.1.1 с приёмами — TLS 1,8 с). В белом списке 11.11 открыты на части адресов |
| `https://9.9.9.9/dns-query` | последний запасной (с 23.12) | 23.12 YOTA через dnsproxy 8/8; в белом списке 11.11 закрыт; на Дом.ру 28.10 по адресу не проходил |
| `https://dns.quad9.net/dns-query` | запасной | работает; curl HTTP/1.1 даёт 505 (это «жив») |
| `https://doh.libredns.gr/dns-query` | запасной, список WebUI | напрямую работает, **через обход DoH ломается** (любой fake) |
| DNS4EU unfiltered | список WebUI | 02.11 ~265 мс; 08–09.11 мёртв обоими путями; рвёт TLS по ALPN |
| `https://dns.nextdns.io/...` | — | напрямую тайм-аут, через обход 200 (08–09.11) |
| Control D (`freedns.controld.com/p0`) | — | 02.11 YOTA режет TCP; 09.11 жив; гео нет |
| Mullvad | — | подмена ТСПУ (WRONG_VERSION_NUMBER) |

Бутстрап (обычный DNS для имён DoH): `77.88.8.8:53 1.1.1.1:53 8.8.8.8:53`, шифрованный — `https://1.1.1.1/dns-query
https://8.8.8.8/dns-query https://8.8.4.4/dns-query`.

## 2. Гео-DoH в списке по умолчанию (`DNS_GEO_UPSTREAMS`, v3.30)

21.12 — YOTA, `webctl.sh geocheck` через обход (8 сервисов: ChatGPT, Gemini, Claude, Grok, Spotify, Notion, JetBrains, DeepL);
днём то же показало «Сравнить все гео-DoH» в WebUI. Порядок — как в списке.

| Сервер | Последнее, что видели |
|---|---|
| `https://sync.bezmezhau.com/dns-query` | **21.12 8/8 NL**, 0,5–0,8 с (Gemini 2,1 с); прокси разные на сервисы (5.83.158.x, 185.236.9.x, 46.183.16.x) |
| `https://d.webshiftvpn.ru/dns-query` | **21.12 8/8 NL**, 0,55 с, прокси 31.31.207.68; только HTTP/2 (curl HTTP/1.1 — 400); `dns.webshiftvpn.ru` — то же |
| `https://dns.magicdns.ru/dns-query` | 18.11 мёртв, **21.12 ожил 7/8 FI** (109.120.187.249), Spotify — нет; на `www.googleapis.com` — свой прокси |
| `https://doh.fuckingspeedtest.com/dns-query` | новое имя zapret.moe; **21.12 8/8 NL** (147.45.157.50), но ~1,3 с |
| `https://free.pereval.top/dns-query` | DoH «Перевала» (адрес — на `pereval.top`); **21.12 5/8 DE** (144.31.159.147), Spotify, Notion, JetBrains — нет; YouTube, googleapis, GitHub — настоящие адреса |
| `https://dns.geodema.love/dns-query` | 21.12 6/8 GB (2.27.169.10); Gemini и JetBrains — настоящие адреса |
| `https://dns.dagami.ru/dns-query` | 21.12 5/8 US (91.218.247.249), Claude не отвечает, Notion — нет; через обход DoH 0/8 → `ZAPRET_DOH_ASIS` |
| `https://dns.bezmezhau.com/dns-query` | 08.11 и 12.11 не отвечал, 21.12 5–6/8; **28.12 8/8 NL на обоих выходах YOTA** (143.20.64.55, 31.58.216.201), ~0,5 с — в списке |
| `https://dns.semqka.xyz/dns-query` | 18.11 8/8; **21.12 4/8 NL** (2.27.106.187): Notion, DeepL — настоящие адреса; x.com и discord.com — своим прокси |
| `https://dns.zapret.moe/dns-query` | тот же сервер, что fuckingspeedtest; 21.12 8/8; YOTA резала по имени, через обход DoH — только нулевой подделкой |
| `https://cf.dns-ai.ru/dns-query` | вход DNS-AI через Cloudflare; 21.12 4/8 (Gemini, Spotify без прокси, Notion, JetBrains — нет) |

## 3. Видели или использовали — сейчас умерли или не годятся

| Сервер | Что было | Почему не годится |
|---|---|---|
| `dns.commonnet.work` | в списке 18.11–21.12 | **21.12 NXDOMAIN** — домен снят (08–12.11 лежал, 20.11 «ИИ не открываются») |
| `not-a-dns.quic.best`, `w.quic.best` | основной до 12.11, в списке до 21.12 | **21.12 NXDOMAIN** — домены сняты; переписывали www.googleapis.com |
| `dns.keyoneday.ru` | в списке 18.11–21.12 | 21.12 0/8: прокси 2.58.127.63 не отвечает, остальное — настоящие адреса; весь www.google.com — через прокси |
| `dns.wlrus.cfd` | основной/первый запасной 30.10–09.11 (60–84 мс) | 03.11 и 09.11 пустой ответ на github.com; 12.11 прокси ИИ мертвы; **21.12 ожил 6/8 NL** (191.217.212.117; Notion, DeepL — нет) |
| `api.magicdns.ru`, `de.magicdns.ru` | 08.11 прокси для ИИ, 12.11 de.magicdns в запасных | 09.11 api.github.com через свой прокси → 403; **21.12 NXDOMAIN** (живой только `dns.magicdns.ru`, см. раздел 2) |
| `api.magicinfo.art` (DoH MagicDNS — `/rpc`) | 12.11 в запасных, «чистый» | 18.11 мёртв; 21.12 ожил 7/8 FI — тот же прокси, что `dns.magicdns.ru`, не независимый запасной |
| `tamaev-gifts.xyz` | 12.11 в запасных, youtube/github своим прокси | через обход DoH 0/5; 18.11 прокси молчат |
| `dns.geohide.ru`, `dns.geohide.ru:444`, `geohide.ru` | 30.10 первый запасной (Gemini открывался) | плавают (0,1 с … 5 с, 503 по HTTP/1.1), прокси 193.233.112.x с YOTA молчат (12.11, 20.11); 21.12 `geohide.ru` TLS не отвечает |
| `eu.geohide.ru` | — | Gemini → Google `/sorry`; 18.11 3/8 плавает; 20.11 ChatGPT — настоящий адрес |
| `us.geohide.ru` | — | напрямую режут; прокси 192.255.159.241 / 37.221.93.128 молчат (08.11, 20.11) |
| `dns.comss.one` (и `router.comss.one`) | был в запасных до 18.11 | настоящие адреса (ChatGPT 8.47.69.0, Gemini — Google; 21.12 так же); 08.11 TCP 4–6 с и RST |
| `dns.malw.link`, malw через `*.cloudflare-gateway.com` | — | только HTTP/2; прокси 179.254.166.x / 62.133.62.97 / 48.102.233.174 с YOTA молчат |
| `dns.dns-ai.ru`, `dns-ai.ru` | — | только HTTP/2; сборщик чужих прокси; 20.11 прокси 48.102.233.174 молчит |
| `dns.astracat.ru`, `dns.astracat.network` | — | 30.10–09.11 мертвы / SERVFAIL; 20.11 прокси 48.102.233.174 молчит |
| `dns.mafioznik.xyz` | — | SERVFAIL / не отвечает (30.10–20.11) |
| `free.shecan.ir` | — | SERVFAIL (30.10, 08.11, 20.11); иранский «против санкций» (Docker Hub, Android dev) |
| `dns.akile.ai` | — | китайский AKDNS: разблокировка по IP клиента через кабинет; без аккаунта нет адресов (20.11, 21.12) |
| `dns.nullsproxy.com` | — | прокси только ChatGPT, только HTTP/2 |
| `xbox-dns.ru` | — | 0.0.0.0 на ИИ |
| `dns.zombiez.ru`, `dnsdoh.art`, `d.kekew.info`, `ru-mow.doh.sb` | — | настоящие адреса |
| SERVFAIL, нужен ключ или мертвы (30.10) | — | `dns.speed-benz.co.uk`, `dns.dnsrender.info`, `dns.bizonre.co.im`, `host.white-dns.info`, `*.geodns.info`, `jqdns.dns-ai.ru`, `yj0dns.nullsproxy.com`, `*.abrdns.com`, `dns.geohide.ru:8443` |

## 4. Подводные камни

- **Закрыты по IP на строгом выходе YOTA (AS31133, 28.12):** `dns.magicdns.ru`, `doh.fuckingspeedtest.com` — открывает только третий приём (подделка длины);
  fuckingspeedtest и открытый отвечает 504 на 10 запросов из 24 (перегружен). Каталог двух выходов — `measurements/2026-12-28-doh-two-exits`.
- **Свои прокси не только для ИИ.** quic.best (not-a-dns, w.), bezmezhau и `dns.magicdns.ru` отдают свой прокси на `www.googleapis.com`;
  MagicDNS — на `api.github.com` (403); keyoneday — на весь `www.google.com`; tamaev — на YouTube и GitHub;
  semqka — на x.com и discord.com. Поэтому гео-DoH получает только имена гео-списка (`dns/geo.txt`), а запасные
  `-f` — тоже через него (`DNS_GEO_STRICT`), иначе YouTube и Google шли бы через чужие прокси.
- **Режут по имени, не по адресу:** zapret.moe, cloudflare-dns.com (YOTA, с 18.11). Через обход DoH (`DNS_VIA_ZAPRET`)
  проходят нулевой подделкой; LibreDNS и dagami через обход, наоборот, ломаются (`ZAPRET_DOH_ASIS`).
- **Только HTTP/2** (curl на телефонах HTTP/2 не умеет): malw, dns-ai, webshift, nullsproxy. Проверять через временный
  dnsproxy (так делает `webctl.sh geocheck <адрес>`).
- **Claude через любой прокси curl-ом — 403** (проверка ботов Cloudflare); ChatGPT и Claude проверяются по `/cdn-cgi/trace`.
- **Gemini по странице не проверить:** из России `gemini.google.com/app` на настоящем адресе отдаёт 200 без признаков
  отказа (20.11), поэтому «настоящий адрес Google» = закрыт.
- **Проверка без обхода врёт для серверов, которых режут по имени:** 20.11 geocheck «нет адреса» у 7 из 10 серверов
  QuickDNS, а через обход телефона почти все отдали адреса (но их прокси молчали).
