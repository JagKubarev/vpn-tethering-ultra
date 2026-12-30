# Программы внутри модуля

В `module/bin/` лежат исполняемые файлы, без которых модуль не работает: сам он — скрипты и WebUI. Здесь — что делает каждый, когда запускается и как проверить,
что файл тот самый. У каждого две сборки, `-arm64` и `-arm` (armv7); при установке на телефоне остаётся только подходящая.

## Что для чего

| Файл | Что делает | Когда работает | Размер, arm64 |
|---|---|---|---|
| `nfqws2` | Обход DPI: через NFQUEUE получает начало соединений и меняет его по выбранной стратегии | Обход включён | 0,6 МБ |
| `dnsproxy` | Шифрованный DNS (DoH, DoT) для телефона и раздачи, запасные серверы, отдельные серверы для гео-имён | «Свой DNS» включён | 11,5 МБ |
| `conntrack` | Закрывает старые соединения раздачи, когда меняется путь (VPN ↔ напрямую) | В момент переключения | 0,9 МБ |
| `amneziawg-go` | Туннель AmneziaWG: WARP и свой сервер | WARP включён, протокол AmneziaWG; свой сервер | 3,3 МБ |
| `awg` | Настраивает этот туннель и показывает его состояние | Там же, короткими вызовами | 0,1 МБ |
| `usque` | WARP по протоколу MASQUE, как у приложения 1.1.1.1 (HTTP/3 по UDP или HTTP/2 по TCP) | WARP включён, протокол MASQUE | 13,7 МБ |
| `vtfox` | Клиент Firefox VPN: вход, список серверов, локальный прокси; открывает WARP в выбранной стране | Firefox VPN включён или выбрана страна WARP | 8,3 МБ |
| `hev-socks5-tproxy` | Заводит соединения телефона и раздачи в прокси `vtfox` | Firefox VPN включён | 0,3 МБ |
| `curl` | Проверки сайтов, DNS и выходов | Когда в прошивке нет своего или он не запускается | 6,5 МБ |
| `vtqrace` | Гонка QUIC: первый запрос к видеосерверу YouTube уходит с нескольких портов, остаётся тот, что ответил | `YT_QRACE` (включена) или гонки раздаче | 0,4 МБ |
| `vtrace` | То же для TCP: несколько соединений, остаётся ответившее | `YT_RACE` или `YT_RACE_TETHER` (выключены) | 0,4 МБ |
| `vtswap` | Во время сбоев Instagram, Facebook и WhatsApp даёт новым соединениям порты недавно живых | `META_SWAP` (выключено) | 4,7 МБ |
| `vtpoke` | Пустой пакет ACK в притихшее соединение YouTube, чтобы фильтр его не забыл | Обход и YouTube-приёмы включены | 0,4 МБ |
| `vtgid` | Запускает команду с нужной группой или пользователем: по ним правила сети узнают свои процессы | MASQUE; `su` без ключа `-g` (часть версий Magisk) | 0,4 МБ |

Все они работают на телефоне с правами root, кроме `usque`: он запускается от пользователя `system` (uid 1000).

## Куда они ходят

- `dnsproxy` — на выбранный DoH-сервер и запасные.
- `amneziawg-go`, `usque` — на серверы Cloudflare или на ваш сервер.
- `vtfox` — к Mozilla (вход, пропуск, список серверов) и на серверы Firefox VPN (Fastly). Сессия хранится на телефоне, в `/data/adb/vpn_tether_fx`.
- `curl` — на проверяемые сайты; им же модуль создаёт конфиги WARP через API Cloudflare.
- Остальные своих адресов не имеют: работают с соединениями, которые открыли приложения.

## Откуда взяты

| Файл | Версия | Происхождение | Лицензия |
|---|---|---|---|
| `nfqws2` | zapret2 v1.0.9 | [bol-van/zapret2](https://github.com/bol-van/zapret2), своя сборка с одной правкой: длинное приветствие TLS с данными 0-RTT следом больше не уходит открытым — [`tools/nfqws2-build`](../tools/nfqws2-build) | MIT |
| `dnsproxy` | v0.87.1 | [AdguardTeam/dnsproxy](https://github.com/AdguardTeam/dnsproxy), файл из релиза | Apache-2.0 |
| `conntrack` | v1.4.8 | [conntrack-tools](https://www.netfilter.org/projects/conntrack-tools/), статическая сборка; исходники — [`third_party/conntrack`](../third_party/conntrack) | GPL-2.0 |
| `amneziawg-go` | v3.1.20260828 | [amnezia-vpn/amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go), сборка в GitHub Actions (`build-awg.yml`) | MIT |
| `awg` | v3.1.20260812 | [amnezia-vpn/amneziawg-tools](https://github.com/amnezia-vpn/amneziawg-tools), сборка там же; исходники — [`third_party/amneziawg`](../third_party/amneziawg) | GPL-2.0 |
| `usque` | v4.2.1 | [Diniboy1123/usque](https://github.com/Diniboy1123/usque): arm64 — файл из релиза, armv7 — своя сборка ([`tools/usque`](../tools/usque)): в релизе под Android её нет | MIT |
| `hev-socks5-tproxy` | 2.15.0 | [heiher/hev-socks5-tproxy](https://github.com/heiher/hev-socks5-tproxy), файл из релиза | MIT |
| `curl` | 8.23.0 | [curl](https://github.com/curl/curl) с OpenSSL 3.6.5, ngtcp2 1.26.0, nghttp3 1.19.0; сборка в GitHub Actions (`build-curl.yml`) | curl, Apache-2.0, MIT |
| `vtfox` | свой | [`tools/vtfox`](../tools/vtfox); порядок обмена — из fxpool-proxy, QUIC — [quic-go](https://github.com/quic-go/quic-go) 0.60.0 | GPL-3.0; у них MIT |
| `vtqrace`, `vtrace`, `vtpoke`, `vtgid` | свои | [`tools/vtqrace`](../tools/vtqrace), [`tools/vtrace`](../tools/vtrace), [`tools/vtpoke`](../tools/vtpoke), [`tools/vtgid`](../tools/vtgid) — C, NDK r28 | GPL-3.0 |
| `vtswap` | свой | [`tools/vtswap`](../tools/vtswap) — Go 1.26 | GPL-3.0 |

Программы на Go содержат его стандартную библиотеку (BSD-3-Clause, `golang.LICENSE`). Тексты лицензий лежат рядом с файлами: `*.LICENSE`; у `nfqws2` — `module/zapret2/LICENSE`.

## Как проверить файл

Контрольные суммы (sha256) — в `module/bin/*.SOURCE`, у `nfqws2` — в `module/zapret2/SOURCE.txt`. На телефоне:

```sh
su -c 'cd /data/adb/modules/vpn-to-hotspot-usb/bin && sha256sum *-arm* curl 2>/dev/null'
```

`curl` после установки называется просто `curl`, без архитектуры в имени.
