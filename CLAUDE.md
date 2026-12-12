# VPN Tethering Ultra — контекст для сессий Claude

KernelSU/Magisk-модуль (id `vpn-to-hotspot-usb`, автор Kubarev, тема на 4PDA
`showtopic=1097835`, канал t.me/kubarev_mods). Раздаёт Wi-Fi/USB через VPN телефона или напрямую: kill-switch,
свой DNS через dnsproxy (DoH), обход DPI ТСПУ через zapret/nfqws, приёмы для YouTube.
Лицензия кода — GPL-3.0 (`LICENSE`, копия в `module/LICENSE`).

- **Что умеет и все настройки** — `README.md`.
- **Вся история с апреля, соответствие нумераций, что откатывали** — `CHANGELOG.md`.
  Прочитай раздел «Уроки» перед любым изменением сетевой логики.

## Устройство

- `module/service.sh` (~1150 строк) — демон: журнал изменений в шапке, блок
  `USER CONFIG`, чтение конфига и проверка значений, служебные вызовы из WebUI
  (`--defaults | --check | --check-lines | --get | --zapret-strategy`; с любым другим аргументом —
  выход, защита от второго демона), lock, все глобальные переменные, запуск.
- `module/lib/*.sh` — функции демона по областям, подключаются из `service.sh`
  (`. "$MODULE_DIR/lib/…"`) после всех переменных; служебные вызовы до них не доходят:
  `common` (log, статус, описание), `net` (интерфейсы, tun/VPN, WAN, раздача, профили
  сети), `dns` (DNS клиентов, dnsproxy, DoH-проверки, Meta, DNS телефона), `zapret`
  (nfqws, QUIC приложений), `youtube` (GGC, мёртвые и медленные видеосерверы),
  `stealth` (TTL), `rules` (правила, kill-switch, conntrack, offload, `apply_state`),
  `loop` (`handle_change`, `reload_config`, `monitor_loop`), `warp` (туннель WARP,
  группы маршрутизации, `ss -K`), `opera` (запасной выход: opera-proxy, hev, TPROXY). В некоторых есть и свои
  переменные состояния — порядок подключения не менять. Новая функция — в файл своей
  области; ранний код до lock (`--check`, `--get` …) не может звать функции из `lib/`.
- `module/action.sh` — кнопка Action (тоггл VPN ↔ напрямую, ждёт ack от демона).
- `module/webctl.sh` + `module/webroot/index.html` — WebUI, только фиксированные команды.
- `module/zapret/` — `scan.sh` (подбор / сторож / сайты), `netid.sh`, списки.
- `module/warp/` — `warp.sh` (хранилище конфигов WARP: создать, импорт, экспорт), списки
  сетей групп (Telegram, Google без GCP, общие CDN), `endpoints.txt` — пул адресов Cloudflare.
- `module/bin/` — `nfqws`, `dnsproxy`, `conntrack`, `amneziawg-go`, `awg`, `opera-proxy`, `hev-socks5-tproxy`, `curl`, `vtpoke` и `vtgid` (свои, исходники `tools/vtpoke/`, `tools/vtgid/`) (arm64 + armv7; `curl` — запасной, если нет системного: `customize.sh` оставляет `bin/curl`, демон и скрипты ищут его по `PATH`).
- `third_party/conntrack/`, `third_party/amneziawg/` — тарболы исходников `bin/conntrack-*` и
  AmneziaWG (GPL), в zip не входят. awg/amneziawg-go собираются в Actions (`build-awg.yml`).
- `tools/` — стенды и замеры для разработки (`zt_harness.sh`, `leakmon.py`,
  `blockscan.sh`, `patch_*.py` …), в модуль не входят.
- Конфиг пользователя: `/data/adb/vpn_tether.conf` (не исполняется, ключи из `CONF_KEYS`
  с проверкой). Лог: `/data/local/tmp/vpn_tether.log` (+ `.prev`, logcat `vpn_tether`).

## Версии — как поднимать

Нумерация одна — `X.Y.Z` (с 3.8.1): **X** — этап (0 — до репозитория, 1 — основа и
свой DNS, 2 — WebUI и обход DPI, 3 — YouTube и автоподстройка), **Y** — заметная
функция, **Z** — исправления без новой функциональности. Старые номера (внешние 2.x,
внутренние 3.x-hybrid) не использовать — таблица соответствия в `CHANGELOG.md`.

На каждый релиз меняются **три места** и ставится тег `vX.Y.Z`:
1. `module/module.prop`: `version=vX.Y.Z` и `versionCode` = X·10000 + Y·100 + Z
   (сейчас 32800 у v3.28.0).
2. Баннер в `service.sh`: `=== VPN Tether vX.Y.Z Started ...`.
3. Запись в шапке `service.sh` (по хронологии: новая — в конец журнала, перед строкой `# ====`) **и** в `CHANGELOG.md`.
4. Обновление через менеджер: `update.json` (version, versionCode, zipUrl) и
   `update-changelog.md` в корне, релиз `gh release create vX.Y.Z` с zip
   `VPN_Tethering_Ultra_vX.Y.Z.zip` (zipUrl указывает на него).

## Среда выполнения (важно)

- Шелл — `/system/bin/sh` (mksh/toybox), **не bash**. Никаких bashism
  (`${x//...}`, `[[ ]]`, массивы). toybox `grep` без `\b` и PCRE, `nc` без `-z`.
- Пути `$ip`/`$iptables` — абсолютные переменные, не голые `ip`/`iptables`.
- Перед сборкой: `sh -n` для всех `.sh` (и `lib/*.sh`); `bash -n` не в счёт — он пропустит bashism.
- KernelSU, Magisk и APatch — разные пути модулей (`/data/adb/modules`, `/data/adb/ap`).
- Сборка: `cd module && zip -r ../vpn-tethering-ultra.zip .`

## Тестовые условия

- Основной: OnePlus 13T (SM8750, Android 15 / OOS15, KernelSU), точка `wlan2`,
  USB — CDC-NCM. Второй — MT6580. У юзеров 4PDA бывают MTK (`ccmni*`), Samsung
  Exynos (`swlan0`, `rmnet4`).
- VPN: AmneziaWG/WARP, VLESS (Incy, NekoBox+, sing-box), часто два tun одновременно.
- На телефоне AdGuard с root-прокси и HTTPS-фильтром, split-tunnel по приложениям
  и доменам. Операторы: YOTA (мобильный, ТСПУ жёстко), МТС Wi-Fi и др.
- Клиенты раздачи: Windows 7/10/11 (TTL 127), ноутбук по USB и Wi-Fi.

## Как Kubarev хочет, чтобы работали

- Минимальные точечные правки с объяснением **каждой**, без рефакторинга ради красоты.
- Изменения «в теории лучше, но могут сломать» — не вносить, а предложить.
- Диагноз — по логам и замерам, с цифрами. Сомнительные выводы помечать.
- Патчи от других ИИ — ревьюить критически, применять выборочно.
- Общение на русском, неформально, по-деловому.

## Открытые хвосты

- Хвосты из июля: IPv6 для клиентов (NDP proxy), ConnectivityManager вместо опроса
  `dumpsys`, фейловер двух аплинков, сторож апстрима с перезапуском VPN-клиента.
- Идеи от 10.11 (не проверены, каждая — сначала замер):
  - WARP через MASQUE (HTTP/3, клиент `usque`) вместо WireGuard — от дневной полки 2,5 Мбит/с;
  - подбор I1 для WARP по замеру скорости (несколько имён, как сторож zapret);
  - имя в подделке (сейчас `www.google.com`) — одним ключом конфига; своя подделка на установку;
  - белый список оператора (3.26.1 сделано: признак по порту 80, пауза обхода, WARP, Opera, DNS;
    записи в CHANGELOG). Осталось: признак считается только при включённом обходе; оператор
    с заглушкой на порту 80 его обманет; в ~минуту до распознавания Opera и WARP успевают
    подёргаться — помнить сеть, где список уже видели; адрес оператора в WebUI при VPN;
  - выход на устройство раздачи (по адресу/MAC: ТВ в WARP, ноутбук напрямую);
  - медленные большие закачки Google/GitHub — в более быстрый выход (расширение `YT_SLOW_RETRY`);
  - фронты YouTube (`youtubei.googleapis.com`, `i.ytimg.com`) в WARP на время волны;
  - группа WARP «Хостинги» по AS (для Билайна/МТС, выключена по умолчанию);
  - FakeIP из 240.0.0.0/4 у VPN-клиента (issue #23): строка в README, предупреждение в WebUI;
  - плашка в WebUI про ядро без `connbytes`; ложное «Мешает модуль» на правила с owner;
  - Actions: `sh -n` в mksh/busybox, сверка версий, релиз с zip по тегу.
  - Подмена адреса Cloudflare (19.11, пост из ТГ: РКН закрывал TCP к 162.159.128.0/19 и 172.66.0.0/22,
    потом откатил): Cloudflare отдаёт любой свой сайт с любого своего адреса — 19.11 на YOTA discord.com и
    cloudflare-dns.com открылись на 162.159.137.232, 172.66.0.227, 104.16.123.96, 108.162.192.1. Идея:
    замечен блок (SYN к адресам CF без ответа) — DNAT TCP 443 к закрытым блокам на рабочий адрес CF,
    телефону и раздаче. Сначала — проверка «закрыто» без ложных срабатываний.
  - Российские адреса раздачи мимо цепочки (12.12): в «весь трафик раздачи» (WARP_ALL_TETHER) с «После WARP» всё с
    ноута едет через свой сервер (Vultr SG), а WARP_ALL_EXCL — только приложения телефона. Замер 12.12 ночью, фото MAX
    (fd.oneme.ru, 7,4 МБ): напрямую 5–7 Мбит/с, MASQUE (HEL) 14, MASQUE → SG 0,2; Яндекс-зеркало 20 против 2,4, OVH 22
    против 7. Идея: адреса РФ (или .ru по DNS) раздачи — мимо цепочки (в WARP без SG) или напрямую. Пока не делать.
