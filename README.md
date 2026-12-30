<div align="center">

# VPN Tethering Ultra

**Раздайте с телефона интернет, в котором всё открывается: через VPN телефона
или напрямую, с обходом блокировок и шифрованным DNS.**

Модуль для KernelSU, Magisk и APatch.

[![Версия](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2FJagKubarev%2Fvpn-tethering-ultra%2Fmain%2Fupdate.json&query=%24.version&label=%D0%B2%D0%B5%D1%80%D1%81%D0%B8%D1%8F&color=2563eb)](https://github.com/JagKubarev/vpn-tethering-ultra/releases/latest)
[![Лицензия: GPL-3.0](https://img.shields.io/badge/%D0%BB%D0%B8%D1%86%D0%B5%D0%BD%D0%B7%D0%B8%D1%8F-GPL--3.0-blue)](LICENSE)
[![KernelSU](https://img.shields.io/badge/KernelSU-%D0%BF%D0%BE%D0%B4%D0%B4%D0%B5%D1%80%D0%B6%D0%B8%D0%B2%D0%B0%D0%B5%D1%82%D1%81%D1%8F-green)](https://kernelsu.org/)
[![Magisk](https://img.shields.io/badge/Magisk-%D0%BF%D0%BE%D0%B4%D0%B4%D0%B5%D1%80%D0%B6%D0%B8%D0%B2%D0%B0%D0%B5%D1%82%D1%81%D1%8F-green)](https://github.com/topjohnwu/Magisk)
[![APatch](https://img.shields.io/badge/APatch-%D0%BF%D0%BE%D0%B4%D0%B4%D0%B5%D1%80%D0%B6%D0%B8%D0%B2%D0%B0%D0%B5%D1%82%D1%81%D1%8F-green)](https://github.com/bmax121/APatch)
[![Android](https://img.shields.io/badge/Android-arm64%20%7C%20armv7-3ddc84?logo=android&logoColor=white)](#совместимость)

[Скачать](https://github.com/JagKubarev/vpn-tethering-ultra/releases/latest) ·
[Приложение (APK)](https://github.com/JagKubarev/vpn-tethering-ultra/releases/latest) ·
[Telegram](https://t.me/kubarev_mods) ·
[Чат](https://t.me/+0PwX1WxG4wYxYTky) ·
[4PDA](https://4pda.to/forum/index.php?showtopic=1097835) ·
[Все настройки](docs/settings.md) ·
[Что внутри](docs/binaries.md) ·
[История изменений](CHANGELOG.md) ·
[English](#english)

</div>

---

Модуль превращает телефон с root в точку доступа, через которую интернет работает так же, как на самом телефоне, —
через VPN или напрямую, но с шифрованным DNS и обходом блокировок. Переключение одной кнопкой, настройка в WebUI,
на ноутбук и телевизор ничего ставить не нужно.

## Зачем это нужно

**VPN на телефоне не защищает раздачу.** Android пускает устройства точки доступа мимо VPN: на телефоне сайт открывается,
а на ноутбуке, который сидит через этот телефон, — нет, и настоящий адрес виден всем. Модуль заводит раздачу в VPN телефона,
а пока VPN переподключается или сбоит, мимо него она не идёт. Отключился VPN совсем — раздача перейдёт на «напрямую» или, если включить
«Пауза раздачи без VPN», будет ждать его.

**Держать VPN включённым постоянно неудобно.** Банки и Госуслуги ругаются, российские сайты открываются через заграницу и тормозят.
При этом большую часть закрытых сайтов оператор узнаёт только по имени в начале соединения. Такие сайты модуль открывает без
VPN: сбивает распознавание, а сами данные идут напрямую, без крюка через чужой сервер.

**Но одного обхода мало.** Telegram, часть сервисов Meta и отдельные сайты закрыты по адресу, и там обход почти не помогает. ChatGPT и Gemini не пускают сами,
по стране. DNS оператора подменяет ответы. YouTube то открывается, то замирает посреди ролика. У каждой беды своё лекарство, поэтому в модуле
их несколько, и каждое включается отдельно:

| Что мешает | Чем помогает модуль |
|---|---|
| Раздача идёт мимо VPN | Раздача через VPN телефона, kill-switch при сбое, по желанию — пауза без VPN |
| Сайт закрыт по имени (DPI) | Обход на nfqws2, своя стратегия для каждой сети |
| Сайт или приложение закрыты по адресу | Встроенный WARP, без отдельного VPN-приложения; запасной — Firefox VPN |
| Сервис не пускает из вашей страны | Гео-DoH для нужных имён, страна выхода WARP, свой сервер внутри WARP |
| Оператор подменяет DNS | Шифрованный DNS (DoH) для телефона и раздачи |
| YouTube и загрузки Google Play замирают | Повтор зависших соединений и приёмы под конкретные серверы |
| Оператор замечает раздачу | TTL раздачи — как у телефона |

**Почему не набор из пяти модулей.** Обходчик, DNS, WARP и «фикс TTL» правят одни и те же правила сети и ломают друг друга. Здесь они знают
друг о друге: DNS не дёргается, когда пропала вся сеть, WARP не бракует конфиг в метро, а обход не лезет в трафик VPN.

**Чего модуль не обещает.** Это не невидимость и не анонимность. Обход работает не у каждого оператора и не каждый день: фильтры меняются, и стратегию иногда
приходится подбирать заново. При белых списках напрямую открывается только то, что разрешил оператор. Приёмы проверяются замерами на живых сетях
(YOTA, МТС, Дом.ру, Сибирские сети), и удачные, и неудачные лежат в [`CHANGELOG.md`](CHANGELOG.md) и [`measurements/`](measurements/).

## Скриншоты

<p align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/home-dark.png"><img src="docs/screenshots/home-light.png" width="19%" alt="Главная: путь трафика, режим раздачи и основные выключатели"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/bypass-dark.png"><img src="docs/screenshots/bypass-light.png" width="19%" alt="Обход: стратегия для каждой сети и подсказка про подбор"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/warp-dark.png"><img src="docs/screenshots/warp-light.png" width="19%" alt="Выходы: WARP и запасной, для кого и что через них идёт"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/net-dark.png"><img src="docs/screenshots/net-light.png" width="19%" alt="DNS: сервер DoH, открывает ли он ИИ-сервисы, DNS для телефона и раздачи"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/tools-dark.png"><img src="docs/screenshots/tools-light.png" width="19%" alt="Сервис: переподключение сети, проверка оператора и сайтов"></picture>
</p>
<p align="center"><sub>Главная · Обход · Выходы · DNS · Сервис</sub></p>

## Возможности

### Раздача и защита
- **Через VPN или напрямую.** Wi-Fi-точка и USB-модем выходят через VPN-клиент телефона (любой, который поднимает `tun*`) или через
  оператора. Переключение — кнопкой Action или в WebUI; после перезагрузки включён режим VPN.
- **Kill-switch.** Правила VPN не встали или их снесла система — трафик клиентов отбрасывается. Сторож ставит правила обратно, аппаратное ускорение
  раздачи, через которое пакеты обходят VPN, отключено. При смене режима и перезапуске модуля раздача ждёт, пока правила встанут.
  Без самого VPN раздача по умолчанию через несколько секунд идёт напрямую; «Пауза раздачи без VPN» держит её закрытой.
- **Скрытие раздачи.** Всё уходит с TTL 64, как у самого телефона. Отдельный модуль для TTL не нужен.

### Сайты без VPN
- **Обход блокировок** на nfqws2 (zapret2) — и телефону, и раздаче. 74 стратегии; своя, `vt_soft_crck_v6_long`, стоит по умолчанию: у каждого сайта три
  приёма по очереди, не помог один — следующее соединение идёт с другим.
- **Каждой сети — своя стратегия.** Подбор в WebUI занимает ~2,5 минуты. Сторож замечает, что стратегия сломалась (меняет её сам, если включить «Автоподбор»).
- **Банки, Госуслуги и зоны .ru, .рф, .su** обход не трогает, кроме сайтов, которые вы добавили сами. Любое приложение можно пустить мимо обхода целиком.

### DNS
- **DoH** для телефона и раздачи, с проверкой здоровья и цепочкой запасных серверов. Пропала вся сеть — DNS ждёт её, а не уходит к оператору.
- **ChatGPT, Gemini, Claude и другие сервисы с ограничением по стране** — через гео-DoH. Модуль раз в сутки проверяет, какой сервер открывает какой сервис,
  и добавляет новые сервисы с сайта zapret.moe.
- **Сайты .ru, .рф, .su** — через Яндекс DNS, тоже шифрованно: страницы оплаты банков открываются.

### Когда обход не помогает: выходы
- **WARP без VPN-приложения** — AmneziaWG или MASQUE (как у приложения 1.1.1.1). Аккаунт и конфиги модуль создаёт сам, порт и имя для оператора подбирает сам.
  Через WARP идёт то, что вы выбрали: Telegram, Google, свои сайты и приложения — или весь трафик, с исключениями. Отдельно для телефона и для раздачи.
- **Страна выхода WARP** — 33 на выбор (MASQUE по QUIC, нужен вход в Mozilla). Подключение открывается через Firefox VPN и сразу переходит на вашу сеть.
- **Свой сервер внутри WARP** — выход с вашего VPN-сервера (AmneziaWG), а оператор видит только Cloudflare.
- **Firefox VPN** — запасной выход, не зависит от WARP; нужен бесплатный аккаунт Mozilla. Только TCP. Войти можно с телефона, в приложении VPN Tether.
- **Оператор отбивает весь TCP**, а WARP проходит — модуль сам ведёт всё через WARP, пока напрямую снова не заработает (при включённом WARP;
  для белых списков — отдельный переключатель).

По умолчанию и WARP, и Firefox VPN выключены.

### YouTube и Google Play
- Зависшее соединение модуль рвёт сам, и приложение тут же открывает новое. К видеосерверам, которые оператор глушит, — «малое окно» и гонка QUIC.
- Загрузки Google Play идут без потолка, который YOTA ставит по имени сервера.
- Если в вашей сети кэш оператора не отвечает на быстрый запуск YouTube (Дом.ру, МТС — ролик стартует на 4–5 с позже), WebUI об этом скажет.

### Удобство
- **WebUI** — в KernelSU и APatch прямо в менеджере, в Magisk через приложение VPN Tether. Проверка сайтов и сети, журнал, «Отправить логи» без личных адресов.
- **Пауза модуля** одной кнопкой: обход, DNS и выходы выключаются, настройки остаются.
- Обновление через менеджер, с перечнем изменений. Настройки обновление не трогает.

Каждая функция подробно и все ключи конфига — в [справочнике](docs/settings.md).

## Совместимость

| | |
|---|---|
| Root | **KernelSU**, **Magisk**, **APatch** (учтены пути модулей `/data/adb/modules` и `/data/adb/ap`) |
| Архитектура | arm64 или armv7 — при установке остаются бинарники под устройство |
| Ядро | `iptables`/`ip6tables`, NFQUEUE (для обхода DPI) и conntrack; без `connbytes` обход работает в упрощённом режиме (модуль проверяет ядро при старте); IPv6 NAT не обязателен — без него DNS телефона перехватывается только по IPv4 |
| VPN | любой VPN-клиент, который поднимает `tun*` (проверялись AmneziaWG/WARP, VLESS-клиенты на sing-box, в том числе два tun одновременно) |
| Раздача | Wi-Fi-точка и USB-модем (в том числе CDC-NCM); клиенты — ноутбуки и ПК (Windows 7/10/11 и др.), другие телефоны |
| Проверено | Snapdragon (SM8750, Android 15), MediaTek; у пользователей — MTK (`ccmni*`), Samsung Exynos (`swlan0`) |

Соединения известных VPN-клиентов (список `VPN_CLIENT_PKGS` в `service.sh`) обход DPI не трогает,
чтобы не ломать переподключение. Если на телефоне стоит AdGuard с HTTPS-фильтром, модуль
исключает трафик dnsproxy из его перехвата (по GID). DNS-защиту AdGuard вместе с `DNS_PHONE=1`
не включайте: они будут перехватывать DNS друг у друга. Приложения, которые фильтрует AdGuard,
идут по TCP мимо WARP (AdGuard открывает соединение от своего имени) — чтобы приложение шло
через WARP целиком, исключите его в AdGuard.

Конфиги WARP хранятся в `/data/adb/vpn_tether_warp`. В файлах, которые сохраняет WebUI
(«Сохранить», «Сохранить все (zip)» — в «Загрузки»), лежит закрытый ключ: его видят приложения
с доступом к памяти — не публикуйте такие файлы и удаляйте их после переноса.

## Установка

1. Скачайте `VPN_Tethering_Ultra_vX.Y.Z.zip` со страницы
   [последнего релиза](https://github.com/JagKubarev/vpn-tethering-ultra/releases/latest).
2. Установите zip через менеджер KernelSU, Magisk или APatch и перезагрузите телефон.
   В списке модулей он называется **VPN Tether** (с 3.26.0; id `vpn-to-hotspot-usb` прежний).
3. Включите раздачу Wi-Fi или USB как обычно. Режим переключается кнопкой **Action** у модуля,
   настройки — в **WebUI**. В KernelSU и APatch WebUI открывается из менеджера, в Magisk —
   через приложение **VPN Tether** ([скачать APK](https://github.com/JagKubarev/vpn-tethering-ultra/releases/latest) — `VPN_Tether_*.apk` в каждом релизе, Android 8.0+;
   подробнее — [app/README.md](app/README.md)). Оно же открывает WebUI и на KernelSU без менеджера.

При первой установке создаётся `/data/adb/vpn_tether.conf` с закомментированными примерами.
При обновлении модуля этот файл не трогается — настройки сохраняются.

### Обновление

Модуль поддерживает обновление через менеджер модулей: в `module.prop` указан `updateJson`,
и менеджер сам покажет новую версию со списком изменений
([`update-changelog.md`](update-changelog.md)). Можно и вручную — установить zip новой версии
поверх старой.

### Сборка из исходников

```sh
git clone https://github.com/JagKubarev/vpn-tethering-ultra.git
cd vpn-tethering-ultra/module && zip -r ../vpn-tethering-ultra.zip .
```

В корне архива должны оказаться `module.prop`, `service.sh`, `META-INF/`, `lib/`, `bin/`,
`zapret/`, `webroot/` и остальное содержимое папки `module/`.

## Управление

- **Action** (кнопка ▶ у модуля в менеджере) переключает VPN ↔ напрямую. Демон подтверждает
  переключение, и Action показывает статус: где идёт раздача, режим, DNS раздачи и телефона,
  kill-switch.
- **WebUI** — основное место для настроек: вкладки Главная, Обход, Выходы (WARP и Firefox VPN), DNS, Сервис. Кнопка
  «Применить» перечитывает настройки без перезагрузки и без обрыва соединений клиентов, если
  не менялись DNS или kill-switch. В «Сервис → Настройки» — экспорт настроек и своего списка
  сайтов обхода файлом в «Загрузки», импорт из такого файла и сброс к умолчаниям. В «Сервис →
  Модуль → Оформление» — тема WebUI: как в системе, светлая или тёмная.
- **Конфиг** `/data/adb/vpn_tether.conf` — те же настройки в виде `КЛЮЧ=значение`. Файл
  не исполняется: читаются только известные ключи, каждое значение проверяется.

Таблица всех ключей, устройство обхода DPI и DNS, файлы модуля на устройстве —
в [docs/settings.md](docs/settings.md).

## Вопросы и ответы

**Чем режим «напрямую» отличается от обычной раздачи?**
Клиенты идут в интернет без VPN, но их DNS шифруется через DoH, а сайты из списков открываются
через обход DPI. Если обход или свой DNS не нужны, их можно выключить на Главной.

**Помогает ли обход от любой блокировки?**
Нет. zapret работает против блокировок по имени сайта (SNI). Сайты, закрытые по IP-адресу, он открывает лишь изредка —
для них есть WARP, Firefox VPN или обычный VPN. Обход действует только на трафик мимо VPN:
туннель и соединения VPN-клиентов модуль не трогает.

**Ноутбук на Windows не выходит в интернет при включённом строгом TTL.**
`TETHER_TTL_STRICT=1` отбивает пакеты с «чужим» TTL, а у Windows он 127. Выключите эту опцию
или настройте TTL на самом устройстве. По умолчанию она выключена. Проще — включить
`TETHER_TTL_FIX` («Исправлять TTL раздачи», с 3.29.0 включено по умолчанию): модуль сам поставит пакетам
Windows TTL как у телефона.

**Ноутбук на Windows через раздачу пишет «Нет подключения к интернету», часть сайтов не открывается.**
Приёмы стратегии hardcorp74 держатся на метках времени TCP, а Windows по умолчанию их не ставит:
поддельные пакеты доходят до сервера как настоящие. Модуль это видит по каждому соединению и для
соединений без метки меняет приём (свой `fool_nots` в `zapret2/lua/vpn-tether.lua`: стенд 12.11 — без
меток 69 из 72 вместо 30). Если сайты всё равно не открываются — включите метки на самом компьютере,
один раз, в командной строке от администратора (так же делает сборка zapret2 для Windows):

```bat
netsh interface tcp set global timestamps=enabled
```

Проверить: `netsh int tcp show global` — строка «RFC 1323 Timestamps» должна стать `enabled`.
Проверка 12.11 на мобильном операторе: до включения проверка интернета Windows получала ошибку 400, а сайты
с проверкой отзыва сертификата падали; после — открылось 55 запросов из 57.

**Через VPN у устройств раздачи нет интернета, а у самого телефона есть (своё или самосборное ядро).**
У пользователя с самосборным ядром ([#23](https://github.com/JagKubarev/vpn-tethering-ultra/issues/23))
в ядре не оказалось `connbytes` и учёта трафика conntrack; после включения и пересборки раздача заработала.
Проверить:

```sh
su -c 'zcat /proc/config.gz | grep -E "CONNBYTES|CONNTRACK_ACCT"'
# нужно: CONFIG_NETFILTER_XT_MATCH_CONNBYTES=y и CONFIG_NF_CONNTRACK_ACCT=y
su -c 'iptables -m connbytes -h'   # должна быть справка, а не «Couldn't load match»
```

**VPN-клиент маршрутизирует по доменам (fakeip), а через раздачу сайты не открываются.**
Оставьте `DNS_VPN=dnat` (по умолчанию): тогда DNS раздачи идёт в DNS самого VPN-клиента.

**Через VPN у Android-устройств раздачи интернет есть, а Windows пишет «Нет подключения к интернету», сайты — `ERR_ADDRESS_UNREACHABLE`.**
Некоторые подписки (Incy, Happ, Lacc) включают FakeIP из диапазона `240.0.0.0/4`: на любое имя DNS
VPN-клиента отвечает адресом вида `240.0.0.140`. Android туда ходит, а Windows считает такие адреса
недопустимыми и пакеты не отправляет ([#23](https://github.com/JagKubarev/vpn-tethering-ultra/issues/23)).
Проверить на ноутбуке: `nslookup ya.ru` показывает `240.x.x.x`. Что делать, любое одно:
- в VPN-клиенте сменить диапазон FakeIP на `198.18.0.0/15` или выключить FakeIP, если это доступно;
- в модуле: вкладка DNS → «DNS раздачи при VPN» → «DoH через туннель» → «Применить». Клиенты раздачи
  получат настоящие адреса (маршрутизация по доменам у VPN-клиента для них перестанет действовать).

После смены DNS на ноутбуке выполните `ipconfig /flushdns` и переподключитесь к точке: иначе Windows
ещё несколько минут держит прежние ответы и итог проверки интернета.

**Слетят ли настройки при обновлении?**
Нет. Конфиг, свои списки сайтов и стратегии сетей лежат в `/data/adb/` вне папки модуля.

**Где логи?**
Основной лог — `/data/local/tmp/vpn_tether.log` (прошлый запуск — `vpn_tether.log.prev`),
сообщения дублируются в logcat с тегом `vpn_tether`. Хвост лога виден во вкладке «Сервис»,
там же кнопка «Отправить логи» (адреса телефона и своего сервера в файле заменены метками). С вопросами и логами — в [чат](https://t.me/+0PwX1WxG4wYxYTky) или
в [Issues](https://github.com/JagKubarev/vpn-tethering-ultra/issues) (см. [Связь](#связь)).

## Связь

- [Telegram-канал](https://t.me/kubarev_mods) — новые версии и новости.
- [Чат](https://t.me/+0PwX1WxG4wYxYTky) — вопросы, обсуждение, помощь с настройкой.
- [Issues](https://github.com/JagKubarev/vpn-tethering-ultra/issues) — сообщения об ошибках.
  Приложите файл из «Сервис → Отправить логи» и укажите версию модуля, менеджер
  (KernelSU / Magisk / APatch) и VPN-клиент.
- [4PDA, каталог модулей](https://4pda.to/forum/index.php?showtopic=1097835) — релизы.

## Версии

Нумерация `X.Y.Z`: **X** — этап, **Y** — заметная функция, **Z** — исправления.
`versionCode` = X·10000 + Y·100 + Z (3.8.1 → 30801). До 23.10.2026 у модуля было две
нумерации (внешняя 2.x и внутренняя 3.x-hybrid) — таблица соответствия в [`CHANGELOG.md`](CHANGELOG.md).
Теги `v1.0` … `v3.31.0`; подробности — в начале `module/service.sh` и в `CHANGELOG.md`.

<details>
<summary>Кратко по версиям</summary>

**0.x — до репозитория (апрель–август 2026):** прототип и первые сборки на 4PDA (0.1–0.5),
ветка 0.6–0.7.3, стабильная база hybrid 0.8 и kill-switch 0.9.

**1.x — основа и свой DNS (13–19.10)**

| Версия | Главное |
|---|---|
| 1.0 | База: раздача через VPN с fail-closed kill-switch, сторожем правил, строгим режимом, определением раздачи/WAN по правилам netd, адресным сбросом conntrack. |
| 1.1 | Свой DNS для раздачи через dnsproxy (DoH) в режиме «напрямую», опции `DNS_VPN` cache/doh; 1.1.1–1.1.3 — DoH рядом с AdGuard, без окна DNS оператора, защита порта и в IPv6. |
| 1.2 | `DNS_PHONE`: DoH и для самого телефона, когда VPN не поднят. |
| 1.3 | Проверка здоровья DoH с откатом на обычный DNS, BBR без cubic, проверки только при использовании DNS. |
| 1.4 | Понятный вывод Action, состояние в описании модуля, `DNSPROXY_ENABLE`, конфиг `/data/adb/vpn_tether.conf`; 1.4.2 — `QUIC_BLOCK_APPS`. |

**2.x — WebUI и обход DPI (19–20.10)**

| Версия | Главное |
|---|---|
| 2.0 | WebUI (`webroot/`, `webctl.sh`), «Применить» без перезагрузки. |
| 2.1 | Обход DPI: zapret/nfqws для трафика мимо VPN, встроенный список, закрытие QUIC. |
| 2.2 | Сканер `zapret/scan.sh`: подбор стратегии и «Проверить сайт» в WebUI; 2.2.1 — по умолчанию `fakeddisorder` (проверено в 10 сетях). |
| 2.3 | Своя стратегия zapret для каждой сети; DNS Meta «как из Европы»; 2.3.1 — закрыта утечка через BPF tethering offload (Android 13+); 2.3.2–2.3.3 — встроенный список 47 → 196 доменов; 2.3.4 — zapret на мобильном интернете (Qualcomm стирал метку nfqws). |
| 2.4 | `YT_GGC_BLOCK`, запасные DoH вместо DNS оператора, облегчённый цикл, «Скорость YouTube»; 2.4.1 — GGC выключен по умолчанию. |

**3.x — YouTube и автоподстройка (21–23.10)**

| Версия | Главное |
|---|---|
| 3.0 | Отбой мёртвых видеосерверов, сторож обхода, подбор с большим ClientHello. |
| 3.1 | Удержание запасных DNS (без «дёрганья»), стратегия сети по названию, сторож перепроверяет перед заменой. |
| 3.2 | `TETHER_STEALTH` / `TETHER_TTL_STRICT` — скрытие раздачи вместо отдельного модуля. |
| 3.3 | Новые умолчания (обход и Meta вкл., строгий kill-switch выкл.), новая цепочка запасных DoH. |
| 3.4 | Отдельная стратегия для YouTube, список исключений (банки, Госуслуги), приманки с российским SNI, «Диагностика сети»; 3.4.1 — новый порядок DoH по умолчанию. |
| 3.5 | Отбой мёртвых серверов точнее (/32, /24 только при двух), фоновая перепроверка; срок 20 → 10 мин. |
| 3.6 | Своя стратегия для отдельных сайтов (`ZAPRET_ALT`), новые приёмы nfqws в подборе (`--dup`, `--orig-autottl`, `--wssize`, syndata). |
| 3.7 | Обрыв медленных видеосоединений (`YT_SLOW_RETRY`, `ytslow.sh`); 3.7.1–3.7.3 — обрыв «догнанных» быстрых соединений, надёжнее плановая проверка сайтов; 3.7.4 — исправления по ревью облачных сессий. |
| 3.8 | Зоны `.ru`/`.su`/`.рф` мимо обхода и автосписка, кроме сайтов из встроенного и своего списка; 3.8.1 — одна нумерация версий, лицензии. |
| 3.9 | Видно, почему сайт попал в автосписок (дата, сбросы/зависания/редирект, телефон или раздача), удаление одного домена, порог `ZAPRET_AUTO_FAIL`. |
| 3.10 | WebUI по вкладкам: главные выключатели на Главной, «Отправить логи», доводка оформления; функции `service.sh` вынесены в `module/lib/` без изменения поведения. |
| 3.10.1 | WebUI: проверки в фоне без зависаний, без растягивания при прокрутке; «Отправить логи» работает с Telegram, в подписи время. |
| 3.11 | Обновление через менеджер модулей (`update.json`, релизы на GitHub), тексты Action без эмодзи, «Модуль запускается» при загрузке, нижняя панель WebUI как в MAX. |
| 3.11.1 | Исправления: статус при загрузке без раздачи и VPN, автосписок не стирает неприменённые сайты, сброс pid при загрузке. |
| 3.11.2 | DNS: первый запасной DoH — dagami; в откате проверяется и основной DoH — возврат на него без ожидания запасных. |
| 3.12 | Первый публичный релиз: новое описание репозитория, справочник настроек в `docs/settings.md`; список DNS в WebUI в порядке запасных. |
| 3.13–3.15.1 | Telegram и сайты без VPN через прокси Opera (убрано в 3.16); эвристика раздачи не путает клиент Wi-Fi с точкой доступа; WebUI без рамки фокуса у вкладок. |
| 3.16 | Прокси Opera убран целиком (работал нестабильно), поведение как в 3.12 с исправлениями 3.13–3.14; хвосты старых версий убираются при старте. |
| 3.17 | Отбой молчащих серверов и для загрузок Play Маркета (`gvt1.com`); новый вид «молчит после запроса» — с фоновой проверкой адреса перед отбоем. Google и Cloudflare убраны из запасных DoH (не обходят гео-блок); кнопка «Сбросить кэш DNS» и сброс при возврате на DoH. |
| 3.18 | Устройства в раздаче с блокировкой по MAC, пауза обхода в белых списках, тип блокировки в «Проверить сайт» (отдельно не выпускалась — вошла в 3.19.0). |
| 3.19.0 | WARP (AmneziaWG) в режиме «напрямую»: группы Telegram/Google/домены/приложения, клиенты Telegram целиком, конфиги с телефона и из AmneziaVPN, переход на следующий конфиг; проверка ядра для zapret и упрощённый режим без `connbytes`; bbr3; вкладка «Сервис». |
| 3.19.1 | WARP: подбор адреса Cloudflare по сети (порты и подсети), площадка выхода в WebUI и обход российских, перезапуск при смене Wi-Fi; bootstrap DoH по IP; клиенты YouTube без QUIC; системные приложения в выборе. |
| 3.20.0 | Подделка QUIC вместо закрытия: YouTube и Google Play на телефоне (мимо AdGuard), весь QUIC раздачи по умолчанию; WARP и DNS не считают пропавшую сеть (метро) сбоем; импорт `.conf` на Android, накопленный трафик устройств в раздаче. |
| 3.20.1 | Отбой задушенных видеосерверов и для QUIC (с подделкой QUIC YouTube ждал узлы, которые оператор режет по адресу); через WARP — не отбиваются. |
| 3.20.2 | Google не попадает в автосписок обхода (Play висел на 43%/99%, YouTube — на «мёртвых» серверах), автосписок стареет за 30 дней, Play вне отбоя серверов. |
| 3.21.0 | Приложения мимо обхода (банки); WARP как в WG Tunnel — трафик, рукопожатие, «Подключить»/«Переподключить», проверка Telegram DC с переподключением, ретрансляторы Telegram клиентам раздачи; автосписок обхода чистится сам; прежние рабочие стратегии сети в WebUI; отбой мёртвых видеосерверов быстрее; новые запасные DoH. |
| 3.22.0 | DNS раздачи при VPN «Как без VPN» (гео-DoH через туннель, без гео-ошибок после выключения VPN); WARP «Для раздачи»; автопроверка не меняет стратегию в волну Google; экспорт и импорт настроек; kill-switch одной транзакцией и сторож IPv6; проверка сайтов мягче; DNS4EU и LibreDNS; настройки WebUI по смыслу; правки по облачным ревью. |
| 3.22.1 | DoH по умолчанию — not-a-dns, Wlrus — первый запасной: Wlrus не отдавал адрес github.com (GitHub «не найден»). |
| 3.22.2 | YouTube: отбой мёртвых видеосерверов — список до 64 на 30 мин (был 16 и переполнялся), серверы без TLS-ответа — за 3 с, выгрузки не трогаются, лавина — 12 за минуту, перепроверка по 4 одновременно. |
| 3.22.3 | WARP не выключается без VPN на OnePlus с Android 17: служебный интерфейс `vgate0` больше не принимается за VPN и за раздачу. |
| 3.22.4 | Подбор: убраны приёмы, которые в бою не работают (`--wssize`, syndata) или опасны для клиентов Windows (`ts`), меньше лишних прогонов; запасной bootstrap DoH 8.8.4.4; импорт WARP не теряет ключи AmneziaWG 3 |
| 3.22.5 | Свой curl на прошивках без системного (Xiaomi, MT6580): там не работали WARP и подбор; подбор: `hostfakesplit` с повторами, сторож до первой рабочей стратегии; WebUI: состояние на главной, поиск и фильтр в журнале |
| 3.22.6 | Старые телефоны (Android 8, ядро 3.18): dnsproxy, подбор, WebUI и обход заработали, самопроверка правил по приложениям; WARP: свой сервер проверяется и через 8.8.8.8 |
| 3.22.7 | WARP: свои серверы, закрывающие публичные DNS, больше не бракуются; в логе код ошибки и счётчики; импорт конфигов на Android 8 |
| 3.23.0 | Запасной выход Opera рядом с WARP: сайты, Telegram, Google и приложения, по умолчанию выключен; закрытые разделы 4PDA; подсказки при установке |
| 3.24.0 | Зависания YouTube: найдена причина, проверки без прямых запросов к закрытым сайтам, проверка сайтов раз в сутки; кнопка «Переподключить сеть» (новый адрес без перезагрузки); ручной выбор стратегий и выключатель автоподбора; подбор YouTube и Discord; регион и свой прокси Opera; выход и Google после смены сети; DoH при смене сети |
| 3.25.0 | Новый WebUI: путь трафика на Главной, вкладка «Выходы» (что куда идёт через WARP и Opera), DNS для ИИ, ссылки автора; Opera: повтор discover и причина сбоя hev |
| 3.25.1 | Opera на старых ядрах (порт hev) и рядом с модулями, которые гонят трафик через NFQUEUE; «Новый адрес» без раздачи |
| 3.25.2 | Предупреждение о модулях, которые забирают весь трафик через NFQUEUE (nfqttl и подобные): с ними не работают обход, Opera и WARP |
| 3.26.0 | YouTube: застрявшие видеосерверы отбиваются сразу, пороги от задержки сети, видео в WARP от 5 Мбит/с; WARP без «полки» 2,5 Мбит/с днём; запасной DoH — первый живой, MagicDNS, «DoH через обход»; Opera: запомненный сервер, выход, обрывы в метро; старые телефоны (Android 8/9, Magisk без `su -g`); тема WebUI, автосписок обновляется без перезапуска WebUI и показывает «телефон/раздача»; имя «VPN Tether»; приложение «VPN Tether» |
| 3.26.1 | Белый список оператора: распознаётся на любом адресе; обход, WARP, Opera и DNS ждут, а не перезапускаются по кругу; сторож не меняет стратегию; «Переподключить сеть» работает во время проверки |
| 3.27.0 | Обход на nfqws2 (zapret2): 35 стратегий и своя `vt_soft_crck`, «Все сайты» по умолчанию; YouTube: малое окно молчащим серверам, пустой ACK при простое; Play не висит на 99%; гео-DoH только для гео-имён и проверка по ним; автоподбор выключен по умолчанию; WebUI по вкладкам |
| 3.27.1 | 34 стратегии kinlay0 (сборка Flowseal для zapret2) — всего 70; подбор честнее (не под отказом мёртвым фронтам, проверки мимо AdGuard); гео-DNS при откате на запасной |
| 3.28.0 | Свой сервер после WARP; MASQUE (HTTP/3, порт с перебором); имя в I1 для AmneziaWG; «весь трафик» через WARP или Opera; всё через WARP при мёртвом TCP и белых списках; Telegram на российской площадке WARP; nfqws2 v1.0.8; WebUI со сворачиваемыми разделами и «Сервисами для ИИ» |
| 3.29.0 | Пауза модуля (`VT_PAUSE`); скрытие раздачи — всё с TTL 64, исправление TTL по умолчанию; окно «Вышла новая версия» со списком изменений; `vt_soft_crck_v6` по умолчанию, запасные стратегии мимо подбора, synack всем, проверка YouTube API; WARP: MASQUE на российской площадке → AmneziaWG, занятый туннель не снимается; WebUI: один раскрытый раздел, DNS тремя кнопками. |
| 3.30.0 | Видео с кэшей оператора без обрыва на 2-й секунде; WARP на YOTA на любом порту; .ru/.рф/.su через Яндекс DNS; скорость WARP по часам; логи без личных адресов; nfqws2 1.0.9. |
| 3.31.0 | Firefox VPN вместо прокси Opera, вход в Mozilla с телефона; страна выхода WARP; MASQUE на 32-битных; стратегия `vt_soft_crck_v6_long` с тремя приёмами; загрузки Play без потолка; гео-DoH по сервисам; закрыты утечки на переключениях; nfqws1 вырезан. |

</details>

## Благодарности и сторонние компоненты

Модуль опирается на работу других открытых проектов. В `module/bin/` лежат их готовые
бинарники, лицензии и источники — рядом (`*.LICENSE`, `*.SOURCE`, с контрольными суммами).

| Компонент | Версия | Проект | Лицензия |
|---|---|---|---|
| `nfqws2` | zapret2 v1.0.9, своя сборка с одной правкой ([`tools/nfqws2-build`](tools/nfqws2-build)) | [bol-van/zapret2](https://github.com/bol-van/zapret2) | MIT ([`zapret2/LICENSE`](module/zapret2/LICENSE), источники — [`zapret2/SOURCE.txt`](module/zapret2/SOURCE.txt)) |
| Lua, подделки, стратегии nfqws2 | из nfqws2-android v3.0.0 и v3.1.1 | [Dea1hwa1cher/nfqws2-android](https://github.com/Dea1hwa1cher/nfqws2-android), [kinlay0/zapret2-discord-youtube-strats](https://github.com/kinlay0/zapret2-discord-youtube-strats); авторы стратегий — [`meta.tsv`](module/zapret2/strategies/meta.tsv) | MIT |
| `vtfox` (клиент Firefox VPN) | свой | [`tools/vtfox`](tools/vtfox), порядок обмена — из fxpool-proxy, QUIC — [quic-go](https://github.com/quic-go/quic-go) 0.60.0 | GPL-3.0; fxpool-proxy и quic-go — MIT ([`vtfox.LICENSE`](module/bin/vtfox.LICENSE)) |
| `hev-socks5-tproxy` | 2.15.0 | [heiher/hev-socks5-tproxy](https://github.com/heiher/hev-socks5-tproxy) | MIT ([`hev-socks5-tproxy.LICENSE`](module/bin/hev-socks5-tproxy.LICENSE)) |
| `curl` (запасной, если в прошивке нет своего) | 8.23.0 с OpenSSL 3.6.5, ngtcp2 1.26.0, nghttp3 1.19.0 | [curl](https://github.com/curl/curl), [OpenSSL](https://github.com/openssl/openssl) | curl ([`curl.LICENSE`](module/bin/curl.LICENSE)), Apache-2.0 ([`openssl.LICENSE`](module/bin/openssl.LICENSE)), MIT ([`ngtcp2.LICENSE`](module/bin/ngtcp2.LICENSE), [`nghttp3.LICENSE`](module/bin/nghttp3.LICENSE)) |
| `dnsproxy` | v0.87.1 | [AdguardTeam/dnsproxy](https://github.com/AdguardTeam/dnsproxy) | Apache-2.0 ([`dnsproxy.LICENSE`](module/bin/dnsproxy.LICENSE)) |
| `conntrack` | v1.4.8 (статическая сборка) | conntrack-tools, [netfilter.org](https://www.netfilter.org/projects/conntrack-tools/) | GPL-2.0 ([`conntrack.LICENSE`](module/bin/conntrack.LICENSE); рецепт сборки — [`conntrack.SOURCE`](module/bin/conntrack.SOURCE), исходники — [`third_party/conntrack/`](third_party/conntrack/)) |
| `amneziawg-go` | v3.1.20260828 | [amnezia-vpn/amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go) | MIT ([`amneziawg-go.LICENSE`](module/bin/amneziawg-go.LICENSE); Go — [`golang.LICENSE`](module/bin/golang.LICENSE)) |
| `awg` | из amneziawg-tools v3.1.20260812 | [amnezia-vpn/amneziawg-tools](https://github.com/amnezia-vpn/amneziawg-tools) | GPL-2.0 ([`awg.LICENSE`](module/bin/awg.LICENSE); сборка — [`amneziawg.SOURCE`](module/bin/amneziawg.SOURCE), исходники — [`third_party/amneziawg/`](third_party/amneziawg/)) |
| `usque` | v4.2.1 (armv7 — своя сборка, [`tools/usque`](tools/usque)) | [Diniboy1123/usque](https://github.com/Diniboy1123/usque) | MIT ([`usque.LICENSE`](module/bin/usque.LICENSE), [`usque.SOURCE`](module/bin/usque.SOURCE)) |

Свои небольшие программы (GPL-3.0): [`vtqrace`](tools/vtqrace/) и [`vtrace`](tools/vtrace/) — гонки соединений к видеосерверам YouTube, [`vtpoke`](tools/vtpoke/) — пустой ACK
в притихшие соединения, [`vtswap`](tools/vtswap/) — подмена портов в сбои Instagram и WhatsApp, [`vtgid`](tools/vtgid/) — запуск команд с нужной группой.

**Что делает каждый файл, когда запускается, куда ходит и как сверить его сумму — в [docs/binaries.md](docs/binaries.md).**

Спасибо авторам zapret и zapret2 (bol-van), nfqws2-android (Dea1hwa1cher), kinlay0 и авторам стратегий из `meta.tsv`, dnsproxy (AdGuard), AmneziaWG (Amnezia), usque (Diniboy1123), hev-socks5-tproxy (heiher), curl и netfilter. Некоторые идеи подбора
стратегий взяты из ZDT-D, byedpi (`--auto`) и zapret2 (circular), как указано в журнале
изменений. Спасибо участникам темы на 4PDA за тесты на своих устройствах и сетях.

## Структура репозитория

| Путь | Что там |
|---|---|
| [`module/`](module/) | Сам модуль — из этой папки собирается zip |
| [`app/`](app/) | Приложение «VPN Tether»: WebUI модуля без менеджера KernelSU (Magisk, Android 8+) |
| [`docs/settings.md`](docs/settings.md) | Справочник: все настройки, устройство обхода DPI и DNS, файлы и логи |
| [`docs/binaries.md`](docs/binaries.md) | Программы внутри модуля: зачем каждая, откуда, лицензии и контрольные суммы |
| [`docs/doh-servers.md`](docs/doh-servers.md) | Каталог DoH-серверов |
| [`docs/screenshots/`](docs/screenshots/), [`docs/webui/`](docs/webui/) | Скриншоты WebUI |
| [`third_party/conntrack/`](third_party/conntrack/), [`third_party/amneziawg/`](third_party/amneziawg/) | Исходники `conntrack` и AmneziaWG (GPL), в модуль не входят |
| [`measurements/`](measurements/) | Замеры на живых сетях, по которым принимались решения |
| [`tools/`](tools/) | Исходники своих программ, стенды и скрипты замеров для разработки, в модуль не входят |
| [`CHANGELOG.md`](CHANGELOG.md) | Полная история изменений |
| [`update.json`](update.json), [`update-changelog.md`](update-changelog.md) | Обновление через менеджер модулей |

## Лицензия

Код модуля (скрипты, WebUI, списки, `tools/`) — **GPL-3.0**, © Kubarev, текст в [`LICENSE`](LICENSE)
(копия — [`module/LICENSE`](module/LICENSE), попадает в zip). Изменённые версии можно
распространять только под той же лицензией, с исходниками и с сохранением авторства.
Сторонние бинарники в `module/bin/` идут под своими лицензиями (см. таблицу выше).

---

## English

**VPN Tethering Ultra** (`vpn-to-hotspot-usb`) is a KernelSU / Magisk / APatch module for rooted
Android (arm64 / armv7). It shares the phone's connection over Wi-Fi hotspot and USB tethering
either **through the phone's VPN** (NAT into `tun*`) or **directly**, switchable with the module's
**Action** button or from the WebUI.

**Why:** Android sends tethered traffic past the phone's VPN, so a laptop behind the hotspot sees blocked sites and exposes the real
address. Keeping a VPN on all the time is no better: banks object and local sites get slow. Most blocked sites are recognised only by name,
so the module opens them directly, without a tunnel, and keeps built-in exits (WARP, Firefox VPN, your own server) for those blocked by address.

It provides a fail-closed **kill-switch** with a rule watchdog and removes hardware/BPF tethering
offload that could leak traffic past the VPN (if the VPN itself is off, sharing goes direct by default; a strict mode keeps it paused); **encrypted DNS** via dnsproxy (DoH) for tethered
clients and the phone itself, with health checks, an ordered fallback chain and EU-located answers
for Meta domains (ECS), geo-unblocking DoH for AI services; **DPI circumvention** with zapret2's
`nfqws2` for traffic outside the VPN — 74 strategies with its own
default, per-network strategies, a strategy scanner, a watchdog, nightly per-site strategies and an
exclusion list for banks and government services; a built-in **WARP tunnel** (no VPN app needed) over
AmneziaWG or MASQUE (HTTP/3, like the 1.1.1.1 app) for selected groups — Telegram, Google, custom
domains, whole apps — or for all traffic, separately for the phone and for tethered devices, with
configs generated on the phone or imported from AmneziaVPN; your **own VPN server chained inside
WARP** (the carrier sees only Cloudflare) and automatic all-through-WARP when the carrier drops TCP or
enables whitelists; a fallback exit via **Firefox VPN** (Mozilla account); **YouTube helpers** for mobile networks (retrying
stalled connections, a small receive window and QUIC racing for servers the DPI kills by their reply, keep-alive ACKs,
QUIC with fake Initials instead of blocking); tethering stealth (egress TTL 64) and per-app QUIC blocking.

Download the zip from [Releases](https://github.com/JagKubarev/vpn-tethering-ultra/releases/latest),
install it in your root manager and reboot; later updates arrive through the manager. Everything is
configured in the WebUI or in `/data/adb/vpn_tether.conf` (`KEY=value`, validated, never executed).
The main log is `/data/local/tmp/vpn_tether.log` (logcat tag `vpn_tether`). News: [Telegram channel](https://t.me/kubarev_mods);
questions: [chat](https://t.me/+0PwX1WxG4wYxYTky); bug reports: [Issues](https://github.com/JagKubarev/vpn-tethering-ultra/issues). The interface and
documentation are in Russian; the full reference is [docs/settings.md](docs/settings.md).

The module's own code is licensed under **GPL-3.0**. Bundled third-party binaries: `nfqws2` from
[zapret2](https://github.com/bol-van/zapret2) v1.0.9 (own build with one patch) with Lua and strategies from
[nfqws2-android](https://github.com/Dea1hwa1cher/nfqws2-android) (MIT), [dnsproxy](https://github.com/AdguardTeam/dnsproxy)
v0.87.1 (Apache-2.0), `conntrack` v1.4.8 from conntrack-tools (GPL-2.0), [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go)
(MIT) and `awg` from amneziawg-tools (GPL-2.0), [usque](https://github.com/Diniboy1123/usque) (MIT),
[hev-socks5-tproxy](https://github.com/heiher/hev-socks5-tproxy)
(MIT) and a fallback `curl` 8.23.0 with OpenSSL (curl / Apache-2.0); GPL sources are in `third_party/`. What each binary does and its checksums: [docs/binaries.md](docs/binaries.md) (in Russian).
