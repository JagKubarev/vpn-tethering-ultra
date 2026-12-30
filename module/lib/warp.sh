# shellcheck shell=sh
# lib/warp.sh — WARP-туннель (AmneziaWG: userspace amneziawg-go + awg) в
# режиме «напрямую»: запуск, проверка трафиком, сторож, переход на другой
# конфиг, первые конфиги при первом запуске. Хранилище, импорт и генерация
# конфигов — warp/warp.sh. Что именно пускать в туннель — отдельно.
# Часть демона service.sh: подключается из него через ".", сам не запускается.
#
# Туннель — только когда VPN на телефоне не поднят: иначе UDP до Cloudflare
# от root уходит в tun (проверено 26.10), и WARP шёл бы внутри VPN.
# Интерфейс warp0 нарочно не tun*/wg*: модуль считает такие VPN-ом.

WARP_IF=warp0
WARP_TABLE=3996          # своя таблица: default dev warp0
WARP_PREF=2980           # «oif warp0 -> WARP_TABLE», раньше правил раздачи (3000) и netd
WARP_DIR=/data/adb/vpn_tether_warp
WARP_SOCK_DIR=/data/local/tmp/amneziawg   # вшит в amneziawg-go и awg при сборке
WARP_RUN=/data/local/tmp/vpn_tether_warp  # .log, .ensure (файл с ключом — $WARP_DIR/.run.wg, на миг)
WARP_CHECK_SECS=60       # проверка трафиком, пока всё хорошо
WARP_BAD_SECS=600        # конфиг, на котором не поднялось, — не брать 10 мин
WARP_RETRY_SECS=300      # все конфиги не поднялись / их нет — повтор через 5 мин
WARP_NONET_RETRY=30      # не поднялся, и напрямую сети нет — тот же конфиг через 30 с
WARP_WL_RETRY=300        # то же при белом списке оператора: он на часы, а перебор адресов ~50 с
WARP_STATE=off           # off | starting | up | fail
WARP_CUR=""              # конфиг в работе
WARP_PID=""
WARP_CH_ADDR=""          # адрес warp1 (своего сервера после WARP) — для запрета «адрес туннеля мимо туннеля»
CHAIN_WARP_SRC=VPN_WARP_SRC
WARP_TS=0                # когда запущен / поднялся
WARP_CHECK_TS=0          # последняя проверка трафиком (0 — проверить сейчас)
WARP_FAILS=0             # проверок подряд без ответа
WARP_TG_SILENT=3         # AWG: соединение к Telegram без байта данных столько с — закрыть (warp_tg_silent)
WARP_TG_SIL_F=""         # фильтр ss по сетям Telegram («-» — сетей нет)
WARP_TG_SIL_N=0          # закрыто с прошлой строки в журнале
WARP_TG_SIL_TS=0         # когда была строка в журнале
WARP_NONET=0             # туннель молчит, и напрямую сети нет (warp_uplink) — конфиг держим
WARP_BUSY_LOG=0          # когда последний раз писали «проверка не ответила, но туннель занят» (warp_rx_busy)
WARP_BUSY_TS=0           # с какого времени проверки подряд не отвечают, а туннель «занят» (0 — проверка отвечала)
WARP_BUSY_MAX=600        # дольше — «занят» не в счёт: обычный промах (ревью 14.12)
WARP_BUSY_OVER=0         # 1 — предел вышел (в журнал уже написали)
WARP_CRASH=""            # конфиг, упавший сразу после подъёма (второй раз — в «плохие»)
WARP_CF=0                # Endpoint — сервер Cloudflare: проверка требует warp=on
WARP_EP0=""              # адрес из конфига (engage… — числом)
WARP_EP_FILE=$WARP_DIR/.endpoints   # «сеть|адрес» — рабочий адрес Cloudflare для сети
WARP_EP_FULL=0           # конфигов за круг, не давших хендшейк ни на одном адресе пула
WARP_EP_NOTR=0           # 1 — у этого конфига уже был шаг к следующему адресу при «рукопожатие есть, трафика нет»
WARP_EP_TRIED=""         # адреса, уже испробованные этим конфигом
WARP_EP_SILENT=""        # из них не давшие хендшейк (для лога «молчали»)
WARP_EP_Q=""             # ещё не испробованные
WARP_EP_CUR=""           # пробуем сейчас
WARP_EP_T0=0             # когда подан (мс от загрузки)
WARP_HS=0                # хендшейк на WARP_EP_CUR был
WARP_NETCHG=0            # сменилась сеть (loop.sh), туннель на ней ещё не проверен
WARP_COLO=""             # площадка Cloudflare из последней проверки (colo= в trace)
WARP_LOC_UP=""           # страна, которую видят сайты (loc= в trace): часто не та, где площадка — в status (warp_geo)
WARP_COLO_UP=""          # площадка работающего туннеля — в status (warp_colo)
# Российские площадки Cloudflare: с российского адреса там режут часть
# адресов — Telegram по IPv4 и др. (форум Cloudflare, 02 и 04.2026: DME, KJA,
# LED; с европейских HEL/ARN/FRA работает). WARP через них — только если
# другой площадки ни на одном адресе нет. По списку Cloudflare в России — DME и LED
WARP_RU_COLOS=" DME LED KJA "
WARP_RU_EP=""            # адрес, выводивший на российскую площадку, — запасной
WARP_RU_TRY=0            # к запасному российскому уже вернулись (его молчание — не «пул закрыт»)
WARP_ENSURE_WAIT=300     # пауза перед повтором создания конфигов: удваивается, до часа
WARP_BAD=""              # «имя:epoch …»
WARP_RETRY_TS=0
WARP_NOTE=""             # почему fail — для лога и WebUI
WARP_PUB=""              # «состояние|заметка», уже записанные в status
WARP_ENSURE_PID=""
WARP_ENSURE_DONE=0
WARP_ENSURE_AT=0         # не вышло (нет сети при загрузке) — повтор после этого времени
WARP_ENSURE_BUSY=0       # 1 = ждём конца подбора: повторы каждые 30 с в журнал не пишем
WARP_PRE_PKTS=10         # перед рукопожатием с Cloudflare — не меньше стольких пакетов (I + Jc), warp_wg_file
WARP_PRE_PKTS_UP=30      # …а если рукопожатия нет ни на одном адресе — тот же конфиг ещё раз с этим числом (warp_pre_up)
WARP_PRE_UP_EPS=4        # сколько адресов пробовать с ним: дело в окне ТСПУ, а не в адресе
WARP_PRE_NOW=$WARP_PRE_PKTS   # сколько сейчас
WARP_PRE_NET=-           # сеть, где следующий подъём — с поднятым: на одну попытку, дальше — только если с ним было рукопожатие
WARP_CF_PUB='bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo='   # ключ сервера WARP (один на всех): признак Cloudflare
WARP_TG_SECS=300         # Telegram DC2/DC4 через туннель — проверка раз в 5 мин (warp_tg_dead)
WARP_TG_TS=0             # последняя такая проверка (0 — на первой проверке сессии)
WARP_X4_F=0              # IPv4 наружу через туннель (warp_exit4): промахов подряд
WARP_X4_TS=0             # когда из-за этого переподключали (0 — ещё нет: можно сразу)
WARP_X4_RETRY=120        # не помогло — повтор через 2 мин, дальше пауза растёт вдвое (до 30 мин), как у своего сервера
WARP_X4_WAIT=120
WARP_X4_NOTED=0          # «повторю» уже в журнале
# другая сеть, настройки или кнопка «Переподключить»: пауза прошлой сессии к новой не относится
warp_x4_reset() { WARP_X4_F=0; WARP_X4_TS=0; WARP_X4_WAIT=$WARP_X4_RETRY; WARP_X4_NOTED=0; }
WARP_TG_D=0              # последняя проверка: 1 — DC2/DC4 молчат, DC1 отвечает (в журнал — только смена)
WARP_SU_G=""             # su -g работает (проверка — мимо прокси AdGuard)
# MASQUE (WARP_ENGINE=masque, 28.11): usque вместо amneziawg-go, интерфейс тот же warp0 — маршруты, группы, свой сервер
# после WARP и проверки — как у AmneziaWG. usque — от uid 1000 (system): от root, даже с группой 3999, AdGuard с
# root-прокси отбивает UDP 443 («sendmsg: operation not permitted», 13T), uid 1000 пропускает; группа 3999 — мимо его
# перехвата TCP (HTTP/2). tun создаёт root и отдаёт uid 1000 (ip tuntap … user), usque его только открывает (-I: адреса
# и маршруты — наши). В /data/adb uid 1000 не войти — бинарь и копия аккаунта в WARP_MQ_DIR (uid 1000, 700).
# 28.11 ночью на YOTA: 37–44 Мбит/с против 20–29 у AmneziaWG, пинг под нагрузкой 145–180 мс против 250–320
WARP_MQ_NAME=masque                  # «конфиг» в WARP_CUR и статусе
WARP_MQ_CONF=$WARP_DIR/masque.json   # аккаунт (usque register): ключ — только root
WARP_MQ_DIR=/data/local/tmp/vpn_tether_mq
WARP_MQ_UID=1000
WARP_MQ_SU=""                        # как запускать от uid 1000 (warp_mq_su)
WARP_MQ_REG_TS=0                     # когда начата регистрация (0 — не идёт)
WARP_MQ_REG_N=0                      # отказов подряд
WARP_MQ_WARN=""                      # «нет usque» — в журнал один раз
# Перебор, если не поднялся (28.11): днём YOTA режет UDP 443 к Cloudflare до 0,2–2,5 Мбит/с, другие порты — 12–18;
# сначала выбранный (WARP_MASQUE_PORT; HTTP/2 без обхода nfqws2 — сначала 443), дальше остальные QUIC, HTTP/2 443
# и в конце — запасные адреса (WARP_MQ_ALT_*)
# 1701 первым: 30.12 YOTA без подделки держит поток только на нём, на остальных — 5 пакетов и тишина (measurements/2026-12-30-warp-ports)
WARP_MQ_PORTS="1701 4443 443 8443 500 4500 8095"   # это все порты MASQUE (документация Cloudflare)
# Запасные адреса — в конце перебора, если на адресах аккаунта (162.159.198.x) не поднялся ни один вариант: на случай
# блока подсети. 28.11 (13T, YOTA): MASQUE по QUIC отвечает только на 162.159.198.1/.2 и 162.159.199.1/.2, по HTTP/2 —
# на 198.2–254 и 199.2–254; адреса WARP AmneziaWG (162.159.192–195, 188.114.96–99), 1.1.1.1 — не MASQUE
WARP_MQ_ALT_Q="162.159.199.1 162.159.199.2"
WARP_MQ_ALT_H="162.159.199.2"
WARP_MQ_FB=0                         # 1 — выбран AmneziaWG, но не поднялся ни один конфиг: на этой сети MASQUE (warp_mq_fb_ok)
WARP_MQ_IDX=0                        # номер варианта в warp_mq_seq; 0 — выбранный в настройках
# 19.12 YOTA ночью: UDP-порты MASQUE жили 4–47 мин и замолкали, новый порт поднимался за 3 с — похоже, режут сам поток, а
# не порт. Перебор за 2 ч спустил MASQUE с 8095 до HTTP/2 по TCP 443 (8-й вариант), и там он остался до утра. Теперь:
WARP_MQ_SAME=0                       # 1 — после трёх промахов уже переподключались на том же варианте (дальше — следующий)
WARP_MQ_BACK=3600                    # с: на запасном варианте столько — пробовать снова выбранный, когда туннель простаивает
WARP_MQ_RX=""                        # rx warp0 на прошлой проверке — простой туннеля для возврата
WARP_MQ_VIA=""                       # как поднят сейчас: «UDP 4443» / «TCP 443» — в журнал и статус
# Имя для HTTP/2 по TCP. 20.12 YOTA: с именем Cloudflare (consumer-masque.cloudflareclient.com) TLS не проходит (0/4), с чужим
# поднимается мимо обхода: www.apple.com 4/4, www.microsoft.com 3/4, www.google.com 3/4 (22–32 Мбит/с, HEL; список имён —
# warpscout find-sni). Неудача — следующее по кругу; с каким поднялся — то и остаётся (файл в /data/adb). Последним cf — имя
# Cloudflare (без -s), на сети, где чужие имена не возят (28.11 с apteka.ru — «Connected» без трафика); обхода у него нет
# (RETURN по адресу в lib/zapret.sh) — где имя Cloudflare режут, он не поможет, там и так работают чужие. Ру-имена — на случай,
# если начнут резать зарубежные: 20.12 ya.ru, ozon.ru, mail.ru 4/4 (18–26 Мбит/с); vk.ru, gosuslugi.ru, 5ka.ru, sberbank.ru — 0/4
# 30.12 YOTA: 2gis.ru, www.libreview.io — TLS 6/6 на 443 и 1701 (measurements/2026-12-30-whitelist-names)
WARP_MQ_H2SNIS="www.apple.com www.microsoft.com www.google.com ya.ru ozon.ru mail.ru 2gis.ru www.libreview.io cf"
WARP_MQ_H2SNI_FILE="/data/adb/vpn_tether_mq_h2sni"
# MASQUE поднялся на российской площадке (WARP_RU_COLOS): на этой сети — AmneziaWG. 06.12 DOM.ru: MASQUE на всех адресах
# (162.159.198/199.x) и способах — DME, AmneziaWG с тем же входом — HEL (Cloudflare уводит его выход из России); MASQUE,
# поднятый через AmneziaWG (HEL), после ухода соединения напрямую оборвался и переподключился на DME — выход не перенести.
# 0 — MASQUE; 1 — AmneziaWG вместо него; 2 — AmneziaWG не поднялся, MASQUE с российской площадкой. Сброс — смена сети, настройки
WARP_MQ_RU=0

# Адрес туннеля — только через туннель: на пакеты уже закрытых сокетов (после ss -K, смены пути) ядро отвечает
# RST без метки и привязки, и main уводил их оператору с адресом warp0/warp1 (26.11 на 13T: 15 RST к Telegram
# за минуту — данных нет, но ТСПУ видит). filter OUTPUT, в начале; снимается вместе с туннелем
warp_src_guard() {   # add|del адрес (IPv4, можно с /маской)
    local a="${2%%/*}"
    case "$a" in *.*.*.*) ;; *) return 0 ;; esac
    if [ "$1" = add ]; then
        $iptables -N "$CHAIN_WARP_SRC" 2>/dev/null
        $iptables -C "$CHAIN_WARP_SRC" -s "$a" ! -o warp+ -j DROP 2>/dev/null || $iptables -A "$CHAIN_WARP_SRC" -s "$a" ! -o warp+ -j DROP
        $iptables -C OUTPUT -j "$CHAIN_WARP_SRC" 2>/dev/null || $iptables -I OUTPUT 1 -j "$CHAIN_WARP_SRC"
    else
        $iptables -D "$CHAIN_WARP_SRC" -s "$a" ! -o warp+ -j DROP 2>/dev/null
    fi
    return 0
}

# Остатки от убитого демона: интерфейс, правило, процесс, сокет
warp_kill_strays() {
    local p
    for p in $(pidof amneziawg-go-arm64 amneziawg-go-arm 2>/dev/null); do kill "$p" 2>/dev/null; done
    # usque — только наш (из WARP_MQ_DIR): свой usque юзера (стенд, набор для проверки) не трогаем
    for p in $(pidof usque 2>/dev/null); do
        case "$(cat /proc/$p/cmdline 2>/dev/null | tr '\0' ' ')" in "$WARP_MQ_DIR/usque "*) kill "$p" 2>/dev/null ;; esac
    done
    [ -n "$OPERA_FX_BIN" ] && for p in $(warp_ct_pids); do kill "$p" 2>/dev/null; done
}

warp_down() {   # [причина] — пусто: молча
    # свой сервер после WARP — первым: без warp0 его правила к серверу ведут в никуда (prohibit)
    warp_chain_down "${1:+WARP снят}"
    warp_tg6_off "${1:-туннель снят}"
    # выход демона — блок снять (warp_reconcile при VPN и т.п. снимает его сам, до warp_down); кроме перезапуска
    # (webctl restart, флаг моложе минуты): новый демон ставит его через ~2 с, а без него эти секунды то, что
    # идёт в WARP, уходило оператору (26.11 на 13T ~30 пакетов к Telegram за перезапуск)
    if [ "$1" = "выход" ] && ! restart_flag_fresh; then warp_block_set 0; fi
    if [ "$WARP_BLK_LVL" -ge 1 ] 2>/dev/null; then
        # «Если выход не работает» — не напрямую: разметку держим, то, что идёт в WARP, упрётся в запрет
        # (таблица WARP пустая); открытые соединения закрыть — приложения сразу увидят «нет сети»
        [ "$WARP_RT_ON" = 1 ] && warp_kill_sockets "туннель снят, блок"
    else
        warp_routes_off
    fi
    $ip rule del oif $WARP_IF lookup $WARP_TABLE pref $WARP_PREF 2>/dev/null
    $ip -6 rule del oif $WARP_IF lookup $WARP_TABLE pref $WARP_PREF 2>/dev/null
    $ip route flush table $WARP_TABLE 2>/dev/null
    $ip -6 route flush table $WARP_TABLE 2>/dev/null
    $ip link del $WARP_IF 2>/dev/null
    # запрет «адрес туннеля мимо туннеля» — целиком (и от убитого демона): туннелей больше нет
    $iptables -F "$CHAIN_WARP_SRC" 2>/dev/null
    [ -n "$WARP_PID" ] && kill "$WARP_PID" 2>/dev/null
    warp_kill_strays
    rm -f "$WARP_SOCK_DIR/$WARP_IF.sock" "$WARP_DIR/.run.wg"
    [ -n "$1" ] && [ "$WARP_STATE" != off ] && log "WARP: туннель снят ($1)"
    WARP_PID=""; WARP_CUR=""; WARP_STATE=off; WARP_FAILS=0; WARP_NONET=0; WARP_COLO_UP=""; WARP_LOC_UP=""
    WARP_CT_STEP=0; WARP_CT_LOC=""; WARP_CT_PID=""
}

# Конфиги по порядку: выбранный в WARP_CONF первым, дальше по имени. Свой сервер после WARP (WARP_CHAIN) — не WARP:
# поднятый вместо Cloudflare, он шёл бы к серверу напрямую — ради чего цепочка и нужна
# «Не менять сервер» (WARP_STICK): за какой держаться — основной (WARP_CONF), не выбран — тот, что поднимался последним
# (ревью 25.11: без основного выключатель молча не действовал); пусто — пока ни один не поднимался, по порядку
warp_mq_on() { ! warp_fx_on && { [ "$WARP_ENGINE" = masque ] || [ "$WARP_MQ_FB" = 1 ]; } && [ -n "$USQUE_BIN" ] && [ "$WARP_MQ_RU" != 1 ]; }
warp_conf_cf() {   # файл конфига — сервер Cloudflare?
    # или по ключу пира: он один на весь WARP, а адреса бывают и другие (17.12 конфиг юзера на 8.39.214.8:891 шёл
    # как свой сервер — без своего I1, Jc и перебора адресов)
    grep -qE '^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*(engage\.cloudflareclient\.com|162\.159\.|188\.114\.)' "$1" && return 0
    sed -n 's/^[[:space:]]*PublicKey[[:space:]]*=[[:space:]]*//p' "$1" | tr -d ' \r' | grep -qxF "$WARP_CF_PUB"
}
# Не поднялся ни один конфиг AmneziaWG — можно ли взять MASQUE: не при «Не менять сервер» и не вместо своего сервера
# (выбран не Cloudflare; не выбран никакой — хотя бы один конфиг Cloudflare есть)
warp_mq_fb_ok() {
    local n
    [ "$WARP_ENGINE" = awg ] && [ "$WARP_MQ_FB" = 0 ] && [ -n "$USQUE_BIN" ] && [ "$WARP_STICK" != 1 ] || return 1
    if [ -n "$WARP_CONF" ] && [ "$WARP_CONF" != "$WARP_CHAIN" ] && [ -f "$WARP_DIR/$WARP_CONF.conf" ]; then
        warp_conf_cf "$WARP_DIR/$WARP_CONF.conf"; return $?
    fi
    for n in $(warp_conf_names); do warp_conf_cf "$WARP_DIR/$n.conf" && return 0; done
    return 1
}
# Другая сеть — вердикт WARP_MQ_RU прошлой не в счёт: снова MASQUE, а после WARP_MQ_FB — AmneziaWG (loop.sh handle_change, zapret.sh net_identity_reconcile)
warp_mq_ru_reset() {   # причина
    local to=MASQUE
    [ "$WARP_MQ_RU" != 0 ] || return 0
    [ "$WARP_MQ_FB" = 1 ] && to=AmneziaWG
    WARP_MQ_RU=0; WARP_MQ_FB=0
    [ "$WARP_STATE" != off ] && { warp_down "$1 — снова $to"; warp_set_state off ""; }
    return 0
}

# ---- Свой сервер через Firefox VPN (WARP_VIA_FX, 27.12) ----
# Запас на случай, когда WARP не работает вовсе; включает только человек. Основной туннель (warp0) — сам свой сервер
# (WARP_CHAIN), а его UDP несёт отдельный vtfox: awg шлёт на 127.0.0.1:WARP_FX_PORT, vtfox — на сервер через
# connect-udp. Разметка, запреты и проверки — те же, что у WARP; warp1 не нужен. Прокси Firefox VPN (lib/opera.sh) —
# отдельный процесс, от этого не зависит; общие у них папка сессии и группа OPERA_FX_GID (обход и мимо AdGuard).
# Замеры 27.12 на YOTA (measurements/2026-12-27-warp-leaks): Proton внутри Firefox — 18–22 Мбит/с, потерь 0 из 120
WARP_FX_PORT=18081         # UDP: сюда шлёт awg
WARP_FX_SOCKS=18082        # SOCKS5 этого vtfox: сам не используется, открыт — значит, готов
WARP_FX_LOG=/data/local/tmp/vpn_tether_warp_fx.log
WARP_FX_PID=""
WARP_FX_TS=0
WARP_FX_DEST=""            # сервер IPv4:порт
WARP_FX_NOTE=""            # последняя неудача — в журнал один раз
WARP_FX_HUP=0              # сменилась сеть — соединение с сервером Mozilla заново
WARP_FX_HOLD_TS=0
WARP_FX_HOLD=""            # ошибка, которой повтор не поможет: подпись входа и сети (opera_fx_sig)
WARP_FX_CODE=""            # её причина: region, quota, reauth …
warp_fx_on() { [ "$WARP_VIA_FX" = 1 ] && [ -n "$WARP_CHAIN" ] && [ -n "$OPERA_FX_BIN" ] && [ -f "$WARP_DIR/$WARP_CHAIN.conf" ]; }
warp_fx_pids() { _opera_pids "$OPERA_FX_BIN" "-socks 127.0.0.1:$WARP_FX_SOCKS "; }
warp_fx_err() { sed -n 's/^[^ ]* \(ERROR\|NOCONN\|WARN\) //p' "$WARP_FX_LOG" 2>/dev/null | tail -n 1 | cut -c1-120; }
warp_fx_down() {
    _opera_kill $(warp_fx_pids)
    [ "$WARP_FX_TS" != 0 ] && [ "$OPERA_STATE" = off ] && opera_exempt_down
    WARP_FX_PID=""; WARP_FX_TS=0; WARP_FX_HUP=0
}
warp_fx_fail() {   # причина пауза_с
    warp_ct_on && { warp_ct_fail "Firefox VPN: $1"; return 0; }
    [ "$WARP_FX_NOTE" = "$1" ] || log "WARP: к своему серверу ($WARP_CHAIN) через Firefox VPN не выйти — $1; повтор через $2 с"
    WARP_FX_NOTE="$1"
    warp_fx_down
    WARP_RETRY_TS=$(( $(date +%s) + $2 )); warp_set_state fail "Firefox VPN: $1"
}
warp_fx_ready() {   # 0 — vtfox подключён; 1 — ждём или не вышло. По шагу на круг: цикл демона не держим
    local h p e c="$OPERA_FX_COUNTRY"
    if [ -n "$WARP_FX_HOLD" ]; then
        [ "$WARP_FX_HOLD" = "$(opera_fx_sig)" ] && [ "$(date +%s)" -lt "$WARP_FX_HOLD_TS" ] && return 1
        WARP_FX_HOLD=""
    fi
    if [ "$WARP_FX_TS" = 0 ]; then
        if warp_ct_on; then
            # из портов MASQUE Firefox VPN пускает 443 и 8443; 443 на YOTA днём — полка, поэтому он последней попыткой
            h=$(sed -n 's/.*"endpoint_v4"[[:space:]]*:[[:space:]]*"\([0-9.]*\)".*/\1/p' "$WARP_MQ_CONF" | head -1); p=8443; c="$WARP_COUNTRY"
            [ "$WARP_CT_N" = 2 ] && p=443
            _ip4_valid "$h" || { warp_ct_fail "в аккаунте MASQUE нет адреса"; return 1; }
        else
        e=$(sed -n 's/^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*//p' "$WARP_DIR/$WARP_CHAIN.conf" | head -1 | tr -d ' \r')
        h=${e%:*}; p=${e##*:}
        case "$h" in *[!0-9.]*) h=$(ping -c 1 -W 2 "$h" 2>/dev/null | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p') ;; esac
        _ip4_valid "$h" || { warp_fx_fail "адрес сервера не найден ($e)" 60; return 1; }
        case "$p" in ''|*[!0-9]*) warp_fx_fail "нет порта в Endpoint" 60; return 1 ;; esac
        fi
        warp_fx_down
        opera_su_init; opera_exempt
        opera_ca_build || log "WARNING: WARP: системные сертификаты не найдены"
        WARP_FX_DEST="$h:$p"; : > "$WARP_FX_LOG"
        opera_fx_exec "$WARP_FX_LOG" "run -root $OPERA_FX_DIR -socks 127.0.0.1:$WARP_FX_SOCKS -country $c -udp 127.0.0.1:$WARP_FX_PORT=$WARP_FX_DEST -tz $(date +%z)"
        WARP_FX_TS=$(date +%s)
        warp_set_state off "Firefox VPN"   # в WebUI — «Подключается» (common.sh: WARP_FX_TS)
        return 1
    fi
    WARP_FX_PID=$(warp_fx_pids | head -1)
    if [ -n "$WARP_FX_PID" ]; then
        _opera_listening "$WARP_FX_SOCKS" && return 0
        [ $(( $(date +%s) - WARP_FX_TS )) -ge 70 ] && warp_fx_fail "не подключился за минуту" 60
        return 1
    fi
    [ $(( $(date +%s) - WARP_FX_TS )) -lt 3 ] && return 1
    e=$(sed -n 's/^[^ ]* ERROR //p' "$WARP_FX_LOG" 2>/dev/null | tail -n 1 | cut -c1-120)
    case "$e" in
        # упал или не нашёл сеть — первый раз сразу, дальше раз в минуту
        ''|net:*) warp_fx_fail "${e:-завершился}" $([ -z "$WARP_FX_NOTE" ] && echo 5 || echo 60) ;;
        *) WARP_FX_CODE="${e%%:*}"; WARP_FX_HOLD="$(opera_fx_sig)"; WARP_FX_HOLD_TS=$(( $(date +%s) + 1800 ))   # нужен человек: новый вход, другая сеть или 30 мин
           warp_fx_fail "${e#*: }" 5 ;;
    esac
    return 1
}

# ---- Страна выхода WARP (WARP_COUNTRY, 28.12) ----
# Cloudflare закрепляет страну выхода за QUIC-соединением и при смене адреса клиента её не меняет. MASQUE открывается через
# Firefox VPN (vtfox run -udp), потом его пакеты идут от телефона сами (vtfox relay между usque и сетью, SIGUSR1), и Firefox
# VPN больше не нужен. Стенд 28.12 на YOTA (measurements/2026-12-28-warp-country): 31 из 36 переносов, 18 мин без обрыва,
# Германия 17–22 Мбит/с — как напрямую. Не вышло за WARP_CT_TRIES попыток — обычный WARP, снова через WARP_MQ_BACK, когда
# туннель простаивает. usque сам переподключился — это новое соединение и прежняя страна (RU): открываем заново
# После перехода молчит все WARP_CT_TRIES раз — на второй круг страна остаётся внутри Firefox VPN (WARP_CT_INFX): 29.12 YOTA ~24 мин
# закрывала к Cloudflare 443 и 8443 при любом содержимом, а других портов MASQUE Firefox VPN не пускает. Медленнее в 1,5–3 раза
# (measurements/2026-12-29-universal2), поэтому раз в WARP_CT_BACK, в простое, тот же туннель снова переводится на прямой путь
WARP_CT_PORT=18083         # UDP: сюда шлёт usque
WARP_CT_TRIES=3
WARP_CT_STEP=0             # 1 — открываем через Firefox VPN, 2 — перенесли, проверяем, 3 — работает, 4 — работает внутри Firefox VPN; 0 — без страны
WARP_CT_INFX=0             # 1 — прямой путь молчал, на него не переходим
WARP_CT_BACK=900           # с внутри Firefox VPN до новой попытки прямого пути; не вышло — вдвое дольше, до часа (WARP_CT_WAIT)
WARP_CT_WAIT=$WARP_CT_BACK
WARP_CT_TX=""              # отправлено через туннель к прошлой проверке: отправка файла — не простой
WARP_CT_LOC=""             # страна, которую дал Cloudflare
WARP_CT_N=0                # неудач подряд
WARP_CT_NONET=0            # неудач без сети: в счёт не идут, но не больше 5 подряд — вдруг закрыты сами адреса проверки
WARP_CT_SKIP=0             # до этого времени — обычный WARP
WARP_CT_WL=0               # пауза началась при белых списках: сняты — пробуем страну сразу
WARP_CT_NOTE=""            # почему страны нет — для WebUI
WARP_CT_HELD=""            # отказ, который повтор не лечит (вход, страны нет в списке): отметка входа в Mozilla на тот момент
WARP_LOC=""                # страна по последней проверке (warp_probe)
warp_ct_want() { [ -n "$WARP_COUNTRY" ] && [ "$WARP_ENGINE" = masque ] && [ "$WARP_MASQUE_H2" != 1 ] && [ -n "$USQUE_BIN" ] && [ -n "$OPERA_FX_BIN" ] && ! warp_fx_on; }
warp_ct_on() { warp_ct_want && warp_mq_on && [ "$(date +%s)" -ge "$WARP_CT_SKIP" ]; }
warp_ct_reset() { WARP_CT_N=0; WARP_CT_INFX=0; WARP_CT_WAIT=$WARP_CT_BACK; WARP_CT_NONET=0; WARP_CT_SKIP=0; WARP_CT_WL=0; WARP_CT_NOTE=""; WARP_CT_HELD=""; }
warp_ct_ses() { echo "s$(stat -c %Y_%i "$OPERA_FX_DIR/session.json" 2>/dev/null)"; }
warp_ct_pids() { _opera_pids "$WARP_MQ_DIR/vtfox" "relay "; }
WARP_CT_PID=""             # ретранслятор
warp_ct_fail() {   # причина — снять и попробовать ещё, а после WARP_CT_TRIES подряд — обычный WARP
    WARP_CT_NOTE="$1"
    # сети нет и напрямую (метро) — Firefox VPN не виноват: без этого три попытки сгорали впустую, и страны не было час.
    # Белые списки — не этот случай: Mozilla в них закрыта, а WARP бывает открыт (весна 2026) — считаем и переходим на обычный
    if [ -n "$WARP_FX_HOLD" ] || [ "$ZAPRET_WL" = 1 ] || warp_uplink; then WARP_CT_NONET=0
    elif [ "$WARP_CT_NONET" -lt 5 ]; then
        WARP_CT_NONET=$((WARP_CT_NONET + 1))
        log "WARP: страна $WARP_COUNTRY — $1, но и напрямую — $(warp_nonet_note): попытку не считаю, повтор через $(warp_nonet_wait) с"
        warp_fx_down; warp_down
        WARP_RETRY_TS=$(( $(date +%s) + $(warp_nonet_wait) )); warp_set_state fail "$(warp_nonet_note)"
        return 0
    fi
    WARP_CT_N=$((WARP_CT_N + 1))
    [ "$WARP_CT_STEP" = 2 ] && warp_mq_fake_next   # замолчал после перехода — следующее имя в подделке
    # WARP_CT_INFX уже 1 — молчит попытка вернуться из Firefox VPN: сразу обратно в него
    if [ "$WARP_CT_STEP" = 2 ] && { [ "$WARP_CT_INFX" = 1 ] || [ "$WARP_CT_N" -ge "$WARP_CT_TRIES" ]; } && [ -z "$WARP_FX_HOLD" ] && [ "$ZAPRET_WL" != 1 ]; then
        log "WARP: страна $WARP_COUNTRY — $1; оставляю её внутри Firefox VPN"
        [ "$WARP_CT_INFX" = 1 ] && { WARP_CT_WAIT=$((WARP_CT_WAIT * 2)); [ "$WARP_CT_WAIT" -gt 3600 ] && WARP_CT_WAIT=3600; }
        WARP_CT_INFX=1; WARP_CT_N=0
    elif [ -n "$WARP_FX_HOLD" ] || [ "$WARP_CT_N" -ge "$WARP_CT_TRIES" ]; then
        WARP_CT_INFX=0
        log "WARNING: WARP: страну $WARP_COUNTRY получить не вышло — $1; поднимаю обычный WARP"
        WARP_CT_SKIP=$(( $(date +%s) + WARP_MQ_BACK )); WARP_CT_HELD=""; WARP_CT_WL=0
        [ -z "$WARP_FX_HOLD" ] && [ "$ZAPRET_WL" = 1 ] && WARP_CT_WL=1
        # дело во входе в Mozilla — повтор не поможет: до нового входа, настроек или кнопки «Переподключить».
        # Отказ этой сети (451) проходит сам: пауза обычная, другая сеть её снимает. Лимит трафика — месячный: раз в 6 ч и не при
        # смене сети, иначе рабочий туннель рвался бы каждый час ради попытки, которая не выйдет
        [ -n "$WARP_FX_HOLD" ] && case "$WARP_FX_CODE" in
            region) ;;
            quota) WARP_CT_SKIP=$(( $(date +%s) + 21600 )); WARP_CT_HELD=$(warp_ct_ses) ;;
            *) WARP_CT_SKIP=2147483000; WARP_CT_HELD=$(warp_ct_ses) ;;
        esac
        WARP_FX_HOLD=""; WARP_CT_N=0
    else
        log "WARP: страна $WARP_COUNTRY — $1; попытка $((WARP_CT_N + 1)) из $WARP_CT_TRIES"
    fi
    warp_fx_down
    warp_down; WARP_RETRY_TS=0; warp_set_state off ""
}
warp_ct_relay() {   # порт сервера — ретранслятор от uid 1000, как usque: мимо AdGuard и с подделкой перед QUIC
    local i=0 f fk=""
    if ! cmp -s "$OPERA_FX_BIN" "$WARP_MQ_DIR/vtfox"; then
        cp -f "$OPERA_FX_BIN" "$WARP_MQ_DIR/vtfox.new" && chmod 755 "$WARP_MQ_DIR/vtfox.new" &&
            mv -f "$WARP_MQ_DIR/vtfox.new" "$WARP_MQ_DIR/vtfox" || return 1
    fi
    : > "$WARP_MQ_DIR/relay.log"; chown $WARP_MQ_UID:$WARP_MQ_UID "$WARP_MQ_DIR/relay.log"
    # Переход на свою сеть для ТСПУ — новый поток с середины QUIC, nfqws2 перед ним ничего не шлёт. 28.12 YOTA, адрес, где без
    # подделки жив только 1701: без неё перешло 0 из 12, с ней 12 из 12. Имя — то же, что у MASQUE (warp_mq_fake_next); uid 1000 в /data/adb не читает — копия
    f=$(warp_mq_fake_file)
    [ -n "$f" ] && cp -f "$f" "$WARP_MQ_DIR/fake.bin" 2>/dev/null && chmod 644 "$WARP_MQ_DIR/fake.bin" && fk="-fake $WARP_MQ_DIR/fake.bin"
    $WARP_MQ_SU -c "exec $WARP_MQ_DIR/vtfox relay -udp 127.0.0.1:$WARP_CT_PORT=127.0.0.1:$WARP_FX_PORT -to $WARP_FX_DEST $fk -tz $(date +%z) >> $WARP_MQ_DIR/relay.log 2>&1" \
        < /dev/null > /dev/null 2>&1 &
    while [ $i -lt 30 ]; do
        grep -q ' RELAY ' "$WARP_MQ_DIR/relay.log" 2>/dev/null && { WARP_CT_PID=$(warp_ct_pids | head -1); [ -n "$WARP_CT_PID" ] && return 0; }
        sleep 0.1; i=$((i + 1))
    done
    return 1
}
warp_ct_probed() {   # проверка ответила: 0 — страна на месте, дальше как обычно; 1 — шаг сделан или неудача
    case "$WARP_CT_STEP" in
        1)  [ -n "$WARP_LOC" ] || { warp_ct_fail "Cloudflare не назвал страну"; return 1; }
            WARP_CT_LOC="$WARP_LOC"; WARP_FAILS=0
            if [ "$WARP_CT_INFX" = 1 ]; then
                WARP_CT_STEP=4; WARP_CT_NOTE=""
                log "WARP: страна выхода $WARP_CT_LOC, остаюсь внутри Firefox VPN; прямой путь — снова через $((WARP_CT_WAIT / 60)) мин, когда туннель простаивает"
                return 0
            fi
            WARP_CT_STEP=2
            kill -USR1 "$WARP_CT_PID" 2>/dev/null
            return 1 ;;
        2)  [ "$WARP_LOC" = "$WARP_CT_LOC" ] || { warp_ct_fail "после перехода на свою сеть выход ${WARP_LOC:-?} вместо $WARP_CT_LOC"; return 1; }
            warp_fx_down; WARP_CT_STEP=3; WARP_CT_NOTE=""
            WARP_CT_INFX=0; WARP_CT_WAIT=$WARP_CT_BACK
            log "WARP: страна выхода $WARP_CT_LOC, дальше без Firefox VPN" ;;
    esac
    return 0
}

warp_stick_name() {
    local n
    # к своему серверу через Firefox VPN — только он, других не берём
    warp_fx_on && { echo "$WARP_CHAIN"; return 0; }
    [ "$WARP_STICK" = 1 ] || return 1
    for n in "$WARP_CONF" "$WARP_LAST_UP"; do
        [ -n "$n" ] && [ "$n" != "$WARP_CHAIN" ] && [ -f "$WARP_DIR/$n.conf" ] && { echo "$n"; return 0; }
    done
    return 1
}

warp_conf_names() {
    local f n
    # MASQUE — один «конфиг», аккаунт создаётся при запуске (warp_mq_start); конфиги AmneziaWG не берём
    if warp_mq_on; then echo "$WARP_MQ_NAME"; return 0; fi
    if n=$(warp_stick_name); then echo "$n"; return 0; fi
    [ -n "$WARP_CONF" ] && [ "$WARP_CONF" != "$WARP_CHAIN" ] && [ -f "$WARP_DIR/$WARP_CONF.conf" ] && echo "$WARP_CONF"
    for f in "$WARP_DIR"/*.conf; do
        [ -f "$f" ] || continue
        n=${f##*/}; n=${n%.conf}
        [ "$n" = "$WARP_CONF" ] || [ "$n" = "$WARP_CHAIN" ] || echo "$n"
    done
}

warp_is_bad() {
    local e now=$(date +%s)
    # «Не менять сервер»: «плохой» не на 10 мин, а на 30 с — замолчал, его же заново; без паузы конфиг, что падает
    # сразу (имя сервера не резолвится), перезапускался бы каждый проход цикла (ревью 25.11)
    if [ "$1" = "$(warp_stick_name)" ]; then
        for e in $WARP_BAD; do [ "${e%:*}" = "$1" ] && [ $((now - ${e##*:})) -lt 30 ] && return 0; done
        return 1
    fi
    for e in $WARP_BAD; do
        [ "${e%:*}" = "$1" ] && [ $((now - ${e##*:})) -lt $WARP_BAD_SECS ] && return 0
    done
    return 1
}

warp_mark_bad() {
    local e keep=""
    for e in $WARP_BAD; do [ "${e%:*}" = "$1" ] || keep="$keep $e"; done
    WARP_BAD="${keep# } $1:$(date +%s)"
    WARP_I1_ALT_N=0; WARP_I1_TRY=""   # откат имени I1 — заново, когда брак истечёт
}

warp_pick() {   # первый конфиг не из «плохих»; нет — код 1
    local n
    for n in $(warp_conf_names); do
        warp_is_bad "$n" || { echo "$n"; return 0; }
    done
    return 1
}

# .run.wg для awg (с ключом — на миг). awg не знает Address/DNS/MTU (это
# wg-quick) — без них. AllowedIPs — весь трафик: что пускать в туннель, решают
# наши правила, а «сплит» из генератора молча отбросил бы Telegram/Google.
# $2 — адрес вместо Endpoint конфига (пусто — как в конфиге), $3 — I1 вместо конфига (warp_i1); с ним
# I2–I5 конфига (AmneziaWG 1.5 шлёт их следом, у импортированных — со своими именами) — не шлём: иначе
# имя, по которому режут, уходило бы и после смены. У созданных модулем их нет, рукопожатию не нужны
# $4 = cf — сервер Cloudflare: перед рукопожатием не меньше WARP_PRE_PKTS пакетов (I-пакеты + Jc), не хватает — Jc
# больше (только в .run.wg, файл конфига как есть). 17.12 YOTA (measurements/2026-12-17-awg-junk): ТСПУ решает по
# началу UDP-потока — ≤5 пакетов 0/10, 6 — смотря какой I1 (наш 12/12, чужой QUIC 2/4, sip_pair 0/6), ≥7 — 12/12;
# размер мусора не важен; верх — 126 пакетов (127+ 0/11, jw.sh). Порог 10, а не 7: у Geedge окно распознавания —
# настройка (SCAN_UDP_PAYLOAD_NUM, measurements/2026-12-17-wiki-geedge), у другого оператора может быть шире.
# Не прошло первое рукопожатие — порт закрыт насовсем, повтор с тем же мусором не спасёт.
# Поднятый Jc — в WARP_JC_FIX («4→9») для журнала
warp_wg_file() {   # конфиг [адрес] [I1] [cf]
    WARP_JC_FIX=$(umask 077; awk -v ep="$2" -v i1="$3" -v cf="$4" -v need="${WARP_PRE_NOW:-10}" -v out="$WARP_DIR/.run.wg" \
        -v sip="$MODULE_DIR/warp/sip-pair.txt" '/^[ \t]*(#|(Address|DNS|MTU|AllowedIPs|J[1-3]|Itime)[ \t]*=)/ { next }
        i1 == "sip_pair" && /^[ \t]*\[Interface\]/ { L[++n] = $0; ifc = n; while ((getline line < sip) > 0) { L[++n] = line; if (line ~ /^[ \t]*I[1-5][ \t]*=/) ni++ }; close(sip); next }
        /^[ \t]*\[Interface\]/ { ifc = n + 1 }
        i1 == "sip_pair" && /^[ \t]*I[1-5][ \t]*=/ { next }
        ep != "" && /^[ \t]*Endpoint[ \t]*=/ { L[++n] = "Endpoint = " ep; next }
        i1 != "" && /^[ \t]*I1[ \t]*=/ { L[++n] = "I1 = " i1; ni++; next }
        i1 != "" && /^[ \t]*I[2-5][ \t]*=/ { next }
        /^[ \t]*I[1-5][ \t]*=/ { ni++ }
        /^[ \t]*Jc[ \t]*=/ { v = $0; sub(/^[^=]*=[ \t]*/, "", v); jc = v + 0; jl = n + 1 }
        /^[ \t]*Jmin[ \t]*=/ { jnl = n + 1 }
        /^[ \t]*Jmax[ \t]*=/ { v = $0; sub(/^[^=]*=[ \t]*/, "", v); jx = v + 0; jxl = n + 1 }
        { L[++n] = $0 }
        /^[ \t]*\[Peer\]/ { L[++n] = "AllowedIPs = 0.0.0.0/0, ::/0" }
        END {
            add = ""
            if (cf == "cf" && ni + jc < need) {
                print (jl ? jc : "нет") "→" (need - ni)
                if (jl) L[jl] = "Jc = " (need - ni); else add = "Jc = " (need - ni)
                # мусор без размера (нет Jmin/Jmax или Jmax < 10) — 100–200, как у генератора
                if (jx < 10) {
                    if (jnl) L[jnl] = "Jmin = 100"; else add = add "\nJmin = 100"
                    if (jxl) L[jxl] = "Jmax = 200"; else add = add "\nJmax = 200"
                    sub(/^\n/, "", add)
                }
            }
            for (i = 1; i <= n; i++) { print L[i] > out; if (i == ifc && add != "") print add > out }
        }' "$1")
}

# WARP_I1: I1 конфигов Cloudflare — поддельный QUIC Initial (или DNS-запрос, «dns_имя»: имени сайта для
# классификации в нём нет вовсе — идея ZapretKVN v0.6.56, 26.11 рукопожатие и скорость как у QUIC), по имени
# в QUIC оператор опознаёт весь
# поток туннеля (08.11: bag.itunes.apple.com днём 2,5 Мбит/с, apteka.ru 20–30). Готовые — warp/i1/<имя>.txt
# (tools/i1gen.py), собранные на телефоне (warp.sh i1gen, свои DCID и ключи) — $WARP_DIR/i1, они раньше.
# Только вместо I1 конфига, свой не добавляем; свои серверы (не Cloudflare) — как в конфиге
# I1 — только из тегов AmneziaWG: <b 0x…> байты, <r N> случайные (ID DNS-запроса), <c> счётчик, <t> время
i1_valid() {   # I1 — только из тегов AmneziaWG
    case "$1" in "<"*">") ;; *) return 1 ;; esac
    [ -z "$(printf '%s' "$1" | sed -e 's/<b 0x[0-9a-fA-F][0-9a-fA-F]*>//g' -e 's/<r [0-9][0-9]*>//g' -e 's/<[ct]>//g')" ]
}
WARP_I1_RUN=""           # свежий I1 этого подъёма туннеля (warp_i1_fresh); пусто — из файла
# Откат имени в I1. 20.12 YOTA: с apteka.ru (у созданных конфигов), max.ru, fd.oneme.ru, SIP, DNS-запросом — на 4500, 2408,
# 500 рукопожатие есть, данных нет (жив только 1701); с ya.ru, www.google.com, ozon.ru — 16–36 Мбит/с на любом порту (нужен
# настоящий QUIC Initial с «пропускаемым» именем первым пакетом и ≥7 пакетов до рукопожатия; vk.com — 2,7 Мбит/с). «Рукопожатие
# есть, трафика нет» — тот же конфиг заново со следующим именем (поверх WARP_I1, по кругу с самой настройкой). Пробуемое —
# в памяти (WARP_I1_TRY); в файл — только то, с которым туннель поднялся (ревью: неудачное оставалось бы на все конфиги
# Cloudflare вместо их I1). Сменили WARP_I1 в WebUI — записанное не действует, пока откат снова не понадобится
# 30.12 YOTA (measurements/2026-12-30-whitelist-names): 2gis.ru и www.libreview.io фильтру знакомы, потолка по UDP нет
WARP_I1_ALTS="ya.ru www.google.com ozon.ru 2gis.ru www.libreview.io"
WARP_I1_ALT_FILE="/data/adb/vpn_tether_warp_i1"   # «WARP_I1:запасное имя»; пусто после «:» — сама настройка
WARP_I1_ALT_N=0; WARP_I1_TRY=""                   # шагов отката подряд (до подъёма); имя этого шага, пусто — настройка
WARP_I1_ALT_CONF=""                               # «конфиг|сеть» прошлого подъёма: другой — откат с начала
warp_i1_name() {   # имя I1 сейчас: идёт откат — его шаг; иначе запасное из файла при этой же настройке, иначе WARP_I1
    local s a f
    [ "$WARP_I1_ALT_N" -gt 0 ] && { echo "${WARP_I1_TRY:-$WARP_I1}"; return 0; }
    s=$(head -n 1 "$WARP_I1_ALT_FILE" 2>/dev/null); a=${s#*:}
    if [ "${s%%:*}" = "$WARP_I1" ] && [ -n "$a" ]; then
        for f in $WARP_I1_ALTS; do [ "$f" = "$a" ] && { echo "$a"; return 0; }; done
    fi
    echo "$WARP_I1"
}
warp_i1_alt_next() {   # 0 — записано следующее имя (поднимать тот же конфиг заново), 1 — все имена уже пробовали
    local cur f l="" n=0 next=""
    for f in $WARP_I1_ALTS; do [ "$f" = "$WARP_I1" ] || l="$l $f"; done
    # счётчик не сбрасываем: иначе после шага по адресам откат шёл бы по кругу и конфиг не браковался
    # (сброс — при подъёме, другом конфиге или сети и браке)
    [ "$WARP_I1_ALT_N" -lt $(echo $l | wc -w) ] || return 1
    cur=$(warp_i1_name)
    for f in $l; do
        [ "$n" = 1 ] && { next="$f"; break; }
        [ "$f" = "$cur" ] && n=1
    done
    # сейчас сама настройка — первое запасное; после последнего запасного next пуст — снова настройка
    [ "$n" = 1 ] || { next=${l# }; next=${next%% *}; }
    WARP_I1_ALT_N=$((WARP_I1_ALT_N + 1)); WARP_I1_TRY="$next"
    return 0
}
warp_i1_alt_keep() {   # туннель поднялся: имя шага отката — в файл; откат закончен
    [ "$WARP_I1_ALT_N" -gt 0 ] && echo "$WARP_I1:$WARP_I1_TRY" > "$WARP_I1_ALT_FILE"
    WARP_I1_ALT_N=0; WARP_I1_TRY=""
}
# Потолок оператора по имени в I1. YOTA 23.12 (measurements/2026-12-23-warp-cap): с bag.itunes.apple.com весь туннель —
# 2,8–3,3 Мбит/с и 15–25 % потерь, с ya.ru рядом 21–37; лимит на абонента, но только на такие потоки — лечит другое имя.
# Откат выше его не видит: рукопожатие и трафик есть. Минуту туннель шёл в этой полосе (счётчик интерфейса, бесплатно) —
# замер 1 МБ; два замера подряд в полосе — следующее имя. Не стало быстрее — дело не в имени (слабая сеть): в файл
# возвращается прежнее, на этой сети не трогаем WARP_CAP_HOLD. Быстрый туннель и простой не стоят ничего
WARP_CAP_LO=1800; WARP_CAP_HI=3600   # полоса потолка, кбит/с: ниже — просто плохая сеть, выше — потолка нет
WARP_CAP_HOLD=21600
WARP_CAP_KEY=""          # «конфиг|сеть|WARP_I1», к чему относится всё ниже
WARP_CAP_N=0             # замеров в полосе подряд
WARP_CAP_NEXT=0          # раньше этого времени не мерить
WARP_CAP_RUN=""          # WARP_TS туннеля, для которого идёт замер в фоне
WARP_CAP_TRY=0           # скорость до смены имени (кбит/с); 0 — смены не было, проверять нечего
WARP_CAP_PREV=""         # WARP_I1_ALT_FILE до смены
WARP_CAP_RX=""; WARP_CAP_RX_TS=0
warp_cap_undo() {   # имя не помогло или не проверено — в файл прежнее (работающий туннель не трогаем)
    if [ -n "$WARP_CAP_PREV" ]; then echo "$WARP_CAP_PREV" > "$WARP_I1_ALT_FILE"; else rm -f "$WARP_I1_ALT_FILE"; fi
    WARP_CAP_TRY=0; WARP_CAP_N=0
}
warp_cap_probe() {   # в фоне: «WARP_TS кбит/с» — всё, что пришло по туннелю за замер (рядом может идти закачка), или сам curl
    local run="$WARP_TS" f="$WARP_DIR/.cap" rx="/sys/class/net/$WARP_IF/statistics/rx_bytes"
    WARP_CAP_RUN=$run; rm -f "$f"
    (
        a=$(cat $rx); s=$(cut -d' ' -f1 /proc/uptime); c=$(warp_speed $WARP_IF); b=$(cat $rx); e=$(cut -d' ' -f1 /proc/uptime)
        echo "$a $b $s $e ${c% *}" | awk -v r="$run" '{ v = $4 > $3 ? ($2 - $1) / 125 / ($4 - $3) : 0
            if ($5 + 0 > v) v = $5; printf "%s %d\n", r, v }' > "$f.tmp" && mv -f "$f.tmp" "$f"
    ) </dev/null >/dev/null 2>&1 &
}
warp_cap_tick() {   # now rx_bytes; 1 — туннель снят ради другого имени
    local k="$WARP_CUR|$NET_KEY|$WARP_I1" v="" r="" d f="$WARP_DIR/.cap" hi=$WARP_CAP_HI
    [ "$WARP_CF" = 1 ] && [ "$WARP_CUR" != "$WARP_MQ_NAME" ] && [ "$ZAPRET_WL" != 1 ] && [ -n "$2" ] || return 0
    if [ "$WARP_CAP_KEY" != "$k" ]; then
        [ "$WARP_CAP_TRY" -gt 0 ] && warp_cap_undo
        WARP_CAP_KEY="$k"; WARP_CAP_N=0; WARP_CAP_NEXT=0; WARP_CAP_RUN=""; WARP_CAP_RX=""
    fi
    # после смены имени «помогло» — быстрее в полтора раза: 3,4 -> 3,7 на слабой сети — не заслуга имени
    [ $((WARP_CAP_TRY * 3 / 2)) -gt "$hi" ] && hi=$((WARP_CAP_TRY * 3 / 2))
    # средняя за промежуток между проверками; счётчик с нуля — туннель новый
    if [ -n "$WARP_CAP_RX" ] && [ "$2" -ge "$WARP_CAP_RX" ] && [ "$1" -gt "$WARP_CAP_RX_TS" ]; then
        r=$((($2 - WARP_CAP_RX) / 125 / ($1 - WARP_CAP_RX_TS)))
    fi
    WARP_CAP_RX=$2; WARP_CAP_RX_TS=$1
    if [ -n "$WARP_CAP_RUN" ]; then
        [ -s "$f" ] || { [ "$WARP_CAP_RUN" = "$WARP_TS" ] && [ $(($1 - WARP_CAP_NEXT)) -lt 120 ] && return 0; }
        v=$(cat "$f" 2>/dev/null); rm -f "$f"
        [ "${v% *}" = "$WARP_TS" ] && v=${v#* } || v=""   # замер прошлого туннеля
        WARP_CAP_RUN=""
    fi
    # сам трафик быстрее полосы — потолка нет, и мерить незачем
    [ -n "$r" ] && [ "$r" -gt "$hi" ] && v=$r
    if [ -n "$v" ]; then
        if [ "$v" -gt "$hi" ]; then
            if [ "$WARP_CAP_TRY" -gt 0 ]; then
                log "WARP: $WARP_CUR — с I1 $(warp_i1_note) $((v / 1000)),$((v % 1000 / 100)) Мбит/с вместо $((WARP_CAP_TRY / 1000)),$((WARP_CAP_TRY % 1000 / 100)): оператор резал по имени, оставляю это"
                WARP_CAP_TRY=0
            fi
            WARP_CAP_N=0; WARP_CAP_NEXT=$(($1 + 3600)); return 0
        fi
        if [ "$v" -ge "$WARP_CAP_LO" ] || [ "$WARP_CAP_TRY" -gt 0 ]; then
            WARP_CAP_N=$((WARP_CAP_N + 1)); WARP_CAP_NEXT=$1
        else
            WARP_CAP_N=0; WARP_CAP_NEXT=$(($1 + 600)); return 0
        fi
        if [ "$WARP_CAP_N" -ge 2 ] && [ "$WARP_CAP_TRY" -gt 0 ]; then
            log "WARP: $WARP_CUR — с I1 $(warp_i1_note) не быстрее ($((v / 1000)),$((v % 1000 / 100)) Мбит/с): дело не в имени, на этой сети больше не меняю $((WARP_CAP_HOLD / 3600)) ч"
            warp_cap_undo; WARP_CAP_NEXT=$(($1 + WARP_CAP_HOLD)); return 0
        fi
        if [ "$WARP_CAP_N" -ge 2 ]; then
            WARP_CAP_N=0; WARP_CAP_NEXT=$(($1 + WARP_CAP_HOLD))
            grep -q '^[[:space:]]*I1[[:space:]]*=' "$WARP_DIR/$WARP_CUR.conf" 2>/dev/null || return 0
            d=$(warp_i1_note); WARP_CAP_PREV=$(head -n 1 "$WARP_I1_ALT_FILE" 2>/dev/null)
            warp_i1_alt_next || return 0
            log "WARP: $WARP_CUR — туннель упёрся в $((v / 1000)),$((v % 1000 / 100)) Мбит/с (I1 $d), похоже на потолок оператора по имени — пробую I1 $(warp_i1_note)"
            WARP_CAP_TRY=$v; WARP_CAP_NEXT=0
            warp_down "другое имя в I1"; warp_set_state off ""
            return 1
        fi
    fi
    [ "$1" -ge "$WARP_CAP_NEXT" ] || return 0
    # первый замер — под нагрузкой в полосе; второй и проверка нового имени — без неё
    [ "$WARP_CAP_N" -gt 0 ] || [ "$WARP_CAP_TRY" -gt 0 ] || { [ -n "$r" ] && [ "$r" -ge "$WARP_CAP_LO" ]; } || return 0
    WARP_CAP_NEXT=$1; warp_cap_probe
    return 0
}
warp_i1_note() { local n; n=$(warp_i1_name); [ -n "$n" ] && warp_i1_label "$n" || echo "как в конфиге"; }
warp_i1() {
    local v f nm
    nm=$(warp_i1_name)
    [ "$WARP_CF" = 1 ] && [ -n "$nm" ] || return 0
    if [ "$nm" = sip_pair ]; then
        [ -s "$MODULE_DIR/warp/sip-pair.txt" ] && echo sip_pair
        return 0
    fi
    [ -n "$WARP_I1_RUN" ] && { echo "$WARP_I1_RUN"; return 0; }
    for f in "$WARP_DIR/i1/$nm.txt" "$MODULE_DIR/warp/i1/$nm.txt"; do   # свой испорчен — готовый
        v=$(head -1 "$f" 2>/dev/null | tr -d '\r')
        i1_valid "$v" && { echo "$v"; return 0; }
    done
}
# Свежий I1 на каждый подъём туннеля: новые DCID, SCID, random и ключи — как у браузера на каждое соединение.
# Из файла неделями уходил бы один и тот же пакет, а по совпадению байтов его легко запомнить. Образец —
# выбранный I1 (имя и раскладка те же), nfqws2 + warp/i1gen.lua: ~16 мс на 13T, ~85 мс на MT6580 (26.11).
# DNS-вариант не трогаем: ID у него AmneziaWG и так меняет на каждой отправке (<r 2>). Не вышло — I1 из файла,
# с причиной в журнале (иначе I1 тихо стал бы статичным навсегда). Частые повторы подъёма (нет сети — раз в
# 30 с, перебор конфигов) — прошлый I1 в пределах минуты: nfqws2 зря не гоняем (~0,5 с на MT6580).
# Ограничение: в пределах сеанса AmneziaWG шлёт этот I1 на каждом новом рукопожатии (~раз в 2 мин) — внутрь
# зашифрованного QUIC случайное тегом <r> не вставить; свежий — только с новым подъёмом туннеля
WARP_I1_RUN_NAME=""; WARP_I1_RUN_TS=0; WARP_I1_ERR=""
warp_i1_fresh() {
    local src o r e now nm
    now=$(date +%s); nm=$(warp_i1_name)
    [ "$WARP_CF" = 1 ] && [ -n "$nm" ] && [ -n "$NFQWS2_BIN" ] && [ -f "$MODULE_DIR/warp/i1gen.lua" ] || { WARP_I1_RUN=""; return 0; }
    case "$nm" in dns_*|sip_pair) WARP_I1_RUN=""; return 0 ;; esac
    [ -n "$WARP_I1_RUN" ] && [ "$WARP_I1_RUN_NAME" = "$nm" ] && [ $((now - WARP_I1_RUN_TS)) -lt 60 ] && return 0
    WARP_I1_RUN=""
    src=$(warp_i1)
    case "$src" in "<b 0x"*">") ;; *) return 0 ;; esac
    # shellcheck disable=SC2086
    o=$($TIMEOUT_CMD "$NFQWS2_BIN" --intercept=0 --uid=0:3998 --lua-init="I1_NAME='$nm' I1_SRC='$src'" \
        --lua-init=@"$MODULE_DIR/warp/i1gen.lua" 2>&1)
    r=$(printf '%s\n' "$o" | grep '^<b 0x' | head -1)
    if i1_valid "$r"; then
        WARP_I1_RUN="$r"; WARP_I1_RUN_NAME="$nm"; WARP_I1_RUN_TS=$now; WARP_I1_ERR=""
        return 0
    fi
    e=$(printf '%s\n' "$o" | grep '^ERR ' | head -1)
    [ -n "$e" ] || e=$(printf '%s\n' "$o" | grep . | tail -1 | cut -c1-120)
    [ -n "$e" ] || e="nfqws2 не ответил"
    # одна и та же причина — один раз, не на каждый подъём
    [ "$e" != "$WARP_I1_ERR" ] && log "WARNING: WARP: свежий I1 не собрался ($e) — шлю I1 из файла"
    WARP_I1_ERR="$e"
    return 0
}
# Для журнала и WebUI: «dns_ya.ru» — DNS-запрос, иначе имя в поддельном QUIC
warp_i1_label() { case "$1" in sip_pair) echo "SIP (I1 + I2)" ;; dns_*) echo "DNS-запрос ${1#dns_}" ;; *) echo "с именем $1" ;; esac; }

# Адреса Cloudflare по порядку: рабочий для этой сети, из конфига, пул
# (warp/endpoints.txt). После двух конфигов без хендшейка за круг — без пула:
# на сети, где WARP закрыт целиком, не гонять весь пул по каждому конфигу.
warp_ep_list() {
    { [ -f "$WARP_EP_FILE" ] && awk -F'|' -v k="${NET_KEY:--}" '$1 == k { print $2 }' "$WARP_EP_FILE"
      echo "$WARP_EP0"
      [ "$WARP_EP_FULL" -lt 2 ] && grep -E '^[0-9.]+:[0-9]+$' "$MODULE_DIR/warp/endpoints.txt" 2>/dev/null
    } | awk 'NF && !s[$0]++'
}

# Окно распознавания ТСПУ могут расширить: у Geedge WireGuard 29.03.2024 подняли с 8 до 25 пакетов одной строкой конфига.
# Тогда рукопожатия нет ни на одном адресе, и новые адреса не помогут. 0 — поднято до WARP_PRE_PKTS_UP, поднимать тот же
# конфиг заново (свежий процесс: ТСПУ решает по началу потока). 1 — незачем: уже поднято, рукопожатие где-то было
# (WARP_RU_TRY, WARP_EP_NOTR) или в самом конфиге Jc не меньше. 23.12 YOTA (measurements/2026-12-23-awg-30pkts): с 30
# рукопожатие 16/16 и скорость как с 10; другие сети не мерили, поэтому это запасная попытка, а не значение для всех
warp_pre_up() {
    local jc
    [ "$WARP_PRE_NOW" -lt "$WARP_PRE_PKTS_UP" ] && [ "$WARP_RU_TRY" = 0 ] && [ "$WARP_EP_NOTR" = 0 ] || return 1
    jc=$(sed -n 's/^[[:space:]]*Jc[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$WARP_DIR/$WARP_CUR.conf" 2>/dev/null | head -1)
    [ $((${jc:-0} + 1)) -lt "$WARP_PRE_PKTS_UP" ] || return 1   # + I1
    WARP_PRE_NOW=$WARP_PRE_PKTS_UP; WARP_PRE_NET="$NET_KEY"
    return 0
}

warp_ep_save() {   # адрес — рабочий для текущей сети
    local k="${NET_KEY:--}"
    { awk -F'|' -v k="$k" '$1 != k' "$WARP_EP_FILE" 2>/dev/null | tail -n 49; echo "$k|$1"; } > "$WARP_EP_FILE.tmp" &&
        mv -f "$WARP_EP_FILE.tmp" "$WARP_EP_FILE"
}

# Сети режут WARP по-разному (замер 28.10, 9 сетей): одни — подсети
# 188.114.96/97, другие — всё, кроме них, роутер МТС — порты 500/4500. Адрес
# из конфига молчит — следующий; признак — хендшейк за 4 с (замер: 0,1–0,9 с),
# а не проверка трафиком (~25 с на попытку). 28.10 на роутере МТС 14 конфигов
# подряд ушли в «плохие» за 7,5 мин — все на одном 162.159.192.1:4500.
# По шагу на проход цикла (~2 с): ждать 10 адресов подряд — 40 с без сторожа.
warp_ep_kick() {   # адрес — пробуем его с этого момента
    WARP_EP_CUR="$1"; WARP_EP_TRIED="$WARP_EP_TRIED $1"; WARP_EP_T0=$(uptime_ms)
    # пакет в туннель — повод для хендшейка (и PersistentKeepalive)
    ping -c 1 -W 1 -I $WARP_IF 1.1.1.1 >/dev/null 2>&1 &
}

# для журнала: сервер молчит или отвечает, но трафик не идёт (свой сервер так
# не проверяется при подъёме — без этого «нет трафика» значило и то, и другое)
warp_hs_note() {
    local hs tr n="рукопожатия нет" a pr ct
    if [ "$WARP_CUR" = "$WARP_MQ_NAME" ]; then
        # у usque своего «show» нет — последняя строка его журнала
        hs=$(grep -v 'Hop Limit' "$WARP_MQ_DIR/usque.log" 2>/dev/null | tail -1 | cut -c 25-140)
        # отвечал ли сервер: пакеты к нему и от него по conntrack (20.12: после перезапуска пять портов подряд —
        # только «Establishing MASQUE connection», не понять, глушат ли QUIC по дороге или сервер отвечает, а туннель не встаёт)
        a=$(grep -o 'Establishing MASQUE connection to [0-9.]*:[0-9]*' "$WARP_MQ_DIR/usque.log" 2>/dev/null | tail -1); a=${a##* }
        if [ -n "$a" ] && [ -n "$CONNTRACK_BIN" ]; then
            pr=udp; case "$WARP_MQ_VIA" in TCP*) pr=tcp ;; esac
            ct=$("$CONNTRACK_BIN" -L -p $pr -d "${a%:*}" --dport "${a##*:}" 2>/dev/null | awk '
                /dport=/ { k++; if (/UNREPLIED/) u++; n = 0
                           for (i = 1; i <= NF; i++) if ($i ~ /^packets=/) { n++; v = substr($i, 9); if (n == 1) o += v; else r += v; c = 1 } }
                END { if (!k) print "записи conntrack нет"
                      else if (c) printf "к серверу %d пак., от него %d\n", o, r
                      else printf "записей conntrack %d, без ответа %d\n", k, u }')
        fi
        echo "usque: ${hs:-журнал пуст}${WARP_PROBE_NOTE:+; $WARP_PROBE_NOTE}${ct:+; $ct}"
        return 0
    fi
    hs=$("$AWG_BIN" show $WARP_IF latest-handshakes 2>/dev/null | awk '{print $2; exit}')
    [ "${hs:-0}" -gt 0 ] && n="рукопожатие есть"
    # принято больше рукопожатия — сервер отвечает; rc — как упала проверка:
    # 28 — тайм-аут, 7 и 35 — сброс, 45 — интерфейс без адреса (лог 04.11: отказ за 8 с)
    tr=$("$AWG_BIN" show $WARP_IF transfer 2>/dev/null | awk '{print "принято " $2 " Б, отправлено " $3 " Б"; exit}')
    echo "$n${WARP_PROBE_NOTE:+; $WARP_PROBE_NOTE}${tr:+; $tr}"
}

warp_ep_step() {   # 0 — ждём или дождались (WARP_HS=1), 1 — адреса кончились
    local hs e was
    hs=$("$AWG_BIN" show $WARP_IF latest-handshakes 2>/dev/null | awk '{print $2; exit}')
    if [ "${hs:-0}" -gt 0 ]; then
        # запомнить для сети — после warp=on (warp_reconcile): хендшейк без
        # трафика не повод ставить адрес первым для всех конфигов
        WARP_HS=1; WARP_EP_FULL=0
        [ "$WARP_PRE_NOW" -gt "$WARP_PRE_PKTS" ] && WARP_PRE_NET="$NET_KEY"
        was="${WARP_EP_SILENT# }"
        [ "$WARP_EP_CUR" = "$WARP_EP0" ] || log "WARP: $WARP_CUR — через $WARP_EP_CUR${was:+ (молчали: $was)}"
        return 0
    fi
    [ $(( $(uptime_ms) - WARP_EP_T0 )) -lt 4000 ] && return 0
    WARP_EP_SILENT="$WARP_EP_SILENT $WARP_EP_CUR"
    warp_ep_next
}

warp_ep_next() {   # следующий адрес из очереди в туннель; 1 — очередь пуста
    local e
    set -- $WARP_EP_Q
    [ $# -gt 0 ] || return 1
    e="$1"; shift; WARP_EP_Q="$*"
    warp_wg_file "$WARP_DIR/$WARP_CUR.conf" "$e" "$(warp_i1)" cf
    "$AWG_BIN" setconf "$WARP_IF" "$WARP_DIR/.run.wg" >> "$WARP_RUN.log" 2>&1
    rm -f "$WARP_DIR/.run.wg"
    WARP_HS=0
    warp_ep_kick "$e"
    return 0
}

warp_colo_ru() { case "$WARP_RU_COLOS" in *" $WARP_COLO "*) return 0 ;; esac; return 1; }

warp_start() {   # имя конфига
    local n="$1" f="$WARP_DIR/$1.conf" a mtu i=0 rc ep1=""
    if [ "$n" = "$WARP_MQ_NAME" ]; then
        # сеть сменилась между выбором и запуском (net_identity_reconcile снял WARP_MQ_FB) — файла masque.conf нет: конфиг
        # AmneziaWG выберет следующий проход
        warp_mq_on || return 1
        warp_mq_start; return $?
    fi
    warp_down
    # старые прошивки (8.1): /dev/tun вместо /dev/net/tun
    [ -e /dev/net/tun ] || { mkdir -p /dev/net && ln -s /dev/tun /dev/net/tun; } 2>/dev/null
    # каталог сокета — в /data/local/tmp (вшит при сборке), там пишет и shell:
    # пересоздаём своим (root, 700), чтобы awg не отдал ключ чужому сокету
    rm -rf "$WARP_SOCK_DIR"
    if ! mkdir -m 700 "$WARP_SOCK_DIR" 2>/dev/null; then
        # кто-то успел создать его между rm и mkdir — ключ туда не отдаём
        log "WARNING: WARP: каталог сокета $WARP_SOCK_DIR занят чужим — не запускаю"
        warp_down; WARP_RETRY_TS=$(( $(date +%s) + 60 )); warp_set_state fail "amneziawg-go не запустился"
        return 1
    fi
    WG_PROCESS_FOREGROUND=1 "$AWG_GO_BIN" "$WARP_IF" > "$WARP_RUN.log" 2>&1 < /dev/null &
    WARP_PID=$!
    # холодный старт на слабом телефоне (MT6580) — до нескольких секунд
    while [ $i -lt 100 ] && [ ! -S "$WARP_SOCK_DIR/$WARP_IF.sock" ]; do sleep 0.1; i=$((i + 1)); done
    if [ ! -S "$WARP_SOCK_DIR/$WARP_IF.sock" ]; then
        # не вина конфига — в «плохие» не ставим, повтор через минуту
        log "WARP: amneziawg-go не запустился за 10 с ($(tail -1 "$WARP_RUN.log" 2>/dev/null | cut -c1-120))"
        warp_down; WARP_RETRY_TS=$(( $(date +%s) + 60 )); warp_set_state fail "amneziawg-go не запустился"
        return 1
    fi
    # сервер Cloudflare — проверка строже: trace должен сказать warp=on (не
    # «ответил кто-то по дороге»); свой сервер так не скажет — ему любой ответ.
    # Cloudflare — и подбор адреса (warp_ep_step); свой сервер не трогаем.
    WARP_CF=0; WARP_EP0=""
    if warp_fx_on; then ep1="127.0.0.1:$WARP_FX_PORT"   # адрес из конфига не берём: к нему напрямую — никогда
    elif [ "$n" = "$WARP_CHAIN" ]; then warp_down; return 1   # настройку выключили посреди выбора — следующий проход возьмёт WARP
    else warp_conf_cf "$f" && WARP_CF=1; fi
    if [ "$WARP_CF" = 1 ]; then
        # Endpoint WARP — адресом: awg резолвит имя сам, и без DNS «Configuration
        # parsing error» записывал исправный конфиг в «плохие» (27.10 09:52)
        WARP_EP0=$(sed -n 's/^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*//p' "$f" | head -1 | tr -d ' \r')
        case "$WARP_EP0" in engage.cloudflareclient.com:*) WARP_EP0="162.159.192.1:${WARP_EP0##*:}" ;; esac
        ep1=$(warp_ep_list | head -1)
    fi
    # до сборки I1: другой конфиг или другая сеть (ревью: на новой сети достались бы только оставшиеся имена) — откат с начала
    [ "$WARP_I1_ALT_CONF" = "$n|$NET_KEY" ] || { WARP_I1_ALT_CONF="$n|$NET_KEY"; WARP_I1_ALT_N=0; WARP_I1_TRY=""; }
    # поднятое — только если назначено для этой сети; без рукопожатия (warp_ep_step) следующий подъём снова с обычным и всем
    # пулом: связь пропала посреди попытки — вывода о пакетах нет, а адресов с поднятым всего WARP_PRE_UP_EPS
    [ "$WARP_PRE_NET" = "$NET_KEY" ] || WARP_PRE_NOW=$WARP_PRE_PKTS
    WARP_PRE_NET=-
    warp_i1_fresh
    warp_wg_file "$f" "$ep1" "$(warp_i1)" $([ "$WARP_CF" = 1 ] && echo cf)
    "$AWG_BIN" setconf "$WARP_IF" "$WARP_DIR/.run.wg" >> "$WARP_RUN.log" 2>&1; rc=$?
    rm -f "$WARP_DIR/.run.wg"
    if [ $rc != 0 ]; then
        log "WARP: $n — не запустился (awg setconf: $(tail -2 "$WARP_RUN.log" 2>/dev/null | tr '\n' ' ' | cut -c1-160))"
        # Имя Endpoint не находится (bionic: «No address associated with
        # hostname»). У WARP имя подставлено адресом выше, так что это свой
        # сервер или шаблон (server.example.com из zip AmneziaVPN, 27.10):
        # пропускаем на WARP_BAD_SECS, как плохой, и сразу берём следующий —
        # ждать минуту на одном и том же значило бы не дойти до рабочих
        warp_down; warp_mark_bad "$n"; return 1
    fi
    for a in $(sed -n 's/^[[:space:]]*Address[[:space:]]*=//p' "$f" | tr ',' ' '); do
        case "$a" in
            *:*) $ip -6 addr add "$a" dev $WARP_IF 2>/dev/null ;;
            *.*) $ip addr add "$a" dev $WARP_IF 2>/dev/null; warp_src_guard add "$a" ;;
        esac
    done
    mtu=$(sed -n 's/^[[:space:]]*MTU[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$f" | head -1)
    $ip link set $WARP_IF mtu "${mtu:-1280}" up 2>/dev/null
    # обратный маршрут ответов идёт не через warp0: при строгом rp_filter прошивки они бы отбрасывались
    echo 2 > /proc/sys/net/ipv4/conf/$WARP_IF/rp_filter 2>/dev/null
    $ip route replace default dev $WARP_IF table $WARP_TABLE 2>/dev/null
    $ip -6 route replace default dev $WARP_IF table $WARP_TABLE 2>/dev/null
    $ip rule add oif $WARP_IF lookup $WARP_TABLE pref $WARP_PREF 2>/dev/null
    $ip -6 rule add oif $WARP_IF lookup $WARP_TABLE pref $WARP_PREF 2>/dev/null
    WARP_CUR="$n"; WARP_STATE=starting; WARP_TS=$(date +%s); WARP_CHECK_TS=0; WARP_FAILS=0; WARP_NETCHG=0; WARP_X4_F=0; WARP_TG_TS=0; WARP_TG_D=0; WARP_BUSY_TS=0; WARP_BUSY_OVER=0
    if warp_fx_on; then log "WARP: запускаю $n через Firefox VPN ($WARP_FX_DEST)"; else
    log "WARP: запускаю $n ($(sed -n 's/^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*//p' "$f" | head -1))$(
        if [ -n "$(warp_i1)" ]; then printf '%s' ", I1 $(warp_i1_note)${WARP_I1_RUN:+ (свежий)}"
        elif [ "$WARP_CF" = 1 ] && [ -n "$(warp_i1_name)" ]; then printf '%s' ", I1 как в конфиге: нет годного I1 «$(warp_i1_name)» (ни своего, ни готового)"; fi
        [ -n "$WARP_JC_FIX" ] && printf '%s' ", Jc $WARP_JC_FIX: до $WARP_PRE_NOW пакетов перед рукопожатием (меньше — ТСПУ может поймать)")"
    fi
    WARP_HS=0; WARP_EP_TRIED=""; WARP_EP_SILENT=""; WARP_EP_Q=""; WARP_RU_EP=""; WARP_RU_TRY=0; WARP_EP_NOTR=0
    if [ "$WARP_CF" = 1 ]; then
        WARP_EP_Q=$(warp_ep_list | awk -v m="$([ "$WARP_PRE_NOW" -gt "$WARP_PRE_PKTS" ] && echo "$WARP_PRE_UP_EPS")" \
            'NR > 1 && (m == "" || NR <= m)' | tr '\n' ' ')
        warp_ep_kick "$ep1"
    fi
    return 0
}

# ---- MASQUE (usque) ----
warp_mq_su() {   # WARP_MQ_SU — запуск от uid 1000 (с группой 3999, если su умеет); 1 — никак
    local g="3003,$DNSPROXY_GID"
    [ -n "$WARP_MQ_SU" ] && return 0
    # bin/vtgid: uid 1000, группа 3999 и дополнительная inet (3003) — на ядрах 3.x не-root без inet не откроет и сокет
    # («socket: permission denied», MT6580 28.11), а su 1000 её не даёт (Magisk 25 — ни -g, ни -G). Одинаково на
    # KernelSU и любом Magisk; старый vtgid (без второй формы) — su ниже
    # net_admin (3005) — для ядер 3.x и 4.x: без неё и свой tun не открыть («TUNSETIFF: operation not permitted», MT6580 28.12)
    case "$(uname -r)" in 3.*|4.*) g="3003,3005,$DNSPROXY_GID" ;; esac
    if [ -x "$VTGID_BIN" ] && "$VTGID_BIN" "$DNSPROXY_GID" $WARP_MQ_UID "$g" -c true >/dev/null 2>&1; then
        WARP_MQ_SU="$VTGID_BIN $DNSPROXY_GID $WARP_MQ_UID $g"
    # KernelSU понимает -g и после uid; Magisk разбирает опции только до uid (ревью 28.11) — оба порядка, потом без группы
    elif su $WARP_MQ_UID -g "$DNSPROXY_GID" -c true >/dev/null 2>&1; then WARP_MQ_SU="su $WARP_MQ_UID -g $DNSPROXY_GID"
    elif su -g "$DNSPROXY_GID" $WARP_MQ_UID -c true >/dev/null 2>&1; then WARP_MQ_SU="su -g $DNSPROXY_GID $WARP_MQ_UID"
    elif su $WARP_MQ_UID -c true >/dev/null 2>&1; then WARP_MQ_SU="su $WARP_MQ_UID"
    else return 1; fi
}

warp_mq_pid() {   # pid нашего usque
    local p
    for p in $(pidof usque 2>/dev/null); do
        case "$(cat /proc/$p/cmdline 2>/dev/null | tr '\0' ' ')" in "$WARP_MQ_DIR/usque nativetun "*) echo "$p"; return 0 ;; esac
    done
    return 1
}

# Каталог uid 1000: бинарь (копия, если другой) и копия аккаунта. В /data/local/tmp пишет и shell — чужой или
# не каталог (ссылка) пересоздаём своим
warp_mq_prep() {
    if [ -L "$WARP_MQ_DIR" ] || [ ! -d "$WARP_MQ_DIR" ] || [ "$(stat -c %u "$WARP_MQ_DIR" 2>/dev/null)" != "$WARP_MQ_UID" ]; then
        rm -rf "$WARP_MQ_DIR"
        mkdir -m 700 "$WARP_MQ_DIR" 2>/dev/null || return 1
        chown $WARP_MQ_UID:$WARP_MQ_UID "$WARP_MQ_DIR" || return 1
    fi
    chmod 700 "$WARP_MQ_DIR"
    if ! cmp -s "$USQUE_BIN" "$WARP_MQ_DIR/usque"; then
        cp -f "$USQUE_BIN" "$WARP_MQ_DIR/usque.new" && chmod 755 "$WARP_MQ_DIR/usque.new" &&
            mv -f "$WARP_MQ_DIR/usque.new" "$WARP_MQ_DIR/usque" || return 1
    fi
    return 0
}

# Регистрация через новый адрес API, как в warp.sh (27.12 YOTA: без обхода новый 6/6, прежний 0/6). В usque адрес зашит, поэтому копия
# с новым; сам bin/usque не меняется. Он на 2 знака длиннее — они ложатся на «x5» следующей строки (текст ошибки «x509: …»), а длина
# адреса поправлена в шести местах кода (44 -> 46 и 45 -> 47). Короче версию API нельзя: v0a44 отвечает в старом формате, v0w99 — внутри
# «result», usque не разбирает оба. Смещения — для usque v4.2.1: другой файл — не та сумма, код 1, идём прежним адресом
warp_mq_newapi() {
    case "$USQUE_BIN" in *-arm) return 1 ;; esac   # своя сборка (tools/usque): новый адрес уже внутри
    local f="$WARP_MQ_DIR/usque.reg" o
    if sed 's#https://api\.cloudflareclient\.com/v0a4471/reg\(/\{0,1\}\)x5#https://api.devices.cloudflare.com/v0a4471/reg\1#g' "$WARP_MQ_DIR/usque" > "$f" 2>/dev/null; then
        printf '\305' | dd of="$f" bs=1 seek=4308520 conv=notrunc 2>/dev/null
        for o in 4310616 4312428 4314520 4316120 4317548; do printf '\342' | dd of="$f" bs=1 seek=$o conv=notrunc 2>/dev/null; done
        case "$(md5sum < "$f" 2>/dev/null)" in c32dd09d0ce705d8ae1798a1a987052d*) chmod 755 "$f" && return 0 ;; esac
    fi
    rm -f "$f"
    return 1
}

# Аккаунт Cloudflare для MASQUE: нет — usque register в фоне (до ~15 с), от uid 1000, мимо AdGuard.
# 0 — есть, 1 — создаётся, 2 — не создался (журнал — здесь)
warp_mq_register() {
    local now e b=usque
    [ -s "$WARP_MQ_CONF" ] && return 0
    now=$(date +%s)
    if grep -q '"private_key"' "$WARP_MQ_DIR/new.json" 2>/dev/null; then
        mkdir -p "$WARP_DIR"
        (umask 077; cp -f "$WARP_MQ_DIR/new.json" "$WARP_MQ_CONF.tmp") && mv -f "$WARP_MQ_CONF.tmp" "$WARP_MQ_CONF" || return 2
        rm -f "$WARP_MQ_DIR/new.json" "$WARP_MQ_DIR/usque.reg"; WARP_MQ_REG_TS=0; WARP_MQ_REG_N=0
        log "WARP: MASQUE — аккаунт Cloudflare создан"
        return 0
    fi
    if [ "$WARP_MQ_REG_TS" -gt 0 ]; then
        [ $((now - WARP_MQ_REG_TS)) -lt 60 ] && return 1
        e=$(grep -v '^[[:space:]]*$' "$WARP_MQ_DIR/reg.log" 2>/dev/null | tail -1 | cut -c1-160)
        log "WARP: MASQUE — аккаунт не создался (${e:-нет ответа за минуту})"
        WARP_MQ_REG_TS=0
        # сначала новый адрес API, потом прежний, и он же ещё раз: обход уже сменил приём (circular, zapret2_args); потом —
        # пауза WARP_RETRY_SECS
        WARP_MQ_REG_N=$((WARP_MQ_REG_N + 1)); [ "$WARP_MQ_REG_N" -lt 3 ] && return 1
        WARP_MQ_REG_N=0
        return 2
    fi
    warp_mq_prep || return 2
    rm -f "$WARP_MQ_DIR/new.json" "$WARP_MQ_DIR/reg.log"
    if [ "$WARP_MQ_REG_N" = 0 ] && warp_mq_newapi; then b=usque.reg; else rm -f "$WARP_MQ_DIR/usque.reg"; fi
    log "WARP: MASQUE — аккаунта нет, создаю (usque register, $([ "$b${USQUE_BIN##*-}" = usquearm64 ] && echo api.cloudflareclient.com || echo api.devices.cloudflare.com))"
    $WARP_MQ_SU -c "cd $WARP_MQ_DIR && exec ./$b register -a -n vpn-tether -c $WARP_MQ_DIR/new.json > $WARP_MQ_DIR/reg.log 2>&1" \
        < /dev/null > /dev/null 2>&1 &
    WARP_MQ_REG_TS=$now
    return 1
}

warp_mq_hold() {   # заметка пауза_с [строка журнала] — туннеля ещё нет, снимать нечего
    [ -n "$3" ] && log "WARP: MASQUE — $3"
    # MASQUE вместо AmneziaWG (WARP_MQ_FB) не завёлся — после паузы снова AmneziaWG, а не MASQUE по кругу
    [ "$WARP_MQ_FB" = 1 ] && [ "$1" != "создаю аккаунт MASQUE" ] && { WARP_MQ_FB=0; WARP_MQ_RU=0; WARP_BAD=""; }
    WARP_RETRY_TS=$(( $(date +%s) + $2 )); warp_set_state fail "$1"
    return 1
}
warp_mq_seq() {   # варианты по порядку: q<порт> — QUIC, h<порт> — HTTP/2; @адрес — запасной вместо адреса аккаунта
    local p a out
    if [ "$WARP_MASQUE_H2" = 1 ]; then
        # выбран HTTP/2 (UDP у оператора закрыт): он на выбранном порту и на 443, потом QUIC; запасные адреса — HTTP/2
        # первым. 12.12 YOTA режет ClientHello usque по имени Cloudflare на любом порту; не на 443 его проводит только
        # свой профиль nfqws2 (zapret_mq_ports, lib/zapret.sh). Обход выключен — 443 первым: иначе каждый подъём
        # ждал мёртвый выбранный порт 25 с (по умолчанию 4443 — он подобран под QUIC, UDP 443 днём — полка)
        if [ "$WARP_MASQUE_PORT" != 443 ] && [ "$ZAPRET_STATE" = on ] && zapret_cap own; then
            out="h$WARP_MASQUE_PORT h443"
        else
            out="h443"; [ "$WARP_MASQUE_PORT" = 443 ] || out="$out h$WARP_MASQUE_PORT"
        fi
        for p in $WARP_MQ_PORTS; do out="$out q$p"; done
        for a in $WARP_MQ_ALT_H; do out="$out h443@$a"; done
        for a in $WARP_MQ_ALT_Q; do out="$out q$WARP_MASQUE_PORT@$a"; done
    else
        out="q$WARP_MASQUE_PORT"
        for p in $WARP_MQ_PORTS; do [ "$p" = "$WARP_MASQUE_PORT" ] || out="$out q$p"; done
        out="$out h443"
        for a in $WARP_MQ_ALT_Q; do out="$out q$WARP_MASQUE_PORT@$a"; done
        for a in $WARP_MQ_ALT_H; do out="$out h443@$a"; done
    fi
    echo $out
}
# следующий вариант; 1 — круг пройден (снова выбранный): тогда как с обычным конфигом — «не поднялся», повтор через минуту
warp_mq_next() {
    WARP_MQ_IDX=$((WARP_MQ_IDX + 1))
    [ "$WARP_MQ_IDX" -lt $(warp_mq_seq | wc -w) ] && return 0
    WARP_MQ_IDX=0
    return 1
}

warp_mq_fake_file() {   # файл подделки с выбранным именем; выбора нет — первая
    local cur f
    cur=$(head -n 1 "$ZAPRET_MQ_FAKE_FILE" 2>/dev/null)
    for f in $ZAPRET_MQ_FAKES; do [ "${f%%:*}" = "$cur" ] && break; f=""; done
    [ -n "$f" ] || f=${ZAPRET_MQ_FAKES%% *}
    f=${f#*:}; echo "$ZAPRET2_DIR/blobs/${f%%:*}"
}
# Подделка перед QUIC MASQUE (lib/zapret.sh, ZAPRET_MQ_FAKES): неудачный подъём — следующее имя по кругу, порт — как
# раньше, следующий; с каким поднялся — то и остаётся (файл в /data/adb, и после перезапуска). 20.12 YOTA без подделки
# пропускал только 1701; запасные имена — на случай, если начнут резать и подделку с www.google.com
warp_mq_fake_next() {
    local cur n=0 f first="" next=""
    case "$WARP_MQ_VIA" in UDP*) ;; TCP*) warp_mq_h2sni_next; return 0 ;; *) return 0 ;; esac
    [ "$WARP_CT_STEP" = 2 ] || { [ "$ZAPRET_STATE" = on ] && zapret_cap cb; } || return 0
    cur=$(head -n 1 "$ZAPRET_MQ_FAKE_FILE" 2>/dev/null)
    for f in $ZAPRET_MQ_FAKES; do
        [ -z "$first" ] && first="$f"
        [ "$n" = 1 ] && { next="$f"; break; }
        [ "${f%%:*}" = "${cur:-vt_mq_q0}" ] && n=1
    done
    next=${next:-$first}
    echo "${next%%:*}" > "$ZAPRET_MQ_FAKE_FILE"
    log "WARP: MASQUE — подделка перед QUIC теперь с именем ${next##*:}"
}
warp_mq_h2sni() {   # имя для HTTP/2 сейчас: из файла, если оно в списке, иначе первое
    local cur f
    cur=$(head -n 1 "$WARP_MQ_H2SNI_FILE" 2>/dev/null)
    for f in $WARP_MQ_H2SNIS; do [ "$f" = "$cur" ] && { echo "$f"; return 0; }; done
    echo "${WARP_MQ_H2SNIS%% *}"
}
warp_mq_h2sni_next() {
    local cur f n=0 next=""
    cur=$(warp_mq_h2sni)
    for f in $WARP_MQ_H2SNIS; do
        [ "$n" = 1 ] && { next="$f"; break; }
        [ "$f" = "$cur" ] && n=1
    done
    next=${next:-${WARP_MQ_H2SNIS%% *}}
    echo "$next" > "$WARP_MQ_H2SNI_FILE"
    log "WARP: MASQUE — имя для HTTP/2 теперь $([ "$next" = cf ] && echo "как у Cloudflare" || echo "$next")"
}

warp_mq_fail() {   # то же, но туннель уже начали поднимать — снять
    warp_down; warp_mq_hold "$@"
}

warp_mq_start() {
    local a4 a6 sni="$WARP_MASQUE_SNI" i=0 h2="" how v port addr ct=0
    # su и аккаунт — до warp_down: зовут из off/fail или после warp_down (warp_reconnect), туннеля нет; повтор раз
    # в 10 с, пока создаётся аккаунт, иначе при блоке (WARP_STRICT) каждый раз закрывал сокеты приложений (ревью 28.11)
    warp_mq_su || { warp_mq_hold "MASQUE: нет su $WARP_MQ_UID" $WARP_RETRY_SECS "не запустить от uid $WARP_MQ_UID (su $WARP_MQ_UID не работает)"; return 1; }
    warp_mq_register
    case $? in
        0) ;;
        1) warp_mq_hold "создаю аккаунт MASQUE" 10; return 1 ;;
        *) warp_mq_hold "аккаунт MASQUE не создался" $WARP_RETRY_SECS; return 1 ;;
    esac
    # страна выхода: сначала Firefox VPN (warp_fx_ready из warp_reconcile), туннель — следующим проходом
    if warp_ct_on; then
        [ -n "$WARP_FX_PID" ] || { warp_set_state off ""; return 1; }
        ct=1
    fi
    warp_down
    [ -e /dev/net/tun ] || { mkdir -p /dev/net && ln -s /dev/tun /dev/net/tun; } 2>/dev/null
    warp_mq_prep || { warp_mq_fail "MASQUE: нет каталога" 60 "не подготовить $WARP_MQ_DIR"; return 1; }
    a4=$(sed -n 's/.*"ipv4"[[:space:]]*:[[:space:]]*"\([0-9.]*\)".*/\1/p' "$WARP_MQ_CONF" | head -1)
    a6=$(sed -n 's/.*"ipv6"[[:space:]]*:[[:space:]]*"\([0-9a-fA-F:]*\)".*/\1/p' "$WARP_MQ_CONF" | head -1)
    [ -n "$a4" ] || { warp_mq_fail "MASQUE: в аккаунте нет адреса" $WARP_RETRY_SECS "в $WARP_MQ_CONF нет адреса ipv4"; return 1; }
    $ip tuntap add dev $WARP_IF mode tun user $WARP_MQ_UID 2>/dev/null || {
        warp_mq_fail "MASQUE: нет tun" 60 "не создать $WARP_IF (ip tuntap)"; return 1; }
    # вариант из перебора (warp_mq_seq); HTTP/2 — со своим именем (warp_mq_h2sni). 28.11 13T: с apteka.ru «Connected», но
    # трафика нет, без имени — 17,5 Мбит/с; 20.12 без имени TLS не проходит, с www.apple.com и др. — 22–32 Мбит/с
    v=$(warp_mq_seq | tr ' ' '\n' | sed -n "$((WARP_MQ_IDX + 1))p"); [ -n "$v" ] || { WARP_MQ_IDX=0; v=$(warp_mq_seq | cut -d' ' -f1); }
    addr=""; case "$v" in *@*) addr=${v#*@}; v=${v%@*} ;; esac
    port=${v#?}
    case "$v" in
        h*) h2=" --http2"; sni=$(warp_mq_h2sni); [ "$sni" = cf ] && sni=""; how="HTTP/2 по TCP $port"; WARP_MQ_VIA="TCP $port" ;;
        *)  how="HTTP/3 по UDP $port"; WARP_MQ_VIA="UDP $port" ;;
    esac
    if [ "$ct" = 1 ]; then
        h2=""; sni="$WARP_MASQUE_SNI"; WARP_MQ_IDX=0; WARP_MQ_VIA="UDP ${WARP_FX_DEST##*:}"; how="HTTP/3 по $WARP_MQ_VIA, страна $WARP_COUNTRY"
        warp_ct_relay || { warp_ct_fail "ретранслятор не запустился ($(tail -1 "$WARP_MQ_DIR/relay.log" 2>/dev/null | cut -c1-120))"; return 1; }
        addr=127.0.0.1; port=$WARP_CT_PORT
    fi
    # копия аккаунта для usque; запасной адрес — вместо адресов из аккаунта (и QUIC, и HTTP/2)
    if [ -n "$addr" ]; then
        [ "$ct" = 1 ] || { how="$how, запасной адрес $addr"; WARP_MQ_VIA="$WARP_MQ_VIA, $addr"; }
        (umask 077; sed -e "s/\"endpoint_v4\":[[:space:]]*\"[^\"]*\"/\"endpoint_v4\": \"$addr\"/" \
            -e "s/\"endpoint_h2_v4\":[[:space:]]*\"[^\"]*\"/\"endpoint_h2_v4\": \"$addr\"/" "$WARP_MQ_CONF" > "$WARP_MQ_DIR/config.json")
    else
        (umask 077; cp -f "$WARP_MQ_CONF" "$WARP_MQ_DIR/config.json")
    fi && [ -s "$WARP_MQ_DIR/config.json" ] && chown $WARP_MQ_UID:$WARP_MQ_UID "$WARP_MQ_DIR/config.json" || {
        warp_mq_fail "MASQUE: нет копии аккаунта" 60 "не скопировать аккаунт в $WARP_MQ_DIR (нет места?)"; return 1; }
    : > "$WARP_MQ_DIR/usque.log"; chown $WARP_MQ_UID:$WARP_MQ_UID "$WARP_MQ_DIR/usque.log"
    $WARP_MQ_SU -c "exec $WARP_MQ_DIR/usque nativetun -c $WARP_MQ_DIR/config.json -n $WARP_IF -I --always-reconnect -m 1280 -P $port${sni:+ -s $sni}$h2 >> $WARP_MQ_DIR/usque.log 2>&1" \
        < /dev/null > /dev/null 2>&1 &
    WARP_PID=""
    while [ $i -lt 50 ] && [ -z "$WARP_PID" ]; do sleep 0.1; i=$((i + 1)); WARP_PID=$(warp_mq_pid); done
    [ -n "$WARP_PID" ] || { warp_mq_fail "MASQUE: usque не запустился" 60 \
        "usque не запустился за 5 с ($(tail -1 "$WARP_MQ_DIR/usque.log" 2>/dev/null | cut -c1-120))"; return 1; }
    $ip addr add "$a4/32" dev $WARP_IF 2>/dev/null; warp_src_guard add "$a4"
    [ -n "$a6" ] && $ip -6 addr add "$a6/128" dev $WARP_IF 2>/dev/null
    $ip link set $WARP_IF mtu 1280 up 2>/dev/null
    echo 2 > /proc/sys/net/ipv4/conf/$WARP_IF/rp_filter 2>/dev/null
    $ip route replace default dev $WARP_IF table $WARP_TABLE 2>/dev/null
    $ip -6 route replace default dev $WARP_IF table $WARP_TABLE 2>/dev/null
    $ip rule add oif $WARP_IF lookup $WARP_TABLE pref $WARP_PREF 2>/dev/null
    $ip -6 rule add oif $WARP_IF lookup $WARP_TABLE pref $WARP_PREF 2>/dev/null
    # Cloudflare — проверка строгая (warp=on); хендшейка awg нет — сразу к проверке трафиком, адреса не перебираем
    WARP_CUR="$WARP_MQ_NAME"; WARP_STATE=starting; WARP_TS=$(date +%s); WARP_CHECK_TS=0; WARP_FAILS=0; WARP_NETCHG=0; WARP_X4_F=0; WARP_TG_TS=0; WARP_TG_D=0; WARP_BUSY_TS=0; WARP_BUSY_OVER=0
    WARP_CF=1; WARP_EP0=""; WARP_HS=1; WARP_EP_TRIED=""; WARP_EP_SILENT=""; WARP_EP_Q=""; WARP_EP_CUR=""; WARP_RU_EP=""; WARP_RU_TRY=0
    WARP_CT_STEP=$ct
    log "WARP: запускаю MASQUE (usque, $how, имя ${sni:-как у Cloudflare})$([ "$WARP_MQ_IDX" -gt 0 ] && echo " — запасной вариант $((WARP_MQ_IDX + 1)) из $(warp_mq_seq | wc -w)")"
    return 0
}

# Проверка (warp_probe) не ответила, а по туннелю за это время пришли данные — он жив, просто забит. 12.12: загрузка
# на Мегу через MASQUE (HTTP/2) — запрос к 1.1.1.1 стоял в очереди за файлом дольше 5 с, и за 45 мин сняты все 12
# вариантов MASQUE, каждый живой (поднимался за 3–7 с, умирал через 1–2 мин). У мёртвого туннеля входящих нет совсем:
# приложения только шлют повторы. Под загрузкой входящие есть всегда — хотя бы подтверждения сервера
warp_rx_busy() {   # rx_bytes интерфейса до проверки
    local rx d
    [ -n "$1" ] || return 1
    rx=$(cat /sys/class/net/$WARP_IF/statistics/rx_bytes 2>/dev/null) || return 1
    d=$((rx - $1))
    [ "$d" -gt 4096 ] || return 1
    # не бесконечно (ревью 14.12): данные идут, а проверка 10 мин подряд молчит — туннель полуживой (Cloudflare отдал
    # warp=off, режется часть трафика), закачка его только прикрывает — дальше как обычный промах
    [ "$WARP_BUSY_TS" -gt 0 ] 2>/dev/null || WARP_BUSY_TS=$(date +%s)
    # отметка не сбрасывается до ответа проверки или нового туннеля — иначе следующий круг снова «занят», и до трёх
    # промахов подряд дело не дошло бы; в журнал — один раз за такую полосу
    if [ $(( $(date +%s) - WARP_BUSY_TS )) -ge "$WARP_BUSY_MAX" ]; then
        [ "$WARP_BUSY_OVER" = 1 ] || \
            log "WARP: $WARP_CUR — проверка не отвечает $((WARP_BUSY_MAX / 60)) мин подряд, хотя данные идут — считаю промахами"
        WARP_BUSY_OVER=1
        return 1
    fi
    WARP_PROBE_NOTE="$WARP_PROBE_NOTE; за проверку по туннелю пришло $((d / 1024)) КБ"
    # в журнал — не чаще раза в 10 мин: под долгой загрузкой это каждая проверка
    if [ $(( $(date +%s) - WARP_BUSY_LOG )) -ge 600 ]; then
        WARP_BUSY_LOG=$(date +%s)
        log "WARP: $WARP_CUR — проверка не ответила за 5 с, но по туннелю за это время пришло $((d / 1024)) КБ — туннель занят, не снимаю"
    fi
    return 0
}

# Трафик через туннель есть: trace Cloudflare ответил через warp0. Сервер
# Cloudflare — нужен «warp=on» (WARP_CF); свой AmneziaWG/WireGuard честно
# отвечает «warp=off» и отбраковывался (лог 4PDA 26.10) — ему любой ответ. От группы dnsproxy — мимо
# прокси AdGuard (с --interface он даёт тайм-аут).
warp_probe() {
    # по IP: при отказе DNS (DoH не отвечает) проверка по имени валилась и
    # живой туннель считался мёртвым (27.10 09:52)
    # -k: в Android 8 нет корня сертификата 1.1.1.1, а запрос и так идёт в туннель
    local cmd="$CURL_BIN -s -k -m 5 --interface $WARP_IF https://1.1.1.1/cdn-cgi/trace" out rc a
    dnsproxy_exempt force   # AdGuard мог только что встать первым — см. warp_chain_probe
    if [ -z "$WARP_SU_G" ]; then
        WARP_SU_G=0
        [ -n "$SUG_CMD" ] && $SUG_CMD "$DNSPROXY_GID" -c true >/dev/null 2>&1 && WARP_SU_G=1
    fi
    if [ "$WARP_SU_G" = "1" ]; then out=$($SUG_CMD "$DNSPROXY_GID" -c "$cmd" 2>/dev/null); else out=$(eval "$cmd" 2>/dev/null); fi
    rc=$?
    WARP_PROBE_NOTE="1.1.1.1 rc=$rc, ответ ${#out} Б"
    WARP_COLO=$(echo "$out" | sed -n 's/^colo=\([A-Z]*\).*/\1/p' | head -1)
    WARP_LOC=$(echo "$out" | sed -n 's/^loc=\([A-Z]*\).*/\1/p' | head -1)
    if [ "$WARP_CF" = 1 ]; then
        case "$out" in *warp=on*|*warp=plus*) return 0 ;; esac
    else
        case "$out" in *ip=*) return 0 ;; esac
        # свой сервер: публичные DNS за ним бывают закрыты (конфиги юзера 05.11: шлюз
        # отвечает Port Unreachable на 1.1.1.1 и 8.8.8.8, ya.ru и GitHub открыты), а
        # туннель жив — любой ответ по этим адресам тоже трафик. Cloudflare — строго
        for a in 8.8.8.8 77.88.55.242 140.82.121.3; do
            cmd="$CURL_BIN -s -k -m 3 -o /dev/null -w %{http_code} --interface $WARP_IF https://$a/"
            if [ "$WARP_SU_G" = "1" ]; then out=$($SUG_CMD "$DNSPROXY_GID" -c "$cmd" 2>/dev/null); else out=$(eval "$cmd" 2>/dev/null); fi
            rc=$?
            WARP_PROBE_NOTE="$WARP_PROBE_NOTE, $a rc=$rc, код ${out:-нет}"
            case "$out" in ''|000) ;; *) return 0 ;; esac
        done
    fi
    return 1
}

# IPv4 дальше Cloudflare: TCP через туннель до Google, Яндекса, GitHub — хватит одного. trace идёт к 1.1.1.1, а это сам
# Cloudflare: 28.12 (MASQUE, MUC) он отвечал, а TCP по IPv4 наружу открывался через ~20 с или сбрасывался — Telegram лежал,
# GitHub 0 из 3, в статусе «работает». Новое соединение на той же площадке вылечило: 21 из 21. http на порт 443 — нужен
# только TCP, ответ не важен
warp_exit4() {
    local a cmd out
    for a in 8.8.8.8 77.88.55.242 140.82.121.4; do
        cmd="$CURL_BIN -s -o /dev/null -m 4 --connect-timeout 3 --interface $WARP_IF -w %{time_connect} http://$a:443/"
        if [ "$WARP_SU_G" = "1" ]; then out=$($SUG_CMD "$DNSPROXY_GID" -c "$cmd" 2>/dev/null); else out=$(eval "$cmd" 2>/dev/null); fi
        case "$out" in *[1-9]*) return 0 ;; esac
    done
    return 1
}
# После удачного trace. Два промаха подряд — переподключить тот же вариант: первый раз сразу, дальше с растущей паузой, пока не
# заработает. Новая сессия — лотерея при тех же стране и площадке (29.12, DE/MUC: одна умерла через ~10 с, следующая жива), и раз в
# 30 мин оставляло без Telegram надолго; а подряд нельзя — переподключение рвёт всё, что идёт через WARP (урок 13.12 с Telegram).
# Паузу сбрасывает не первый успех, а 10 мин работы сессии. 1 — туннель снят, круг закончить
warp_exit4_tick() {   # now
    # белые списки оператора: живой туннель не рвём — новый может не подняться
    [ "$WARP_CF" = 1 ] && [ -n "$WARP_LOC" ] && [ "$ZAPRET_WL" != 1 ] || return 0
    # всё идёт через свой сервер (ему нужен только UDP) или стоит под запретом — наружу из WARP никто не выходит
    if [ "$WARP_CH_STATE" = up ] || [ "$WARP_BLK_LVL" = 2 ]; then [ -n "$WARP_CH_SKIP_ON" ] || return 0; fi
    if warp_exit4; then
        [ "$WARP_X4_NOTED" = 1 ] && log "WARP: IPv4 через туннель снова открывается"
        WARP_X4_F=0; WARP_X4_NOTED=0
        [ $(($1 - WARP_TS)) -ge 600 ] && { WARP_X4_TS=0; WARP_X4_WAIT=$WARP_X4_RETRY; }
        return 0
    fi
    WARP_X4_F=$((WARP_X4_F + 1))
    if [ "$WARP_X4_F" -lt 2 ]; then
        WARP_CHECK_TS=$(( $(date +%s) - WARP_CHECK_SECS + 10 ))   # второй раз — через 10 с
        return 0
    fi
    if [ "$WARP_X4_TS" -gt 0 ]; then
        if [ $(($1 - WARP_X4_TS)) -lt "$WARP_X4_WAIT" ]; then
            [ "$WARP_X4_NOTED" = 1 ] || log "WARNING: WARP: $WARP_CUR — Cloudflare отвечает, а IPv4 дальше него не открывается и после переподключения — повторю через $((WARP_X4_WAIT / 60)) мин после прошлого"
            WARP_X4_NOTED=1
            return 0
        fi
        WARP_X4_WAIT=$((WARP_X4_WAIT * 2)); [ "$WARP_X4_WAIT" -gt 1800 ] && WARP_X4_WAIT=1800
    fi
    WARP_X4_TS=$1; WARP_X4_F=0; WARP_X4_NOTED=0
    warp_down "Cloudflare отвечает, а IPv4 дальше него не открывается — переподключаю"; warp_set_state off ""
    return 1
}

# Telegram DC2/DC4 (Амстердам, 149.154.166–167.x) через туннель. 30.10: в части
# сессий WARP (выход один — 104.28.244.74, FRA) TCP до них есть, а ответа нет;
# DC1/3/5 и IPv6 тех же ДЦ живы. Аккаунты из России — в DC2/DC4: фото шли через
# запасные узлы Telegram (142.252.58.x) по 30 КБ, веб — висел. Новая сессия —
# лотерея (живы были 2 из 7). 0 — мертвы при живом DC1, 1 — живы, 2 — молчит и DC1 (туннель забит или весь Telegram)
warp_tg_dead() {
    local a c
    for a in 149.154.167.51 149.154.167.91 149.154.175.50; do
        if [ "$WARP_SU_G" = "1" ]; then
            c=$($SUG_CMD "$DNSPROXY_GID" -c "$CURL_BIN -s -o /dev/null -m 3 --interface $WARP_IF -w %{http_code} http://$a/api" 2>/dev/null)
        else
            c=$(curl -s -o /dev/null -m 3 --interface $WARP_IF -w %{http_code} "http://$a/api" 2>/dev/null)
        fi
        # DC2 или DC4 ответил — живы; дошли до DC1 — значит, оба молчали
        [ "$a" = 149.154.175.50 ] && { [ "${c:-000}" != 000 ] && return 0; return 2; }
        [ "${c:-000}" != 000 ] && return 1
    done
    return 1
}

# пауза до повтора и заметка в статус, когда туннель молчит, а дело не в конфиге
warp_nonet_wait() { if [ "$ZAPRET_WL" = "1" ]; then echo "$WARP_WL_RETRY"; else echo "$WARP_NONET_RETRY"; fi; }
warp_nonet_note() { if [ "$ZAPRET_WL" = "1" ]; then echo "белые списки"; else echo "нет сети"; fi; }

# Сеть вообще есть? Туннель молчит — проверка мимо него (Cloudflare, Google по IP).
# Метро 29.10 11:15–11:22: связь пропадала каждые ~2 мин, и WARP браковал
# конфиг за конфигом (4 штуки), хотя молчало всё — DoH, YouTube. Белые списки
# оператора — тоже «сети нет»: перебор конфигов там не поможет
# (только «дошёл ли ответ» — -k, сертификат не важен)
warp_uplink() {
    local u
    # Белый список (zapret_whitelist_check): 1.1.1.1 и 8.8.8.8 на части адресов оператора
    # в нём открыты, а адреса WARP закрыты — «сеть есть», и конфиги шли в брак один за
    # другим (11.11 18:44–18:46: три конфига за две минуты, потом по кругу раз в 5 мин)
    [ "$ZAPRET_WL" = "1" ] && return 1
    # при подъёме без хендшейка warp_probe ещё не звали — флаг пуст, и curl
    # шёл бы от root через прокси AdGuard
    if [ -z "$WARP_SU_G" ]; then
        WARP_SU_G=0
        [ -n "$SUG_CMD" ] && $SUG_CMD "$DNSPROXY_GID" -c true >/dev/null 2>&1 && WARP_SU_G=1
    fi
    for u in https://1.1.1.1/cdn-cgi/trace https://8.8.8.8/; do
        if [ "$WARP_SU_G" = "1" ]; then
            # группа проверок: мимо AdGuard и обхода (с группой dnsproxy при DNS_VIA_ZAPRET шёл в очередь nfqws)
            $SUG_CMD "$CHECK_GID" -c "$CURL_BIN -s -k -m 3 -o /dev/null $u" >/dev/null 2>&1 && return 0
        else
            curl -s -k -m 3 -o /dev/null "$u" >/dev/null 2>&1 && return 0
        fi
    done
    return 1
}

# Первый запуск: конфигов нет — создать 3 (в фоне: регистрация до ~15 с)
warp_ensure() {
    local r
    if [ -n "$WARP_ENSURE_PID" ]; then
        kill -0 "$WARP_ENSURE_PID" 2>/dev/null && return 0
        WARP_ENSURE_PID=""
        r=$(head -1 "$WARP_RUN.ensure" 2>/dev/null); rm -f "$WARP_RUN.ensure"
        case "$r" in
            OK*) log "WARP: созданы конфиги:${r#OK}"; WARP_RETRY_TS=0; WARP_ENSURE_BUSY=0 ;;
            '') ;;
            # занято (сторож проверяет обход — после включения WARP почти всегда, 09.11 на MT6580 и
            # NX1) — не сбой Cloudflare: через 30 с, без удвоения паузы
            # (тексты — из warp/warp.sh gen)
            *"идёт подбор"*|*"уже идёт"*)
               [ "$WARP_ENSURE_BUSY" = 1 ] || log "WARP: конфиги создам позже — ${r#ERR } (повтор каждые 30 с)"
               WARP_ENSURE_BUSY=1; WARP_ENSURE_DONE=0; WARP_ENSURE_AT=$(( $(date +%s) + 30 )) ;;
            *) WARP_ENSURE_BUSY=0
               log "WARP: не удалось создать конфиги — $r (повтор через $((WARP_ENSURE_WAIT / 60)) мин)"
               # Cloudflare стабильно не отвечает — не дёргать nfqws и правила
               # каждые 5 минут: пауза растёт вдвое, до часа
               WARP_ENSURE_DONE=0; WARP_ENSURE_AT=$(( $(date +%s) + WARP_ENSURE_WAIT ))
               WARP_ENSURE_WAIT=$((WARP_ENSURE_WAIT * 2)); [ "$WARP_ENSURE_WAIT" -gt 3600 ] && WARP_ENSURE_WAIT=3600 ;;
        esac
        return 0
    fi
    [ "$WARP_ENSURE_DONE" = 1 ] && return 0
    [ "$(date +%s)" -lt "$WARP_ENSURE_AT" ] && return 0
    WARP_ENSURE_DONE=1
    [ -f "$WARP_DIR/.init" ] && return 0
    # свой сервер после WARP (WARP_CHAIN) — не WARP: только он в хранилище — конфигов Cloudflare всё равно нет
    [ -n "$(warp_conf_names)" ] && return 0
    [ "$WARP_ENSURE_BUSY" = 1 ] || log "WARP: конфигов нет — создаю 3 (первый запуск)"
    sh "$MODULE_DIR/warp/warp.sh" ensure 3 > "$WARP_RUN.ensure" 2>/dev/null < /dev/null &
    WARP_ENSURE_PID=$!
}

warp_set_state() {   # состояние [заметка] — со статусом для WebUI
    WARP_STATE="$1"; WARP_NOTE="$2"
    # сверяем с тем, что уже в status: warp_down сам ставит off, и сравнение
    # с WARP_STATE оставляло в status «up» после снятия туннеля
    [ "$WARP_PUB" = "$1|$2" ] && return 0
    WARP_PUB="$1|$2"
    phone_status_refresh
}

# WebUI «Переподключить»: тот же конфиг заново — новая сессия Cloudflare. 30.10:
# от сессии зависят DC2/DC4 Telegram и скорость (2,5 Мбит/с против 21,8 напрямую);
# вручную в WG Tunnel помогало переподключить тот же конфиг
warp_reconnect() {
    local n="$WARP_CUR"
    case "$WARP_STATE" in
        up|starting) ;;
        # не поднялся и ждёт повтора (до 5 мин) или ещё подключается через Firefox VPN (off, но WARP_FX_TS — в status это
        # starting): кнопка — попробовать сейчас, поднимет warp_reconcile в следующем круге
        fail|off)
            [ "$WARP_STATE" = off ] && [ "$WARP_FX_TS" = 0 ] && return 0
            log "WARP: пробую снова, не дожидаясь повтора (кнопка в WebUI)"
            warp_ct_reset; warp_x4_reset
            [ "$WARP_FX_TS" = 0 ] || warp_fx_down
            WARP_FX_HOLD=""; WARP_BAD=""; WARP_EP_FULL=0; WARP_RETRY_TS=0; warp_set_state off ""
            return 0 ;;
        *) return 0 ;;
    esac
    [ -n "$n" ] || return 0
    # MASQUE вместо AmneziaWG: «Подключить» у основного конфига — вернуться к AmneziaWG
    [ "$WARP_MQ_FB" = 1 ] && { WARP_BAD=""; warp_mq_ru_reset "кнопка в WebUI"; return 0; }
    log "WARP: $n — переподключаю (кнопка в WebUI)"
    warp_ct_reset; warp_x4_reset
    # свой сервер через Firefox VPN — и vtfox заново: адрес сервера он получил при запуске, а имя могло переехать
    if warp_fx_on; then
        warp_down "переподключение"; warp_fx_down; WARP_RETRY_TS=0; warp_set_state off ""
        return 0
    fi
    warp_down "переподключение"
    warp_set_state off ""
    net_identity_reconcile
    warp_start "$n" && warp_set_state starting ""
}

# Сторож: каждый проход цикла; дорогое (curl) — редко
warp_reconcile() {
    local now n why="" rx0 r
    if [ "$WARP_ENABLE" != "1" ]; then why="выключен"
    elif [ -z "$AWG_BIN" ] || [ -z "$AWG_GO_BIN" ]; then why="нет бинарей"
    elif vpn_up_now; then why="поднят VPN"
    # раздача на паузе (kill-switch) или VPN переподключается (гистерезис держит «on»):
    # WARP впереди guard открыл бы клиентам Telegram/Google — «VPN или ничего»
    elif [ "$VPN_TETHER_MODE" = "blocked" ]; then why="пауза kill-switch"
    elif [ "$VPN_TETHER_MODE" != "off" ]; then why="VPN пропал"
    elif wan_gone; then why="нет сети"
    fi
    if [ "$WARP_ENGINE" = masque ] && [ -z "$USQUE_BIN" ] && [ -z "$WARP_MQ_WARN" ]; then
        WARP_MQ_WARN=1; log "WARNING: WARP: MASQUE: нет usque для этого телефона — беру AmneziaWG"
    fi
    # первые конфиги — только при сети (иначе регистрация падает до перезагрузки)
    [ -z "$why" ] && warp_ensure
    # «Если выход не работает» (WARP_STRICT): блок держим, пока WARP включён и нужен — и без сети, и в паузе kill-switch
    # (VPN выбран, но не поднят: иначе Telegram телефона шёл бы через оператора — ревью 25.11; раздачу держит guard).
    # Выключен, поднят VPN — блок и разметку снять (через VPN всё и так идёт в туннель)
    case "$why" in
        ''|"нет сети"|"пауза kill-switch"|"VPN пропал") warp_block_set "$WARP_STRICT" ;;
        *) warp_block_set 0; warp_routes_off ;;
    esac
    # блок, а WARP ещё/уже не поднят: разметка всё равно стоит — иначе то, что идёт в WARP, ушло бы напрямую
    # (после загрузки до первого подъёма, при переподключении, без конфигов)
    [ "$WARP_BLK_LVL" -ge 1 ] 2>/dev/null && [ "$WARP_STATE" != up ] && warp_routes_reconcile
    if [ "$WARP_FX_TS" != 0 ]; then
        if [ -n "$why" ] || { ! warp_fx_on && ! warp_ct_on; }; then warp_fx_down
        else
            opera_exempt   # AdGuard или выключенный Firefox VPN могли снять исключение
            [ "$WARP_FX_HUP" = 1 ] && [ -n "$WARP_FX_PID" ] && { WARP_FX_HUP=0; kill -HUP "$WARP_FX_PID" 2>/dev/null; }
        fi
    fi
    if [ -n "$why" ]; then
        if [ "$WARP_STATE" != off ]; then warp_down "$why"; WARP_BAD=""; WARP_EP_FULL=0; WARP_RETRY_TS=0; fi
        warp_set_state off "$why"   # повторы отсекает WARP_PUB
        return 0
    fi
    now=$(date +%s)
    [ "$WARP_CT_WL" = 1 ] && [ "$ZAPRET_WL" != 1 ] && { WARP_CT_WL=0; WARP_CT_SKIP=0; }
    case "$WARP_STATE" in
        off|fail)
            if [ "$WARP_STATE" = fail ] && [ "$now" -lt "$WARP_RETRY_TS" ]; then
                if [ "$WARP_NOTE" = "белые списки" ] && [ "$ZAPRET_WL" != "1" ]; then
                    :   # список снят — сразу, не ждать остаток WARP_WL_RETRY
                else
                    # конфиги создали/импортировали в WebUI — сразу, не через 5 мин
                    [ "$WARP_NOTE" = "нет конфигов" ] && [ -n "$(warp_conf_names)" ] || return 0
                fi
            fi
            [ -n "$WARP_ENSURE_PID" ] && return 0   # конфиги ещё создаются
            # аккаунта MASQUE ещё нет — сначала он (warp_mq_start), потом страна
            if warp_fx_on || { warp_ct_on && [ -s "$WARP_MQ_CONF" ]; }; then warp_fx_ready || return 0; fi
            if ! n=$(warp_pick); then
                if [ "$WARP_MQ_RU" = 1 ]; then
                    # AmneziaWG вместо MASQUE не поднялся ни один — российская площадка лучше, чем без WARP
                    log "WARP: AmneziaWG не поднялся — обратно MASQUE (российская площадка)"
                    WARP_MQ_RU=2; WARP_BAD=""; WARP_EP_FULL=0
                    return 0
                elif [ -z "$(warp_conf_names)" ]; then
                    [ "$WARP_NOTE" = "нет конфигов" ] || log "WARP: нет конфигов — создайте или импортируйте в WebUI"
                    warp_set_state fail "нет конфигов"
                elif [ "$WARP_MQ_FB" = 1 ]; then
                    log "WARP: и MASQUE не поднялся — через $((WARP_RETRY_SECS / 60)) мин снова AmneziaWG"
                    WARP_MQ_FB=0; WARP_MQ_RU=0
                    warp_set_state fail "не поднялся"
                elif warp_mq_on; then
                    # MASQUE — один: не ждать 5 мин, как после круга конфигов; в журнал — один раз. Раньше «Не менять
                    # сервер»: та ветка писала бы имя конфига AmneziaWG (ревью 28.11)
                    [ "$WARP_NOTE" = "не поднялся" ] || log "WARP: MASQUE не поднялся — повтор каждую минуту"
                    warp_set_state fail "не поднялся"
                    WARP_BAD=""; WARP_RETRY_TS=$((now + 60))
                    return 0
                elif warp_fx_on; then
                    [ "$WARP_NOTE" = "не поднялся" ] || log "WARP: $WARP_CHAIN через Firefox VPN не поднялся — повтор каждые 30 с"
                    warp_fx_down   # у сервера мог смениться адрес: имя разрешается при запуске vtfox
                    warp_set_state fail "не поднялся"
                    WARP_BAD=""; WARP_RETRY_TS=$((now + 30))
                    return 0
                elif n=$(warp_stick_name); then
                    # «Не менять сервер»: тот же через 30 с, не через 5 мин; в журнал — один раз
                    [ "$WARP_NOTE" = "не поднялся" ] || log "WARP: $n не поднялся — «Не менять сервер»: пробую его же каждые 30 с"
                    warp_set_state fail "не поднялся"
                    WARP_BAD=""; WARP_EP_FULL=0; WARP_RETRY_TS=$((now + 30))
                    return 0
                elif warp_mq_fb_ok; then
                    # до другой сети, смены настроек WARP или перезапуска; WARP_MQ_RU=2: российская площадка тут лучше, чем без WARP
                    log "WARP: ни один конфиг AmneziaWG не поднялся — на этой сети пробую MASQUE"
                    WARP_MQ_FB=1; WARP_MQ_RU=2; WARP_MQ_IDX=0; WARP_BAD=""; WARP_EP_FULL=0
                    return 0
                else
                    log "WARP: ни один конфиг не поднялся — повтор через $((WARP_RETRY_SECS / 60)) мин"
                    warp_set_state fail "не поднялся"
                fi
                WARP_BAD=""; WARP_EP_FULL=0; WARP_RETRY_TS=$((now + WARP_RETRY_SECS))
                return 0
            fi
            # NET_KEY (адрес для сети) считает zapret_reconcile — при выключенном
            # zapret он не обновляется, и адрес новой сети лёг бы под ключ старой
            net_identity_reconcile
            # там же сброс WARP_MQ_RU (другая сеть) — тогда MASQUE, а не взятый до него конфиг AmneziaWG
            warp_mq_on && n="$WARP_MQ_NAME"
            warp_start "$n" && warp_set_state starting "" ;;
        starting)
            if [ "$WARP_NETCHG" = 1 ]; then
                # сеть сменилась посреди подъёма (warp_start флаг сбросил):
                # очередь адресов и промахи — от прошлой сети, конфиг не виноват
                WARP_NETCHG=0
                warp_down "сменилась сеть"; warp_set_state off ""
            elif [ "$WARP_CF" = 1 ] && [ "$WARP_HS" = 0 ]; then
                # адрес Cloudflare: сначала хендшейк, молчит — следующий адрес
                if [ -n "$WARP_PID" ] && ! kill -0 "$WARP_PID" 2>/dev/null; then
                    # процесс умер — перебор адресов бессмыслен (и это не «закрыт пул»)
                    log "WARP: $WARP_CUR — amneziawg-go завершился при запуске ($(tail -1 "$WARP_RUN.log" 2>/dev/null | cut -c1-120))"
                    warp_mark_bad "$WARP_CUR"; warp_down; warp_set_state off ""
                elif ! warp_ep_step; then
                    if [ -n "$WARP_RU_EP" ]; then
                        # иначе — только российская площадка: лучше она, чем без WARP
                        WARP_EP_Q="$WARP_RU_EP"; WARP_RU_EP=""; WARP_RU_TRY=1
                        log "WARP: $WARP_CUR — другой площадки нет, беру $WARP_EP_Q (российская)"
                        warp_ep_next
                        return 0
                    fi
                    if ! warp_uplink; then
                        # и напрямую сети нет (метро) — конфиг не виноват: тот же заново
                        # пауза: из off тот же конфиг поднимался бы сразу, и без сети
                        # (белые списки — часами) перебор адресов и перезапуски шли по кругу
                        log "WARP: $WARP_CUR — нет хендшейка, но напрямую тоже — $(warp_nonet_note) — конфиг не бракую, повтор через $(warp_nonet_wait) с"
                        warp_down; WARP_RETRY_TS=$((now + $(warp_nonet_wait))); warp_set_state fail "$(warp_nonet_note)"
                        return 0
                    fi
                    if warp_pre_up; then
                        log "WARP: $WARP_CUR — нет хендшейка ни на одном адресе (${WARP_EP_TRIED# }), пробую его же с $WARP_PRE_NOW пакетами перед рукопожатием"
                        warp_down; warp_set_state off ""
                        return 0
                    fi
                    if [ "$WARP_RU_TRY" = 1 ]; then
                        # хендшейк другие адреса давали — не «пул закрыт» (WARP_EP_FULL)
                        log "WARP: $WARP_CUR — и запасной российский $WARP_EP_CUR не ответил, беру следующий"
                    else
                        log "WARP: $WARP_CUR — нет хендшейка ни на одном адресе (${WARP_EP_TRIED# }), беру следующий"
                        WARP_EP_FULL=$((WARP_EP_FULL + 1))
                    fi
                    warp_mark_bad "$WARP_CUR"; warp_down; warp_set_state off ""
                fi
            elif warp_probe; then
                warp_ct_probed || return 0
                if [ "$WARP_CUR" = "$WARP_MQ_NAME" ] && [ "$WARP_MQ_RU" = 0 ] && warp_colo_ru; then
                    # MASQUE на российской площадке — на этой сети AmneziaWG (WARP_MQ_RU); конфигов нет — остаёмся
                    WARP_MQ_RU=1
                    if [ -n "$(warp_conf_names)" ]; then
                        log "WARP: MASQUE на российской площадке $WARP_COLO — на этой сети пробую AmneziaWG (у него выход бывает не в России)"
                        warp_down; warp_set_state off ""
                        return 0
                    fi
                    WARP_MQ_RU=2
                fi
                if [ "$WARP_CF" = 1 ] && warp_colo_ru && [ -n "$WARP_EP_Q" ]; then
                    # российская площадка — сначала остальные адреса; эта — запасная
                    log "WARP: $WARP_CUR — $WARP_EP_CUR выводит на российскую площадку $WARP_COLO (там режут Telegram и др.), пробую следующий адрес"
                    [ -n "$WARP_RU_EP" ] || WARP_RU_EP="$WARP_EP_CUR"
                    WARP_FAILS=0
                    warp_ep_next
                    return 0
                fi
                # через Firefox VPN — не WARP: иначе после выключения каскада держался бы за свой сервер, уже напрямую
                warp_fx_on || WARP_LAST_UP="$WARP_CUR"   # за него держится «Не менять сервер», если основной не выбран
                log "WARP: $WARP_CUR поднят за $(( $(date +%s) - WARP_TS )) с${WARP_COLO:+ (площадка $WARP_COLO)}"
                if [ "$WARP_CUR" = "$WARP_MQ_NAME" ] && [ "$WARP_MQ_IDX" -gt 0 ]; then
                    case "$WARP_MQ_VIA" in
                        *,*) log "WARP: MASQUE работает через запасной адрес — $WARP_MQ_VIA (на адресах аккаунта не поднялся ни один вариант)" ;;
                        *)   log "WARP: MASQUE работает через запасной вариант — $WARP_MQ_VIA (выбранный не поднялся; его можно выбрать в настройках)" ;;
                    esac
                fi
                if [ "$WARP_CF" = 1 ] && warp_colo_ru; then
                    log "WARNING: WARP: только российская площадка Cloudflare ($WARP_COLO) — Telegram и часть сайтов через WARP могут не открываться"
                elif [ "$WARP_CF" = 1 ] && [ -n "$WARP_EP_CUR" ]; then
                    warp_ep_save "$WARP_EP_CUR"
                fi
                WARP_COLO_UP="$WARP_COLO"; WARP_LOC_UP="$WARP_LOC"; WARP_FX_NOTE=""
                WARP_TS=$(date +%s); WARP_CHECK_TS=$WARP_TS; WARP_FAILS=0; warp_i1_alt_keep
                warp_set_state up ""
                warp_routes_reconcile
                warp_tg6_reconcile
            else
                WARP_FAILS=$((WARP_FAILS + 1))
                if [ "$WARP_CT_STEP" -gt 0 ]; then
                    if [ $WARP_FAILS -ge 3 ]; then
                        warp_ct_fail "$([ "$WARP_CT_STEP" = 1 ] && echo "MASQUE через Firefox VPN не открылся" || echo "после перехода на свою сеть туннель молчит")"
                    fi
                    return 0
                fi
                if warp_fx_on && grep -i ' udp[: ]' "$WARP_FX_LOG" 2>/dev/null | tail -n 1 | grep -q ' NOCONN '; then
                    # серверы Mozilla пускают UDP только на порты из своего списка (27.12: 80, 443, 3478, 8443, 50000, 51820)
                    warp_down; warp_fx_fail "порт ${WARP_FX_DEST##*:} сервера у Firefox VPN закрыт — нужен UDP 443 или 51820" 300
                    return 0
                fi
                # 3 проверки по 5 с + такты цикла ≈ 20 с (свежий поднимается за ~0,7 с)
                if [ $WARP_FAILS -ge 3 ] && [ -n "$WARP_RU_EP" ]; then
                    # адрес после российского: хендшейк есть, трафика нет — конфиг
                    # не виноват, российский с трафиком уже был: к нему
                    WARP_EP_Q="$WARP_RU_EP"; WARP_RU_EP=""; WARP_RU_TRY=1; WARP_FAILS=0
                    log "WARP: $WARP_CUR — через $WARP_EP_CUR нет трафика, беру $WARP_EP_Q (российская)"
                    warp_ep_next
                elif [ $WARP_FAILS -ge 3 ] && ! warp_uplink; then
                    log "WARP: $WARP_CUR — нет трафика ($(warp_hs_note)), но напрямую тоже — $(warp_nonet_note) — конфиг не бракую, повтор через $(warp_nonet_wait) с"
                    warp_down; WARP_RETRY_TS=$((now + $(warp_nonet_wait))); warp_set_state fail "$(warp_nonet_note)"
                elif [ $WARP_FAILS -ge 3 ] && [ "$WARP_CUR" = "$WARP_MQ_NAME" ] && warp_mq_next; then
                    # MASQUE: следующий порт (или HTTP/2) сразу, конфиг не бракуем
                    log "WARP: MASQUE ($WARP_MQ_VIA) — нет трафика через туннель ($(warp_hs_note)), пробую следующий вариант"
                    warp_mq_fake_next
                    warp_down; warp_set_state off ""
                elif [ $WARP_FAILS -ge 3 ] && [ "$WARP_CF" = 1 ] && [ "$WARP_CUR" != "$WARP_MQ_NAME" ] && \
                     grep -q '^[[:space:]]*I1[[:space:]]*=' "$WARP_DIR/$WARP_CUR.conf" 2>/dev/null && warp_i1_alt_next; then
                    # рукопожатие есть, трафика нет — сначала другое имя в I1 (WARP_I1_ALTS), тот же конфиг свежим процессом
                    # (ТСПУ решает по началу потока); имена кончились — шаг к следующему адресу ниже, потом брак
                    log "WARP: $WARP_CUR — рукопожатие есть, трафика нет ($(warp_hs_note)), пробую I1 $(warp_i1_note)"
                    warp_down; warp_set_state off ""
                elif [ $WARP_FAILS -ge 3 ] && [ "$WARP_CF" = 1 ] && [ "$WARP_CUR" != "$WARP_MQ_NAME" ] && \
                     [ "$WARP_EP_NOTR" = 0 ] && [ -n "$WARP_EP_Q" ]; then
                    # 20.12 YOTA: на 4500, 2408, 500 рукопожатие проходит, а потом сервер молчит; жив только 1701 (первым в
                    # warp/endpoints.txt). Адреса перебираются лишь без рукопожатия — здесь один шаг к следующему, потом брак
                    WARP_EP_NOTR=1; WARP_FAILS=0
                    log "WARP: $WARP_CUR — через $WARP_EP_CUR рукопожатие есть, трафика нет ($(warp_hs_note)), пробую ${WARP_EP_Q%% *}"
                    warp_ep_next
                elif [ $WARP_FAILS -ge 3 ]; then
                    log "WARP: $WARP_CUR — нет трафика через туннель ($(warp_hs_note)), беру следующий"
                    warp_mark_bad "$WARP_CUR"; warp_down; warp_set_state off ""
                fi
            fi ;;
        up)
            if warp_fx_on && ! kill -0 "$WARP_FX_PID" 2>/dev/null; then
                n=$(warp_fx_err); warp_down "Firefox VPN завершился${n:+: $n}"; warp_set_state off ""; return 0
            fi
            if [ "$WARP_CT_STEP" -ge 2 ] && ! kill -0 "$WARP_CT_PID" 2>/dev/null; then
                warp_ct_fail "ретранслятор завершился"; return 0
            fi
            if [ "$WARP_CT_STEP" = 4 ] && ! kill -0 "$WARP_FX_PID" 2>/dev/null; then
                n=$(warp_fx_err); warp_ct_fail "Firefox VPN завершился${n:+: $n}"; return 0
            fi
            # процесс умер (или интерфейс снесли) — сразу на перезапуск, без проверок
            if { [ -n "$WARP_PID" ] && ! kill -0 "$WARP_PID" 2>/dev/null; } || [ ! -d /sys/class/net/$WARP_IF ]; then
                n=$(tail -1 "$WARP_RUN.log" 2>/dev/null | cut -c1-120)
                log "WARP: туннель пропал${n:+ ($n)}, перезапуск"
                # второй раз подряд падает сразу после подъёма — не крутить
                # его по кругу каждые 2 с (одно падение — просто перезапуск)
                if [ $((now - WARP_TS)) -lt 60 ]; then
                    [ "$WARP_CRASH" = "$WARP_CUR" ] && warp_mark_bad "$WARP_CUR"
                    WARP_CRASH="$WARP_CUR"
                else
                    WARP_CRASH=""
                fi
                warp_down; warp_set_state off ""; return 0
            fi
            warp_routes_reconcile
            warp_chain_reconcile
            warp_tg6_reconcile
            [ $((now - WARP_CHECK_TS)) -lt $WARP_CHECK_SECS ] && return 0
            WARP_CHECK_TS=$now
            rx0=$(cat /sys/class/net/$WARP_IF/statistics/rx_bytes 2>/dev/null)
            WARP_LOC=""
            if { warp_probe && WARP_BUSY_TS=0 && WARP_BUSY_OVER=0; } || warp_rx_busy "$rx0"; then
                if [ $WARP_FAILS -gt 0 ] || [ "$WARP_NONET" = 1 ]; then
                    log "WARP: $WARP_CUR снова отвечает"
                    # свой сервер падал вместе с WARP и набрал паузу (до 30 мин) — одна попытка сразу (26.12: связь уже была, а он ждал 2 мин).
                    # Саму паузу не сбрасываю: у мёртвого сервера каждый сбой WARP давал бы по три подъёма, а они стоят цикла демона
                    [ "$WARP_CH_STATE" = fail ] && WARP_CH_RETRY_TS=0
                fi
                WARP_FAILS=0; WARP_NETCHG=0; WARP_NONET=0
                WARP_MQ_SAME=0
                [ -n "$WARP_CT_HELD" ] && [ "$WARP_CT_HELD" != "$(warp_ct_ses)" ] && WARP_CT_SKIP=0
                if [ "$WARP_CT_STEP" = 2 ]; then   # из Firefox VPN обратно на прямой путь (ниже)
                    # ответа нет, но данные идут — может быть, хвост из Firefox VPN: проверить ещё раз сразу
                    [ -n "$WARP_LOC" ] || { WARP_CHECK_TS=0; return 0; }
                    warp_ct_probed || return 0
                    WARP_TS=$now; phone_status_refresh
                elif [ "$WARP_CT_STEP" -ge 3 ]; then
                    if [ -n "$WARP_LOC" ] && [ "$WARP_LOC" != "$WARP_CT_LOC" ]; then
                        warp_ct_fail "туннель переподключился, выход $WARP_LOC вместо $WARP_CT_LOC"
                        return 0
                    fi
                    [ $((now - WARP_TS)) -ge 600 ] && WARP_CT_N=0
                    # новая сеть (WARP_CT_INFX сброшен) — сразу, прежняя — через WARP_CT_WAIT. Открыт — туннель не рвётся; молчит — 40–70 с, и снова в Firefox VPN
                    # Простой — до 1 МБ за проверку: на 13T с раздачей один фон 200–400 КБ в минуту, с 64 КБ возврат не наступал (29.12)
                    n="$WARP_CT_TX"; WARP_CT_TX=$(cat /sys/class/net/$WARP_IF/statistics/tx_bytes 2>/dev/null)
                    if [ "$WARP_CT_STEP" = 4 ] && { [ "$WARP_CT_INFX" = 0 ] || [ $((now - WARP_TS)) -ge "$WARP_CT_WAIT" ]; } && \
                       [ -n "$WARP_MQ_RX" ] && [ -n "$rx0" ] && [ $((rx0 - WARP_MQ_RX)) -lt 1048576 ] && \
                       [ -n "$n" ] && [ -n "$WARP_CT_TX" ] && [ $((WARP_CT_TX - n)) -lt 1048576 ]; then
                        log "WARP: страна $WARP_CT_LOC — туннель простаивает, пробую прямой путь"
                        WARP_CT_INFX=1; WARP_CT_STEP=2; WARP_MQ_RX=""; WARP_CHECK_TS=0
                        kill -USR1 "$WARP_CT_PID" 2>/dev/null
                        return 0
                    fi
                elif warp_ct_want && [ "$now" -ge "$WARP_CT_SKIP" ] && [ -n "$WARP_MQ_RX" ] && [ -n "$rx0" ] && \
                     [ $((rx0 - WARP_MQ_RX)) -lt 65536 ]; then
                    log "WARP: туннель простаивает — пробую снова получить страну $WARP_COUNTRY"
                    WARP_MQ_RX=""; WARP_MQ_IDX=0; WARP_MQ_RU=0; warp_ct_reset
                    warp_down "нужна страна $WARP_COUNTRY"; warp_set_state off ""
                    return 0
                fi
                warp_hist_tick "$now"
                warp_cap_tick "$now" "$rx0" || return 0
                # MASQUE на запасном варианте давно (WARP_MQ_BACK) и туннель простаивает (за проверку меньше 64 КБ) —
                # снова выбранный: иначе он держался бы на запасном до смены сети, «Применить» или перезапуска
                if [ "$WARP_CUR" = "$WARP_MQ_NAME" ] && [ "$WARP_MQ_IDX" -gt 0 ] && [ $((now - WARP_TS)) -ge "$WARP_MQ_BACK" ] && \
                   [ -n "$WARP_MQ_RX" ] && [ -n "$rx0" ] && [ $((rx0 - WARP_MQ_RX)) -lt 65536 ]; then
                    log "WARP: MASQUE на запасном варианте ($WARP_MQ_VIA) $(( (now - WARP_TS) / 60 )) мин, туннель простаивает — пробую снова выбранный"
                    WARP_MQ_IDX=0; WARP_MQ_RX=""
                    warp_down "MASQUE снова с выбранного варианта"; warp_set_state off ""
                    return 0
                fi
                WARP_MQ_RX="$rx0"
                # Cloudflare перевёл на другую площадку (роуминг, маршруты) — в лог
                # и в статус; на российскую посреди работы — только предупредить
                [ -n "$WARP_LOC" ] && [ "$WARP_LOC" != "$WARP_LOC_UP" ] && { WARP_LOC_UP="$WARP_LOC"; phone_status_refresh; }
                if [ -n "$WARP_COLO" ] && [ "$WARP_COLO" != "$WARP_COLO_UP" ]; then
                    log "WARP: площадка сменилась: ${WARP_COLO_UP:-?} -> $WARP_COLO"
                    # MASQUE сам переподключился на российскую (06.12 13:24: YOTA -> DOM.ru, usque --always-reconnect —
                    # DME) — как при подъёме (WARP_MQ_RU): на этой сети AmneziaWG
                    if [ "$WARP_CUR" = "$WARP_MQ_NAME" ] && [ "$WARP_MQ_RU" = 0 ] && warp_colo_ru; then
                        WARP_MQ_RU=1
                        if [ -n "$(warp_conf_names)" ]; then
                            warp_down "MASQUE на российской площадке $WARP_COLO — на этой сети пробую AmneziaWG"
                            warp_set_state off ""
                            return 0
                        fi
                        WARP_MQ_RU=2
                    fi
                    [ "$WARP_CF" = 1 ] && warp_colo_ru && \
                        log "WARNING: WARP: российская площадка Cloudflare ($WARP_COLO) — Telegram и часть сайтов через WARP могут не открываться"
                    WARP_COLO_UP="$WARP_COLO"; phone_status_refresh
                fi
                warp_exit4_tick "$now" || return 0
                # Telegram DC2/DC4 через эту сессию — раз в WARP_TG_SECS, только в журнал. До 13.12 при мёртвых DC2/DC4
                # и живом DC1 AWG переподнимали (до 5 раз подряд): не лечит — 13.12 на HEL одно и то же у всех трёх
                # аккаунтов AWG и у MASQUE, волнами (19:26 мертвы, 19:5x живы), а каждое переподключение рвёт всё, что
                # идёт через WARP, и соединения Telegram к запасным узлам (юзер 4PDA, «весь трафик через WARP»: 15 из 15).
                # Telegram при мёртвых ДЦ сам уходит на запасные узлы (142.252.58/172.121.110/194.221.250.50) и DC5 —
                # через WARP живы (стенд 13.12, measurements/2026-12-13-tg-warp-hel). Со своим сервером после WARP
                # Telegram идёт через него; при «только свой сервер» (блок 2) через WARP он не идёт. MASQUE — не
                # проверяем: проверка в цикле демона (до 9 с curl), а на MASQUE мёртвый ДЦ приложение видит сразу
                # (соединение не встаёт); AWG-WARP подделывает рукопожатие на краю Cloudflare — запись пригодится
                if [ "$WARP_TELEGRAM" = 1 ] && [ "$WARP_CF" = 1 ] && [ "$WARP_CUR" != "$WARP_MQ_NAME" ] && \
                   [ "$WARP_CH_STATE" != up ] && [ "$WARP_BLK_LVL" != 2 ] && \
                   [ $((now - WARP_TG_TS)) -ge $WARP_TG_SECS ]; then
                    WARP_TG_TS=$now
                    warp_tg_dead; r=$?
                    if [ "$r" = 0 ]; then
                        [ "$WARP_TG_D" = 1 ] || log "WARP: $WARP_CUR — Telegram DC2/DC4 (Амстердам) через туннель молчат, DC1 отвечает — туннель не трогаю, Telegram пойдёт через запасные узлы"
                        WARP_TG_D=1
                    elif [ "$r" = 1 ]; then
                        [ "$WARP_TG_D" = 1 ] && log "WARP: Telegram DC2/DC4 через туннель снова отвечают"
                        WARP_TG_D=0
                    fi
                fi
            elif [ "$WARP_NETCHG" = 1 ]; then
                # сменилась сеть, а туннель молчит — сразу заново (хендшейк и
                # адрес для этой сети), не ждать 3 промаха (~30 с, лог 28.10:
                # Wi-Fi -> Wi-Fi без пропадания WAN). Конфиг не виноват
                WARP_NETCHG=0
                warp_down "сменилась сеть"; warp_set_state off ""
            elif [ "$ZAPRET_WL" = "1" ]; then
                # белый список: туннель молчит часами, а проверка каждые 10 с — это до 11 с
                # curl на круг демона. После трёх промахов подряд (как без списка: весной
                # при списке WARP жил, один промах — не повод) снимаем и пробуем раз в
                # WARP_WL_RETRY. Конфиг не бракуем
                WARP_FAILS=$((WARP_FAILS + 1))
                WARP_CHECK_TS=$((now - WARP_CHECK_SECS + 10))
                if [ $WARP_FAILS -ge 3 ]; then
                    log "WARP: $WARP_CUR не отвечает, у оператора белые списки — снимаю, повтор через $WARP_WL_RETRY с"
                    warp_down; WARP_RETRY_TS=$(( $(date +%s) + WARP_WL_RETRY )); warp_set_state fail "белые списки"
                else
                    log "WARP: $WARP_CUR не отвечает ($WARP_FAILS/3)"
                fi
            elif ! warp_uplink; then
                # мимо туннеля тоже тишина — конфиг не виноват: держим его,
                # проверяем чаще; оживёт сеть — «снова отвечает». Промахи — с нуля:
                # туннелю после возврата сети нужен новый хендшейк (тест: 1 промах).
                # 10 с — от конца проверок: они сами до 11 с (5 + 2×3), от now
                # следующая шла бы сразу, и цикл демона почти не выходил из curl
                WARP_CHECK_TS=$(( $(date +%s) - WARP_CHECK_SECS + 10 ))
                [ "$WARP_NONET" = 1 ] || log "WARP: $WARP_CUR не отвечает, но и напрямую сети нет — конфиг не меняю"
                WARP_NONET=1; WARP_FAILS=0
            else
                WARP_FAILS=$((WARP_FAILS + 1))
                # после сбоя — проверять чаще: 3 подряд ≈ полминуты
                WARP_CHECK_TS=$((now - WARP_CHECK_SECS + 10))
                log "WARP: $WARP_CUR не отвечает ($WARP_FAILS/3)"
                if [ "$WARP_CT_STEP" -ge 2 ]; then
                    [ "$WARP_CT_STEP" = 2 ] && WARP_CHECK_TS=0   # переход на прямой путь: молчит — скорее обратно
                    # заново через Firefox VPN; сменить порт на ходу нельзя — второй переезд соединение не переживает
                    [ $WARP_FAILS -ge 3 ] && warp_ct_fail "туннель не отвечает"
                    return 0
                fi
                # MASQUE: сначала то же самое заново (новое соединение QUIC, новый порт телефона), потом — следующий вариант
                if [ $WARP_FAILS -ge 3 ] && [ "$WARP_CUR" = "$WARP_MQ_NAME" ] && [ "$WARP_MQ_SAME" = 0 ]; then
                    WARP_MQ_SAME=1; WARP_MQ_RX=""
                    warp_down "не отвечает — MASQUE переподключаю на том же варианте"; warp_set_state off ""
                elif [ $WARP_FAILS -ge 3 ] && [ "$WARP_CUR" = "$WARP_MQ_NAME" ] && warp_mq_next; then
                    WARP_MQ_SAME=0; WARP_MQ_RX=""
                    warp_down "не отвечает — MASQUE пробую на следующем порту"; warp_set_state off ""
                elif [ $WARP_FAILS -ge 3 ]; then
                    warp_mark_bad "$WARP_CUR"; warp_down "не отвечает"; warp_set_state off ""
                fi
            fi ;;
    esac
}

# ============================================================================
# Что идёт в WARP. Новые соединения к адресам групп (Google, Telegram, домены
# из WARP_DOMAINS не на общих CDN) — от раздачи и (WARP_PHONE=1) от
# приложений телефона, плюс всё от приложений WARP_APPS:
#  - mangle OUTPUT/PREROUTING: NEW к адресу группы -> connmark WARP_MARK,
#    пакеты соединения с ним -> fwmark; ip rule «fwmark -> WARP_TABLE»;
#    уже открытые соединения не переезжают (иначе рвались бы посреди);
#  - nat MASQUERADE на warp0, FORWARD раздача <-> warp0 (до tetherctrl с его
#    DROP), MSS 1240 (MTU 1280; фиксированный, не clamp-to-pmtu — уроки);
#  - IPv6: NAT для v6 в ядре нет — v6 к адресам групп и v6 приложений
#    WARP_APPS телефону отбиваем, приложение уходит на v4 и в туннель.
# Только по адресам, которые принадлежат самим сервисам (урок 3.15).
# Root (uid 0: dnsproxy, сам amneziawg-go, проверки) — никогда.
# ============================================================================
WARP_MARK=0x20000000             # 0x08000000 — connmark сканера (zapret/scan.sh SCMARK)
WARP_MARK_PREF=2979
WARP_MSS=1240
CHAIN_WARP_OUT="VPN_WARP_OUT"     # mangle OUTPUT
CHAIN_WARP_PRE="VPN_WARP_PRE"     # mangle PREROUTING
CHAIN_WARP_DST="VPN_WARP_DST"     # адреса групп -> VPN_WARP_SET
CHAIN_WARP_SET="VPN_WARP_SET"     # connmark + fwmark
CHAIN_WARP_NAT="VPN_WARP_NAT"     # nat POSTROUTING
CHAIN_WARP_FWD="VPN_WARP_FWD"     # filter FORWARD
CHAIN_WARP_V6="VPN_WARP_V6"       # filter OUTPUT (v6): отбить
CHAIN_WARP_V6F="VPN_WARP_V6F"     # filter FORWARD (v6 раздачи): отбить
WARP_DOM_SECS=600                 # домены перерезолвить раз в 10 мин
WARP_RT_ON=0
WARP_RT_SIG=""                    # что стоит: группы|раздача|uid|адреса доменов
WARP_RT_GRP=""                    # группы из настроек при последней сборке
WARP_RT_DST=""                    # сети v4 при последней сборке (что закрыть при смене групп)
WARP_DOM_TS=0
WARP_DOM_IPS=""
WARP_DOM_LAST=""                  # адреса прошлого обновления (без накопления)
WARP_DOM_SKIP=0
WARP_APP_UIDS=""
WARP_APP_TS=0
WARP_ALL_X=""                     # «весь трафик»: uid мимо (warp_all_excl_uids), пересчёт вместе с WARP_APP_UIDS
WARP_RT_RU=0                      # российское — напрямую (ru_warp) при последней сборке
WARP_RT_ALL=""                    # «весь трафик» (телефон, раздача) при последней сборке — смена закрывает соединения

# Домен -> IPv4 через наш dnsproxy (те же ответы, что у клиентов); его нет —
# через 1.1.1.1. Свой разбор ответа: у busybox nslookup нет -port, dig нет.
warp_dq() {
    local d="${1%.}" q="" l srv=127.0.0.1 port="$DNSPROXY_PORT" r
    # жив, а не «бинарь есть»: остановленный (DNS_PHONE=0 без раздачи, не
    # поднялся) давал пустой ответ на все WARP_DOMAINS на 10 мин (ревью PR #19)
    [ -n "$port" ] && dnsproxy_alive || { srv=1.1.1.1; port=53; }
    for l in $(echo "$d" | tr '.' ' '); do q="$q$(printf '\\%03o' ${#l})$l"; done
    # shellcheck disable=SC2059
    r=$(printf "\\022\\064\\001\\000\\000\\001\\000\\000\\000\\000\\000\\000$q\\000\\000\\001\\000\\001" | \
        timeout 3 toybox nc -u -q 1 "$srv" "$port" 2>/dev/null | od -An -tu1 -v | \
        awk -v skip=$((12 + ${#d} + 2 + 4)) '{ for (i = 1; i <= NF; i++) b[n++] = $i }
            END { if (n < 12 || b[3] % 16 != 0) exit
                  # только секция ответов (ANCOUNT): A из Additional — не наши
                  an = b[6] * 256 + b[7]; i = skip
                  while (an-- > 0 && i + 10 < n) {
                      # имя: метки, затем ноль или ссылка (в т.ч. «метка + ссылка»)
                      while (i < n && b[i] != 0 && b[i] < 192) i += b[i] + 1
                      if (b[i] >= 192) i += 2; else i++
                      t = b[i] * 256 + b[i+1]; len = b[i+8] * 256 + b[i+9]; i += 10
                      if (t == 1 && len == 4) print b[i] "." b[i+1] "." b[i+2] "." b[i+3]
                      i += len
                  } }')
    [ -n "$r" ] && { echo "$r"; return 0; }
    # Android 8 (нет /apex): toybox nc не принимает эти ключи, у busybox nc нет UDP.
    # На новых пустой ответ — сбой DNS: обычный DNS мимо dnsproxy дал бы чужие адреса
    [ -d /apex ] && return 0
    # busybox nslookup умеет «сервер:порт» — тот же dnsproxy, что у приложений. 09.11 на MT6580
    # через 8.8.8.8 провайдер отдал 4pda.to 8.6.112.0/8.47.69.0, Chrome по DoH — 104.20.39.144:
    # правила Opera стояли не на тех адресах, 4pda шёл напрямую (451). Адреса — после «Name:»,
    # строки выше — сам сервер
    [ -n "$BUSYBOX" ] && timeout 4 "$BUSYBOX" nslookup "$d" "$srv:$port" 2>/dev/null | \
        sed -n '/^Name/,$ s/^Address[ 0-9]*: *\([0-9.]*\).*/\1/p' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'
}

# Адреса WARP_DOMAINS без общих CDN -> WARP_DOM_IPS (вместе с прошлым набором:
# ответы DNS скачут, открытое соединение не должно терять маршрут)
warp_domains_refresh() {
    local d ips="" out k=0 pids="" p
    WARP_DOM_TS=$(date +%s)
    [ -n "$WARP_DOMAINS" ] || { WARP_DOM_IPS=""; WARP_DOM_LAST=""; WARP_DOM_SKIP=0; return 0; }
    # параллельно: по ~1 с на запрос, 50 доменов подряд держали бы цикл минуту.
    # wait — по своим pid: у оболочки демона в фоне ещё amneziawg-go
    # ответы — в свой каталог (root, 700): в /data/local/tmp пишет и shell,
    # подложенный .dq99 увёл бы чужие адреса в WARP
    rm -f "$WARP_DIR"/.dq*
    for d in $WARP_DOMAINS; do warp_dq "$d" > "$WARP_DIR/.dq$k" 2>/dev/null & pids="$pids $!"; k=$((k + 1)); done
    # до конца, а не до сигнала: USR1 прерывает wait — недочитанные ответы (ревью PR #19)
    for p in $pids; do while kill -0 "$p" 2>/dev/null; do wait "$p" 2>/dev/null; done; done
    ips=$(cat "$WARP_DIR"/.dq* 2>/dev/null | tr '\n' ' '); rm -f "$WARP_DIR"/.dq*
    # с прошлым обновлением (ответы DNS скачут — открытое соединение не теряет
    # маршрут), но не со всеми прошлыми: адрес, ушедший другому, не копится
    out=$(echo $ips $WARP_DOM_LAST $WARP_DOM_LEARN | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort -u | \
        awk 'function n(s,  a) { split(s, a, "."); return ((a[1] * 256 + a[2]) * 256 + a[3]) * 256 + a[4] }
             FNR == NR { if ($1 ~ /^[0-9]/) { split($1, c, "/"); lo[k] = n(c[1]); sz[k] = 2 ^ (32 - c[2]); k++ } next }
             { v = n($1); for (j = 0; j < k; j++) if (v >= lo[j] && v < lo[j] + sz[j]) { skip++; next }; print }
             END { print "skip " skip + 0 }' k=0 "$MODULE_DIR/warp/cdn-ipv4.txt" -)
    WARP_DOM_LAST="$ips"
    WARP_DOM_SKIP=$(echo "$out" | sed -n 's/^skip //p')
    WARP_DOM_IPS=$(echo "$out" | grep -v '^skip ' | tr '\n' ' ')
    WARP_DOM_IPS=${WARP_DOM_IPS% }
    # на следующий старт (warp_domains_load)
    [ -n "$WARP_DOM_IPS" ] && printf '%s\n%s\n' "$WARP_DOMAINS" "$WARP_DOM_IPS" > "$WARP_DIR/.dom"
}
# Старт демона: DNS ещё нет, и до первого обновления (~10 с) адресов сайтов в разметке не было — раздача стучалась к Proton
# напрямую (27.12: 31 SYN, имя режет warp_sni_apply). Берём прошлые, если список сайтов тот же
warp_domains_load() {
    local d a
    [ -n "$WARP_DOMAINS" ] && [ -z "$WARP_DOM_IPS" ] && [ -f "$WARP_DIR/.dom" ] || return 0
    { read -r d; read -r a; } < "$WARP_DIR/.dom"
    [ "$d" = "$WARP_DOMAINS" ] || return 0
    case "$a" in ''|*[!0-9.\ ]*) return 0 ;; esac
    WARP_DOM_IPS="$a"; WARP_DOM_LAST="$a"
}

# Клиенты Telegram. При WARP_TELEGRAM (и WARP_PHONE) — в WARP целиком, как
# WARP_APPS: когда основные серверы отвечают плохо, Telegram берёт конфиг
# через DoH (dns.google, Cloudflare) и уходит на запасные узлы на чужих
# хостингах (iNet, Vodafone; порты 443/5448/7909/9941) — их нет в сетях
# Telegram, а напрямую их режет ТСПУ (27.10: TCP не устанавливается, через
# WARP — 80–110 мс). По сетям в WARP шли только основные, и Telegram висел на
# «Соединение…»; целиком — без отвалов. Сети Telegram остаются для раздачи и
# для клиентов, которых фильтрует AdGuard (его соединения — от его uid).
WARP_TG_PKGS="org.telegram.messenger org.telegram.messenger.web org.telegram.messenger.beta org.thunderdog.challegram org.telegram.plus tw.nekomimi.nekogram xyz.nextalone.nagram com.exteragram.messenger uz.unnarsx.cherrygram org.forkgram.messenger it.octogram.android"
warp_tg_pkgs() {   # установленные клиенты Telegram, если они идут в WARP целиком
    local p
    [ "$WARP_TELEGRAM" = "1" ] && [ "$WARP_PHONE" = "1" ] || return 0
    pkg_with_clones $WARP_TG_PKGS
}

# Приложение VPN Tether (app/): в сеть ходит только его окно входа Mozilla для Firefox VPN. 23.12 YOTA: скрипты страницы
# (cdn.accounts.firefox.com, 34.128.179.33, Google Cloud) напрямую молчат и с обходом 0 из 3, через WARP 3 из 3 — белый экран.
# 27.12: свой профиль nfqws2 (lib/zapret.sh) открывает их и без WARP — с обходом для телефона приложение идёт напрямую: лёг WARP,
# а при WARP_STRICT 1/2 это запрет, — в аккаунт Firefox VPN всё равно можно войти. Обхода нет — по-прежнему через WARP
WARP_FX_PKGS="io.github.jagkubarev.vpntether io.github.jagkubarev.vpntether.debug"

warp_app_uids() {
    local p u out="" fx="$WARP_FX_PKGS"
    [ "$ZAPRET_ENABLE" = 1 ] && [ "$ZAPRET_PHONE" = 1 ] && fx=""
    for p in $WARP_APPS $(warp_tg_pkgs) $fx; do
        u=$(pkg_uid "$p")
        case "$u" in ''|*[!0-9]*) continue ;; esac
        [ "$u" -ge 10000 ] || continue
        case " $out " in *" $u "*) ;; *) out="$out $u" ;; esac
    done
    echo "${out# }"
}

# «Весь трафик» (WARP_ALL_PHONE, OPERA_ALL_PHONE): uid мимо — VPN-клиенты и «мимо обхода» (zapret_vpn_uids) и
# WARP_ALL_EXCL (банки, Госуслуги: зарубежный адрес им не нравится)
warp_all_excl_uids() {
    local p u out
    out=$(zapret_vpn_uids)
    for p in $WARP_ALL_EXCL; do
        u=$(pkg_uid "$p")
        case "$u" in ''|*[!0-9]*) continue ;; esac
        out="$out $u"
    done
    echo $out | tr ' ' '\n' | grep -E '^[0-9]+$' | sort -un | tr '\n' ' '
}

# только при «весь трафик телефона»: иначе список не нужен, а его смена (VPN-клиенты) пересобирала бы правила (ревью 28.11)
warp_all_x() { [ "$WARP_ALL_PHONE" = 1 ] && warp_all_excl_uids; }

# Адреса групп по строке: google/telegram из файлов, домены
warp_dst4() {   # \r — на случай списка, сохранённого в Windows (iptables-restore его не примет)
    local a
    # сервисы Google без Google Cloud (goog.json минус cloud.json): на GCP — чужие сайты
    [ "$WARP_GOOGLE" = "1" ] && tr -d '\r' < "$MODULE_DIR/warp/google-ipv4.txt" 2>/dev/null | grep -E '^[0-9]+\.'
    [ "$WARP_TELEGRAM" = "1" ] && tr -d '\r' < "$MODULE_DIR/warp/telegram.txt" 2>/dev/null | grep -E '^[0-9]+\.'
    for a in $WARP_DOM_IPS; do echo "$a/32"; done
}
warp_dst6() {
    [ "$WARP_GOOGLE" = "1" ] && tr -d '\r' < "$MODULE_DIR/warp/google-ipv6.txt" 2>/dev/null | grep -E '^[0-9a-f]+:'
    [ "$WARP_TELEGRAM" = "1" ] && tr -d '\r' < "$MODULE_DIR/warp/telegram.txt" 2>/dev/null | grep -E '^[0-9a-f]+:'
}

# Путь к адресам групп сменился (маршруты WARP встали или сняты) — старые
# соединения телефона к ним мертвы: через Cloudflare началась новая сессия
# или источник стал другим. Telegram замечал это только по своему таймауту и
# минутами висел на «Соединение…» (27.10; так же в AmneziaWG и WG Tunnel).
# Закрываем их сокеты (ss -K, как отбой мёртвых серверов YouTube) —
# приложения переподключаются сразу и уже новым путём. Сокеты самого телефона
# (соединения раздачи живут на клиенте), и только при WARP_PHONE=1: иначе путь
# у телефона не менялся, а рвать ему Google (FCM, поиск) — урок 25.10. По uid
# ss не фильтрует: закроются и сокеты root/системы к этим адресам — они просто
# переподключатся. Установленные и висящие на SYN (блок по IP: SYN глушится,
# а NAT у соединения уже назначен мимо туннеля). Один ss на все сети.
# Приложения целиком (WARP_APPS, клиенты Telegram) ходят и мимо сетей групп (у Telegram — запасные узлы):
# их сокеты — по uid, при любой смене пути, кроме смены групп ($3 = «-»). 26.11 на 13T: соединения Telegram,
# открытые через голый WARP, так и шли через него после подъёма своего сервера (~80 пакетов за минуту)
warp_kill_sockets() {   # причина [сети — по умолчанию все сети групп] [- — без приложений]
    local f="" m n=0 k=0 nets="${2-$(warp_dst4)}"
    command -v ss >/dev/null 2>&1 || return 0
    # весь трафик телефона через WARP: путь сменился у всех приложений — их сокеты (uid ≥ 10000, кроме мимо и
    # WARP_KILL_KEEP). Смена групп («-») и Telegram мимо своего сервера — как обычно, по сетям
    if [ "$WARP_ALL_PHONE" = 1 ] && [ "$3" != "-" ]; then
        # «мимо» — их сокеты к сетям групп (группы у них идут в WARP). По одному ss -K на сокет: сотни соединений —
        # секунды, поэтому в фоне — цикл демона не ждёт (ревью 28.11)
        [ "$WARP_PHONE" = "1" ] && for m in $nets; do f="$f${f:+ or }dst $m"; done
        (
            n=$(warp_kill_each "" "" "$WARP_ALL_X $WARP_KILL_KEEP" 10000)
            [ -n "$f" ] && [ -n "$WARP_ALL_X" ] && k=$(warp_kill_each "( $f )" "$WARP_ALL_X" "$WARP_KILL_KEEP")
            [ "$((${n:-0} + ${k:-0}))" -gt 0 ] && log_bg "WARP: закрыто соединений приложений телефона (весь трафик через WARP): ${n:-0}$([ "${k:-0}" -gt 0 ] && echo ", из «мимо» к сетям групп: $k") ($1) — переподключатся сразу"
        ) < /dev/null > /dev/null 2>&1 &
        return 0
    fi
    if [ "$WARP_PHONE" = "1" ]; then
        for m in $nets; do f="$f${f:+ or }dst $m"; done
        # shellcheck disable=SC2086
        if [ -n "$f" ] && [ -n "$WARP_KILL_KEEP" ]; then
            # смена своего сервера: у приложений мимо него путь не менялся — по одному, кроме их uid
            n=$(warp_kill_each "( $f )" "" "$WARP_KILL_KEEP")
        elif [ -n "$f" ]; then
            n=$(ss -K -tn state established state syn-sent "( $f )" 2>/dev/null | awk 'NR > 1' | grep -c .)
        fi
    fi
    [ "$3" = "-" ] || k=$(warp_kill_app_sockets)
    [ "$((${n:-0} + ${k:-0}))" -gt 0 ] && log "WARP: закрыто соединений телефона к адресам из WARP: ${n:-0}$([ "${k:-0}" -gt 0 ] && echo ", приложений целиком: $k") ($1) — приложения переподключатся сразу"
    return 0
}

# Сокеты приложений целиком (uid из WARP_APP_UIDS, кроме WARP_KILL_KEEP — мимо своего сервера при его смене).
# Печатает, сколько закрыто
warp_kill_app_sockets() {
    local u="" k
    for k in $WARP_APP_UIDS; do case " $WARP_KILL_KEEP " in *" $k "*) ;; *) u="$u $k" ;; esac; done
    [ -n "$u" ] && command -v ss >/dev/null 2>&1 || { echo 0; return 0; }
    warp_kill_each "" "${u# }" ""
}

# Сокеты по одному: ss -K по uid не фильтрует, но показывает его (-e). Фильтр ss (пусто — все), только эти uid
# (пусто — любые), кроме этих uid. Печатает, сколько закрыто
warp_kill_each() {   # "фильтр" "только uid" "кроме uid" [uid от — только приложения, без сокетов к самому телефону]
    local l lp p a n=0 ru=""
    command -v ss >/dev/null 2>&1 || { echo 0; return 0; }
    # «весь трафик», а российское — напрямую: у этих соединений путь не менялся
    [ "${4:-0}" -gt 0 ] && ru_warp && ru=$(ru_direct_dsts)
    # два состояния — с колонкой State: $4 свой адрес, $5 чужой; фильтр — словами (ss их склеит)
    # shellcheck disable=SC2086
    for l in $(ss -tne state established state syn-sent $1 2>/dev/null | awk -v o=" $2 " -v x=" $3 " -v m="${4:-0}" -v r=" $ru " 'NR > 1 {
            u = "-"; for (i = 6; i <= NF; i++) if ($i ~ /^uid:/) { u = substr($i, 5); break }
            if (m > 0 && (u == "-" || u + 0 < m || $5 ~ /^(127\.|\[::1\]|\[::ffff:127\.)/)) next
            if (r != "  ") { d = $5; sub(/:[0-9]+$/, "", d); gsub(/[][]|::ffff:/, "", d); if (index(r, " " d " ")) next }
            if ((o == "  " || index(o, " " u " ")) && !index(x, " " u " ")) print $4 "|" $5 }'); do
        lp=${l%%"|"*}; p=${l#*"|"}
        a=${p%:*}; a=${a#[}; a=${a%]}
        # сокет Java-приложения — v6 с адресом v4 внутри ([::ffff:31.13.72.34]); «::ffff:…» ss не разбирает («does not
        # look like a port») и не закрывал ничего, а по голому v4 такой сокет находит (18.12: Facebook, push Google и
        # Яндекс Музыка остались мимо WARP после «весь трафик телефона», закрылись только 7 сокетов с чистым v4)
        a=${a#::ffff:}
        ss -K -tn state established state syn-sent dst "$a" dport = ":${p##*:}" sport = ":${lp##*:}" 2>/dev/null | \
            awk 'NR > 1' | grep -q . && n=$((n + 1))
    done
    echo $n
}

# AWG (WireGuard у Cloudflare) сам отвечает на SYN за любой адрес, даже несуществующий, и за закрытый порт; запрос
# подтверждает он же, а данных нет. Стенд 21.12 (YOTA, HEL): 203.0.113.7:443, 8.8.8.8:81, DC2 Telegram 149.154.167.51 —
# connect за 0,09 с, bytes_acked 128, ни одного сегмента данных за 6 с; через MASQUE и напрямую такие не соединяются.
# Telegram на таком адресе ждал свой тайм-аут, а не брал следующий. Сокеты приложений телефона к сетям Telegram:
# запрос ушёл и подтверждён, от сервера ни байта и ни одного ACK дольше WARP_TG_SILENT с — закрыть (ss -K), клиент сразу переподключится.
# Только движок AWG; раздача — нет (её соединения живут на клиенте). Живой ДЦ отвечает за 1 RTT (~0,2 с через WARP)
warp_tg_silent() {
    [ "$WARP_STATE" = up ] && [ -n "$WARP_CUR" ] && [ "$WARP_CUR" != "$WARP_MQ_NAME" ] || return 0
    { [ "$WARP_TELEGRAM" = 1 ] && [ "$WARP_PHONE" = 1 ]; } || [ "$WARP_ALL_PHONE" = 1 ] || return 0
    command -v ss >/dev/null 2>&1 || return 0
    local l lp p a m now
    if [ -z "$WARP_TG_SIL_F" ]; then
        for m in $(tr -d '\r' < "$MODULE_DIR/warp/telegram.txt" 2>/dev/null | grep -E '^[0-9a-f][0-9a-f.:]*/[0-9]+$'); do
            WARP_TG_SIL_F="$WARP_TG_SIL_F${WARP_TG_SIL_F:+ or }dst $m"
        done
        [ -n "$WARP_TG_SIL_F" ] || WARP_TG_SIL_F="-"
    fi
    [ "$WARP_TG_SIL_F" = "-" ] && return 0
    # одно состояние — без колонки State: $3 свой адрес, $4 чужой; сведения (-i, -e) — следующей строкой
    # shellcheck disable=SC2086
    for l in $(ss -tnie state established "( $WARP_TG_SIL_F )" 2>/dev/null | awk -v t="$((WARP_TG_SILENT * 1000))" '
        $1 ~ /^[0-9]+$/ { lp = $3; pp = $4; u = 0; for (i = 5; i <= NF; i++) if ($i ~ /^uid:/) u = substr($i, 5) + 0; next }
        lp != "" { ac = 0; rv = 0; ds = 0; lr = 0; la = 0
            for (i = 1; i <= NF; i++) {
                if ($i ~ /^bytes_acked:/) ac = substr($i, 13) + 0
                else if ($i ~ /^bytes_received:/) rv = substr($i, 16) + 0
                else if ($i ~ /^data_segs_in:/) ds = substr($i, 14) + 0
                else if ($i ~ /^lastrcv:/) lr = substr($i, 9) + 0
                else if ($i ~ /^lastack:/) la = substr($i, 9) + 0
                else if ($i ~ /^uid:/) u = substr($i, 5) + 0
            }
            # и подтверждений давно нет: подставной Cloudflare подтверждает запрос один раз, а у отправки файла
            # (сервер отвечает после всего куска, 512 КБ — секунды на медленном канале) ACK идут всё время (ревью 21.12)
            if (u >= 10000 && ac > 0 && rv == 0 && ds == 0 && lr >= t && la >= t) print lp "|" pp
            lp = "" }'); do
        # «|» в кавычках: без них mksh понимает его в шаблоне как «или» (демон — busybox sh, но и вручную под /system/bin/sh)
        lp=${l%%"|"*}; p=${l#*"|"}
        a=${p%:*}; a=${a#[}; a=${a%]}; a=${a#::ffff:}
        ss -K -tn state established dst "$a" dport = ":${p##*:}" sport = ":${lp##*:}" 2>/dev/null | \
            awk 'NR > 1' | grep -q . && WARP_TG_SIL_N=$((WARP_TG_SIL_N + 1))
    done
    [ "$WARP_TG_SIL_N" -gt 0 ] || return 0
    now=$(date +%s)
    # не чаще раза в 5 мин: Telegram ходит на мёртвый ДЦ каждые несколько секунд
    [ $((now - WARP_TG_SIL_TS)) -ge 300 ] || return 0
    log "WARP (AWG): закрыто молчащих соединений Telegram: $WARP_TG_SIL_N (Cloudflare принял соединение, сервер не ответил за ${WARP_TG_SILENT} с)"
    WARP_TG_SIL_N=0; WARP_TG_SIL_TS=$now
}

# Соединения, открытые до разметки WARP (старт демона): метка ставится только новым соединениям, и такие
# шли бы мимо WARP, пока не закроются. Раздача (WARP_TETHER=1) к сетям групп — записи conntrack без метки WARP
# с её подсетей (следующий пакет заведёт новую, уже с меткой: клиент переподключится через WARP или упрётся в
# блок); сокеты телефона — warp_kill_sockets (по WARP_PHONE, и приложений целиком). То, что идёт мимо WARP
# намеренно (раздача при WARP_TETHER=0, root и система), не трогаем. «ct» — только conntrack (второй вызов на
# старте: сокеты телефона к тому времени уже переподключились с меткой, рвать их снова незачем)
warp_drop_unmarked() {   # причина [ct] [ифейсы раздачи — по умолчанию LAST_TETHER_IFACES]
    local i s m c n=0 ifs="${3-$LAST_TETHER_IFACES}" nets mk="0/$WARP_MARK"
    if [ -n "$CONNTRACK_BIN" ] && { [ "$WARP_TETHER" = 1 ] || [ "$WARP_ALL_TETHER" = 1 ]; }; then
        # весь трафик раздачи — все записи без метки, не только к сетям групп («-» — без -d)
        nets=$(warp_dst4); [ "$WARP_ALL_TETHER" = 1 ] && nets="-"
        # российское напрямую — намеренно, его не сбрасываем
        [ "$nets" = "-" ] && ru_warp && mk="0/$RU_MASK"
        for i in $ifs; do
            s=$($ip -4 addr show dev "$i" 2>/dev/null | awk '/inet / { print $2; exit }')
            [ -n "$s" ] || continue
            for m in $nets; do
                # shellcheck disable=SC2046
                c=$($CONNTRACK_BIN -D -s "$s" $([ "$m" != "-" ] && echo "-d $m") --mark "$mk" 2>&1 | sed -n 's/.* \([0-9][0-9]*\) flow entries.*/\1/p')
                n=$((n + ${c:-0}))
            done
        done
    fi
    [ "$n" -gt 0 ] && log "WARP: сброшено соединений раздачи без разметки ($1): $n — переподключатся уже через WARP"
    [ "$2" = ct ] || warp_kill_sockets "$1"
    return 0
}

# Соединения раздачи к этим сетям — заново: путь сменился (свой сервер <-> WARP), а NAT старых записан на прежний
# туннель, и клиент висел бы до своего тайм-аута. Печатает, сколько сброшено
warp_drop_tether_ct() {   # сети
    local i s m c n=0
    if [ -n "$CONNTRACK_BIN" ]; then
        for i in $LAST_TETHER_IFACES; do
            s=$($ip -4 addr show dev "$i" 2>/dev/null | awk '/inet / { print $2; exit }')
            [ -n "$s" ] || continue
            for m in $1; do
                c=$($CONNTRACK_BIN -D -s "$s" -d "$m" 2>&1 | sed -n 's/.* \([0-9][0-9]*\) flow entries.*/\1/p')
                n=$((n + ${c:-0}))
            done
        done
    fi
    echo $n
}

# Старт демона (service.sh): блок и разметку WARP — сразу, а не в первом круге цикла (~15 с: сеть, DNS, обход).
# Иначе в это окно то, что идёт в WARP, уходило оператору напрямую, а открытые тогда соединения так и оставались
# без метки: 26.11 на 13T за перезапуск ~100 пакетов к сетям Telegram через оператора (телефон и раздача) и ещё
# ~50 после подъёма своего сервера. Только при «Если выход не работает» = блок (WARP_STRICT 1/2): при 0 без
# туннеля размеченное и так идёт напрямую. Вызов 1 — до настройки сети: телефон и раздача (её ифейсы — discovery:
# при перезапуске старая разметка снесена, и до вызова 2 клиенты шли бы мимо — 26.11 ~19 пакетов), без адресов
# доменов (DNS ещё нет); вызов 2 (аргумент 1) — после apply_state: домены и ифейсы, как их увидел apply_state
warp_start_need() {
    [ "$WARP_ENABLE" = 1 ] && [ "$WARP_STRICT" -ge 1 ] 2>/dev/null || return 1
    [ -n "$AWG_BIN" ] && [ -n "$AWG_GO_BIN" ] || return 1
    ! vpn_up_now
}
warp_start_block() {   # [1 — второй вызов]
    local tif
    warp_start_need || return 0
    if [ "$1" = 1 ]; then
        [ "$WARP_RT_ON" = 1 ] || return 0
        warp_routes_reconcile
        warp_drop_unmarked "старт демона, раздача" ct
        return 0
    else
        WARP_APP_UIDS=$(warp_app_uids); WARP_ALL_X=$(warp_all_x); WARP_APP_TS=$(date +%s)
        tif=""; { [ "$WARP_TETHER" = 1 ] || [ "$WARP_ALL_TETHER" = 1 ]; } && tif=$(get_active_tether_ifaces)
        warp_block_set "$WARP_STRICT"
        warp_domains_load
        warp_routes_apply "$tif" || return 0
        # подпись пустая — первый же reconcile пересоберёт с раздачей и доменами; группы — как сейчас
        WARP_RT_SIG=""; WARP_RT_DST=$(warp_dst4); WARP_RT_GRP="$WARP_GOOGLE$WARP_TELEGRAM$WARP_PHONE|$WARP_DOMAINS"
        WARP_RT_ALL="$WARP_ALL_PHONE$WARP_ALL_TETHER"; WARP_RT_RU=0; ru_warp && WARP_RT_RU=1
    fi
    warp_drop_unmarked "${2:-старт демона}" "" "$tif"
}
# VPN пропал (apply_state — первый же промах и перед переходом «напрямую»): при WARP_STRICT 1/2 запрет и разметку ставим сразу,
# до снятия kill-switch, а не в warp_reconcile после пересборки. 27.12, 13T с Incy: приложения из WARP 12 с ходили оператору
# напрямую, раздача — 2 с
warp_vpn_lost() {
    [ "$WARP_RT_ON" = 1 ] || warp_start_block 0 "VPN выключился"
}

# Новый адрес сайта из WARP_DOMAINS (27.12). Адреса узнаём раз в 10 мин, а DNS отдаёт их по одному и меняет: account.proton.me —
# 185.70.42.36, которого в списке не было, и до обновления раздача шла к нему мимо своего сервера каждым соединением. При
# WARP_STRICT 1/2 узнаём сайт по имени в ClientHello (целиком, с длиной: «x.com» не ловит «netflix.com»): соединение без метки
# WARP — RST и бит в connmark, адрес по биту берёт warp_sni_learn (≤ круга), повтор идёт уже в туннель (27.12: через 3–16 с). Не видит QUIC и ECH.
# Адрес из общих CDN в WARP не ведём (warp_domains_refresh) — пропускаем, как раньше
CHAIN_WARP_SNI="VPN_WARP_SNI"
CHAIN_WARP_SNO="VPN_WARP_SNO"      # OUTPUT: то же + RST приложениям (owner в цепочку под FORWARD ядро не пускает)
WARP_SNI_BIT=0x00100000
WARP_DOM_LEARN=""       # адреса, узнанные по имени; до перезапуска демона или смены списка сайтов, не больше 64
WARP_SNI_ON=0
warp_sni_off() {
    local c _n
    _n=0; while [ $_n -lt 8 ] && $iptables -D FORWARD -p tcp --dport 443 -j "$CHAIN_WARP_SNI" 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -D OUTPUT -p tcp --dport 443 -j "$CHAIN_WARP_SNO" 2>/dev/null; do _n=$((_n + 1)); done
    for c in "$CHAIN_WARP_SNO" "$CHAIN_WARP_SNI"; do $iptables -F "$c" 2>/dev/null; $iptables -X "$c" 2>/dev/null; done
    WARP_SNI_ON=0
}
warp_sni_hook_top() {   # выше «ESTABLISHED → ACCEPT», как yt_rst_hook_top
    [ "$WARP_SNI_ON" = 1 ] || return 0
    $iptables -D FORWARD -p tcp --dport 443 -j "$CHAIN_WARP_SNI" 2>/dev/null
    $iptables -I FORWARD 1 -p tcp --dport 443 -j "$CHAIN_WARP_SNI" 2>/dev/null
}
warp_sni_apply() {   # ифейсы раздачи
    local d i rs c="$CHAIN_WARP_SNI"
    [ -n "$ZAPRET_CAPS" ] || zapret_caps
    if ! [ "$WARP_STRICT" -ge 1 ] 2>/dev/null || [ -z "$WARP_DOMAINS" ] || [ -z "$CONNTRACK_BIN" ] || ! zapret_cap str || ! zapret_cap cb; then
        [ "$WARP_SNI_ON" = 1 ] && warp_sni_off
        return 0
    fi
    rs=$(
        echo "*filter"; echo ":$c - [0:0]"; echo ":$CHAIN_WARP_SNO - [0:0]"
        echo "-A $c -m connmark --mark $WARP_MARK/$WARP_MARK -j RETURN"
        echo "-A $c -o tun+ -j RETURN"; echo "-A $c -o lo -j RETURN"
        for d in $WARP_DOMAINS; do
            [ ${#d} -le 100 ] || continue
            echo "-A $c -m connbytes --connbytes 1:6 --connbytes-mode packets --connbytes-dir original -m string --hex-string \"|00$(printf '%04x' ${#d})|$d\" --algo bm -j CONNMARK --set-xmark $WARP_SNI_BIT/$WARP_SNI_BIT"
        done
        echo "-A $c -m connmark ! --mark $WARP_SNI_BIT/$WARP_SNI_BIT -j RETURN"
        # общий CDN — снять бит: в WARP не пойдёт, и RST ни к чему (у CloudFront адреса меняются без конца)
        grep -E '^[0-9.]+/[0-9]+' "$MODULE_DIR/warp/cdn-ipv4.txt" | tr -d '\r' | while read -r i d; do echo "-A $c -d $i -j CONNMARK --set-xmark 0x0/$WARP_SNI_BIT"; done
        # раздача — если она в WARP; телефон — приложения (root и система ходят мимо WARP и так)
        for i in $1; do echo "-A $c -i $i -p tcp -m connmark --mark $WARP_SNI_BIT/$WARP_SNI_BIT -j REJECT --reject-with tcp-reset"; done
        echo "-A $CHAIN_WARP_SNO -j $c"
        [ "$WARP_PHONE" = 1 ] && echo "-A $CHAIN_WARP_SNO -p tcp -m owner --uid-owner 10000-4294967294 -m connmark --mark $WARP_SNI_BIT/$WARP_SNI_BIT -j REJECT --reject-with tcp-reset"
        echo COMMIT
    )
    if ! printf '%s\n' "$rs" | ${iptables%% *}-restore -w 2 --noflush 2>/dev/null && ! printf '%s\n' "$rs" | ${iptables%% *}-restore --noflush 2>/dev/null; then
        log "WARNING: WARP: правила «сайт по имени» не встали — новый адрес сайта из списка до 10 мин пойдёт напрямую"
        warp_sni_off; return 0
    fi
    WARP_SNI_ON=1
    warp_sni_hook_top
    $iptables -C OUTPUT -p tcp --dport 443 -j "$CHAIN_WARP_SNO" 2>/dev/null || $iptables -I OUTPUT 1 -p tcp --dport 443 -j "$CHAIN_WARP_SNO" 2>/dev/null
}
warp_sni_learn() {
    local a new=""
    [ "$WARP_SNI_ON" = 1 ] || return 0
    # conntrack — только когда правило RST сработало: таблица большая
    { $iptables -L "$CHAIN_WARP_SNI" -nvx; $iptables -L "$CHAIN_WARP_SNO" -nvx; } 2>/dev/null | awk '/REJECT/ { n += $1 } END { exit !n }' || return 0
    $iptables -Z "$CHAIN_WARP_SNI" 2>/dev/null; $iptables -Z "$CHAIN_WARP_SNO" 2>/dev/null
    for a in $($CONNTRACK_BIN -L -p tcp --dport 443 --mark $WARP_SNI_BIT/$WARP_SNI_BIT 2>/dev/null | sed -n 's/^[^=]*src=[^ ]* dst=\([0-9.]*\) .*/\1/p' | sort -u); do
        case " $WARP_DOM_LEARN " in *" $a "*) ;; *) new="$new $a" ;; esac
    done
    [ -n "$new" ] || return 0
    WARP_DOM_LEARN=$(echo $WARP_DOM_LEARN $new | tr ' ' '\n' | tail -n 64 | tr '\n' ' ')
    warp_domains_refresh
    WARP_RT_SIG=""      # пересобрать сейчас же
    log "WARP: у сайтов из списка новые адреса (узнаны по имени):$new — теперь через туннель"
}

warp_routes_off() {   # [force] — снять, даже если по флагу не стоят
    local t c _n
    [ "$WARP_RT_ON" = "1" ] || [ "$1" = "force" ] || return 0
    warp_tg6_off "маршруты WARP сняты" "$1"
    $ip rule del fwmark $WARP_MARK/$WARP_MARK lookup $WARP_TABLE pref $WARP_MARK_PREF 2>/dev/null
    for t in "$iptables" "$ip6tables"; do
        _n=0; while [ $_n -lt 8 ] && $t -t mangle -D OUTPUT -j "$CHAIN_WARP_OUT" 2>/dev/null; do _n=$((_n + 1)); done
        _n=0; while [ $_n -lt 8 ] && $t -t mangle -D PREROUTING -j "$CHAIN_WARP_PRE" 2>/dev/null; do _n=$((_n + 1)); done
        # VPN_WARP_YT — видеосерверы в WARP до 15.11: после обновления без перезагрузки осталась бы сиротой
        for c in "$CHAIN_WARP_OUT" "$CHAIN_WARP_PRE" "$CHAIN_WARP_DST" "$CHAIN_WARP_SET" VPN_WARP_YT; do
            $t -t mangle -F "$c" 2>/dev/null; $t -t mangle -X "$c" 2>/dev/null
        done
        $t -t mangle -D POSTROUTING -o $WARP_IF -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss $WARP_MSS 2>/dev/null
        $t -t mangle -D PREROUTING -i $WARP_IF -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss $WARP_MSS 2>/dev/null
    done
    _n=0; while [ $_n -lt 8 ] && $iptables -t nat -D POSTROUTING -j "$CHAIN_WARP_NAT" 2>/dev/null; do _n=$((_n + 1)); done
    $iptables -t nat -F "$CHAIN_WARP_NAT" 2>/dev/null; $iptables -t nat -X "$CHAIN_WARP_NAT" 2>/dev/null
    _n=0; while [ $_n -lt 8 ] && $iptables -D FORWARD -j "$CHAIN_WARP_FWD" 2>/dev/null; do _n=$((_n + 1)); done
    $iptables -F "$CHAIN_WARP_FWD" 2>/dev/null; $iptables -X "$CHAIN_WARP_FWD" 2>/dev/null
    _n=0; while [ $_n -lt 8 ] && $ip6tables -D OUTPUT -j "$CHAIN_WARP_V6" 2>/dev/null; do _n=$((_n + 1)); done
    $ip6tables -F "$CHAIN_WARP_V6" 2>/dev/null; $ip6tables -X "$CHAIN_WARP_V6" 2>/dev/null
    _n=0; while [ $_n -lt 8 ] && $ip6tables -D FORWARD -j "$CHAIN_WARP_V6F" 2>/dev/null; do _n=$((_n + 1)); done
    $ip6tables -F "$CHAIN_WARP_V6F" 2>/dev/null; $ip6tables -X "$CHAIN_WARP_V6F" 2>/dev/null
    warp_sni_off
    if [ "$WARP_RT_ON" = "1" ]; then
        log "WARP: маршруты в туннель сняты"
        # соединения после сноса туннеля идут мимо со старым NAT и молча висят до
        # тайм-аута приложения. 08.11: переподключения из-за Telegram DC2/DC4 — 5 раз за 2 мин
        warp_kill_sockets "туннель снят" "$(warp_dst4)"
    fi
    WARP_RT_ON=0; WARP_RT_SIG=""
}

warp_routes_apply() {   # ифейсы раздачи
    local tif="$1" uids="$WARP_APP_UIDS" f="$WARP_DIR/.rules" c i u m n4 n6 what="" ru=0
    ru_warp && { ru=1; ru_chain; }
    # mangle v4: адреса групп одним iptables-restore (~150 правил за раз)
    {
        echo "*mangle"
        for c in "$CHAIN_WARP_OUT" "$CHAIN_WARP_PRE" "$CHAIN_WARP_DST" "$CHAIN_WARP_SET"; do echo ":$c - [0:0]"; done
        echo "-A $CHAIN_WARP_SET -j CONNMARK --set-xmark $WARP_MARK/$WARP_MARK"
        echo "-A $CHAIN_WARP_SET -j MARK --set-xmark $WARP_MARK/$WARP_MARK"
        warp_dst4 | while read -r m; do echo "-A $CHAIN_WARP_DST -d $m -j $CHAIN_WARP_SET"; done
        # соединение уже в WARP -> метка каждому пакету; новое -> по адресу.
        # В PREROUTING — только со стороны раздачи: ответы из warp0 с той же
        # connmark иначе получили бы метку и ушли обратно в туннель
        # к локальным сетям (раздача: ICMP «frag needed» клиенту по его соединению с connmark) — не в туннель
        echo "-A $CHAIN_WARP_OUT -d 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10 -j RETURN"
        echo "-A $CHAIN_WARP_OUT -m connmark --mark $WARP_MARK/$WARP_MARK -j MARK --set-xmark $WARP_MARK/$WARP_MARK"
        echo "-A $CHAIN_WARP_OUT -m connmark --mark $WARP_MARK/$WARP_MARK -j RETURN"
        echo "-A $CHAIN_WARP_OUT -o lo -j RETURN"
        # хвост закрытого соединения: сокета уже нет (uid не узнать), а запись conntrack ядро 13T стирает, едва придёт встречный FIN, —
        # повторные FIN шли оператору напрямую, мимо WARP (27.12). Без записи и без сокета такой пакет никому не нужен
        echo "-A $CHAIN_WARP_OUT -p tcp ! --syn -m conntrack --ctstate NEW,INVALID -m owner ! --socket-exists -j DROP"
        # TCP напрямую мёртв (warp_td_check): DoH dnsproxy — root с группой DNSPROXY_GID, только TCP — через WARP.
        # uid 0 обязателен: usque (MASQUE) — uid 1000 с той же группой, его в туннель нельзя
        [ "$WARP_TD" = 1 ] && [ -n "$DNSPROXY_GID" ] && \
            echo "-A $CHAIN_WARP_OUT -p tcp -m owner --uid-owner 0 --gid-owner $DNSPROXY_GID -j $CHAIN_WARP_SET"
        # root и системные uid (проверки связи NetworkMonitor, DoT netd) — мимо:
        # сбой WARP не должен выглядеть для Android как «сеть без интернета»
        echo "-A $CHAIN_WARP_OUT -m owner --uid-owner 0-9999 -j RETURN"
        echo "-A $CHAIN_WARP_OUT -m conntrack ! --ctstate NEW -j RETURN"
        for u in $uids; do echo "-A $CHAIN_WARP_OUT -m owner --uid-owner $u -j $CHAIN_WARP_SET"; done
        [ "$WARP_PHONE" = "1" ] && echo "-A $CHAIN_WARP_OUT -j $CHAIN_WARP_DST"
        # весь трафик телефона: после групп (у «мимо» группы остаются) — всё остальное приложений
        if [ "$WARP_ALL_PHONE" = 1 ]; then
            for u in $WARP_ALL_X; do echo "-A $CHAIN_WARP_OUT -m owner --uid-owner $u -j RETURN"; done
            if [ $ru = 1 ]; then   # российские адреса — напрямую (lib/ru.sh); приложения и группы выше главнее
                echo "-A $CHAIN_WARP_OUT -m connmark ! --mark $WARP_MARK/$WARP_MARK -j $CHAIN_RU"
                echo "-A $CHAIN_WARP_OUT -m connmark --mark $RU_CTMARK/$RU_CTMARK -j RETURN"
            fi
            echo "-A $CHAIN_WARP_OUT -j $CHAIN_WARP_SET"
        fi
        for i in $tif; do
            echo "-A $CHAIN_WARP_PRE -i $i -m connmark --mark $WARP_MARK/$WARP_MARK -j MARK --set-xmark $WARP_MARK/$WARP_MARK"
            if [ "$WARP_ALL_TETHER" = 1 ]; then
                # весь трафик раздачи: кроме локальных сетей (DNS и WebUI телефона, локалка клиента)
                echo "-A $CHAIN_WARP_PRE -i $i -d 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10 -j RETURN"
                if [ $ru = 1 ]; then   # группы — в WARP, даже если адрес российский; остальное российское — напрямую
                    [ "$WARP_TETHER" = 1 ] && echo "-A $CHAIN_WARP_PRE -i $i -m conntrack --ctstate NEW -j $CHAIN_WARP_DST"
                    echo "-A $CHAIN_WARP_PRE -i $i -m conntrack --ctstate NEW -m connmark ! --mark $WARP_MARK/$WARP_MARK -j $CHAIN_RU"
                    echo "-A $CHAIN_WARP_PRE -i $i -m connmark --mark $RU_CTMARK/$RU_CTMARK -j RETURN"
                fi
                echo "-A $CHAIN_WARP_PRE -i $i -m conntrack --ctstate NEW -j $CHAIN_WARP_SET"
            else
                echo "-A $CHAIN_WARP_PRE -i $i -m conntrack --ctstate NEW -j $CHAIN_WARP_DST"
            fi
        done
        echo "COMMIT"
    } > "$f"
    if ! ${iptables%% *}-restore -w 2 --noflush < "$f" 2>>"$WARP_RUN.log" && \
       ! ${iptables%% *}-restore --noflush < "$f" 2>>"$WARP_RUN.log"; then
        log "WARNING: WARP: правила маршрутов не встали ($(tail -1 "$WARP_RUN.log" | cut -c1-120))"
        rm -f "$f"; warp_routes_off force; return 1
    fi
    rm -f "$f"
    # первой, как у Opera: чужая цепочка с NFQUEUE в конце таблицы не должна съедать метку WARP
    $iptables -t mangle -C OUTPUT -j "$CHAIN_WARP_OUT" 2>/dev/null || $iptables -t mangle -I OUTPUT 1 -j "$CHAIN_WARP_OUT"
    $iptables -t mangle -C PREROUTING -j "$CHAIN_WARP_PRE" 2>/dev/null || $iptables -t mangle -A PREROUTING -j "$CHAIN_WARP_PRE"
    $ip rule del fwmark $WARP_MARK/$WARP_MARK lookup $WARP_TABLE pref $WARP_MARK_PREF 2>/dev/null
    $ip rule add fwmark $WARP_MARK/$WARP_MARK lookup $WARP_TABLE pref $WARP_MARK_PREF
    # NAT и FORWARD
    $iptables -t nat -N "$CHAIN_WARP_NAT" 2>/dev/null; $iptables -t nat -F "$CHAIN_WARP_NAT"
    # warp+ — и warp0, и свой сервер после WARP (warp1, WARP_CHAIN)
    $iptables -t nat -A "$CHAIN_WARP_NAT" -o warp+ -j MASQUERADE
    $iptables -t nat -C POSTROUTING -j "$CHAIN_WARP_NAT" 2>/dev/null || $iptables -t nat -I POSTROUTING 1 -j "$CHAIN_WARP_NAT"
    $iptables -N "$CHAIN_WARP_FWD" 2>/dev/null; $iptables -F "$CHAIN_WARP_FWD"
    for i in $tif; do
        $iptables -A "$CHAIN_WARP_FWD" -i "$i" -o warp+ -j ACCEPT
        $iptables -A "$CHAIN_WARP_FWD" -i warp+ -o "$i" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    done
    $iptables -C FORWARD -j "$CHAIN_WARP_FWD" 2>/dev/null || $iptables -I FORWARD 1 -j "$CHAIN_WARP_FWD"
    # MSS: туда и обратно (SYN-ACK к телефону и клиентам)
    $iptables -t mangle -C POSTROUTING -o $WARP_IF -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss $WARP_MSS 2>/dev/null || \
        $iptables -t mangle -I POSTROUTING 1 -o $WARP_IF -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss $WARP_MSS
    $iptables -t mangle -C PREROUTING -i $WARP_IF -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss $WARP_MSS 2>/dev/null || \
        $iptables -t mangle -I PREROUTING 1 -i $WARP_IF -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss $WARP_MSS
    # IPv6 телефона: отбить (tcp — RST, остальное — недоступен), уйдёт на v4
    $ip6tables -N "$CHAIN_WARP_V6" 2>/dev/null; $ip6tables -F "$CHAIN_WARP_V6"
    # TCP напрямую мёртв (warp_td_check): DoH dnsproxy по IPv6 шёл бы мимо WARP (метка — только v4) — RST, dnsproxy
    # сразу возьмёт IPv4-адрес сервера. До «система мимо»: dnsproxy — root
    [ "$WARP_TD" = 1 ] && [ -n "$DNSPROXY_GID" ] && \
        $ip6tables -A "$CHAIN_WARP_V6" -p tcp ! -o lo -m owner --uid-owner 0 --gid-owner "$DNSPROXY_GID" -j REJECT --reject-with tcp-reset
    $ip6tables -A "$CHAIN_WARP_V6" -m owner --uid-owner 0-9999 -j RETURN
    {
        for u in $uids; do echo "-m owner --uid-owner $u"; done
        [ "$WARP_PHONE" = "1" ] && warp_dst6 | while read -r m; do echo "-d $m"; done
    } | while read -r m; do
        $ip6tables -A "$CHAIN_WARP_V6" $m -p tcp -j REJECT --reject-with tcp-reset
        $ip6tables -A "$CHAIN_WARP_V6" $m -j REJECT --reject-with icmp6-adm-prohibited
    done
    if [ "$WARP_ALL_PHONE" = 1 ]; then
        # весь трафик телефона: v6 приложений — отбить целиком (кроме самого телефона и локальных), уйдут на v4
        $ip6tables -A "$CHAIN_WARP_V6" -o lo -j RETURN
        $ip6tables -A "$CHAIN_WARP_V6" -d fe80::/10,fc00::/7,ff00::/8 -j RETURN
        for u in $WARP_ALL_X; do $ip6tables -A "$CHAIN_WARP_V6" -m owner --uid-owner "$u" -j RETURN; done
        $ip6tables -A "$CHAIN_WARP_V6" -p tcp -j REJECT --reject-with tcp-reset
        $ip6tables -A "$CHAIN_WARP_V6" -j REJECT --reject-with icmp6-adm-prohibited
    fi
    $ip6tables -C OUTPUT -j "$CHAIN_WARP_V6" 2>/dev/null || $ip6tables -I OUTPUT 1 -j "$CHAIN_WARP_V6"
    # v6 клиентов раздачи к адресам групп — тоже отбить (Windows идёт на v6 первым)
    $ip6tables -N "$CHAIN_WARP_V6F" 2>/dev/null; $ip6tables -F "$CHAIN_WARP_V6F"
    for i in $tif; do
        if [ "$WARP_ALL_TETHER" = 1 ]; then
            $ip6tables -A "$CHAIN_WARP_V6F" -i "$i" -d fe80::/10,fc00::/7,ff00::/8 -j RETURN
            $ip6tables -A "$CHAIN_WARP_V6F" -i "$i" -p tcp -j REJECT --reject-with tcp-reset
            $ip6tables -A "$CHAIN_WARP_V6F" -i "$i" -j REJECT --reject-with icmp6-adm-prohibited
            continue
        fi
        warp_dst6 | while read -r m; do
            $ip6tables -A "$CHAIN_WARP_V6F" -i "$i" -d "$m" -p tcp -j REJECT --reject-with tcp-reset
            $ip6tables -A "$CHAIN_WARP_V6F" -i "$i" -d "$m" -j REJECT --reject-with icmp6-adm-prohibited
        done
    done
    $ip6tables -C FORWARD -j "$CHAIN_WARP_V6F" 2>/dev/null || $ip6tables -I FORWARD 1 -j "$CHAIN_WARP_V6F"
    n4=$(warp_dst4 | grep -c .); n6=$(warp_dst6 | grep -c .)
    [ "$WARP_GOOGLE" = 1 ] && what="$what Google,"
    [ "$WARP_TELEGRAM" = 1 ] && what="$what Telegram,"
    [ -n "$WARP_DOMAINS" ] && what="$what домены ($(echo $WARP_DOM_IPS | wc -w) адр.$([ "${WARP_DOM_SKIP:-0}" -gt 0 ] && echo ", общий CDN мимо: $WARP_DOM_SKIP")),"
    m=$(warp_tg_pkgs | tr '\n' ' '); m=${m% }
    [ -n "$m" ] && what="$what клиенты Telegram целиком ($m),"
    [ -n "$WARP_APPS" ] && what="$what приложения $WARP_APPS,"
    [ -n "$m$WARP_APPS" ] && what="$what uid ${uids:-не установлены},"
    [ "$WARP_ALL_PHONE" = 1 ] && what="$what весь трафик приложений телефона (мимо uid: ${WARP_ALL_X:-нет}),"
    [ "$WARP_ALL_TETHER" = 1 ] && [ -n "$tif" ] && what="$what весь трафик раздачи,"
    [ $ru = 1 ] && what="$what кроме российских адресов,"
    [ "$WARP_TD" = 1 ] && what="$what DoH (TCP напрямую мёртв),"
    WARP_RT_ON=1
    warp_sni_apply "$tif"
    log "WARP: в туннель —${what:- ничего,} $n4 сетей v4, v6 отбито: $n6; для:$([ "$WARP_PHONE" = 1 ] && echo ' телефона')${tif:+ раздачи [$tif]}"
    [ $ru = 1 ] && ru_load
    return 0
}

# «Весь трафик» сменился: телефон — сокеты всех приложений (кроме мимо), раздача — все её записи conntrack
# (метка ставится только новым соединениям: без этого старые шли бы прежним путём до своего конца)
warp_all_moved() {
    local m=0 c i s mk x
    # раздача: включили — только записи без метки WARP (что уже шло в WARP по группам и локальное, не трогаем),
    # выключили — только с меткой (ревью 28.11: сбрасывалось всё, рвались и звонки Telegram через WARP)
    if [ "${WARP_RT_ALL#?}" != "$WARP_ALL_TETHER" ] && [ -n "$CONNTRACK_BIN" ]; then
        if [ "$WARP_ALL_TETHER" = 1 ]; then mk="0/$WARP_MARK"; else mk="$WARP_MARK/$WARP_MARK"; fi
        for i in $LAST_TETHER_IFACES; do
            s=$($ip -4 addr show dev "$i" 2>/dev/null | awk '/inet / { print $2; exit }')
            [ -n "$s" ] || continue
            c=$($CONNTRACK_BIN -D -s "$s" --mark "$mk" 2>&1 | sed -n 's/.* \([0-9][0-9]*\) flow entries.*/\1/p')
            m=$((m + ${c:-0}))
        done
    fi
    log "WARP: весь трафик — телефон: $([ "$WARP_ALL_PHONE" = 1 ] && echo да || echo нет), раздача: $([ "$WARP_ALL_TETHER" = 1 ] && echo да || echo нет); сброшено соединений раздачи: $m — переподключатся новым путём"
    # телефон — в фоне (сотни сокетов по одному); «мимо» — заново: при выключении WARP_ALL_X уже пуст
    if [ "${WARP_RT_ALL%?}" != "$WARP_ALL_PHONE" ]; then
        x=$(warp_all_excl_uids)
        ( c=$(warp_kill_each "" "" "$x" 10000)
          [ "${c:-0}" -gt 0 ] && log_bg "WARP: весь трафик телефона $([ "$WARP_ALL_PHONE" = 1 ] && echo включён || echo выключен) — закрыто соединений приложений: $c"
        ) < /dev/null > /dev/null 2>&1 &
    fi
}

# Приложения со своим выходом (WARP_APPS и клиенты Telegram целиком в WARP, OPERA_APPS) — мимо AdGuard: его root-прокси перенаправляет их TCP к себе (nat ADGUARD_OUTPUT), а наружу соединяется уже от своего uid —
# метки по uid приложения на нём нет, и трафик шёл напрямую, а не в WARP/Firefox VPN (фильтрацию для них в AdGuard
# приходилось выключать руками). RETURN в начало его цепочек nat и filter (там его REJECT QUIC), v4 и v6 — пока выход
# стоит. DNS (порт 53) — по-прежнему через AdGuard: реклама по DNS у этих приложений режется. «Весь трафик» (WARP_ALL_*,
# OPERA_ALL_*) — нет: это был бы AdGuard выключенный для всех. «Мимо своего сервера» (WARP_CHAIN_SKIP) — только если
# приложение и так целиком в WARP: у того, что идёт в WARP лишь по адресам групп, AdGuard не фильтровал бы ничего (ревью
# 19.12). «Мимо обхода» (ZAPRET_EXCL_APPS), пока обход телефона работает — тоже: через AdGuard их трафик шёл в обход от
# его uid и RETURN по uid приложения в VPN_ZAPRET не срабатывал (19.12, MAX: 0 пакетов через AdGuard, 11 мимо); uid < 10000
# — нет (RETURN системе = AdGuard выключен для неё, и в VPN_ZAPRET их нет, как в zapret_vpn_uids). AdGuard пересоздаёт
# цепочки — сверка раз в 30 с. Первый вызов подбирает наши правила прошлого запуска (вид
# «! --dport 53 … -j RETURN», у самого AdGuard таких нет — 19.12): демон, убитый без выхода, оставил бы их навсегда
ADG_APPS_ON=""          # uid, у которых наши RETURN стоят
ADG_APPS_TS=0
adg_apps_sync() {   # [off]
    local want="" u t tb now p
    now=$(date +%s)
    if [ "$ADG_APPS_TS" = 0 ]; then   # первый вызов: хвост прошлого запуска
        ADG_APPS_ON=$(for t in "$iptables" "$ip6tables"; do for tb in nat filter; do
                $t -t $tb -S ADGUARD_OUTPUT 2>/dev/null
            done; done | sed -n 's/.*! --dport 53 -m owner --uid-owner \([0-9]*\) -j RETURN$/\1/p' | sort -un | tr '\n' ' ')
        ADG_APPS_ON="${ADG_APPS_ON% }"
    fi
    if [ "$1" != off ]; then
        [ "$WARP_RT_ON" = 1 ] && want="$WARP_APP_UIDS"
        [ -n "$OPERA_RULES_SIG" ] && want="$want $OPERA_APP_UIDS"
        if [ "$ZAPRET_STATE" = on ] && [ "$ZAPRET_PHONE" = 1 ]; then
            for p in $ZAPRET_EXCL_APPS; do
                u=$(pkg_uid "$p"); case "$u" in ''|*[!0-9]*) continue ;; esac
                [ "$u" -ge 10000 ] && want="$want $u"
            done
        fi
        want=$(echo $want | tr ' ' '\n' | grep -E '^[0-9]+$' | sort -un | tr '\n' ' '); want="${want% }"
        [ -z "$want$ADG_APPS_ON" ] && { ADG_APPS_TS=$now; return 0; }
        [ "$want" = "$ADG_APPS_ON" ] && [ $((now - ADG_APPS_TS)) -lt 30 ] && return 0
    elif [ -z "$ADG_APPS_ON" ]; then ADG_APPS_TS=$now; return 0
    fi
    ADG_APPS_TS=$now
    for t in "$iptables" "$ip6tables"; do
        [ -n "$t" ] || continue
        for tb in nat filter; do
            $t -t $tb -L ADGUARD_OUTPUT -n >/dev/null 2>&1 || continue
            for u in $ADG_APPS_ON; do
                case " $want " in *" $u "*) continue ;; esac
                $t -t $tb -D ADGUARD_OUTPUT -p tcp ! --dport 53 -m owner --uid-owner "$u" -j RETURN 2>/dev/null
                $t -t $tb -D ADGUARD_OUTPUT -p udp ! --dport 53 -m owner --uid-owner "$u" -j RETURN 2>/dev/null
            done
            for u in $want; do
                $t -t $tb -C ADGUARD_OUTPUT -p tcp ! --dport 53 -m owner --uid-owner "$u" -j RETURN 2>/dev/null || \
                    $t -t $tb -I ADGUARD_OUTPUT 1 -p tcp ! --dport 53 -m owner --uid-owner "$u" -j RETURN 2>/dev/null
                $t -t $tb -C ADGUARD_OUTPUT -p udp ! --dport 53 -m owner --uid-owner "$u" -j RETURN 2>/dev/null || \
                    $t -t $tb -I ADGUARD_OUTPUT 1 -p udp ! --dport 53 -m owner --uid-owner "$u" -j RETURN 2>/dev/null
            done
        done
    done
    if [ "$want" != "$ADG_APPS_ON" ] && $iptables -t nat -L ADGUARD_OUTPUT -n >/dev/null 2>&1; then
        if [ -n "$want" ]; then log "AdGuard: приложения с выходом через WARP/Firefox VPN и «мимо обхода» — мимо его фильтрации (DNS — через него; uid: $want)"
        else log "AdGuard: приложения WARP/Firefox VPN и «мимо обхода» снова через его фильтрацию"; fi
    fi
    ADG_APPS_ON="$want"
}

# Из цикла, пока туннель поднят: пересобрать, если что-то поменялось
warp_routes_reconcile() {
    local now sig tif ru=0
    now=$(date +%s)
    ru_warp && ru=1
    warp_sni_learn
    [ $((now - WARP_DOM_TS)) -ge $WARP_DOM_SECS ] && warp_domains_refresh
    if [ $((now - WARP_APP_TS)) -ge 30 ]; then WARP_APP_UIDS=$(warp_app_uids); WARP_ALL_X=$(warp_all_x); WARP_APP_TS=$now; fi
    tif="$LAST_TETHER_IFACES"
    # WARP_TETHER=0 — раздаче без WARP: нет ифейсов — нет правил клиентов
    # (PREROUTING, FORWARD, v6); телефон — по WARP_PHONE, как раньше. Весь трафик раздачи — ифейсы нужны
    [ "$WARP_TETHER" = "1" ] || [ "$WARP_ALL_TETHER" = "1" ] || tif=""
    sig="$WARP_GOOGLE$WARP_TELEGRAM$WARP_PHONE|$tif|$WARP_APP_UIDS|$WARP_DOM_IPS|$WARP_ALL_PHONE$WARP_ALL_TETHER$WARP_TD$ru|$WARP_ALL_X"
    # netd мог перетряхнуть цепочки — проверяем, что хук на месте
    [ "$WARP_RT_ON" = "1" ] && [ "$sig" = "$WARP_RT_SIG" ] && \
        $iptables -t mangle -C OUTPUT -j "$CHAIN_WARP_OUT" 2>/dev/null && \
        $iptables -C FORWARD -j "$CHAIN_WARP_FWD" 2>/dev/null && return 0
    local was="$WARP_RT_ON" grp="$WARP_GOOGLE$WARP_TELEGRAM$WARP_PHONE|$WARP_DOMAINS" old new
    old="$WARP_RT_DST"
    warp_routes_apply "$tif" && WARP_RT_SIG="$sig"
    [ "$WARP_RT_ON" = "1" ] || return 0
    new=$(warp_dst4); WARP_RT_DST="$new"
    # маршруты встали впервые — старые соединения шли мимо. Сменились группы
    # при поднятом туннеле (Telegram/Google/домены в настройках; не адреса
    # доменов — те обновляются раз в 10 мин, и не раздача/uid) — путь сменился
    # только у сетей, что добавились или ушли: их и закрываем
    if [ "$was" != "1" ]; then warp_kill_sockets "$([ "$WARP_STATE" = up ] && echo 'туннель поднят' || echo 'блок: разметка без туннеля')"
        # весь трафик раздачи: открытое без туннеля (WARP_STRICT=0 — напрямую) так и шло бы мимо до своего конца
        [ "$WARP_ALL_TETHER" = 1 ] && warp_drop_unmarked "маршруты WARP встали" ct
    elif [ -n "$WARP_RT_GRP" ] && [ "$grp" != "$WARP_RT_GRP" ]; then
        warp_kill_sockets "сменились группы" "$(printf '%s\n%s\n' "$old" "$new" | grep . | sort | uniq -u)" -
    fi
    # «весь трафик» включили или выключили при поднятых маршрутах — открытое раньше шло другим путём
    [ "$was" = "1" ] && [ -n "$WARP_RT_ALL" ] && [ "$WARP_RT_ALL" != "$WARP_ALL_PHONE$WARP_ALL_TETHER" ] && warp_all_moved
    # российское снова в туннель (переключатель или режим WARP_TD) — открытое напрямую закрыть
    [ "$was" = "1" ] && [ "$WARP_RT_RU" = 1 ] && [ $ru = 0 ] && { [ "$WARP_ALL_PHONE" = 1 ] || [ "$WARP_ALL_TETHER" = 1 ]; } && \
        log "WARP: российские адреса снова в туннеле — сброшено прямых соединений: $(ru_drop_direct)"
    WARP_RT_GRP="$grp"; WARP_RT_ALL="$WARP_ALL_PHONE$WARP_ALL_TETHER"; WARP_RT_RU=$ru
    return 0
}

# ============================================================================
# Telegram по IPv6 через WARP на российской площадке (03.12, Wi-Fi DOM.ru, WARP DME). Там Cloudflare режет
# Telegram по IPv4, а IPv6 тех же ДЦ (DC1–DC5) проходит. Приложение само IPv6 не пробует, пока есть IPv4: по его
# коду (getIpStrategy) — только без IPv4 или при «странном» IPv4 192.0.0.x (clat); IPv6 Telegram модуль к тому же
# отбивал (VPN_WARP_V6). Замеры на 13T:
#  - IPv6 Telegram -> WARP_TABLE и адрес 192.0.0.x на warp0: заработал, но через ~2 мин — попытки по IPv4 ждали
#    тайм-аута;
#  - и RST на IPv4 к ДЦ: данные на 5–6 с, медиа 5–20 МБ на соединение. RST и на ретрансляторы (172.121.110.x
#    и др.) — нельзя: приложение долбило 194.221.250.50 без паузы, ~5000 попыток в секунду; без них — 111 за 3 мин;
#  - перезапуск приложения не нужен: включили при работающем — IPv6 через 5 с.
# Только клиенты Telegram, идущие в WARP целиком (warp_tg_pkgs), только сети Telegram и только пока площадка
# российская: на других IPv4 через WARP жив. Со своим сервером после WARP Telegram идёт через него — не трогаем,
# кроме «Telegram мимо своего сервера». Адрес — вне 192.0.0.0/29 (его берёт clat) и scope host: источником для
# трафика через warp0 не станет, а приложение его видит.
# ============================================================================
WARP_TG6_PREF=2969            # uid клиента Telegram + сеть Telegram v6 -> WARP_TABLE (раньше netd)
WARP_TG6_ADDR=192.0.0.200
CHAIN_WARP_TG4="VPN_WARP_TG4" # filter OUTPUT: RST на IPv4 к ДЦ Telegram
WARP_TG6_ON=""                # uid, для которых стоит; пусто — снято
WARP_TG6_UIDS=""              # кому нужно по последнему расчёту
WARP_TG6_TS=0                 # расчёт — раз в 30 с (uid меняются при переустановке)
WARP_TG6_BROKEN=0             # ядро не приняло правило по uid — до перезапуска демона не пробуем
# Подмена порта (05.12): часть аккаунтов Telegram крутит IPv6 ДЦ на портах ретрансляторов (7909, 5448 …), ДЦ отвечает
# только на 443/80 — до 443 доходило через ~3 мин. NAT v6 в ядре нет: свой nfqws2 (vt_tg6port в vpn-tether.lua)
# меняет порт на 443 и обратно. Исходящие — raw OUTPUT (до conntrack), входящие с 443 — mangle INPUT (после).
WARP_TG6P_QNUM=206
WARP_TG6P_PID_FILE=/data/local/tmp/vpn_tether_tg6p.pid
WARP_TG6P_LOG=/data/local/tmp/vpn_tether_tg6p.log
CHAIN_WARP_TG6P="VPN_WARP_TG6P"     # raw OUTPUT (v6): в очередь исходящие Telegram к его сетям
CHAIN_WARP_TG6PI="VPN_WARP_TG6PI"   # mangle INPUT (v6): в очередь ответы его сетей с 443
WARP_TG6P_FAIL=0                    # 1 — не встала (до снятия режима не пробуем)
WARP_TG6P_DIED=0                    # сколько раз nfqws2 умирал после старта за время режима (3 — бросаем: FAIL)

warp_tg6_nets() { tr -d '\r' < "$MODULE_DIR/warp/telegram.txt" 2>/dev/null | grep -E '^[0-9a-f]+:'; }
# IPv4 ДЦ — строки до ретрансляторов: на них RST нельзя (см. выше)
warp_tg_dc4() { tr -d '\r' < "$MODULE_DIR/warp/telegram.txt" 2>/dev/null | sed '/Ретранслятор/q' | grep -E '^[0-9]+\.'; }

# Telegram этого uid идёт в голый WARP, а не через свой сервер после WARP
warp_tg6_bare() {
    [ -n "$WARP_CHAIN" ] || return 0
    # сам ключ, а не warp_chain_skip_tg: та на российской площадке — 0 (раздача через сервер), а IPv6 телефона
    # (правило 2969 по uid, раньше цепочки) идёт в голый WARP и без uid в WARP_CHAIN_SKIP (ревью 05.12)
    [ "$WARP_CHAIN_SKIP_TG" = 1 ] && [ "$WARP_TELEGRAM" = 1 ] && return 0
    case " $WARP_CH_SKIP_UIDS " in *" $1 "*) return 0 ;; esac
    # свой сервер не поднят: при «только свой сервер» (блок 2) Telegram упирается в запрет — так и должно быть
    [ "$WARP_CH_STATE" != up ] && [ "$WARP_BLK_LVL" != 2 ]
}

warp_tg6_want() {   # uid клиентов Telegram, которым нужен IPv6 через WARP; пусто — не нужен
    local p u out=""
    # площадка работающего туннеля (WARP_COLO_UP), а не последней проверки: неудачная проверка обнуляет WARP_COLO —
    # режим снимался «площадка ?» и через полминуты ставился снова, Telegram дважды рвали (05.12 21:34, DOM.ru, DME)
    [ "$WARP_RT_ON" = 1 ] && [ "$WARP_CF" = 1 ] || return 0
    case "$WARP_RU_COLOS" in *" $WARP_COLO_UP "*) ;; *) return 0 ;; esac
    $ip -6 addr show dev $WARP_IF scope global 2>/dev/null | grep -q inet6 || return 0
    for p in $(warp_tg_pkgs); do
        u=$(pkg_uid "$p")
        case "$u" in ''|*[!0-9]*) continue ;; esac
        [ "$u" -ge 10000 ] && warp_tg6_bare "$u" || continue
        case " $out " in *" $u "*) ;; *) out="$out $u" ;; esac
    done
    echo "${out# }"
}

warp_tg6p_pid() {
    local p
    p=$(cat "$WARP_TG6P_PID_FILE" 2>/dev/null)
    [ -n "$p" ] && kill -0 "$p" 2>/dev/null || return 1
    case "$(cat "/proc/$p/cmdline" 2>/dev/null | tr '\0' ' ')" in *"--qnum=$WARP_TG6P_QNUM "*) echo "$p" ;; *) return 1 ;; esac
}
warp_tg6p_unhook() {
    local _n=0
    while [ $_n -lt 8 ] && $ip6tables -t raw -D OUTPUT -j "$CHAIN_WARP_TG6P" 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $ip6tables -t mangle -D INPUT -j "$CHAIN_WARP_TG6PI" 2>/dev/null; do _n=$((_n + 1)); done
    $ip6tables -t raw -F "$CHAIN_WARP_TG6P" 2>/dev/null; $ip6tables -t raw -X "$CHAIN_WARP_TG6P" 2>/dev/null
    $ip6tables -t mangle -F "$CHAIN_WARP_TG6PI" 2>/dev/null; $ip6tables -t mangle -X "$CHAIN_WARP_TG6PI" 2>/dev/null
}
warp_tg6p_stop() {
    local p
    warp_tg6p_unhook
    p=$(warp_tg6p_pid) && kill "$p" 2>/dev/null
    # и от убитого демона (pid-файл мог пропасть)
    for p in $(pgrep -f "nfqws2.*--qnum=$WARP_TG6P_QNUM " 2>/dev/null); do kill "$p" 2>/dev/null; done
    rm -f "$WARP_TG6P_PID_FILE"
}
# хуки — только если nfqws2 жив: очередь без читателя с --queue-bypass пропустит пакеты как есть, но и толку нет
warp_tg6p_start() {   # uid
    local p u n
    [ -n "$NFQWS2_BIN" ] && [ -f "$ZAPRET2_DIR/lua/vpn-tether.lua" ] || return 1
    if ! p=$(warp_tg6p_pid); then
        # pid-файл есть, а процесса нет — умер сам (warp_tg6p_stop файл убирает): в лог с причиной, после 3-го раза
        # не поднимаем (иначе молча заново каждые полминуты, ревью 05.12)
        if [ -s "$WARP_TG6P_PID_FILE" ]; then
            WARP_TG6P_DIED=$((WARP_TG6P_DIED + 1))
            log "WARNING: WARP: nfqws2 подмены порта Telegram (очередь $WARP_TG6P_QNUM) завершился сам, $WARP_TG6P_DIED-й раз: $(tail -n 2 "$WARP_TG6P_LOG" 2>/dev/null | tr '\n' ' ' | cut -c1-160)"
            rm -f "$WARP_TG6P_PID_FILE"
            [ "$WARP_TG6P_DIED" -ge 3 ] && return 1
        fi
        # журнал — с прошлыми запусками (причина падения), но не больше 256 КБ
        [ -n "$(find "$WARP_TG6P_LOG" -size +256k 2>/dev/null)" ] && : > "$WARP_TG6P_LOG"
        echo "=== $(date '+%F %T') старт (uid $1)" >> "$WARP_TG6P_LOG"
        "$NFQWS2_BIN" --qnum=$WARP_TG6P_QNUM --uid=0:3998 --lua-init=@"$ZAPRET2_DIR/lua/zapret-lib.lua" \
            --lua-init=@"$ZAPRET2_DIR/lua/vpn-tether.lua" --in-range=a --out-range=a --payload=all \
            --lua-desync=vt_tg6port >> "$WARP_TG6P_LOG" 2>&1 &
        p=$!
        sleep 0.5
        if ! kill -0 "$p" 2>/dev/null; then
            log "WARNING: WARP: Telegram по IPv6 — nfqws2 для подмены порта не запустился: $(tail -n 2 "$WARP_TG6P_LOG" 2>/dev/null | tr '\n' ' ' | cut -c1-160)"
            return 1
        fi
        echo "$p" > "$WARP_TG6P_PID_FILE"
    fi
    warp_tg6p_unhook
    $ip6tables -t raw -N "$CHAIN_WARP_TG6P" 2>/dev/null
    $ip6tables -t mangle -N "$CHAIN_WARP_TG6PI" 2>/dev/null
    for n in $(warp_tg6_nets); do
        for u in $1; do
            # не 443/80 — подменить; SYN на 443/80 — стереть запись той же пары (порт занят настоящим соединением)
            $ip6tables -t raw -A "$CHAIN_WARP_TG6P" -p tcp -m owner --uid-owner "$u" -d "$n" -m multiport ! --dports 80,443 \
                -j NFQUEUE --queue-num $WARP_TG6P_QNUM --queue-bypass 2>/dev/null || return 1
            $ip6tables -t raw -A "$CHAIN_WARP_TG6P" -p tcp --syn -m owner --uid-owner "$u" -d "$n" \
                -j NFQUEUE --queue-num $WARP_TG6P_QNUM --queue-bypass 2>/dev/null
        done
        $ip6tables -t mangle -A "$CHAIN_WARP_TG6PI" -p tcp -s "$n" --sport 443 \
            -j NFQUEUE --queue-num $WARP_TG6P_QNUM --queue-bypass 2>/dev/null
    done
    $ip6tables -t raw -I OUTPUT 1 -j "$CHAIN_WARP_TG6P" 2>/dev/null && \
        $ip6tables -t mangle -I INPUT 1 -j "$CHAIN_WARP_TG6PI" 2>/dev/null
}
warp_tg6p_ok() {   # стоит, или не встаёт (нет nfqws2, ядро не приняло) — тогда не чинить каждые полминуты
    [ "$WARP_TG6P_FAIL" = 1 ] && return 0
    warp_tg6p_pid >/dev/null && $ip6tables -t raw -C OUTPUT -j "$CHAIN_WARP_TG6P" 2>/dev/null && \
        $ip6tables -t mangle -C INPUT -j "$CHAIN_WARP_TG6PI" 2>/dev/null
}

warp_tg6_off() {   # причина («-» — молча) [force — снять и без флага: хвост убитого демона] [keep — nfqws2 не трогать]
    local _n=0 u n was="$WARP_TG6_ON"
    [ -n "$was" ] || [ "$2" = force ] || return 0
    [ "$3" = keep ] || { warp_tg6p_stop; WARP_TG6P_FAIL=0; WARP_TG6P_DIED=0; }
    while [ $_n -lt 256 ] && $ip -6 rule del pref $WARP_TG6_PREF 2>/dev/null; do _n=$((_n + 1)); done
    for u in $was; do
        for n in $(warp_tg6_nets); do $ip6tables -D "$CHAIN_WARP_V6" -m owner --uid-owner "$u" -d "$n" -j RETURN 2>/dev/null; done
    done
    _n=0; while [ $_n -lt 8 ] && $iptables -D OUTPUT -j "$CHAIN_WARP_TG4" 2>/dev/null; do _n=$((_n + 1)); done
    $iptables -F "$CHAIN_WARP_TG4" 2>/dev/null; $iptables -X "$CHAIN_WARP_TG4" 2>/dev/null
    $ip addr del $WARP_TG6_ADDR/32 dev $WARP_IF 2>/dev/null
    WARP_TG6_ON=""; WARP_TG6_TS=0
    [ -n "$was" ] && [ "$1" != - ] && log "WARP: Telegram по IPv6 снят ($1)"
    return 0
}

warp_tg6_set() {   # uid
    local u n k ok=1 was="$WARP_TG6_ON" pn=""
    warp_tg6_off - force keep
    # маршрут — первым и с проверкой: ядро без uidrange (до 4.10, MT6580 на 3.18) правило не примет, а пропуск ниже
    # пустил бы IPv6 Telegram мимо WARP напрямую (ревью 03.12)
    for n in $(warp_tg6_nets); do
        for u in $1; do $ip -6 rule add uidrange "$u-$u" to "$n" lookup $WARP_TABLE pref $WARP_TG6_PREF 2>/dev/null || ok=0; done
    done
    if [ "$ok" = 0 ]; then
        warp_tg6_off - force; WARP_TG6_BROKEN=1
        log "WARNING: WARP: правило IPv6 по uid не встало (ip rule uidrange) — Telegram по IPv6 через WARP не включаю"
        return 1
    fi
    for n in $(warp_tg6_nets); do
        # первыми: ниже в цепочке — отбой IPv6 этих uid и сетей Telegram (warp_routes_apply)
        for u in $1; do $ip6tables -I "$CHAIN_WARP_V6" 1 -m owner --uid-owner "$u" -d "$n" -j RETURN 2>/dev/null; done
    done
    $iptables -N "$CHAIN_WARP_TG4" 2>/dev/null; $iptables -F "$CHAIN_WARP_TG4"
    for n in $(warp_tg_dc4); do
        for u in $1; do $iptables -A "$CHAIN_WARP_TG4" -p tcp -m owner --uid-owner "$u" -d "$n" -j REJECT --reject-with tcp-reset; done
    done
    $iptables -I OUTPUT 1 -j "$CHAIN_WARP_TG4"
    $ip addr add $WARP_TG6_ADDR/32 dev $WARP_IF scope host 2>/dev/null
    WARP_TG6_ON="$1"
    if [ "$WARP_TG6P_FAIL" != 1 ]; then
        if warp_tg6p_start "$1"; then pn=", IPv6 на портах ретрансляторов — на 443"
        else
            warp_tg6p_stop; WARP_TG6P_FAIL=1
            [ -n "$NFQWS2_BIN" ] && log "WARNING: WARP: Telegram по IPv6 — подмена порта не встала (очередь $WARP_TG6P_QNUM), часть аккаунтов будет подключаться дольше"
        fi
    fi
    # починка (цепочку v6 пересобрал warp_routes_apply, warp0 переподнят) — молча
    [ "$was" = "$1" ] && return 0
    # висящие на IPv4 — закрыть: приложение переподключится сразу и уже с IPv6
    k=$(warp_kill_each "" "$1" "")
    log "WARP: российская площадка ($WARP_COLO_UP) — Telegram по IPv6 через WARP (uid $1), IPv4 к его ДЦ — сразу отказ$pn; закрыто соединений: ${k:-0}"
}

# Из цикла, пока туннель поднят
warp_tg6_reconcile() {
    local now n6
    [ "$WARP_TG6_BROKEN" = 1 ] && return 0
    now=$(date +%s)
    if [ $((now - WARP_TG6_TS)) -ge 30 ]; then WARP_TG6_UIDS=$(warp_tg6_want); WARP_TG6_TS=$now; fi
    if [ -z "$WARP_TG6_UIDS" ]; then
        [ -n "$WARP_TG6_ON" ] && warp_tg6_off "не нужен: площадка ${WARP_COLO_UP:-?}$([ "$WARP_CH_STATE" = up ] && echo ', свой сервер поднят')"
        return 0
    fi
    # стоит и цело — ничего: цепочку v6 пересобирает warp_routes_apply, правила OUTPUT мог перетряхнуть netd
    n6=$(warp_tg6_nets | head -n 1)
    [ "$WARP_TG6_UIDS" = "$WARP_TG6_ON" ] && \
        $ip6tables -C "$CHAIN_WARP_V6" -m owner --uid-owner "${WARP_TG6_ON%% *}" -d "$n6" -j RETURN 2>/dev/null && \
        $iptables -C OUTPUT -j "$CHAIN_WARP_TG4" 2>/dev/null && warp_tg6p_ok && \
        $ip -4 addr show dev $WARP_IF 2>/dev/null | grep -q " $WARP_TG6_ADDR/" && return 0
    warp_tg6_set "$WARP_TG6_UIDS"
}

# ============================================================================
# TCP напрямую мёртв, WARP жив — всё через WARP (WARP_TCPDEAD, 04.12). 03.12 Wi-Fi соседей DOM.ru: на любой TCP
# (ya.ru, 1.1.1.1, Opera, Telegram) BRAS отвечал «admin prohibited», а UDP — DNS 53, ping и WARP — проходил. Весной
# в больнице на YOTA было так же. Модуль видел «DoH и Opera мертвы»: DNS — к оператору, гео выключен, обход и Firefox VPN
# дёргались впустую, а живой WARP возил только свои группы.
#  - признак — только при откате DNS или «сети нет» (DoH молчит), раз в минуту: мимо туннеля, обхода и AdGuard
#    (CHECK_GID, через WAN) не отвечает ни Яндекс по TLS, ни четыре зарубежных адреса по порту 80 (те же, что у
#    белых списков; там Яндекс отвечает), а WARP поднят и проверка через него проходит. Вход — со второй проверки;
#  - режим: весь трафик телефона и раздачи — в WARP (как WARP_ALL_PHONE/WARP_ALL_TETHER, исключения те же;
#    настройку не трогаем — conf_apply_overrides), DoH dnsproxy (root с группой DNSPROXY_GID, только TCP: UDP 53
#    живой, usque — uid 1000, его не задевает) — тоже; обход и Firefox VPN — на паузе, их TCP всё равно мёртв;
#    DoH по IPv6 (WAN с глобальным v6) — отбиваем RST: dnsproxy сразу берёт IPv4, а тот — в WARP;
#  - выход: напрямую отвечает любой из пяти адресов 2 проверки подряд (одна удача — не повод: каждое переключение
#    рвёт все соединения телефона и раздачи), сменилась сеть, поднят VPN, выключены WARP или режим; и WARP 2 мин
#    не возит (при «Если выход не работает» — блок весь трафик стоял бы, а UDP напрямую жив).
# Белые списки оператора (WARP_WL, 04.12): Яндекс отвечает, четыре зарубежных — нет, WARP возит — тот же режим с
# причиной wl. WARP_WL=0 — только подсказка в WebUI (warp_wl_seen); 1 — сам, выход — зарубежные напрямую отвечают
# 2 проверки подряд; 2 — держать: по проверкам не снимать (в больнице список то снимают, то ставят, и каждое
# переключение рвёт соединения), снимают только смена сети, VPN, настройка и WARP, не возящий 2 мин.
# Из «TCP мёртв» в «белые списки» (ожил Яндекс) — без выхода, только смена причины (при WARP_WL≥1).
# ============================================================================
WARP_TD=0                  # 1 — режим включён
WARP_TD_WHY=""             # причина: tcp — TCP напрямую мёртв, wl — белые списки
WARP_TD_HITS=0             # проверок подряд с одним и тем же признаком
WARP_TD_CAND=""            # признак последней проверки (tcp|wl): сменился — счёт заново
WARP_TD_OKS=0              # в режиме: проверок подряд «напрямую отвечает»
WARP_TD_WDOWN=0            # в режиме: с какого времени WARP не возит (0 — возит)
WARP_TD_LAST=0
WARP_TD_WAN=""             # WAN последней проверки: сменился — проверить сразу
WARP_TD_TS=0               # с какого времени включён
WARP_TD_Y=0                # последняя проба: Яндекс по TLS ответил
WARP_TD_F=0                # последняя проба: ответил хоть один зарубежный
WARP_WL_SEEN=0             # белые списки, WARP возит, а WARP_WL=0 — подсказка в WebUI
WARP_TD_LNOTE=""           # итог последней записанной в лог проверки (одинаковые подряд не пишем)

# в лог — итог проверки, пока режим не включён; тот же итог подряд не повторяем. 04.12 DOM.ru-8487: DNS в откате
# 4 мин, режим не включился, а почему (ответил ли кто напрямую, возил ли WARP) — по логу не понять
warp_td_note() {   # признак текст
    [ "$1" = "$WARP_TD_LNOTE" ] && return 0
    WARP_TD_LNOTE="$1"
    log "WARP: проверка «TCP мёртв / белые списки»: Яндекс $([ "$WARP_TD_Y" = 1 ] && echo отвечает || echo молчит), зарубежные :80 $([ "$WARP_TD_F" = 1 ] && echo отвечают || echo молчат) — $2"
}

warp_td_probe() {   # мимо туннеля, обхода и AdGuard пять адресов параллельно (до ~3 с) -> WARP_TD_Y, WARP_TD_F
    local f a p ps=""
    f="/data/local/tmp/vpn_tether_td.$$"
    rm -f "$f".*
    for a in 77.88.55.242 $ZAPRET_WL_FOREIGN; do
        ( if [ "$a" = 77.88.55.242 ]; then zapret_tls_ok "$a"; else zapret_http_ok "$a"; fi && : > "$f.$a" ) \
            </dev/null >/dev/null 2>&1 &
        ps="$ps $!"
    done
    # до конца, а не до сигнала (как zapret_whitelist_check): прерванная проверка — не «мёртв»
    for p in $ps; do while kill -0 "$p" 2>/dev/null; do wait "$p" 2>/dev/null; done; done
    WARP_TD_Y=0; WARP_TD_F=0
    [ -f "$f.77.88.55.242" ] && WARP_TD_Y=1
    for p in $ZAPRET_WL_FOREIGN; do [ -f "$f.$p" ] && WARP_TD_F=1; done
    rm -f "$f".*
}

# WARP возит: туннель поднят, а при «только свой сервер» (WARP_BLK_LVL=2) — и он: иначе метка WARP упрётся в запрет
warp_td_usable() { [ "$WARP_STATE" = up ] && { [ "$WARP_BLK_LVL" != 2 ] || [ "$WARP_CH_STATE" = up ]; }; }

warp_td_name() { if [ "$WARP_TD_WHY" = wl ]; then echo "белые списки"; else echo "TCP напрямую мёртв"; fi; }

warp_td_on() {   # причина: tcp | wl
    WARP_TD=1; WARP_TD_WHY="$1"; WARP_TD_TS=$(date +%s); WARP_TD_HITS=0; WARP_TD_LNOTE=""; WARP_TD_OKS=0; WARP_TD_WDOWN=0; WARP_WL_SEEN=0
    WARP_ALL_PHONE=1; WARP_ALL_TETHER=1
    WARP_APP_TS=0              # исключения «весь трафик» — пересчитать сразу
    if [ "$1" = wl ]; then
        log "WARP: белые списки оператора (Яндекс открывается, четыре зарубежных адреса — нет, 2 проверки подряд), WARP жив — весь трафик телефона и раздачи и DoH — через WARP, обход и Firefox VPN на паузе$([ "$WARP_WL" = 2 ] && echo '; держу до смены сети')"
    else
        log "WARP: TCP напрямую не работает (Яндекс и четыре зарубежных адреса молчат 2 проверки подряд), WARP жив — весь трафик телефона и раздачи и DoH — через WARP, обход и Firefox VPN на паузе"
    fi
    # правила — сейчас, до перезапуска dnsproxy: иначе его первые соединения ушли бы мимо
    [ "$WARP_RT_ON" = 1 ] && warp_routes_reconcile
    # DoH: в откате — проверка сразу (свежий dnsproxy пойдёт уже через WARP), иначе — свежий экземпляр: старые
    # соединения висят на мёртвом пути. dns_route_changed — и гео-DoH проверить через минуту, а не через 5
    dns_route_changed
    if [ "$DNS_DEGRADED" = 1 ]; then DNS_FAST_RECHECK=1
    else case "$DNSPROXY_SIG" in "direct-doh|"*) dnsproxy_restart "DoH через WARP" quiet ;; esac
    fi
    phone_status_refresh
}

warp_td_off() {   # причина
    [ "$WARP_TD" = 1 ] || return 0
    log "WARP: режим «$(warp_td_name)» снят ($1, держался $(( ($(date +%s) - WARP_TD_TS) / 60 )) мин) — весь трафик, DoH, обход и Firefox VPN — как в настройках"
    WARP_TD=0; WARP_TD_WHY=""; WARP_TD_HITS=0; WARP_TD_OKS=0; WARP_TD_WDOWN=0
    WARP_ALL_PHONE="$WARP_ALL_P0"; WARP_ALL_TETHER="$WARP_ALL_T0"
    WARP_APP_TS=0
    phone_status_refresh
}

# Из цикла, до zapret_reconcile и warp_reconcile (пауза обхода и правила WARP — в этом же круге)
warp_td_check() {
    local now cand
    if [ "$WARP_ENABLE" != 1 ]; then warp_td_off "WARP выключен"; WARP_WL_SEEN=0; return 0; fi
    if [ "$WARP_TD" = 1 ]; then
        if [ "$WARP_TD_WHY" = wl ]; then [ "$WARP_WL" != 0 ] || { warp_td_off "выключен в настройках"; return 0; }
        else [ "$WARP_TCPDEAD" = 1 ] || { warp_td_off "выключен в настройках"; return 0; }
        fi
    fi
    [ "$WARP_WL" = 0 ] || WARP_WL_SEEN=0
    if vpn_up_now; then warp_td_off "поднят VPN"; WARP_WL_SEEN=0; return 0; fi
    [ -n "$LAST_WAN_IFACE" ] || return 0
    # дешёвое — первым: DoH отвечает и списков не видно — TCP жив
    if [ "$WARP_TD" != 1 ] && [ "$DNS_DEGRADED" != 1 ] && [ "$DNS_NONET" != 1 ] && [ "$ZAPRET_WL" != 1 ]; then
        WARP_TD_HITS=0; WARP_WL_SEEN=0; WARP_TD_LNOTE=""; return 0
    fi
    [ "$LAST_WAN_IFACE" != "$WARP_TD_WAN" ] && { WARP_TD_WAN="$LAST_WAN_IFACE"; WARP_TD_LAST=0; WARP_TD_HITS=0; WARP_WL_SEEN=0; }
    now=$(date +%s)
    # в режиме WARP не возит — каждый круг (дёшево): 2 мин подряд — снять. Переподключение и подъём своего сервера
    # укладываются в секунды–15 с; дольше — режим только мешает (блок или напрямую без обхода и Firefox VPN)
    if [ "$WARP_TD" = 1 ]; then
        if warp_td_usable; then WARP_TD_WDOWN=0
        elif [ "$WARP_TD_WDOWN" = 0 ]; then WARP_TD_WDOWN=$now
        elif [ $((now - WARP_TD_WDOWN)) -ge 120 ]; then
            warp_td_off "WARP не работает 2 мин$([ "$WARP_BLK_LVL" = 2 ] && [ "$WARP_STATE" = up ] && echo ' (свой сервер не поднят)')"
            return 0
        fi
    fi
    [ $((now - WARP_TD_LAST)) -ge 60 ] || return 0
    WARP_TD_LAST=$now
    warp_td_probe
    if [ "$WARP_TD" = 1 ]; then
        # ожил Яндекс, зарубежные молчат — это белые списки: при WARP_WL≥1 только сменить причину
        if [ "$WARP_TD_WHY" = tcp ] && [ "$WARP_TD_Y" = 1 ] && [ "$WARP_TD_F" = 0 ] && [ "$WARP_WL" != 0 ]; then
            WARP_TD_WHY=wl; WARP_TD_OKS=0
            log "WARP: напрямую открылся Яндекс, зарубежные адреса молчат — похоже на белые списки, всё остаётся через WARP$([ "$WARP_WL" = 2 ] && echo '; держу до смены сети')"
            phone_status_refresh
            return 0
        fi
        # «напрямую отвечает»: при «TCP мёртв» — любой адрес, при белых списках — зарубежный
        if [ "$WARP_TD_F" = 1 ] || { [ "$WARP_TD_WHY" = tcp ] && [ "$WARP_TD_Y" = 1 ]; }; then
            # держать (WARP_WL=2): по проверкам не снимаем
            [ "$WARP_TD_WHY" = wl ] && [ "$WARP_WL" = 2 ] && { WARP_TD_OKS=0; return 0; }
            WARP_TD_OKS=$((WARP_TD_OKS + 1))
            [ "$WARP_TD_OKS" -ge 2 ] && warp_td_off "напрямую снова отвечают$([ "$WARP_TD_WHY" = wl ] && echo ' зарубежные адреса'), 2 проверки подряд"
        else
            WARP_TD_OKS=0
        fi
        return 0
    fi
    cand=""
    if [ "$WARP_TD_F" = 0 ]; then
        if [ "$WARP_TD_Y" = 1 ]; then cand=wl
        elif [ "$WARP_TCPDEAD" = 1 ]; then cand=tcp
        fi
    fi
    [ "$cand" = wl ] || WARP_WL_SEEN=0
    if [ -z "$cand" ]; then
        WARP_TD_HITS=0
        if [ "$WARP_TD_F" = 1 ]; then warp_td_note "f" "напрямую TCP жив, режим не нужен"
        else warp_td_note "n" "напрямую TCP мёртв, но режим выключен (WARP_TCPDEAD=$WARP_TCPDEAD)"
        fi
        return 0
    fi
    # WARP поднят и возит (проверка через warp0 — TCP к 1.1.1.1 внутри туннеля)
    if ! warp_td_usable; then
        warp_td_note "$cand-down" "но WARP не возит (туннель: ${WARP_STATE:-нет}$([ "$WARP_BLK_LVL" = 2 ] && echo ", свой сервер: ${WARP_CH_STATE:-нет}")) — режим не включаю"
        WARP_TD_HITS=0; WARP_WL_SEEN=0; return 0
    fi
    if ! warp_probe; then
        warp_td_note "$cand-probe" "но проверка через туннель не прошла ($WARP_PROBE_NOTE) — режим не включаю"
        WARP_TD_HITS=0; WARP_WL_SEEN=0; return 0
    fi
    [ "$cand" = "$WARP_TD_CAND" ] || { WARP_TD_CAND="$cand"; WARP_TD_HITS=0; }
    WARP_TD_HITS=$((WARP_TD_HITS + 1))
    [ "$WARP_TD_HITS" -ge 2 ] || { warp_td_note "$cand-1" "WARP возит — 1-я проверка из 2"; return 0; }
    if [ "$cand" = wl ] && [ "$WARP_WL" = 0 ]; then
        [ "$WARP_WL_SEEN" = 1 ] || { log "WARP: похоже на белые списки оператора, а WARP работает — всё через WARP выключено в настройках (WARP_WL=0), подсказка в WebUI"; WARP_WL_SEEN=1; phone_status_refresh; }
        return 0
    fi
    warp_td_on "$cand"
    return 0
}

# ============================================================================
# Свой сервер после WARP (WARP_CHAIN, 25.11): AmneziaWG к своему серверу внутри туннеля Cloudflare. ТСПУ видит
# только WARP, свой сервер — подключения с адресов Cloudflare: бан адреса VPS «для России» (ноябрь 2026, статья
# zapret.moe: «через WARP работает») цепочку не задевает. Стенд 25.11 (13T, YOTA, Vultr SG): выход SG,
# 7–8 Мбит/с против 23 у одного WARP, RTT 333 против 121 мс, к серверу напрямую 0 пакетов.
#  - warp1: имя warp* — detect_tun_name не берёт его за VPN телефона, правила «-o warp+» те же, что у warp0;
#  - пакеты самого warp1 к серверу — правилом «to адрес -> WARP_TABLE», за ним «to адрес prohibit»: без warp0
#    (таблица пуста) напрямую не уходят. Правила ставятся до запуска — первый же пакет рукопожатия через WARP;
#  - что идёт в WARP (метка WARP_MARK) — при живой цепочке правилом выше WARP_MARK_PREF в свою таблицу;
#    цепочка не поднялась или замолчала — правило снимается, всё снова через WARP (повтор через 2 мин).
# Только поверх Cloudflare (WARP_CF=1) и только IPv4-адрес сервера. Конфиг цепочки WARP-ом не берётся (warp_conf_names).
# ============================================================================
WARP_CH_IF=warp1
WARP_CH_TABLE=3995
WARP_CH_EP_PREF=2970       # to сервер -> WARP_TABLE (default dev warp0)
WARP_CH_NO_PREF=2971       # to сервер -> prohibit: warp0 нет — не напрямую
WARP_CH_OIF_PREF=2976      # oif warp1 -> WARP_CH_TABLE (проверки, привязанные к warp1)
WARP_CH_MARK_PREF=2977     # метка WARP -> WARP_CH_TABLE, раньше WARP_MARK_PREF (2979)
WARP_CH_SKIP_PREF=2975     # uid из WARP_CHAIN_SKIP + метка WARP -> WARP_TABLE: мимо своего сервера, раньше 2977
WARP_CH_SKIP_ON=""         # «<список>|<сети Telegram 0/1>|<uid>» — для них стоят правила мимо своего сервера; пусто — не стоят
WARP_CH_SKIP_UIDS=""       # uid этих правил: их сокеты при смене своего сервера не трогаем (путь не менялся)
WARP_CH_SKIP_TS=0          # uid пересчитываем раз в 30 с: переустановка меняет uid (как WARP_APP_TS)
WARP_CH_SKIP_WARN=""       # не встала цепочка VPN_WARP_SKIP — в журнал один раз
WARP_SKIP_MARK=0x00200000  # бит пакетов приложений «мимо своего сервера» (выше меток Android 0xfffff; не connmark)
CHAIN_WARP_SKIP="VPN_WARP_SKIP"   # mangle OUTPUT: этот бит по uid
WARP_KILL_KEEP=""          # warp_kill_sockets: uid, чьи сокеты не трогать (на время вызова)
WARP_CH_MTU=1200           # MTU warp0 1280 минус заголовки WireGuard (80)
WARP_CH_MSS=1160
WARP_CH_RETRY=120          # не поднялась / замолчала — повтор через 2 мин, дальше пауза растёт вдвое (до 30 мин):
WARP_CH_WAIT=120           # подъём синхронный, у мёртвого сервера ~10–15 с, и цикл демона их стоит (ревью 25.11)
# Первая неудача после подъёма — повтор через 5 с (до 24.12 — 20), а не 2 мин: 22.12 после перезагрузки 13T первая попытка
# («рукопожатие есть, трафика нет», через 25 с после WARP) не прошла, следующие — за 8–14 с, а при WARP_STRICT=2
# всё, что идёт в WARP, эти 2 мин стоит под запретом. Дальше — как было: 2, 4, 8 … 30 мин.
# 24.12: рукопожатие потерялось, повтор через 20 с прошёл — запрет стоял 46 с, поэтому 5.
# Вторая — через 20 с: повтор через 5 с может попасть в тот же обрыв связи, и дальше были бы сразу 2 мин (ревью 24.12)
WARP_CH_FIRST=5
WARP_CH_SECOND=20
WARP_CH_QUICK=0            # сколько быстрых повторов уже назначено, 0–2 (сброс там же, где WARP_CH_WAIT)
WARP_CH_STATE=off          # off | up | fail
WARP_CH_PID=""
WARP_CH_NAME=""            # конфиг поднятой цепочки
WARP_CH_EP=""              # адрес сервера (IPv4), для которого стоят правила
WARP_CH_IP=""              # выход по trace
WARP_CH_LOC=""
WARP_CH_NOTE=""
WARP_CH_FAILS=0
WARP_CH_NONET=0            # не отвечал без связи (метро) — промахи не считали
WARP_CH_RETRY_TS=0
WARP_CH_CHECK_TS=0
WARP_CH_BULK_TS=0          # последняя докачка 256 КБ через цепочку (warp_chain_bulk): при подъёме и раз в час
WARP_CH_GOT=0              # сколько пришло при неудачной докачке
# «Если выход не работает» (WARP_STRICT): запрет для метки WARP сразу за выходом, который защищаем. Выход жив —
# трафик уходит в него раньше (правило выше), упал — его таблица пуста или правило снято, и трафик упирается в
# запрет, а не идёт дальше: 2978 — за своим сервером (2977), до WARP (2979); 2981 — за WARP (2979/2980), до netd
WARP_BLK_PREF_CH=2978
WARP_BLK_PREF=2981
WARP_BLK_LVL=""            # стоит: 0 — нет, 1 — не напрямую, 2 — только свой сервер; пусто — ещё не выставляли:
                           # первый вызов снимает запреты, оставшиеся от убитого демона (ревью 25.11)
WARP_LAST_UP=""            # конфиг, что поднимался последним (warp_stick_name)

warp_block_rule() {   # pref
    $ip rule 2>/dev/null | grep -q "^$1:.*prohibit" || $ip rule add fwmark $WARP_MARK/$WARP_MARK prohibit pref "$1" 2>/dev/null
}
warp_block_set() {   # 0 | 1 | 2
    local l="${1:-0}"
    # без своего сервера после WARP «только свой» = «не напрямую»: основной WARP и есть свой (напрямую) или Cloudflare
    # (и через Firefox VPN: основной туннель — сам свой сервер)
    [ "$l" = 2 ] && { [ -z "$WARP_CHAIN" ] || warp_fx_on; } && l=1
    [ "$l" = "$WARP_BLK_LVL" ] && return 0
    # нужный запрет, что уже стоит (от прошлого демона), не снимаем: между снять и поставить была бы щель
    if [ "$l" -ge 1 ]; then warp_block_rule $WARP_BLK_PREF; else $ip rule del fwmark $WARP_MARK/$WARP_MARK prohibit pref $WARP_BLK_PREF 2>/dev/null; fi
    if [ "$l" = 2 ]; then warp_block_rule $WARP_BLK_PREF_CH; else $ip rule del fwmark $WARP_MARK/$WARP_MARK prohibit pref $WARP_BLK_PREF_CH 2>/dev/null; fi
    case "$l" in
        0) case "$WARP_BLK_LVL" in 1|2) log "WARP: блок снят — без выхода то, что идёт в WARP, идёт напрямую" ;; esac ;;
        1) log "WARP: блок — WARP не работает, и то, что идёт в WARP, не пускаю напрямую (WARP_STRICT=1)" ;;
        2) log "WARP: блок — только через свой сервер ($WARP_CHAIN): не отвечает он или WARP — не пускаю (WARP_STRICT=2)" ;;
    esac
    WARP_BLK_LVL=$l
    phone_status_refresh
}

# Мимо своего сервера (WARP_CHAIN_SKIP): у этих приложений телефона то, что идёт в WARP, идёт в голый WARP (выход
# Cloudflare, без крюка через сервер: 26.11 Telegram через Сингапур — ~600 мс, через WARP — ~230). Правило по uid
# раньше правила цепочки (2977) и её запрета (2978): держим, пока WARP поднят и свой сервер задан, — и когда он не
# отвечает: при WARP_STRICT=2 иначе и эти приложения упирались бы в запрет, хотя WARP жив. WARP упал — его таблица
# пуста, и дальше как у всех: при WARP_STRICT 1/2 — запрет (2978/2981). Только IPv4 — как и правило цепочки
# Сети Telegram мимо своего сервера (WARP_CHAIN_SKIP_TG): по адресу — и для раздачи, у которой нет uid. 26.11 вечером
# через свой сервер 0,2–7,5 Мбит/с и ~600 мс до Telegram, через WARP — 11–18 Мбит/с и ~230 мс.
# На российской площадке — нет: там Cloudflare режет Telegram по IPv4, а у раздачи IPv6 нет (05.12 23:34, DOM.ru, DME:
# Telegram на втором телефоне — SYN к ДЦ через warp0 без ответа; правила сняли — через свой сервер ожил за 20 с).
# Telegram телефона из WARP_CHAIN_SKIP остаётся мимо по uid — у него IPv6 (warp_tg6_*)
warp_chain_skip_tg() {
    case "$WARP_RU_COLOS" in *" $WARP_COLO_UP "*) echo 0; return ;; esac
    [ "$WARP_CHAIN_SKIP_TG" = 1 ] && [ "$WARP_TELEGRAM" = 1 ] && echo 1 || echo 0
}
warp_tg4() { tr -d '\r' < "$MODULE_DIR/warp/telegram.txt" 2>/dev/null | grep -E '^[0-9]+\.'; }

warp_chain_skip_uids() {
    local p u out=""
    for p in $WARP_CHAIN_SKIP; do
        u=$(pkg_uid "$p")
        case "$u" in ''|*[!0-9]*) continue ;; esac
        [ "$u" -ge 10000 ] || continue
        case " $out " in *" $u "*) ;; *) out="$out $u" ;; esac
    done
    echo "${out# }"
}
warp_chain_skip_set() {   # [- — только снять | uid, уже посчитанные]
    local u uids _n=0
    local tg m m2
    while [ $_n -lt 128 ] && $ip rule del pref $WARP_CH_SKIP_PREF 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -t mangle -D OUTPUT -j "$CHAIN_WARP_SKIP" 2>/dev/null; do _n=$((_n + 1)); done
    $iptables -t mangle -F "$CHAIN_WARP_SKIP" 2>/dev/null; $iptables -t mangle -X "$CHAIN_WARP_SKIP" 2>/dev/null
    WARP_CH_SKIP_ON=""; WARP_CH_SKIP_UIDS=""
    [ "$1" = - ] && return 0
    if [ $# -gt 0 ]; then uids=$1; else uids=$(warp_chain_skip_uids); fi
    tg=$(warp_chain_skip_tg)
    if [ "$tg" = 1 ]; then
        for m in $(warp_tg4); do
            $ip rule add to "$m" fwmark $WARP_MARK/$WARP_MARK lookup $WARP_TABLE pref $WARP_CH_SKIP_PREF 2>/dev/null
        done
    fi
    # по биту метки, не ip rule uidrange: 19.12 (13T, ядро 6.6) правило по uid стояло и `ip route get … uid` отвечало
    # warp0, но пакеты, перемаршрутизированные после метки WARP в mangle, шли в warp1 — Telegram Web и Baidu выходили
    # через свой сервер. Бит в mangle OUTPUT по uid (каждому пакету, connmark не нужен) + одно правило на обе метки
    if [ -n "$uids" ]; then
        $iptables -t mangle -N "$CHAIN_WARP_SKIP" 2>/dev/null; $iptables -t mangle -F "$CHAIN_WARP_SKIP"
        m=0
        for u in $uids; do
            $iptables -t mangle -A "$CHAIN_WARP_SKIP" -m owner --uid-owner "$u" -j MARK --set-xmark $WARP_SKIP_MARK/$WARP_SKIP_MARK || m=1
        done
        $iptables -t mangle -C OUTPUT -j "$CHAIN_WARP_SKIP" 2>/dev/null || $iptables -t mangle -I OUTPUT 1 -j "$CHAIN_WARP_SKIP" || m=1
        m2=$(printf '0x%08x' $((WARP_MARK | WARP_SKIP_MARK)))
        $ip rule add fwmark $m2/$m2 lookup $WARP_TABLE pref $WARP_CH_SKIP_PREF 2>/dev/null || m=1
        # список молча не действовал бы
        if [ "$m" = 1 ] && [ -z "$WARP_CH_SKIP_WARN" ]; then
            log "WARNING: WARP: правила «мимо своего сервера» не встали (uid $uids) — эти приложения идут через свой сервер"
            WARP_CH_SKIP_WARN=1
        fi
    fi
    WARP_CH_SKIP_ON="$WARP_CHAIN_SKIP|$tg|$uids"; WARP_CH_SKIP_UIDS="$uids"; WARP_CH_SKIP_TS=$(date +%s)
}

warp_chain_down() {   # [причина] — пусто: молча
    local was="$WARP_CH_STATE" k _n keep="$WARP_CH_SKIP_UIDS"
    # сначала в WARP — то, что шло через цепочку; потом процесс; правила к серверу — последними
    $ip rule del fwmark $WARP_MARK/$WARP_MARK lookup $WARP_CH_TABLE pref $WARP_CH_MARK_PREF 2>/dev/null
    # мимо своего сервера: при сбое (молча — неудачный подъём, «туннель пропал», «не отвечает») правила держим — WARP
    # жив, и при WARP_STRICT=2 эти приложения иначе на время упирались бы в запрет (26.11: ~3 с на каждый сбой);
    # снимаем, когда свой сервер выключен, сменён или снят WARP. Пусто и правил не ставили — хвост убитого демона
    case "$1" in
        ''|"туннель пропал"|"не отвечает"|"не докачивает") [ -n "$WARP_CH_SKIP_ON" ] || warp_chain_skip_set - ;;
        *) warp_chain_skip_set - ;;
    esac
    [ -n "$WARP_CH_PID" ] && kill "$WARP_CH_PID" 2>/dev/null
    $ip link del $WARP_CH_IF 2>/dev/null
    [ -n "$WARP_CH_ADDR" ] && warp_src_guard del "$WARP_CH_ADDR"; WARP_CH_ADDR=""
    $ip rule del oif $WARP_CH_IF lookup $WARP_CH_TABLE pref $WARP_CH_OIF_PREF 2>/dev/null
    $ip route flush table $WARP_CH_TABLE 2>/dev/null
    # по pref, а не по адресу: после убитого демона адреса прошлого запуска не знаем
    for k in $WARP_CH_EP_PREF $WARP_CH_NO_PREF; do
        _n=0; while [ $_n -lt 8 ] && $ip rule del pref $k 2>/dev/null; do _n=$((_n + 1)); done
    done
    $iptables -t mangle -D POSTROUTING -o $WARP_CH_IF -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss $WARP_CH_MSS 2>/dev/null
    $iptables -t mangle -D PREROUTING -i $WARP_CH_IF -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss $WARP_CH_MSS 2>/dev/null
    rm -f "$WARP_SOCK_DIR/$WARP_CH_IF.sock"
    if [ "$was" = up ]; then
        # имя — поднятого: при выключении в настройках WARP_CHAIN уже пуст
        [ -n "$1" ] && log "WARP: свой сервер после WARP ($WARP_CH_NAME) снят ($1) — что шло через него, снова через WARP"
        # соединения через warp1 после снятия молча висели бы до тайм-аута приложения (как у warp_routes_off);
        # приложения мимо своего сервера шли и идут через WARP — их не трогаем
        WARP_KILL_KEEP="$keep"; warp_kill_sockets "свой сервер снят"; WARP_KILL_KEEP=""
    fi
    # «не поднялась» держим: иначе каждое переподключение WARP (warp_down) сбрасывало паузу, и мёртвый сервер
    # пробовался сразу после подъёма — 25.11 четыре попытки по 10 с за 2 мин (WARP переподнимался из-за Telegram)
    WARP_CH_PID=""; WARP_CH_EP=""; WARP_CH_FAILS=0; WARP_CH_NONET=0; WARP_CH_IP=""; WARP_CH_LOC=""
    [ "$WARP_CH_STATE" = fail ] || WARP_CH_STATE=off
}

warp_chain_fail() {   # заметка — в журнал один раз, пока она та же
    local w=$WARP_CH_WAIT wt
    case "$WARP_CH_QUICK" in 0) w=$WARP_CH_FIRST ;; 1) w=$WARP_CH_SECOND ;; esac
    if [ "$w" -lt 60 ]; then wt="$w с"; else wt="$((w / 60)) мин"; fi
    # при WARP_STRICT=2 без своего сервера WARP закрыт (правило WARP_BLK_PREF_CH), кроме «мимо своего сервера»
    [ "$WARP_CH_NOTE" = "$1" ] || log "WARP: свой сервер после WARP ($WARP_CHAIN) — $1; $([ "$WARP_STRICT" = 2 ] && echo 'что идёт в WARP, не пускаю (WARP_STRICT=2)' || echo 'что идёт в WARP, идёт через WARP'), повтор через $wt"
    WARP_CH_STATE=fail; WARP_CH_NOTE="$1"; WARP_CH_RETRY_TS=$(( $(date +%s) + w ))
    if [ "$WARP_CH_QUICK" -ge 2 ]; then
        WARP_CH_WAIT=$((WARP_CH_WAIT * 2)); [ "$WARP_CH_WAIT" -gt 1800 ] && WARP_CH_WAIT=1800
    else
        WARP_CH_QUICK=$((WARP_CH_QUICK + 1))
    fi
    phone_status_refresh
}

# Живость: trace Cloudflare (ip= — адрес выхода), иначе любой ответ, как у своего сервера в warp_probe
# Перед проверкой — исключение AdGuard на место (force): после перезагрузки телефона он ставит свой переход первым как раз,
# пока поднимается цепочка, curl с привязкой к туннелю уходил в его прокси и молчал при живом туннеле — «рукопожатие есть,
# трафика нет» (22 и 24.12 на 13T; стенд 24.12: переход AdGuard первым — 0 из 3 адресов, наше правило первым — 3 из 3)
warp_chain_probe() {
    local cmd="$CURL_BIN -s -k -m 6 --interface $WARP_CH_IF https://1.1.1.1/cdn-cgi/trace" out a
    dnsproxy_exempt force
    if [ "$WARP_SU_G" = "1" ]; then out=$($SUG_CMD "$DNSPROXY_GID" -c "$cmd" 2>/dev/null); else out=$(eval "$cmd" 2>/dev/null); fi
    WARP_CH_IP=$(echo "$out" | sed -n 's/^ip=//p' | head -1); WARP_CH_LOC=$(echo "$out" | sed -n 's/^loc=//p' | head -1)
    [ -n "$WARP_CH_IP" ] && return 0
    dnsproxy_exempt force   # AdGuard встал за время trace
    for a in 8.8.8.8 140.82.121.3; do
        cmd="$CURL_BIN -s -k -m 4 -o /dev/null -w %{http_code} --interface $WARP_CH_IF https://$a/"
        if [ "$WARP_SU_G" = "1" ]; then out=$($SUG_CMD "$DNSPROXY_GID" -c "$cmd" 2>/dev/null); else out=$(eval "$cmd" 2>/dev/null); fi
        case "$out" in ''|000) ;; *) return 0 ;; esac
    done
    return 1
}

# Докачка 256 КБ через туннель (21.12, по Ozymandias 2.1.3: «Connected» и короткий ответ — ещё не выход). trace проходит и
# там, где длинный поток глохнет (MTU цепочки, заморозка потока). speed.cloudflare.com — по адресу, без DNS: Cloudflare отдаёт
# свой сайт с любого своего адреса. 21.12 YOTA: WARP 1,0 с, цепочка через SG 1,8 с; тайм-аут 8 с (живой цепочке хватит и
# 256 Кбит/с), 4 с без данных — обрыв: проверка идёт в цикле демона, при сбое — не дольше ~24 с на три загрузки (ревью 21.12).
# warp_bulk <интерфейс> -> 0 докачал; 1 TLS был, ответ 200, а 256 КБ не пришли; 2 не проверить: TLS нет (это ловит trace)
# или ответ не 200 — отказ или лимит Cloudflare адресу своего сервера, не обрыв потока (ревью 21.12). WARP_BULK_GOT — байт
WARP_BULK_GOT=0
warp_bulk() {
    local cmd="$CURL_BIN -s -k -m 8 --connect-timeout 4 --speed-time 4 --speed-limit 1024 -o /dev/null --interface $1 --resolve speed.cloudflare.com:443:162.159.140.220 -w '%{size_download} %{time_appconnect} %{http_code}' 'https://speed.cloudflare.com/__down?bytes=262144'" out
    if [ "$WARP_SU_G" = "1" ]; then out=$($SUG_CMD "$DNSPROXY_GID" -c "$cmd" 2>/dev/null); else out=$(eval "$cmd" 2>/dev/null); fi
    set -- $out
    case "$1" in ''|*[!0-9]*) WARP_BULK_GOT=0 ;; *) WARP_BULK_GOT=$1 ;; esac
    [ "$3" = 200 ] || return 2
    [ "$WARP_BULK_GOT" -ge 262144 ] && return 0
    case "$2" in *[1-9]*) return 1 ;; esac
    return 2
}
# Цепочка докачивает? 1 — нет (дважды), а сам WARP докачивает: виноват свой сервер или путь к нему. WARP тоже не докачивает
# или не проверить — цепочку не снимаем, второй раз её не качаем: без неё было бы так же. Не проверить — как «да»
warp_chain_bulk() {
    local rc
    warp_bulk $WARP_CH_IF; rc=$?
    [ $rc = 1 ] || return 0
    WARP_CH_GOT=$WARP_BULK_GOT
    warp_bulk $WARP_IF; rc=$?
    if [ $rc != 0 ]; then
        log "WARP: через свой сервер ($WARP_CHAIN) 256 КБ не докачались ($((WARP_CH_GOT / 1024)) КБ), но и через сам WARP $([ $rc = 1 ] && echo 'тоже' || echo 'не проверить') — свой сервер не снимаю"
        return 0
    fi
    warp_bulk $WARP_CH_IF; rc=$?
    [ $rc = 1 ] || return 0
    WARP_CH_GOT=$WARP_BULK_GOT
    return 1
}

# История скорости (21.12, по Ozymandias 2.1.3 — замеры выхода по расписанию): раз в час, пока WARP отвечает, 1 МБ с
# speed.cloudflare.com через WARP и, если поднят, через свой сервер. Строка «время|площадка|сеть|WARP кбит/с|мс|свой
# сервер кбит/с|мс» («-» — не докачал или не поднят) в WARP_HIST, 7 дней (200 строк), WebUI рисует график. 1 МБ, а не
# 256 КБ: одним потоком 256 КБ не разгоняются — любая скорость выше ~4 Мбит/с выглядела бы одинаково; у 1 МБ потолок
# ~12 Мбит/с через WARP и ~4 через свой сервер (по пингу), день с ночью на одном пути сравнить можно. ~48 МБ в сутки.
# В фоне: до 2 × 15 с curl не держат цикл демона; первый замер — через 2 мин после подъёма WARP. Только при
# WARP_SPEED_HIST=1 (по умолчанию выкл., ревью 21.12): ~24–48 МБ в сутки съели бы пакет на тарифе с лимитом
WARP_HIST=/data/adb/vpn_tether_speed_hist
WARP_HIST_TS=0
# warp_speed <интерфейс> -> «кбит/с мс» (мс — TCP-рукопожатие через туннель, ~1 круг) или «- -»
warp_speed() {
    local cmd="$CURL_BIN -s -k -m 15 --connect-timeout 5 --speed-time 5 --speed-limit 1024 -o /dev/null --interface $1 --resolve speed.cloudflare.com:443:162.159.140.220 -w '%{size_download} %{time_total} %{time_appconnect} %{time_connect} %{http_code}' 'https://speed.cloudflare.com/__down?bytes=1000000'" out
    if [ "$WARP_SU_G" = "1" ]; then out=$($SUG_CMD "$DNSPROXY_GID" -c "$cmd" 2>/dev/null); else out=$(eval "$cmd" 2>/dev/null); fi
    echo "$out" | awk '$5 == 200 && $1 >= 1000000 && $2 > $3 { printf "%d %d\n", $1 * 8 / ($2 - $3) / 1000, $4 * 1000 + 0.5; ok = 1 } END { if (!ok) print "- -" }'
}
warp_hist_tick() {   # now
    [ "$WARP_SPEED_HIST" = 1 ] || return 0
    [ $(($1 - WARP_HIST_TS)) -ge 3600 ] && [ $(($1 - WARP_TS)) -ge 120 ] || return 0
    WARP_HIST_TS=$1
    local ch="" colo="${WARP_COLO_UP:-$WARP_COLO}" nk="$NET_KEY"
    [ "$WARP_CH_STATE" = up ] && [ -d /sys/class/net/$WARP_CH_IF ] && ch=$WARP_CH_IF
    (
        w=$(warp_speed $WARP_IF); c="- -"; [ -n "$ch" ] && c=$(warp_speed $ch)
        set -- $w $c
        echo "$WARP_HIST_TS|${colo:--}|${nk:--}|$1|$2|$3|$4" >> "$WARP_HIST"
        [ "$(wc -l < "$WARP_HIST")" -gt 220 ] && { tail -n 200 "$WARP_HIST" > "$WARP_HIST.tmp" && mv -f "$WARP_HIST.tmp" "$WARP_HIST"; }
    ) </dev/null >/dev/null 2>&1 &
}

# Потолок отдачи через WARP (WARP_UP_MBIT, через свой сервер — WARP_UP_CHAIN_MBIT, 25.12): большая отправка с ноутбука забивала очередь в туннеле — на 13T отклик
# сайтов 0,9–4,1 с вместо 0,9, GitHub не догружался. htb чуть ниже канала держит очередь у нас, а fq_codel выпускает
# соединения по кругу: 0,9 с и под полной отдачей. Ставится на туннель, где соединения ещё видны порознь: свой сервер
# (warp1), если поднят, иначе warp0. Что идёт мимо своего сервера — тогда без потолка. Туннель сняли — tc ушёл с ним
WARP_SHAPE_SIG=""
WARP_SHAPE_BAD=0
warp_shape_sync() {   # каждый круг; без изменений — ни одного процесса
    local i="" n="" want="" c=0
    if [ "$WARP_STATE" = up ]; then
        i=$WARP_IF; c=$WARP_UP_MBIT
        [ "$WARP_CH_STATE" = up ] && { i=$WARP_CH_IF; c=$WARP_UP_CHAIN_MBIT; }
        read -r n 2>/dev/null < /sys/class/net/$i/ifindex
        [ -n "$n" ] && [ "$c" != 0 ] && [ "$WARP_SHAPE_BAD" = 0 ] && want="$i $n $c"
    fi
    [ "$want" = "$WARP_SHAPE_SIG" ] && return 0
    [ -n "$WARP_SHAPE_SIG" ] && "$TC_BIN" qdisc del dev ${WARP_SHAPE_SIG%% *} root >/dev/null 2>&1
    WARP_SHAPE_SIG="$want"
    [ -n "$want" ] || return 0
    "$TC_BIN" qdisc del dev $i root >/dev/null 2>&1
    if "$TC_BIN" qdisc add dev $i root handle 1: htb default 1 >/dev/null 2>&1 && \
        "$TC_BIN" class add dev $i parent 1: classid 1:1 htb rate ${c}mbit ceil ${c}mbit burst 8k >/dev/null 2>&1 && \
        "$TC_BIN" qdisc add dev $i parent 1:1 fq_codel limit 1000 target 20ms interval 300ms noecn >/dev/null 2>&1; then
        log "WARP: отдача не выше $c Мбит/с ($i), соединения делят её поровну"
    else
        "$TC_BIN" qdisc del dev $i root >/dev/null 2>&1
        WARP_SHAPE_SIG=""
        # туннель пропал, пока ставили, — не вина ядра: повтор на следующем круге
        want=""; read -r want 2>/dev/null < /sys/class/net/$i/ifindex
        [ "$want" = "$n" ] || return 0
        WARP_SHAPE_BAD=1
        log "WARP: потолок отдачи не поставить — ядро не умеет htb или fq_codel; без него"
    fi
}

warp_chain_up() {
    local f="$WARP_DIR/$WARP_CHAIN.conf" ep host port a mtu i=0 rc hs=0 pk
    [ -f "$f" ] || { warp_chain_fail "нет конфига"; return 1; }
    ep=$(sed -n 's/^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*//p' "$f" | head -1 | tr -d ' \r')
    host=${ep%:*}; port=${ep##*:}
    # имя — в адрес заранее: правила ставятся на адрес, а awg резолвил бы сам (и мог получить другой)
    case "$host" in *[!0-9.]*) host=$(ping -c 1 -W 2 "$host" 2>/dev/null | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p') ;; esac
    case "$host" in [0-9]*.[0-9]*.[0-9]*.[0-9]*) ;; *) warp_chain_fail "адрес сервера не IPv4 ($ep)"; return 1 ;; esac
    case "$port" in ''|*[!0-9]*) warp_chain_fail "нет порта в Endpoint"; return 1 ;; esac
    WARP_CH_EP="$host"
    # без этих двух правил рукопожатие при упавшем WARP ушло бы к серверу напрямую — ради чего всё и делается:
    # не встали (ip без prohibit, занят pref) — не запускаем вовсе
    if ! $ip rule add to "$host" lookup $WARP_TABLE pref $WARP_CH_EP_PREF 2>/dev/null || \
       ! $ip rule add to "$host" prohibit pref $WARP_CH_NO_PREF 2>/dev/null; then
        warp_chain_down; warp_chain_fail "не встали правила «к серверу только через WARP» — не запускаю"; return 1
    fi
    WG_PROCESS_FOREGROUND=1 "$AWG_GO_BIN" "$WARP_CH_IF" > "$WARP_RUN.chain.log" 2>&1 < /dev/null &
    WARP_CH_PID=$!
    while [ $i -lt 50 ] && [ ! -S "$WARP_SOCK_DIR/$WARP_CH_IF.sock" ]; do sleep 0.1; i=$((i + 1)); done
    if [ ! -S "$WARP_SOCK_DIR/$WARP_CH_IF.sock" ]; then warp_chain_down; warp_chain_fail "amneziawg-go не запустился"; return 1; fi
    warp_wg_file "$f" "$host:$port"
    "$AWG_BIN" setconf "$WARP_CH_IF" "$WARP_DIR/.run.wg" >> "$WARP_RUN.chain.log" 2>&1; rc=$?
    rm -f "$WARP_DIR/.run.wg"
    if [ $rc != 0 ]; then warp_chain_down; warp_chain_fail "конфиг не принят (awg setconf)"; return 1; fi
    # keepalive: соединение через WARP к серверу держит NAT Cloudflare, без него после тишины рукопожатие заново
    for pk in $("$AWG_BIN" show "$WARP_CH_IF" peers 2>/dev/null); do "$AWG_BIN" set "$WARP_CH_IF" peer "$pk" persistent-keepalive 25 2>/dev/null; done
    for a in $(sed -n 's/^[[:space:]]*Address[[:space:]]*=//p' "$f" | tr ',' ' '); do
        case "$a" in *:*) $ip -6 addr add "$a" dev $WARP_CH_IF 2>/dev/null ;;
            *.*) $ip addr add "$a" dev $WARP_CH_IF 2>/dev/null; WARP_CH_ADDR="$a"; warp_src_guard add "$a" ;; esac
    done
    mtu=$(sed -n 's/^[[:space:]]*MTU[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$f" | head -1)
    [ -n "$mtu" ] && [ "$mtu" -lt "$WARP_CH_MTU" ] || mtu=$WARP_CH_MTU
    $ip link set $WARP_CH_IF mtu "$mtu" up 2>/dev/null
    echo 2 > /proc/sys/net/ipv4/conf/$WARP_CH_IF/rp_filter 2>/dev/null
    $ip route replace default dev $WARP_CH_IF table $WARP_CH_TABLE 2>/dev/null
    $ip rule add oif $WARP_CH_IF lookup $WARP_CH_TABLE pref $WARP_CH_OIF_PREF 2>/dev/null
    # рукопожатие — до ~10 с (стенд: сразу); пинг его будит
    i=0
    while [ $i -lt 10 ]; do
        hs=$("$AWG_BIN" show "$WARP_CH_IF" latest-handshakes 2>/dev/null | awk '{ print $2; exit }')
        [ "${hs:-0}" -gt 0 ] && break
        ping -c 1 -W 1 -I $WARP_CH_IF 1.1.1.1 >/dev/null 2>&1; i=$((i + 1))
    done
    if [ "${hs:-0}" -le 0 ]; then warp_chain_down; warp_chain_fail "нет рукопожатия с $host через WARP"; return 1; fi
    if ! warp_chain_probe; then warp_chain_down; warp_chain_fail "рукопожатие есть, трафика нет"; return 1; fi
    $iptables -t mangle -I POSTROUTING 1 -o $WARP_CH_IF -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss $WARP_CH_MSS 2>/dev/null
    $iptables -t mangle -I PREROUTING 1 -i $WARP_CH_IF -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss $WARP_CH_MSS 2>/dev/null
    if ! warp_chain_bulk; then warp_chain_down; warp_chain_fail "ответ есть, а 256 КБ не докачались (пришло $((WARP_CH_GOT / 1024)) КБ)"; return 1; fi
    WARP_CH_BULK_TS=$(date +%s)
    warp_chain_skip_set
    $ip rule add fwmark $WARP_MARK/$WARP_MARK lookup $WARP_CH_TABLE pref $WARP_CH_MARK_PREF 2>/dev/null
    WARP_CH_STATE=up; WARP_CH_FAILS=0; WARP_CH_CHECK_TS=$(date +%s); WARP_CH_NOTE=""; WARP_CH_WAIT=$WARP_CH_RETRY; WARP_CH_QUICK=0; WARP_CH_NAME="$WARP_CHAIN"
    log "WARP: после WARP — свой сервер $WARP_CHAIN ($host): выход ${WARP_CH_IP:-?}${WARP_CH_LOC:+, $WARP_CH_LOC}; напрямую к серверу ничего не идёт${WARP_CHAIN_SKIP:+; мимо него — $WARP_CHAIN_SKIP}"
    # что уже шло через WARP — переподключится через цепочку (кроме приложений мимо неё)
    WARP_KILL_KEEP="$WARP_CH_SKIP_UIDS"; warp_kill_sockets "свой сервер поднят"; WARP_KILL_KEEP=""
    phone_status_refresh
}

# Из warp_reconcile, пока WARP поднят
warp_chain_reconcile() {
    local now n o t
    if [ -z "$WARP_CHAIN" ] || warp_fx_on; then
        [ "$WARP_CH_STATE" = off ] || warp_chain_down "выключено"
        # свой сервер выключили в настройках (reload уже снял цепочку и поставил off) — правила мимо него тоже
        [ -n "$WARP_CH_SKIP_ON" ] && warp_chain_skip_set -
        WARP_CH_NOTE=""; WARP_CH_STATE=off
        return 0
    fi
    # WARP поднят на своём сервере, а не на Cloudflare: цепочка «свой поверх своего» ничего не прячет —
    # не поднимаем, но говорим почему (иначе WebUI вечно «ждёт WARP», ревью 25.11)
    if [ "$WARP_CF" != 1 ]; then
        [ "$WARP_CH_STATE" = up ] && warp_chain_down "WARP не Cloudflare"
        n="только поверх WARP Cloudflare, а сейчас поднят $WARP_CUR"
        if [ "$WARP_CH_NOTE" != "$n" ]; then
            log "WARP: свой сервер после WARP ($WARP_CHAIN) — $n: не запускаю"
            WARP_CH_NOTE="$n"; WARP_CH_STATE=fail; WARP_CH_RETRY_TS=0
            phone_status_refresh
        fi
        return 0
    fi
    # мимо своего сервера — и пока он не поднят или не отвечает; по подписи (список и uid), чтобы не трогать правила
    # на каждом круге; uid — раз в 30 с: переустановленное или поставленное позже приложение получает новый
    now=$(date +%s)
    if [ -z "$WARP_CH_SKIP_ON" ] || [ "${WARP_CH_SKIP_ON%"|"*}" != "$WARP_CHAIN_SKIP|$(warp_chain_skip_tg)" ] || \
       [ $((now - WARP_CH_SKIP_TS)) -ge 30 ]; then
        n=$(warp_chain_skip_uids); WARP_CH_SKIP_TS=$now
        o="${WARP_CH_SKIP_ON%"|"*}"; t=$(warp_chain_skip_tg)
        [ "$WARP_CH_SKIP_ON" = "$WARP_CHAIN_SKIP|$t|$n" ] || warp_chain_skip_set "$n"
        # сети Telegram мимо сервера включились или снялись сами (сменилась площадка): открытое к ним раздачей и
        # телефоном шло другим путём — закрыть, иначе висело бы до тайм-аута
        if [ -n "$o" ] && [ "${o##*"|"}" != "$t" ] && [ "$WARP_CH_STATE" = up ]; then
            o=$(warp_drop_tether_ct "$(warp_tg4)")
            warp_kill_sockets "Telegram мимо своего сервера" "$(warp_tg4)" -
            log "WARP: площадка ${WARP_COLO_UP:-?} — сети Telegram $([ "$t" = 1 ] && echo 'мимо своего сервера' || echo 'через свой сервер (на российской площадке Telegram по IPv4 режется)'); закрыто соединений раздачи к Telegram: ${o:-0}"
        fi
    fi
    case "$WARP_CH_STATE" in
        off) warp_chain_up ;;
        fail) [ "$now" -ge "$WARP_CH_RETRY_TS" ] && warp_chain_up ;;
        up)
            if { [ -n "$WARP_CH_PID" ] && ! kill -0 "$WARP_CH_PID" 2>/dev/null; } || [ ! -d /sys/class/net/$WARP_CH_IF ]; then
                warp_chain_down "туннель пропал"   # следующий проход поднимет заново
                return 0
            fi
            [ $((now - WARP_CH_CHECK_TS)) -lt $WARP_CHECK_SECS ] && return 0
            WARP_CH_CHECK_TS=$now
            # netd мог перетряхнуть правила
            $ip rule show 2>/dev/null | grep -q "^$WARP_CH_MARK_PREF:" || \
                { warp_chain_skip_set; $ip rule add fwmark $WARP_MARK/$WARP_MARK lookup $WARP_CH_TABLE pref $WARP_CH_MARK_PREF 2>/dev/null; }
            # WARP сам не отвечает (нет сети, метро) — цепочке внутри него ответить нечем: проба ничего не скажет и стоила
            # бы до 14 с цикла демона; промах не считаем, следующая — через 10 с (ревью 25.11)
            if [ "$WARP_NONET" = 1 ] || [ "${WARP_FAILS:-0}" -gt 0 ]; then
                WARP_CH_CHECK_TS=$(( $(date +%s) - WARP_CHECK_SECS + 10 ))
                return 0
            fi
            # «через 10 с» — от конца проверок (как у WARP): проба без ответа сама ~14 с, и от now следующая шла бы сразу
            if warp_chain_probe; then
                [ $WARP_CH_FAILS -gt 0 ] || [ "$WARP_CH_NONET" = 1 ] && log "WARP: свой сервер после WARP ($WARP_CHAIN) снова отвечает"
                WARP_CH_FAILS=0; WARP_CH_NONET=0
                # раз в час — докачка: короткий ответ проходит и там, где длинный поток глохнет
                if [ $((now - WARP_CH_BULK_TS)) -ge 3600 ]; then
                    WARP_CH_BULK_TS=$now
                    warp_chain_bulk || { warp_chain_down "не докачивает"; warp_chain_fail "ответ есть, а 256 КБ не докачались (пришло $((WARP_CH_GOT / 1024)) КБ)"; }
                fi
            elif [ "$ZAPRET_WL" != 1 ] && ! warp_uplink; then
                # молчит и связь мимо туннеля (метро) — сервер не виноват: промах не считаем, проверяем чаще; как у WARP.
                # 25.11 в метро цепочка дошла до 2/3 только из-за обрывов, при длинном — ушла бы в паузу до 30 мин.
                # Белый список (ZAPRET_WL): warp_uplink всегда «нет», а WARP жив (проверка выше) — промах считаем,
                # иначе Telegram часами уходил бы в мёртвую цепочку вместо WARP
                WARP_CH_CHECK_TS=$(( $(date +%s) - WARP_CHECK_SECS + 10 ))
                [ "$WARP_CH_NONET" = 1 ] || log "WARP: свой сервер после WARP ($WARP_CHAIN) не отвечает, но и напрямую сети нет — не считаю"
                WARP_CH_NONET=1; WARP_CH_FAILS=0
            else
                WARP_CH_FAILS=$((WARP_CH_FAILS + 1))
                WARP_CH_CHECK_TS=$(( $(date +%s) - WARP_CHECK_SECS + 10 ))
                log "WARP: свой сервер после WARP ($WARP_CHAIN) не отвечает ($WARP_CH_FAILS/3)"
                if [ $WARP_CH_FAILS -ge 3 ]; then warp_chain_down "не отвечает"; warp_chain_fail "не отвечал 3 проверки подряд"; fi
            fi ;;
    esac
}
