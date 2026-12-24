#!/system/bin/sh
# ============================================================================
# Мост WebUI -> модуль. Страница (webroot/index.html) зовёт только этот
# скрипт и только с фиксированными командами; значения настроек проверяет
# сам service.sh (--check), записываются они как данные, не как код.
#
#   webctl.sh status           статус демона (КЛЮЧ=значение)
#   webctl.sh conf             D КЛЮЧ=умолчание / U КЛЮЧ=из файла
#   webctl.sh set КЛЮЧ ЗНАЧ    записать в vpn_tether.conf (с проверкой)
#   webctl.sh unset КЛЮЧ       вернуть к умолчанию (строка комментируется)
#   webctl.sh conf-export      настройки и свой список сайтов одним файлом в «Загрузки»
#   webctl.sh conf-check B64   импорт: проверить строки КЛЮЧ=значение -> OK|BAD|UNK КЛЮЧ
#   webctl.sh apply            демону: перечитать настройки -> токен
#   webctl.sh toggle           VPN <-> напрямую -> токен
#   webctl.sh ack              последний подтверждённый токен
#   webctl.sh log [N]          хвост лога
#   webctl.sh apps             пакеты пользователя + системные с иконкой
#   webctl.sh doh              проверка DoH через запущенный dnsproxy
#   webctl.sh zlist|zdefault|zauto    списки zapret: свой / встроенный / авто
#   webctl.sh zlist-set 'д1 д2'       записать свой список (с проверкой)
#   webctl.sh zauto-clear             очистить автосписок
#   webctl.sh zauto-info              автосписок с причинами: домен|когда|сбросы/зависания/редиректы|phone/tether
#   webctl.sh zauto-del ДОМЕН         убрать один домен из автосписка
#   webctl.sh logs-send               логи одним файлом в «Загрузки» + окно «Поделиться»
#   webctl.sh sitetest ДОМЕН          открывается ли сайт мимо VPN без/с обходом
#   webctl.sh ytspeed                 скорость "видео YouTube" мимо VPN без/с обходом
#   webctl.sh znet                    текущая сеть + стратегии, запомненные для сетей
#   webctl.sh znet-set СТР 'АРГ' [ЗАМЕТКА] ['АРГ_YT']   запомнить стратегию для текущей сети
#   webctl.sh diag                    диагностика сети: DNS, обрыв 16 КБ, белые списки, Telegram
#   webctl.sh znet-del КЛЮЧ           забыть стратегию сети
#   webctl.sh zevents [N]             журнал сторожа обхода (последние N)
#   webctl.sh zhist                   прежние стратегии текущей сети (для сторожа)
#   webctl.sh metatest                какие адреса Meta отдаёт DNS "как из Европы"
#   webctl.sh geocheck                8 сервисов гео-списка: есть ли прокси гео-DoH и отвечает ли он
#   webctl.sh geolist|geolist-update  добавка к гео-списку с сайта zapret.moe: что взято / скачать сейчас
#   webctl.sh zalt [z2|n1]            сайты со своей стратегией в текущей сети (записи движка): сайт|аргументы|дата
#   webctl.sh zalt-clear              забыть их (и «не открылись ничем»)
#   webctl.sh zscan-start sites ['сайты']  подобрать своё сайтам (без списка — из списков zapret)
#   webctl.sh zscan-start yt|dc       подбор только для YouTube или Discord, с замером скорости
#   webctl.sh zscan-start quic        проходит ли QUIC YouTube с подделкой в этой сети
#   webctl.sh znet-own yt|dc [АРГУМЕНТЫ] [manual]  своя стратегия YouTube или Discord сети (пусто — как общая)
#   webctl.sh zquick                  стратегии быстрого подбора (для ручного выбора)
#   webctl.sh net-renew               коротко 2G и обратно: новая сессия и адрес у оператора
#   webctl.sh warp-list|warp-gen [N]|warp-import ИМЯ BASE64|warp-del ИМЯ|warp-export ИМЯ|warp-save ИМЯ|warp-saveall
#   webctl.sh warp-i1gen ИМЯ|warp-i1list|warp-i1del ИМЯ   свой I1 для WARP_I1 (имя в поддельном QUIC Initial)
#   webctl.sh warp-stats              туннель: последнее рукопожатие и трафик (awg show)
#   webctl.sh chain-seg               каскад по участкам: пинг и скорость через WARP и через свой сервер
#   webctl.sh geocheck-all АДРЕС…|geocheck-all-st  «Сравнить все гео-DoH» одним заданием в фоне и его ход
#   webctl.sh speed-hist              история скорости WARP (демон, 1 МБ раз в час): «время|площадка|сеть|кбит/с|мс|…»
#   webctl.sh warp-reconnect          тот же конфиг заново (новая сессия Cloudflare)
#   webctl.sh warp-mq-reset           новый аккаунт MASQUE: старый удалить, демон создаст новый при подъёме
#   webctl.sh fx-status|fx-import UID СЕССИЯ|fx-logout   вход Mozilla для Firefox VPN
#                                     конфиги WARP (AmneziaWG) — см. warp/warp.sh
# ============================================================================

MODDIR="${0%/*}"
[ -f "$MODDIR/service.sh" ] || MODDIR=/data/adb/modules/vpn-to-hotspot-usb
PATH="$PATH:$MODDIR/bin"; export PATH   # curl: нет системного — свой из модуля

FX_DIR=/data/adb/vpn_tether_fx   # OPERA_FX_DIR в lib/opera.sh
CONF="${VPN_TETHER_CONF:-/data/adb/vpn_tether.conf}"   # переменная — только для тестов
STATUS_FILE="$MODDIR/status"
FLAG_FILE="$MODDIR/vpn_tether_enabled"
REQ_FILE="$MODDIR/toggle_req"
ACK_FILE="$MODDIR/toggle_ack"
RELOAD_FILE="$MODDIR/reload_req"
DNS_FLUSH_FILE="$MODDIR/dnsflush_req"
PID_FILE=/data/local/tmp/vpn_tether.pid
LOG_FILE=/data/local/tmp/vpn_tether.log
DNSPROXY_PID_FILE=/data/local/tmp/vpn_tether_dnsproxy.pid
DNSPROXY_PORT=5354
ZLIST_USER=/data/adb/vpn_tether_zapret.txt
ZLIST_AUTO=/data/adb/vpn_tether_zapret_auto.txt
ZAUTO_LOG=/data/adb/vpn_tether_zapret_auto.log   # причины (nfqws --hostlist-auto-debug)
ZAUTO_WHO=/data/adb/vpn_tether_zapret_auto.who   # «p адрес телефона» / «t сеть раздачи/маска» — чей клиент в журнале
ZSCAN=/data/local/tmp/vpn_tether_zscan
ZNETS=/data/adb/vpn_tether_zapret_nets
ZHIST=/data/adb/vpn_tether_zapret_hist      # ключ|стратегия|аргументы|дата|заметка|аргументы_YouTube|аргументы_Discord — прежние стратегии сетей
ZNETS2=/data/adb/vpn_tether_zapret2_nets    # nfqws2: ключ|стратегия|название|заметка|дата (стратегия — имя файла zapret2/strategies)
ZHIST2=/data/adb/vpn_tether_zapret2_hist    # nfqws2: ключ|стратегия|дата|заметка — прежние рабочие, сторож пробует их первыми
ZEVENTS=/data/adb/vpn_tether_zapret_events  # дата|сеть|событие — журнал сторожа и подбора
ZALT=/data/adb/vpn_tether_zapret_alt        # ключ|название|сайт|аргументы|дата — своя стратегия сайтов
ZSKIP=/data/adb/vpn_tether_zapret_altskip   # ключ|сайт|epoch — не открылись ничем
BB=/data/adb/ksu/bin/busybox
[ -x "$BB" ] || BB=/data/adb/magisk/busybox
[ -x "$BB" ] || BB=/data/adb/ap/bin/busybox
# в Android 8 нет awk (MT6580, 04.11): этот скрипт идёт под mksh, не под busybox. А awk 20121220
# (Android 9, Redmi 4X, 09.11) падает (SIGSEGV) на любом унарном «!»: !s[$1]++, !/…/, exit !(…)
( echo x | awk '!/y/' ) >/dev/null 2>&1 || awk() { "$BB" awk "$@"; }

# адрес через DoH. 1.1.1.1 в Android 8 не проходит проверку: корня SSL.com нет в
# cacerts (MT6580, rc=60), тогда 8.8.8.8
doh_ip() {   # имя таймаут
    local u r
    for u in "https://1.1.1.1/dns-query?name=$1&type=A" "https://8.8.8.8/resolve?name=$1&type=A"; do
        r=$(curl -s -m "$2" --capath "$CA" -H 'accept: application/dns-json' "$u" 2>/dev/null | grep -oE '"data":"[0-9.]+"' | head -1 | grep -oE '[0-9.]+')
        [ -n "$r" ] && { echo "$r"; return 0; }
    done
    return 1
}

daemon_pid() {
    local pid
    pid=$(cat "$PID_FILE" 2>/dev/null)
    [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null || return 0
    # pid-файл от упавшего демона: номер мог достаться чужому процессу, а
    # USR1 по умолчанию его завершает
    case "$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)" in
        *vpn-to-hotspot-usb/service.sh*) echo "$pid" ;;
        # запущен руками по относительному пути: «service.sh» из каталога модуля
        *service.sh*) [ "$(ls -l "/proc/$pid/cwd" 2>/dev/null | awk '{print $NF}')" = "$MODDIR" ] && echo "$pid" ;;
    esac
}

# идёт подбор / сторож / проверка сайтов (scan.sh): их curl от root попал бы
# в очередь проверки сайта со своей стратегией и испортил вердикт
zscan_busy() {
    local pid
    pid=$(cat "$ZSCAN.pid" 2>/dev/null)
    [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null || return 1
    case "$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)" in *zapret/scan.sh*) return 0 ;; esac
    return 1
}

# идёт регистрация WARP (warp/warp.sh gen): её nfqws тоже ловит curl от root
# замок старше 3 мин — от убитого процесса (gen обновляет его на каждом конфиге)
warpgen_busy() { [ -n "$(find /data/local/tmp/vpn_tether_warpgen.lock -maxdepth 0 -mmin -3 2>/dev/null)" ]; }

# ядро без connbytes (демон проверил, zapret_caps) — правило проверки без него
CB_OUT="-m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:40"   # как у демона (ZAPRET_CB_OUT)
grep -q '^cb=0' /data/local/tmp/vpn_tether_zcaps 2>/dev/null && CB_OUT=""

# Текущая сеть: "<ключ>|<название>" (zapret/netid.sh по WAN из status)
cur_net() {
    local wan
    wan=$(sed -n 's/^wan=//p' "$STATUS_FILE" 2>/dev/null)
    [ -n "$wan" ] || return 0
    sh "$MODDIR/zapret/netid.sh" "$wan" 2>/dev/null | head -1
}

# Токен, по которому страница ждёт подтверждения от демона
signal_daemon() {
    local pid token
    pid=$(daemon_pid)
    [ -n "$pid" ] || { echo "ERR демон не запущен"; return 1; }
    token="$(date +%s)-$$"
    echo "$token" > "$REQ_FILE"
    kill -USR1 "$pid" 2>/dev/null || { echo "ERR сигнал не доставлен"; return 1; }
    echo "OK $token"
}

# sitetest и ytspeed — с группой подбора (zapret/scan.sh, SCAN_GID): правила проверки берут только свои
# соединения, а не весь root (02.12 у подбора под «root, кроме dnsproxy» попадали соединения AdGuard).
# Одновременно они не идут (zscan_busy). vtgid не запустился — как раньше: CHK_OWN — метка, CHK_ALL — мимо AdGuard
CHK_GID=3986
CHK_OWN="--uid-owner 0 ! --gid-owner 3999"; CHK_ALL="--uid-owner 0"
case "$1" in sitetest|ytspeed)
    if grep -q "^Gid:[[:space:]]*$CHK_GID[[:space:]]" /proc/self/status; then
        CHK_OWN="--uid-owner 0 --gid-owner $CHK_GID"; CHK_ALL=$CHK_OWN
    elif [ -z "$VT_CHK_REEXEC" ]; then
        case "$(uname -m)" in aarch64|arm64) vg="$MODDIR/bin/vtgid-arm64" ;; *) vg="$MODDIR/bin/vtgid-arm" ;; esac
        if [ -x "$vg" ] && "$vg" $CHK_GID -c true 2>/dev/null; then
            VT_CHK_REEXEC=1 VT_CHK_SELF="$MODDIR/webctl.sh" VT_CHK_CMD=$1 VT_CHK_ARG=$2
            export VT_CHK_REEXEC VT_CHK_SELF VT_CHK_CMD VT_CHK_ARG
            exec "$vg" $CHK_GID -c 'exec /system/bin/sh "$VT_CHK_SELF" "$VT_CHK_CMD" "$VT_CHK_ARG"'
        fi
    fi ;;
esac

case "$1" in
    status)
        if [ -n "$(daemon_pid)" ]; then echo "daemon=1"; else echo "daemon=0"; fi
        # без демона: секунды с загрузки — страница отличит «запускается» от «не запущен»
        echo "uptime=$(cut -d. -f1 /proc/uptime)"
        sed -n 's/^version=/module_version=/p' "$MODDIR/module.prop"
        # строки 1-2 — старый формат, страница читает только КЛЮЧ=значение
        sed '1,2d' "$STATUS_FILE" 2>/dev/null
        # итог последней проверки сторожа (пишет zapret/scan.sh check)
        w=$(head -n 1 "$ZSCAN.wd" 2>/dev/null | tr -d '\r')
        [ -n "$w" ] && echo "zwd_last=$w"
        # волна свежая: сторож мог и не запуститься (VPN, выключен), и zwd_last остался бы навсегда
        # и своей сети: в метке ключ сети, где её поставил сторож (scan.sh wave_mark), пустая — прежний формат (03.12:
        # волна с Wi-Fi соседей горела на YOTA)
        if [ -n "$(find "$ZSCAN.wave" -maxdepth 0 -mmin -30 2>/dev/null)" ]; then
            w=$(head -n 1 "$ZSCAN.wave" 2>/dev/null)
            { [ -z "$w" ] || [ "$w" = "$(sed -n 's/^net_key=//p' "$STATUS_FILE" 2>/dev/null | head -n 1)" ]; } && echo "zwave=1"
        fi
        # выход и Google после последней смены сети (пишет демон, wan_exit_probe)
        [ -f /data/local/tmp/vpn_tether_exit ] && echo "exit=$(head -n 1 /data/local/tmp/vpn_tether_exit)"
        ;;

    z2-reserve)
        case "$2" in
            1) (umask 077; : > /data/adb/vpn_tether_z2_reserve) || exit 1 ;;
            0) rm -f /data/adb/vpn_tether_z2_reserve || exit 1 ;;
            *) exit 1 ;;
        esac
        echo OK ;;
    conf)
        [ ! -f /data/adb/vpn_tether_z2_reserve ] || echo 'R enabled'
        sed 's/^/R name /' "$MODDIR/zapret2/reserve.list" 2>/dev/null
        sh "$MODDIR/service.sh" --defaults 2>/dev/null | sed 's/^/D /'
        [ -f "$CONF" ] && tr -d '\r' < "$CONF" | awk '
            { sub(/#.*/, "") }
            /=/ {
                k = $0; sub(/=.*/, "", k); gsub(/[ \t]/, "", k)
                v = $0; sub(/^[^=]*=/, "", v)
                sub(/^[ \t]+/, "", v); sub(/[ \t]+$/, "", v)
                if (v ~ /^".*"$/ || v ~ /^\x27.*\x27$/) v = substr(v, 2, length(v) - 2)
                if (k != "") print "U " k "=" v
            }'
        ;;

    set)
        key="$2"; val="$3"
        sh "$MODDIR/service.sh" --check "$key" "$val" 2>/dev/null
        case $? in
            0) ;;
            2) echo "ERR неизвестный ключ"; exit 1 ;;
            *) echo "ERR недопустимое значение"; exit 1 ;;
        esac
        [ -f "$CONF" ] || { : > "$CONF"; chmod 600 "$CONF"; }
        # Первая строка с этим ключом (рабочая или закомментированная
        # подсказка) становится КЛЮЧ=значение, остальные рабочие —
        # комментируются. Значение идёт через ENVIRON: awk его не разбирает.
        K="$key" V="$val" awk '
            BEGIN { k = ENVIRON["K"]; v = ENVIRON["V"]; done = 0 }
            {
                line = $0; t = line; sub(/\r$/, "", t)
                s = t; sub(/^[ \t]*/, "", s)
                c = s; sub(/^#[ \t]*/, "", c)
                if (index(c, k "=") == 1 || index(c, k " =") == 1) {
                    if (!done) { print k "=" v; done = 1; next }
                    if (s !~ /^#/) { print "#" t; next }
                }
                print line
            }
            END { if (!done) print k "=" v }' "$CONF" > "$CONF.tmp" && \
            cat "$CONF.tmp" > "$CONF"
        rm -f "$CONF.tmp"
        echo "OK"
        ;;

    conf-export)
        # настройки одним файлом в «Загрузки»: свои значения из vpn_tether.conf
        # (только известные ключи, последнее из повторов) и свой список сайтов
        # обхода. Импорт — в WebUI: файл -> форма -> «Применить»
        F=/storage/emulated/0/Download/vpn_tether_settings_$(date '+%Y%m%d_%H%M').conf
        {
            echo "# VPN Tether — настройки, $(date '+%d.%m.%Y %H:%M')"
            sed -n 's/^version=/# модуль: /p' "$MODDIR/module.prop"
            echo "# Импорт: WebUI -> Сервис -> «Импорт настроек». Чего нет в файле — вернётся к умолчанию."
            sh "$MODDIR/webctl.sh" conf | awk '
                /^D / { k = substr($0, 3); sub(/=.*/, "", k); d[k] = 1; next }
                /^U / { l = substr($0, 3); k = l; sub(/=.*/, "", k)
                        if (k in d) { if (!(k in v)) o[++n] = k; v[k] = l } }
                END { for (i = 1; i <= n; i++) print v[o[i]] }'
            l=$(sed 's/#.*//' "$ZLIST_USER" 2>/dev/null | tr -d '\r' | tr -s ' \t\n' '   ' | sed 's/^ //; s/ $//')
            [ -n "$l" ] && echo "ZAPRET_LIST=$l"
        } > "$F" 2>/dev/null
        [ -s "$F" ] || { echo "ERR не удалось записать в «Загрузки»"; exit 1; }
        chmod 644 "$F" 2>/dev/null
        ( content call --uri content://media --method scan_file --arg "$F" >/dev/null 2>&1 & )
        echo "OK $F" ;;

    conf-check)
        # импорт настроек: «КЛЮЧ=значение» построчно (base64) -> «OK|BAD|UNK КЛЮЧ»
        # на строку; проверка та же, что у set (service.sh), одним процессом
        [ ${#2} -le 200000 ] || { echo "ERR файл слишком большой"; exit 1; }
        B64=base64
        command -v base64 >/dev/null 2>&1 || for b in /data/adb/ksu/bin/busybox /data/adb/magisk/busybox /data/adb/ap/bin/busybox; do
            [ -x "$b" ] && { B64="$b base64"; break; }
        done
        printf '%s' "$2" | $B64 -d 2>/dev/null | sh "$MODDIR/service.sh" --check-lines 2>/dev/null ;;

    unset)
        key="$2"
        case "$key" in ''|*[!A-Z0-9_]*) echo "ERR ключ"; exit 1 ;; esac   # с цифрами: ZAPRET2_*
        [ -f "$CONF" ] || { echo "OK"; exit 0; }
        K="$key" awk '
            BEGIN { k = ENVIRON["K"] }
            {
                t = $0; sub(/\r$/, "", t); s = t; sub(/^[ \t]*/, "", s)
                if (s !~ /^#/ && (index(s, k "=") == 1 || index(s, k " =") == 1)) { print "#" t; next }
                print
            }' "$CONF" > "$CONF.tmp" && cat "$CONF.tmp" > "$CONF"
        rm -f "$CONF.tmp"
        echo "OK"
        ;;

    apply)
        : > "$RELOAD_FILE"
        signal_daemon || rm -f "$RELOAD_FILE"
        ;;

    toggle)
        [ -n "$(daemon_pid)" ] || { echo "ERR демон не запущен"; exit 1; }
        if [ -f "$FLAG_FILE" ]; then rm -f "$FLAG_FILE"; else touch "$FLAG_FILE"; fi
        signal_daemon
        ;;

    ack)
        cat "$ACK_FILE" 2>/dev/null
        ;;

    log)
        n="${2:-200}"
        case "$n" in ''|*[!0-9]*) n=200 ;; esac
        tail -n "$n" "$LOG_FILE" 2>/dev/null
        ;;
    logs-send)
        # Один текстовый файл для разбора проблемы: в «Загрузки», затем окно
        # «Поделиться». Файл виден приложениям через MediaStore (scan_file),
        # поэтому его можно отправить в мессенджер. Не вышло — файл всё равно
        # в «Загрузках» (ответ «OK путь nosend»).
        F=/storage/emulated/0/Download/vpn_tether_logs_$(date '+%Y%m%d_%H%M').txt
        # Обезличить (21.12, по Ozymandias 2.1.3: в журнал — без адресов): файл выкладывают на форум, а в нём были адрес
        # телефона у оператора, внешний, адрес своего сервера и личные ключи в адресах DoH. Сначала собираем в /data/local/tmp
        # (не в «Загрузки» — там файл виден приложениям), потом метки вместо адресов. Остаются адреса раздачи (её подсеть
        # нужна для разбора), сайтов, Cloudflare, Google и DNS. Замена не удалась — файла нет: лучше без логов, чем с адресами
        R=/data/local/tmp/vpn_tether_logs.raw; Q=/data/local/tmp/vpn_tether_logs.sed
        rm -f "$R" "$Q"
        # точный адрес или имя -> метка; по краям — не цифра и не буква, чтобы 1.2.3.4 не задел 11.2.3.45
        lmask() { [ -n "$1" ] && echo "s#(^|[^0-9A-Za-z.:])$(echo "$1" | sed 's/[.]/\\./g')([^0-9A-Za-z]|\$)#\\1($2)\\2#g" >> "$Q"; }
        {
            tif=" $(sed -n 's/^ifaces=//p' "$STATUS_FILE" 2>/dev/null | tr '/,' '  ') "
            /system/bin/ip -o addr show 2>/dev/null | while read -r _ i fam a _; do
                i=${i%@*}
                case "$i" in lo|rndis*|ncm*|usb*|bt-pan*|ap*|swlan*|softap*) continue ;; esac
                case "$tif" in *" $i "*) continue ;; esac
                case "$fam" in inet|inet6) ;; *) continue ;; esac
                a=${a%/*}
                case "$a" in fe80:*|::1|127.*) continue ;; esac
                lmask "$a" "адрес телефона"
            done
            # прежние адреса телефона: zauto-info копит их в ZAUTO_WHO («p адрес», из «Network change» обеих сессий журнала)
            sed -n 's/^p //p' "$ZAUTO_WHO" 2>/dev/null | while read -r a; do lmask "$a" "адрес телефона"; done
            lmask "$(cut -d'|' -f3 /data/local/tmp/vpn_tether_exit 2>/dev/null)" "внешний адрес"
            lmask "$(sed -n 's/^warp_chain_ip=//p' "$STATUS_FILE" 2>/dev/null)" "свой сервер"
            # свои серверы WARP-хранилища: адрес или имя из Endpoint, кроме Cloudflare
            for c in /data/adb/vpn_tether_warp/*.conf; do
                [ -f "$c" ] || continue
                e=$(sed -n 's/^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*//p' "$c" | head -n 1 | tr -d '\r[] ')
                e=${e%:*}
                case "$e" in ''|162.159.*|188.114.*|*cloudflareclient.com|2606:4700:*) continue ;; esac
                lmask "$e" "свой сервер"
            done
            # прежние адреса у оператора по тексту строк (ревью 21.12): «Network change: … ip=A→B gw=…», перезапуск dnsproxy
            # «wan:rmnet_data1@адрес»; свой сервер — «свой сервер ИМЯ (вход): выход АДРЕС», и с удалённым конфигом. Ключи DoH, MAC
            echo 's#(ip=)[0-9A-Fa-f.:]*→[0-9A-Fa-f.:]*#\1(адрес телефона)→(адрес телефона)#g'
            echo 's#(gw=)[0-9A-Fa-f.:]*→[0-9A-Fa-f.:]*#\1(шлюз)→(шлюз)#g'   # шлюз оператора — в той же /30, что и телефон
            echo 's#(wan:[^ @]*@)[0-9A-Fa-f.:]+#\1(адрес телефона)#g'
            echo 's#(свой сервер [^ ]+ \()[^)]*(\): выход )[0-9A-Fa-f.:?]+#\1(свой сервер)\2(свой сервер)#g'
            echo 's#(/dns-query/)[A-Za-z0-9_-]+#\1(ключ)#g'
            echo 's#(dns\.nextdns\.io/)[A-Za-z0-9]+#\1(ключ)#g'
            echo 's#[A-Za-z0-9-]+\.(dns\.nextdns\.io|d\.adguard-dns\.com)#(ключ).\1#g'
            echo 's#([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}#(MAC)#g'
        } >> "$Q"
        {
            echo "=== VPN Tether — логи для разбора, $(date '+%d.%m.%Y %H:%M:%S')"
            echo "адреса телефона, внешний, своего сервера, ключи DoH и MAC заменены метками"
            sed -n 's/^version=/модуль: /p' "$MODDIR/module.prop"
            echo "телефон: $(getprop ro.product.manufacturer) $(getprop ro.product.model), Android $(getprop ro.build.version.release), ядро $(uname -r)"
            echo; echo "=== состояние"; sed '1,2d' "$STATUS_FILE" 2>/dev/null
            echo; echo "=== настройки (vpn_tether.conf, без комментариев)"; grep -v '^[[:space:]]*#' "$CONF" 2>/dev/null | grep . | sed 's#://[^ ]*@#://***@#'
            echo; echo "=== журнал модуля (последние 3000 строк)"; tail -n 3000 "$LOG_FILE" 2>/dev/null
            echo; echo "=== журнал прошлого запуска (последние 500 строк)"; tail -n 500 "$LOG_FILE.prev" 2>/dev/null
            echo; echo "=== сторож и подбор (последние 100)"; tail -n 100 "$ZEVENTS" 2>/dev/null
            echo; echo "=== стратегии сетей"; cat "$ZNETS" 2>/dev/null
            echo; echo "=== свои стратегии сайтов"; cat "$ZALT" 2>/dev/null
            echo; echo "=== автосписок: домен|когда|сбросы/зависания/редиректы|кто"; sh "$MODDIR/webctl.sh" zauto-info 2>/dev/null
            echo; echo "=== nfqws (последние 50 строк)"; tail -n 50 /data/local/tmp/vpn_tether_nfqws.log 2>/dev/null
            echo; echo "=== vtfox (последние 60 строк)"; tail -n 60 /data/local/tmp/vpn_tether_op.log 2>/dev/null | sed 's#://[^ ]*@#://***@#'
            echo; echo "=== hev-socks5-tproxy (последние 20 строк)"; tail -n 20 /data/local/tmp/vpn_tether_ophev.log 2>/dev/null
            echo; echo "=== ip rule"; ip rule 2>/dev/null
            echo; echo "=== цепочки модуля (filter / nat / mangle)"
            for t in filter nat mangle; do iptables -w 2 -t $t -S 2>/dev/null | grep -E 'VPN_|ZAPRET' | sed "s/^/$t: /"; done
        } > "$R" 2>&1
        if ! sed -E -f "$Q" "$R" > "$F" 2>/dev/null; then rm -f "$F" "$R" "$Q"; echo "ERR не удалось убрать адреса из логов"; exit 1; fi
        rm -f "$R" "$Q"
        [ -s "$F" ] || { echo "ERR не удалось записать файл"; exit 1; }
        chmod 644 "$F" 2>/dev/null
        content call --uri content://media --method scan_file --arg "$F" >/dev/null 2>&1
        id=$(content query --uri content://media/external/file --projection _id --where "_data='$F'" 2>/dev/null | grep -oE '_id=[0-9]+' | head -1 | cut -d= -f2)
        # am — от uid 2000 (shell): разрешение на чтение, выданное от root,
        # система отбрасывает («the system cannot issue a Uri permission grant»),
        # и мессенджер пишет «вложение не поддерживается». Ссылка ещё и в -d:
        # am не переносит EXTRA_STREAM в ClipData, разрешение выдаётся только на
        # данные интента. Флаги одним -f: он заменяет, а не дополняет
        # --grant-read-uri-permission (0x1 = FLAG_GRANT_READ_URI_PERMISSION).
        U="content://media/external/file/$id"
        # подпись к файлу в мессенджере: версия и время сбора логов
        V=$(sed -n 's/^version=//p' "$MODDIR/module.prop"); T=$(date '+%d.%m.%Y %H:%M')
        if [ -n "$id" ] && su 2000 -c "am start -a android.intent.action.SEND -t text/plain -d '$U' \
                --eu android.intent.extra.STREAM '$U' \
                --es android.intent.extra.SUBJECT 'VPN Tether $V: логи от $T' \
                -f 0x10000001" >/dev/null 2>&1; then
            echo "OK $F"
        else
            echo "OK $F nosend"
        fi
        ;;
    links)      # ссылки автора: links.txt из main на GitHub раз в 12 ч, иначе прежние; без них WebUI берёт вшитые
        L=/data/local/tmp/vpn_tether_links
        # идёт подбор или создание WARP — их правила ловят curl от root: берём прежний ответ, спросим в другой раз
        if ! zscan_busy && ! warpgen_busy && { [ ! -s "$L" ] || [ -n "$(find "$L" -maxdepth 0 -mmin +720 2>/dev/null)" ]; }; then
            CA=/apex/com.android.conscrypt/cacerts
            [ -d "$CA" ] || CA=/system/etc/security/cacerts
            # только known-ключи и адреса t.me / 4pda.to / github.com, без кавычек и пробелов
            t=$(curl -s -m 6 --capath "$CA" https://raw.githubusercontent.com/JagKubarev/vpn-tethering-ultra/main/links.txt 2>/dev/null |
                tr -d '\r' | grep -E '^(tg|chat|4pda|gh)=https://(t\.me|4pda\.to|github\.com)/[A-Za-z0-9_./?=+%&-]+$' | head -n 8)
            if [ -n "$t" ]; then printf '%s\n' "$t" > "$L"; else touch "$L"; fi
        fi
        cat "$L" 2>/dev/null
        ;;
    restart)    # перезапуск демона (кнопка в «Сервисе»): TERM — он снимает правила и выходит (до 40 с), запуск — как у менеджера
        zscan_busy && { echo "ERR идёт подбор или проверка обхода — повторите, когда закончится"; exit 1; }
        warpgen_busy && { echo "ERR идёт создание конфига WARP — повторите через минуту"; exit 1; }
        [ -x "$BB" ] || { echo "ERR нет busybox"; exit 1; }
        # только полный путь: по нему демон узнаёт себя (is_our_daemon), относительный — второй демон
        case "$MODDIR" in /*) ;; *) MODDIR=$(cd "$MODDIR" 2>/dev/null && pwd) ;; esac
        [ -f "$MODDIR/service.sh" ] || { echo "ERR не нашёл service.sh"; exit 1; }
        pid=$(daemon_pid)
        if [ -n "$pid" ]; then
            # перезапуск, а не остановка: блок WARP на выходе не снимать (lib/warp.sh, warp_down) — новый демон
            # поставит свой через ~2 с, а иначе эти секунды то, что идёт в WARP, уходило оператору
            : > /data/local/tmp/vpn_tether_restart
            kill -TERM "$pid"; w=0
            while kill -0 "$pid" 2>/dev/null && [ $w -lt 40 ]; do sleep 1; w=$((w + 1)); done
            kill -0 "$pid" 2>/dev/null && { rm -f /data/local/tmp/vpn_tether_restart; echo "ERR демон не завершился за 40 с"; exit 1; }
        fi
        # busybox в standalone, как у менеджера модулей; своя сессия — не завершится вместе с WebUI
        ASH_STANDALONE=1 setsid "$BB" sh "$MODDIR/service.sh" </dev/null >/dev/null 2>&1 &
        n=0
        while [ $n -lt 30 ]; do sleep 1; n=$((n + 1)); [ -n "$(daemon_pid)" ] && { echo "OK"; exit 0; }; done
        # не встал — то, что оставлено на перезапуск, снять: перенаправление DNS телефона (иначе телефон совсем без DNS)
        # и запрет WARP (warp_block_set, pref 2978/2981: иначе то, что размечено в WARP, упиралось бы в него до запуска)
        for t in /system/bin/iptables /system/bin/ip6tables; do
            n=0; while [ $n -lt 8 ] && $t -w 2 -t nat -D OUTPUT -j VPN_PHONE_DNS 2>/dev/null; do n=$((n + 1)); done
        done
        for k in 2978 2981; do /system/bin/ip rule del pref $k 2>/dev/null; done
        echo "ERR демон не запустился — смотрите журнал"; exit 1
        ;;
    update)     # есть ли версия новее: update.json из main (тот же, что у менеджера модулей) раз в 6 ч, иначе прежний ответ.
                # Строка: «new vX.Y.Z <страница релиза>» или «none». Ничего не скачивает — только сообщает.
                # update force (кнопка «Проверить» в «Сервисе») — спросить сейчас; не спросили — «fail» или «busy»
        U=/data/local/tmp/vpn_tether_update
        F=0; [ "$2" = force ] && F=1
        # идёт подбор или создание WARP — их правила ловят curl от root: берём прежний ответ, спросим в другой раз
        if zscan_busy || warpgen_busy; then
            [ "$F" = 1 ] && { echo busy; exit 0; }
        elif [ "$F" = 1 ] || [ ! -s "$U" ] || [ -n "$(find "$U" -maxdepth 0 -mmin +360 2>/dev/null)" ]; then
            CA=/apex/com.android.conscrypt/cacerts
            [ -d "$CA" ] || CA=/system/etc/security/cacerts
            gj() { curl -s -m 6 --capath "$CA" https://raw.githubusercontent.com/JagKubarev/vpn-tethering-ultra/main/update.json 2>/dev/null | tr -d '\r\n\t '; }
            j=$(gj)
            # кнопка «Проверить»: первая попытка бывает мимо (18.11 на 13T: «не ответил», следующие — за 0,4 с) — вторая,
            # прежде чем сказать «GitHub не ответил»
            case "$j" in *versionCode*) ;; *) [ "$F" = 1 ] && { sleep 1; j=$(gj); } ;; esac
            v=$(echo "$j" | grep -oE '"version":"v[0-9]+\.[0-9]+\.[0-9]+"' | grep -oE 'v[0-9.]+')
            c=$(echo "$j" | grep -oE '"versionCode":[0-9]+' | grep -oE '[0-9]+$')
            # zip — только из релизов этого репозитория (окно обновления в WebUI, кнопка «Скачать»)
            z=$(echo "$j" | grep -oE '"zipUrl":"https://github\.com/JagKubarev/vpn-tethering-ultra/releases/download/v[0-9.]+/[A-Za-z0-9_.-]+\.zip"' | cut -d'"' -f4)
            # не ответил GitHub — прежний ответ остаётся, новая попытка через 6 ч (touch)
            if [ -n "$v" ] && [ -n "$c" ]; then
                echo "$c $v $z" > "$U"
                # есть новее — что нового (14.12, окно в WebUI): разделы update-changelog.md новее установленной
                # версии, не больше 5 и 12 КБ; не ответил — окно покажет без списка
                cur=$(sed -n 's/^versionCode=//p' "$MODDIR/module.prop" 2>/dev/null)
                case "$c$cur" in ''|*[!0-9]*) ;; *)
                    if [ "$c" -gt "$cur" ]; then
                        curv=$(sed -n 's/^version=//p' "$MODDIR/module.prop" 2>/dev/null)
                        curl -s -m 8 --capath "$CA" https://raw.githubusercontent.com/JagKubarev/vpn-tethering-ultra/main/update-changelog.md 2>/dev/null | \
                            tr -d '\r' | awk -v cur="$curv" '/^# v[0-9]/ { if ($2 == cur) exit; n++; if (n > 5) exit } n { print }' | \
                            head -c 12000 > "$U.md.$$"
                        # не скачался — без списка, а не прежний (ревью 14.12: там могла быть уже стоящая версия);
                        # свой временный файл на процесс — фоновая проверка и «Проверить» идут одновременно
                        if [ -s "$U.md.$$" ]; then mv -f "$U.md.$$" "$U.md"; else rm -f "$U.md.$$" "$U.md"; fi
                    else
                        rm -f "$U.md"
                    fi ;;
                esac
            else touch "$U"; [ "$F" = 1 ] && { echo fail; exit 0; }; fi
        fi
        cur=$(sed -n 's/^versionCode=//p' "$MODDIR/module.prop" 2>/dev/null)
        c=""; v=""; z=""; read -r c v z < "$U" 2>/dev/null
        case "$c$cur" in ''|*[!0-9]*) echo none; exit 0 ;; esac
        if [ "$c" -gt "$cur" ]; then
            echo "new $v https://github.com/JagKubarev/vpn-tethering-ultra/releases/tag/$v"
            [ -n "$z" ] && echo "zip $z"
        else echo none; fi
        ;;
    update-notes)   # что нового в версиях новее установленной (сохранил update): текст update-changelog.md, как есть
        cat /data/local/tmp/vpn_tether_update.md 2>/dev/null
        ;;
    open)       # открыть ссылку автора в браузере: только https на t.me, 4pda.to и github.com
        case "$2" in
            https://t.me/*|https://4pda.to/*|https://github.com/*) ;;
            *) echo "ERR такие ссылки не открываю"; exit 1 ;;
        esac
        case "$2" in *[!A-Za-z0-9_./:?=+%\&-]*) echo "ERR такие ссылки не открываю"; exit 1 ;; esac
        if su 2000 -c "am start -a android.intent.action.VIEW -d '$2'" >/dev/null 2>&1; then echo OK; else echo "ERR браузер не открылся"; fi
        ;;
    log-prev)   # лог прошлого запуска демона (до ребута/перезапуска)
        tail -n 1000 "$LOG_FILE.prev" 2>/dev/null
        ;;

    apps)
        # сторонние + системные с иконкой: YouTube и Chrome из прошивки —
        # системные, в -3 (и в listPackages('user') менеджера) их нет.
        # query-activities — Android 7+; нет — как раньше, только сторонние
        { pm list packages -3 2>/dev/null | sed 's/^package://'
          cmd package query-activities --brief --user 0 -a android.intent.action.MAIN -c android.intent.category.LAUNCHER 2>/dev/null | \
              sed -n 's|^ *\([A-Za-z0-9_][A-Za-z0-9_.]*\)/.*|\1|p'
          # клоны (MultiApp 999, второе пространство, рабочий профиль): сторонние
          # пакеты запущенных пользователей, кроме основного, — как pkg@N
          for u in $(pm list users 2>/dev/null | sed -n 's/.*UserInfo{\([0-9]*\):.*} running.*/\1/p'); do
              [ "$u" = "0" ] && continue
              pm list packages -3 --user "$u" 2>/dev/null | sed -n "s/^package:\([A-Za-z0-9_.]*\)\$/\1@$u/p"
          done
        } | sort -u
        ;;

    doh)
        pid=$(cat "$DNSPROXY_PID_FILE" 2>/dev/null)
        if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
            echo "off"; exit 0
        fi
        [ -x "$BB" ] || { echo "fail нет busybox"; exit 0; }
        # Случайное имя — мимо кэша dnsproxy, как проверка в демоне
        lbl=$(printf 'w%09d' $(( ($(date +%s) % 100000) * 10000 + $$ % 10000 )))
        f="/data/local/tmp/vpn_tether_webprobe.$$"
        : > "$f"
        # nc -w ждёт тишины и после ответа — поэтому nc в фоне, файл опрашиваем
        printf '\022\064\001\000\000\001\000\000\000\000\000\000\012%s\007example\003com\000\000\001\000\001' "$lbl" | \
            "$BB" nc -u -w 5 127.0.0.1 "$DNSPROXY_PORT" > "$f" 2>/dev/null &
        nc_pid=$!
        read -r u0 _ < /proc/uptime
        while :; do
            [ -s "$f" ] && break
            read -r u1 _ < /proc/uptime
            [ "$("$BB" awk -v a="$u0" -v b="$u1" 'BEGIN { print (b - a >= 5) }')" = 1 ] && break
            sleep 0.05
        done
        read -r u1 _ < /proc/uptime
        kill "$nc_pid" 2>/dev/null
        out=$("$BB" od -An -tx1 -N4 "$f" 2>/dev/null)
        rm -f "$f"
        ms=$("$BB" awk -v a="$u0" -v b="$u1" 'BEGIN { printf "%d", (b - a) * 1000 }')
        set -- $out
        if [ "$1$2" != "1234" ]; then
            echo "fail нет ответа за 5 с"
        else
            case $(( 0x${4:-ff} & 15 )) in
                0|3) echo "ok $ms" ;;
                *)   echo "fail ошибка сервера (rcode $(( 0x$4 & 15 )))" ;;
            esac
        fi
        ;;

    dnsflush)
        # Сброс кэша DNS: перезапуск dnsproxy делает демон (у него режим и
        # апстримы), мы ждём, пока он заберёт запрос и порт снова слушается
        [ -n "$(daemon_pid)" ] || { echo "ERR демон не запущен"; exit 0; }
        pid=$(cat "$DNSPROXY_PID_FILE" 2>/dev/null)
        if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
            echo "ERR dnsproxy не запущен (VPN с DNS из VPN или dnsproxy выключен) — сбрасывать нечего"; exit 0
        fi
        # в откате клиенты спрашивают оператора (VPN — DNAT), кэш dnsproxy не при чём
        if grep -qx 'dns_degraded=1' "$MODDIR/status" 2>/dev/null; then
            echo "ERR DNS сейчас временно через оператора (DoH не отвечает) — кэш dnsproxy не используется"; exit 0
        fi
        : > "$DNS_FLUSH_FILE"
        i=0
        while [ -f "$DNS_FLUSH_FILE" ] && [ $i -lt 80 ]; do sleep 0.25; i=$((i + 1)); done
        if [ -f "$DNS_FLUSH_FILE" ]; then rm -f "$DNS_FLUSH_FILE"; echo "ERR демон не ответил за 20 с"; exit 0; fi
        new=$(cat "$DNSPROXY_PID_FILE" 2>/dev/null)
        if [ -n "$new" ] && [ "$new" != "$pid" ] && kill -0 "$new" 2>/dev/null; then
            echo "OK кэш сброшен (dnsproxy перезапущен). На ноутбуке — ещё ipconfig /flushdns"
        else
            echo "ERR dnsproxy не поднялся — смотрите лог"
        fi
        ;;

    clients)
        # Устройства в раздаче: "ip|mac|состояние|имя|соединений|байт|1=заблокировано|↓|↑".
        # Последней строкой "T|мс от загрузки" — когда сняты счётчики: по нему WebUI считает
        # скорость (время ответа ksu.exec плавает на 100–300 мс).
        # IP и MAC — ip neigh по интерфейсам раздачи; имя — из журнала DHCP
        # раздачи (dumpsys network_stack); соединения и байты — открытые
        # записи conntrack от этого IP. ↓/↑ — накопленные: Wi-Fi — iw station dump
        # (с подключения), единственное устройство на интерфейсе (USB) — счётчики
        # интерфейса; нет — пусто. Байты conntrack — только открытые сейчас
        # соединения, закрытые выпадают: «мало мегабайт» (29.10).
        # Заблокированные, которых сейчас нет, — тоже (чтобы можно было разблокировать).
        ifs=$(sed -n 's/^ifaces=//p' "$STATUS_FILE" 2>/dev/null | tr '/,' '  ')
        BL=/data/adb/vpn_tether_blocked
        # по архитектуре: в zip оба бинаря с +x, а arm64 на armv7 не исполняется
        case "$(uname -m)" in aarch64|arm64) CT="$MODDIR/bin/conntrack-arm64" ;; *) CT="$MODDIR/bin/conntrack-arm" ;; esac
        { for i in $ifs; do ip -4 neigh show dev "$i" 2>/dev/null | awk -v i="$i" '/lladdr/ {print "N", $1, $3, $NF, i}'
              # tx — к устройству (↓), rx — от него (↑)
              iw dev "$i" station dump 2>/dev/null | awk -v i="$i" '/^Station/ {m = $2} /rx bytes:/ {r = $3} /tx bytes:/ {print "W", m, $3, r, i}'
              echo "I $i $(cat /sys/class/net/$i/statistics/tx_bytes 2>/dev/null) $(cat /sys/class/net/$i/statistics/rx_bytes 2>/dev/null)"
          done
          # конец аренды (expTime) — в мс от загрузки, те же часы, что /proc/uptime
          awk '{printf "U %.0f\n", $1 * 1000}' /proc/uptime
          dumpsys network_stack 2>/dev/null | sed -n 's/.*hwAddr: \([0-9a-f:]*\),.*expTime: \([0-9]*\),.*hostname: \([^,]*\).*/H \1 \2 \3/p'
          [ -x "$CT" ] && "$CT" -L 2>/dev/null | awk '{s=""; b=0; for(i=1;i<=NF;i++){ if($i ~ /^src=/ && s=="") s=substr($i,5); if($i ~ /^bytes=/) b+=substr($i,7) } if(s!="") print "C", s, b}'
          sed 's/|/ /; s/^/B /' "$BL" 2>/dev/null
        } | awk '
            $1 == "N" { ip[$3] = $2; st[$3] = $4; ord[++n] = $3; ifc[$3] = $5; nif[$5]++ }
            $1 == "W" { wd[$2] = $3; wu[$2] = $4; wif[$5] = 1 }
            $1 == "I" && NF == 4 { idn[$2] = $3; iup[$2] = $4 }
            # имя — весь хвост строки (бывает с пробелами), без «|» (разделитель)
            $1 == "U" { now = $2 }
            $1 == "H" { s = $0; sub(/^H [^ ]* [^ ]* /, "", s); gsub(/\|/, "", s); nm[$2] = s; ex[$2] = $3 }
            $1 == "C" { c[$2]++; by[$2] += $3 }
            $1 == "B" { bl[$2] = 1; s = $0; sub(/^B [^ ]* ?/, "", s); gsub(/\|/, "", s); if (!($2 in nm) && s != "") nm[$2] = s }
            END {
                for (k = 1; k <= n; k++) { m = ord[k]; if (seen[m]++) continue
                    # аренда истекла, трафика нет — ушёл (ядро держит STALE часами);
                    # нет аренды в журнале (статический IP, журнал прокрутился) — показываем
                    if ((m in ex) && now > 0 && ex[m] + 0 < now && st[m] !~ /REACHABLE|DELAY|PROBE/ && !c[ip[m]] && !bl[m]) continue
                    # Wi-Fi: устройства нет среди станций точки доступа и соединений нет — ушло, даже если аренда
                    # выпала из журнала DHCP (17.12: две безымянные STALE-записи часами после отключения)
                    if ((ifc[m] in wif) && !(m in wd) && !c[ip[m]] && !bl[m]) continue
                    d = ""; u = ""
                    if (m in wd) { d = wd[m]; u = wu[m] }
                    else if (!(ifc[m] in wif) && nif[ifc[m]] == 1 && (ifc[m] in idn)) { d = idn[ifc[m]]; u = iup[ifc[m]] }
                    print ip[m] "|" m "|" st[m] "|" nm[m] "|" (c[ip[m]] + 0) "|" (by[ip[m]] + 0) "|" (bl[m] ? 1 : 0) "|" d "|" u }
                for (m in bl) if (!seen[m]) print "|" m "|-|" nm[m] "|0|0|1||"
                if (now > 0) print "T|" now
            }'
        ;;
    client-block|client-unblock)
        m=$(printf '%s' "$2" | tr 'A-F' 'a-f')
        case "$m" in [0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]) ;; *) echo "ERR неверный MAC"; exit 1 ;; esac
        # нулевой и групповой (младший бит первого байта) — это не устройство
        case "$m" in 00:00:00:00:00:00|?[13579bdf]:*) echo "ERR это не адрес устройства"; exit 1 ;; esac
        BL=/data/adb/vpn_tether_blocked
        # имя — только для показа: буквы, цифры, пробел, . _ -
        nm=$(printf '%s' "$3" | tr -cd 'A-Za-z0-9 ._-' | cut -c1-40)
        if [ "$1" = client-block ]; then
            grep -q "^$m|" "$BL" 2>/dev/null || echo "$m|$nm" >> "$BL"
        else
            [ -f "$BL" ] && { grep -v "^$m|" "$BL" > "$BL.tmp.$$"; mv -f "$BL.tmp.$$" "$BL"; }
        fi
        # демон подхватит по stat файла за ~2 с (block_reconcile)
        echo "OK" ;;

    # --- zapret ------------------------------------------------------------
    zlist)      cat "$ZLIST_USER" 2>/dev/null ;;
    zdefault)   cat "$MODDIR/zapret/list-default.txt" 2>/dev/null ;;
    zauto)      cat "$ZLIST_AUTO" 2>/dev/null ;;
    zauto-info)
        # строки журнала: "ДД.ММ.ГГГГ ЧЧ:ММ:СС : домен : profile N : client IP:порт : proto P : событие".
        # Сбои считаем с последнего «website is working» до «adding to»; клиент —
        # адрес телефона в сети оператора (в т.ч. через AdGuard) или раздача.
        # Адрес телефона меняется при каждом переподключении: раньше «телефон» был только
        # нынешний адрес, и всё, что телефон добавил со старых, показывалось как раздача
        # (10.11: 10.188.236.114, 10.180.49.90 при нынешнем 10.209.6.175). Теперь: прежние
        # адреса из журнала демона («Network change … ip=A→B») и нынешний — телефон, сети
        # интерфейсов раздачи — раздача; всё копится в ZAUTO_WHO (журнал — только 2 сессии).
        # Ни то ни другое — без пометки, а не «раздача»
        [ -f "$ZLIST_AUTO" ] || exit 0
        wan=$(sed -n 's/^wan=//p' "$STATUS_FILE" 2>/dev/null)
        wip=$(ip -4 addr show "$wan" 2>/dev/null | awk '/inet / {sub(/\/.*/, "", $2); print $2; exit}')
        {
            [ -f "$ZAUTO_WHO" ] && cat "$ZAUTO_WHO"
            [ -n "$wip" ] && echo "p $wip"
            cat "$LOG_FILE" "$LOG_FILE.prev" 2>/dev/null | grep 'Network change' | grep -oE 'ip=[0-9.]*→[0-9.]+' | sed 's/^ip=//; s/→/ /' | awk '{ for (i = 1; i <= NF; i++) print "p " $i }'
            for i in $(sed -n 's/^ifaces=//p' "$STATUS_FILE" 2>/dev/null); do
                ip -4 addr show "$i" 2>/dev/null | awk '/inet / { print "t " $2 }'
            done
        } | awk 'NF == 2 && !s[$0]++' | tail -n 300 > "$ZAUTO_WHO.tmp.$$"
        # свой .tmp на вызов (раскрытие блока и возврат в WebUI бывают разом); без изменений —
        # не переписываем: zauto-info зовут при каждом раскрытии блока
        if cmp -s "$ZAUTO_WHO.tmp.$$" "$ZAUTO_WHO" 2>/dev/null; then rm -f "$ZAUTO_WHO.tmp.$$"
        else mv -f "$ZAUTO_WHO.tmp.$$" "$ZAUTO_WHO"; fi
        lg="$ZAUTO_LOG"; [ -f "$lg" ] || lg=/dev/null
        awk -F' : ' '
            function n4(a,  o) { split(a, o, "."); return ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4] }
            FILENAME == ARGV[1] {
                split($0, w, " ")
                if (w[1] == "p") ph[w[2]] = 1
                # только «адрес/маска 8–32»: строка без маски дала бы m = 2^32 — «раздача» любой адрес
                else if (w[1] == "t" && split(w[2], c, "/") == 2 && c[2] ~ /^[0-9]+$/ && c[2] >= 8 && c[2] <= 32) {
                    m = 2 ^ (32 - c[2]); nt++; tn[nt] = int(n4(c[1]) / m); tm[nt] = m
                }
                next
            }
            FILENAME == ARGV[2] {
                if (NF < 6) next
                # событие — последнее поле: у nfqws2 перед RST есть ещё «rseq N» (7 полей, у nfqws1 — 6)
                h = $2; ev = $NF; split($4, c, " "); cl = c[2]; sub(/:[0-9]+$/, "", cl)
                if (ev ~ /^incoming RST/) rst[h]++
                else if (ev ~ /^retrans/) rt[h]++
                else if (ev ~ /^redirect/) rd[h]++
                else if (ev ~ /website is working/) { rst[h] = 0; rt[h] = 0; rd[h] = 0 }
                else if (ev ~ /^adding to/) {
                    when[h] = $1; who[h] = ""
                    if (cl in ph) who[h] = "phone"
                    else if (cl ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {
                        x = n4(cl); for (i = 1; i <= nt; i++) if (int(x / tm[i]) == tn[i]) { who[h] = "tether"; break }
                    }
                    n[h] = (rst[h] + 0) "/" (rt[h] + 0) "/" (rd[h] + 0); rst[h] = 0; rt[h] = 0; rd[h] = 0
                }
                next
            }
            { h = $1; sub(/\r$/, "", h); if (h == "" || (h in seen)) next; seen[h] = 1
              if (h in when) print h "|" when[h] "|" n[h] "|" who[h]; else print h "|||" }
        ' "$([ -f "$ZAUTO_WHO" ] && echo "$ZAUTO_WHO" || echo /dev/null)" "$lg" "$ZLIST_AUTO"
        ;;
    zauto-del)
        d=$(printf '%s' "$2" | tr 'A-Z' 'a-z')
        case "$d" in ''|*[!a-z0-9.-]*|*..*|.*|*.|-*) echo "ERR неверный домен"; exit 1 ;; esac
        [ -f "$ZLIST_AUTO" ] || { echo "OK"; exit 0; }
        # тот же файл (cat, а не mv): nfqws сам перечитает изменившийся список
        grep -vxF "$d" "$ZLIST_AUTO" > "$ZLIST_AUTO.tmp"; cat "$ZLIST_AUTO.tmp" > "$ZLIST_AUTO"; rm -f "$ZLIST_AUTO.tmp"
        echo "OK" ;;
    zauto-clear)
        [ -f "$ZLIST_AUTO" ] && : > "$ZLIST_AUTO"
        echo "OK" ;;
    zlist-set)
        # $2 — домены через пробел/перевод строки. Каждый проверяем.
        out=""
        for d in $(printf '%s' "$2" | tr 'A-Z' 'a-z' | tr ',;' '  '); do
            d=${d#http://}; d=${d#https://}; d=${d%%/*}; d=${d#.}
            case "$d" in
                ''|*[!a-z0-9.-]*|*..*|.*|*.|-*) echo "ERR неверный домен: $d"; exit 1 ;;
                *.*) ;;
                *) echo "ERR неверный домен: $d"; exit 1 ;;
            esac
            case " $out " in *" $d "*) ;; *) out="$out $d" ;; esac
        done
        printf '%s\n' $out > "$ZLIST_USER.tmp" && mv -f "$ZLIST_USER.tmp" "$ZLIST_USER"
        chmod 600 "$ZLIST_USER"
        echo "OK $(echo $out | wc -w)" ;;

    # --- подбор стратегии (zapret/scan.sh в фоне) ----------------------------
    zscan-start)
        mode="$2"; case "$mode" in quick|full|sites|yt|dc|quic|api) ;; *) echo "ERR режим"; exit 1 ;; esac
        sites=""
        if [ "$mode" = api ]; then
            sites=$3
            case "$sites" in ''|*[!A-Za-z0-9_-]*) echo "ERR неверное имя стратегии"; exit 1 ;; esac
            [ -f "$MODDIR/zapret2/strategies/$sites.conf" ] || { echo "ERR стратегия не найдена"; exit 1; }
        else
            for d in $(printf '%s' "$3" | tr 'A-Z' 'a-z' | tr ',;' '  '); do
                d=${d#http://}; d=${d#https://}; d=${d%%/*}
                case "$d" in ''|*[!a-z0-9.-]*|*..*|.*|*.|-*) echo "ERR неверный адрес: $d"; exit 1 ;; *.*) ;; *) echo "ERR неверный адрес: $d"; exit 1 ;; esac
                sites="$sites $d"
            done
        fi
        # zscan_busy — с проверкой cmdline: pid от убитого (kill -9, OOM) scan.sh
        # мог достаться чужому процессу — «подбор идёт» до перезагрузки (ревью PR #20)
        if zscan_busy; then echo "ERR подбор уже идёт"; exit 1; fi
        # проверка QUIC своей таблицы не даёт — таблица подбора остаётся
        [ "$mode" = api ] && rm -f "$ZSCAN.api.status" "$ZSCAN.api.results"
        [ "$mode" = quic ] || [ "$mode" = api ] || rm -f "$ZSCAN.status" "$ZSCAN.results" "$ZSCAN.speed"
        # отдельная сессия: страница может закрыться, подбор продолжится
        setsid sh "$MODDIR/zapret/scan.sh" "$mode" "${sites# }" </dev/null >/dev/null 2>&1 &
        # ждём, пока сканер реально стартует (pid + статус), иначе первый
        # опрос страницы видел "не запущен" и переставал обновляться
        stfile="$ZSCAN.status"; [ "$mode" = api ] && stfile="$ZSCAN.api.status"
        i=0
        while [ $i -lt 30 ] && ! { [ -s "$ZSCAN.pid" ] && [ -s "$stfile" ]; }; do sleep 0.1; i=$((i + 1)); done
        echo "OK" ;;
    zscan-stop)
        # только свой scan.sh: TERM чужому процессу с тем же pid — нет
        zscan_busy && kill "$(cat "$ZSCAN.pid" 2>/dev/null)" 2>/dev/null
        echo "OK" ;;
    zscan-status)
        cat "$ZSCAN.status" 2>/dev/null
        if zscan_busy; then
            echo "alive=1"
            case "$(tr '\0' ' ' < "/proc/$(cat "$ZSCAN.pid" 2>/dev/null)/cmdline" 2>/dev/null)" in *"scan.sh check"*) echo "kind=check" ;; *"scan.sh api "*) echo "kind=api" ;; esac
        else echo "alive=0"; fi ;;
    zscan-api)
        cat "$ZSCAN.api.status" 2>/dev/null
        cat "$ZSCAN.api.results" 2>/dev/null
        : ;;
    zscan-results)
        cat "$ZSCAN.results" 2>/dev/null
        # замер скорости: S|КБ/с|аргументы
        sed 's/^/S|/' "$ZSCAN.speed" 2>/dev/null ;;
    zscan-hist)
        # история подборов текущей сети (zapret/scan.sh hist_save): epoch|стратегия|открыла|сайтов|поломок|мс|не открылись
        k=$(sed -n 's/^net_key=//p' "$STATUS_FILE" 2>/dev/null | head -n 1)
        [ -n "$k" ] && K="$k" awk -F'|' '$1 == ENVIRON["K"] { sub(/^[^|]*\|/, ""); print }' /data/adb/vpn_tether_zscan_hist 2>/dev/null
        : ;;
    z2-kinds)
        # для таблицы подбора: свои профили стратегий nfqws2 (NFQWS_ARGS_CUSTOM) одной строкой,
        # «имя<TAB>текст»; нет строки — у стратегии один профиль на всё. Разбирает WebUI
        awk 'FNR == 1 { if (on) print ""; on = 0; q = 0 }
             /^NFQWS_ARGS_CUSTOM="/ { on = 1; n = FILENAME; sub(/.*\//, "", n); sub(/\.conf$/, "", n); printf "%s\t", n }
             on { q += gsub(/"/, "\""); gsub(/[\t\r]/, " "); printf "%s ", $0; if (q >= 2) { on = 0; print "" } }' \
            "$MODDIR"/zapret2/strategies/*.conf 2>/dev/null ;;

    sitetest)
        # Открывается ли сайт мимо VPN: без обхода и с текущей стратегией.
        zscan_busy && { echo "ERR идёт подбор или проверка обхода — повторите, когда закончится"; exit 1; }
        warpgen_busy && { echo "ERR идёт создание конфига WARP — повторите через минуту"; exit 1; }
        h=$(printf '%s' "$2" | tr 'A-Z' 'a-z')
        h=${h#http://}; h=${h#https://}; h=${h%%/*}
        case "$h" in ''|*[!a-z0-9.-]*|*..*|.*) echo "ERR адрес"; exit 1 ;; esac
        wan=$(sed -n 's/^wan=//p' "$STATUS_FILE" 2>/dev/null)
        [ -n "$wan" ] || { echo "ERR не знаю интерфейс оператора — модуль ещё не видел сеть"; exit 1; }
        ip -4 addr show "$wan" 2>/dev/null | grep -q "inet " || { echo "ERR у $wan нет адреса — сеть только что сменилась? Повторите через полминуты"; exit 1; }
        # движок — тот, что работает (статус демона), как у ytspeed: с 19.11 и здесь, раньше всегда nfqws1 со
        # своей стратегией — «с обходом» показывало не тот обход, что на деле
        eng=$(sed -n 's/^zapret_engine=//p' "$STATUS_FILE" 2>/dev/null)
        # обход выключен — в статусе пусто: движок из настроек, как у scan.sh (иначе «с обходом» мерил бы nfqws1)
        [ -n "$eng" ] || eng=$(sh "$MODDIR/service.sh" --get ZAPRET_ENGINE 2>/dev/null)
        if [ "$eng" = nfqws2 ]; then
            case "$(uname -m)" in aarch64|arm64) nq="$MODDIR/bin/nfqws2-arm64" ;; *) nq="$MODDIR/bin/nfqws2-arm" ;; esac
        else
            case "$(uname -m)" in aarch64|arm64) nq="$MODDIR/bin/nfqws-arm64" ;; *) nq="$MODDIR/bin/nfqws-arm" ;; esac
        fi
        [ -x "$nq" ] || { echo "ERR нет $([ "$eng" = nfqws2 ] && echo nfqws2 || echo nfqws)"; exit 1; }
        CA=/apex/com.android.conscrypt/cacerts
        [ -d "$CA" ] || CA=/system/etc/security/cacerts
        Q=202
        RULE_IN=""
        # свои соединения (root, кроме dnsproxy) — по биту connmark из OUTPUT, как у scan.sh: владелец в POSTROUTING
        # на части ядер совпадает со всеми пакетами (17.11 MT6580, ядро 3.18) — забрали бы весь трафик
        RULE_MK="-o $wan -m owner $CHK_OWN -j CONNMARK --set-xmark 0x08000000/0x08000000"
        RULE_NFQ="-o $wan -m connmark --mark 0x08000000/0x08000000 -p tcp --dport 443 $CB_OUT -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $Q --queue-bypass"
        st_cleanup() {
            [ -n "$nqpid" ] && kill "$nqpid" 2>/dev/null
            iptables -w 2 -t mangle -D POSTROUTING $RULE_NFQ 2>/dev/null
            [ -n "$RULE_IN" ] && iptables -w 2 -t mangle -D PREROUTING $RULE_IN 2>/dev/null
            iptables -w 2 -t mangle -D VPN_ZAPRET -m connmark --mark 0x08000000/0x08000000 -j RETURN 2>/dev/null
            iptables -w 2 -t mangle -D OUTPUT $RULE_MK 2>/dev/null
            iptables -w 2 -t nat -D OUTPUT -m owner $CHK_ALL -p tcp -j RETURN 2>/dev/null
        }
        # по сигналу — выход (снимет EXIT): обработчик без exit продолжал
        # проверку, и правила снимались второй раз — чужие (scan.sh) тоже
        trap st_cleanup EXIT
        trap 'exit 1' INT TERM HUP
        # мимо AdGuard (его прокси подменяет сертификаты) и мимо основного zapret
        iptables -w 2 -t nat -I OUTPUT 1 -m owner $CHK_ALL -p tcp -j RETURN
        iptables -w 2 -t mangle -I OUTPUT 1 $RULE_MK 2>/dev/null
        iptables -w 2 -t mangle -I VPN_ZAPRET 1 -m connmark --mark 0x08000000/0x08000000 -j RETURN 2>/dev/null
        # адрес — через DoH (обычный DNS мимо VPN оператор может подменить)
        ip=$(doh_ip "$h" 6)
        # запасной nslookup: только IPv4 — «Address 1: 2a06:…» давал «ip 2»
        [ -n "$ip" ] || ip=$("$BB" nslookup "$h" 1.1.1.1 2>/dev/null | sed -n '/^Name/,$p' | grep -oE 'Address( [0-9]+)?:[[:space:]]+[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | head -1 | awk '{print $NF}')
        case "$ip" in *.*.*.*) ;; *) echo "ERR не удалось узнать адрес $h"; exit 1 ;; esac
        # "код время rc байт" — байт нужны, чтобы увидеть обрыв после ~16 КБ
        one() {
            local o rc
            o=$(curl -s -o /dev/null -m 8 --interface "$wan" --capath "$CA" --resolve "$h:443:$ip" \
                -w '%{http_code} %{time_total} %{size_download}' "https://$h/" 2>/dev/null)
            rc=$?
            set -- $o
            echo "${1:-000} ${2:-0} $rc ${3:-0}"
        }
        echo "ip $ip"
        d=$(one)
        echo "direct $d"
        # Без обхода не открылось чисто — какой тип блокировки (мимо обхода):
        # TCP до адреса (нет — блок по IP) и TLS на тот же адрес с нейтральным
        # именем (проходит — режут именно имя сайта, DPI). Обрыв после ~16 КБ
        # видно по байтам в direct. "probe <tcp 0|1> <tls_нейтральное 0|1>"
        case "$d" in
            "000 "*|*" 28 "*|*" 35 "*|*" 56 "*)
                # curl 8.23 (свой в модуле) пишет «Established connection to», системный — «Connected to»
                tcp=0; curl -v -s -o /dev/null -m 4 --interface "$wan" "http://$ip:443/" 2>&1 | grep -qE "Connected to|Established connection to" && tcp=1
                neu=0; [ "$tcp" = 1 ] && curl -v -sk -o /dev/null -m 5 --interface "$wan" --resolve "example.com:443:$ip" \
                    https://example.com/ 2>&1 | grep -qiE "Server hello|SSL connection using|TLS handshake, Finished|alert" && neu=1
                # «ответил сервер» — и ServerHello, и alert (Cloudflare на чужое имя): блок по
                # IP и DPI на нейтральном имени дают тайм-аут или RST, а не ответ
                echo "probe $tcp $neu" ;;
        esac
        iptables -w 2 -t mangle -I POSTROUTING 1 $RULE_NFQ
        nk=$(cur_net); nl=${nk#*"|"}; nk=${nk%%"|"*}
        # группа 3998 (ZAPRET_GID): основной zapret пропускает её пакеты, даже
        # если наше uid-0 исключение в VPN_ZAPRET пропадёт при пересборке.
        if [ "$eng" = nfqws2 ]; then
            # стратегия сети и сборка — как у подбора и ytspeed (zapret2_scan_args, со своими профилями стратегии);
            # ответы — в ту же очередь: по SYN-ACK nfqws2 считает autottl
            s2=$(sh "$MODDIR/service.sh" --zapret2-strategy "$nk" "$nl" 2>/dev/null)
            [ -n "$s2" ] && [ -f "$MODDIR/zapret2/strategies/$s2.conf" ] || { echo "zapret 000 0 nfqws"; exit 0; }
            echo "strat $s2"
            a2=$(ZAPRET2_DIR="$MODDIR/zapret2"; ZAPRET2_FAKE_SNI=$(sh "$MODDIR/service.sh" --get ZAPRET2_FAKE_SNI 2>/dev/null); . "$MODDIR/lib/zapret.sh"; zapret2_scan_args "$s2" "$Q")
            RULE_IN="-i $wan -s $ip -p tcp --sport 443 -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:3 -j NFQUEUE --queue-num $Q --queue-bypass"
            [ -n "$CB_OUT" ] || RULE_IN="-i $wan -s $ip -p tcp --sport 443 --tcp-flags SYN,ACK SYN,ACK -j NFQUEUE --queue-num $Q --queue-bypass"
            iptables -w 2 -t mangle -I PREROUTING 1 $RULE_IN
            set -f
            "$nq" $a2 >/dev/null 2>&1 &
            nqpid=$!
            set +f
            # Lua и подделки грузятся дольше nfqws1: до привязки к очереди пакеты шли бы мимо (--queue-bypass)
            i=0
            while [ $i -lt 30 ] && kill -0 "$nqpid" 2>/dev/null && ! grep -q "^ *$Q " /proc/net/netfilter/nfnetlink_queue 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
        else
            # full — оба профиля (своя стратегия YouTube для его доменов)
            "$nq" --qnum=$Q --uid=0:3998 --bind-fix4 $(sh "$MODDIR/service.sh" --zapret-strategy "$nk" "$nl" full) >/dev/null 2>&1 &
            nqpid=$!
            sleep 0.7
        fi
        if kill -0 "$nqpid" 2>/dev/null; then echo "zapret $(one)"; else echo "zapret 000 0 nfqws"; fi
        ;;

    ytspeed)
        zscan_busy && { echo "ERR идёт подбор или проверка обхода — повторите, когда закончится"; exit 1; }
        warpgen_busy && { echo "ERR идёт создание конфига WARP — повторите через минуту"; exit 1; }
        # Скорость видео мимо VPN. ТСПУ режет по имени видеосервера в TLS (SNI),
        # а у настоящих видеосерверов нет большого файла без подписанной ссылки.
        # Поэтому: сервер Google (dl.google.com), имя в SNI — googlevideo.com,
        # файл — по заголовку Host. Так видно и замедление, и помогает ли обход.
        wan=$(sed -n 's/^wan=//p' "$STATUS_FILE" 2>/dev/null)
        [ -n "$wan" ] || { echo "ERR не знаю интерфейс оператора — модуль ещё не видел сеть"; exit 1; }
        ip -4 addr show "$wan" 2>/dev/null | grep -q "inet " || { echo "ERR у $wan нет адреса — сеть только что сменилась? Повторите через полминуты"; exit 1; }
        # движок — тот, что работает (статус демона): у nfqws2 своя стратегия сети, а мерить nfqws1
        # с его стратегией значило показывать скорость того, что сейчас не используется (15.11)
        eng=$(sed -n 's/^zapret_engine=//p' "$STATUS_FILE" 2>/dev/null)
        # обход выключен — в статусе пусто: движок из настроек, как у scan.sh (иначе «с обходом» мерил бы nfqws1)
        [ -n "$eng" ] || eng=$(sh "$MODDIR/service.sh" --get ZAPRET_ENGINE 2>/dev/null)
        if [ "$eng" = nfqws2 ]; then
            case "$(uname -m)" in aarch64|arm64) nq="$MODDIR/bin/nfqws2-arm64" ;; *) nq="$MODDIR/bin/nfqws2-arm" ;; esac
        else
            case "$(uname -m)" in aarch64|arm64) nq="$MODDIR/bin/nfqws-arm64" ;; *) nq="$MODDIR/bin/nfqws-arm" ;; esac
        fi
        [ -x "$nq" ] || { echo "ERR нет $([ "$eng" = nfqws2 ] && echo nfqws2 || echo nfqws)"; exit 1; }
        CA=/apex/com.android.conscrypt/cacerts
        [ -d "$CA" ] || CA=/system/etc/security/cacerts
        Q=202
        # свои соединения (root, кроме dnsproxy) — по биту connmark из OUTPUT, как у scan.sh: владелец в POSTROUTING
        # на части ядер совпадает со всеми пакетами (17.11 MT6580, ядро 3.18) — забрали бы весь трафик
        RULE_MK="-o $wan -m owner $CHK_OWN -j CONNMARK --set-xmark 0x08000000/0x08000000"
        RULE_NFQ="-o $wan -m connmark --mark 0x08000000/0x08000000 -p tcp --dport 443 $CB_OUT -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num $Q --queue-bypass"
        RULE_IN=""
        yt_cleanup() {
            [ -n "$nqpid" ] && kill "$nqpid" 2>/dev/null
            iptables -w 2 -t mangle -D POSTROUTING $RULE_NFQ 2>/dev/null
            [ -n "$RULE_IN" ] && iptables -w 2 -t mangle -D PREROUTING $RULE_IN 2>/dev/null
            iptables -w 2 -t mangle -D VPN_ZAPRET -m connmark --mark 0x08000000/0x08000000 -j RETURN 2>/dev/null
            iptables -w 2 -t mangle -D OUTPUT $RULE_MK 2>/dev/null
            iptables -w 2 -t nat -D OUTPUT -m owner $CHK_ALL -p tcp -j RETURN 2>/dev/null
        }
        # по сигналу — выход (снимет EXIT): обработчик без exit продолжал
        # проверку, и правила снимались второй раз — чужие (scan.sh) тоже
        trap yt_cleanup EXIT
        trap 'exit 1' INT TERM HUP
        iptables -w 2 -t nat -I OUTPUT 1 -m owner $CHK_ALL -p tcp -j RETURN
        iptables -w 2 -t mangle -I OUTPUT 1 $RULE_MK 2>/dev/null
        iptables -w 2 -t mangle -I VPN_ZAPRET 1 -m connmark --mark 0x08000000/0x08000000 -j RETURN 2>/dev/null
        ip=$(doh_ip dl.google.com 6)
        [ -n "$ip" ] || { echo "ERR не удалось узнать адрес сервера Google"; exit 1; }
        H="rr1---sn-gvnuxaxjvh-n8vz.googlevideo.com"
        yt_one() {
            curl -s -k -o /dev/null -m 6 --interface "$wan" --connect-to "$H:443:$ip:443" -H 'Host: dl.google.com' \
                -w '%{http_code} %{speed_download}' "https://$H/linux/direct/google-chrome-stable_current_amd64.deb" 2>/dev/null
            echo " $?"
        }
        echo "ip $ip"
        echo "direct $(yt_one)"
        iptables -w 2 -t mangle -I POSTROUTING 1 $RULE_NFQ
        nk=$(cur_net); nl=${nk#*"|"}; nk=${nk%%"|"*}
        if [ "$eng" = nfqws2 ]; then
            # стратегия сети и сборка — как у подбора (zapret2_scan_args: её основа, свои профили — у vt_soft_crck
            # профиль googlevideo — и TCP); ответы — в ту же очередь: по SYN-ACK nfqws2 считает autottl
            s2=$(sh "$MODDIR/service.sh" --zapret2-strategy "$nk" "$nl" 2>/dev/null)
            [ -n "$s2" ] && [ -f "$MODDIR/zapret2/strategies/$s2.conf" ] || { echo "ERR не знаю стратегию nfqws2 этой сети"; exit 1; }
            echo "strat $s2"
            a2=$(ZAPRET2_DIR="$MODDIR/zapret2"; ZAPRET2_FAKE_SNI=$(sh "$MODDIR/service.sh" --get ZAPRET2_FAKE_SNI 2>/dev/null); . "$MODDIR/lib/zapret.sh"; zapret2_scan_args "$s2" "$Q")
            RULE_IN="-i $wan -s $ip -p tcp --sport 443 -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:3 -j NFQUEUE --queue-num $Q --queue-bypass"
            [ -n "$CB_OUT" ] || RULE_IN="-i $wan -s $ip -p tcp --sport 443 --tcp-flags SYN,ACK SYN,ACK -j NFQUEUE --queue-num $Q --queue-bypass"
            iptables -w 2 -t mangle -I PREROUTING 1 $RULE_IN
            set -f
            "$nq" $a2 > /data/local/tmp/vpn_tether_ytspeed.log 2>&1 &
            nqpid=$!
            set +f
            # Lua и подделки грузятся дольше nfqws1: до привязки к очереди пакеты шли бы мимо (--queue-bypass)
            i=0
            while [ $i -lt 30 ] && kill -0 "$nqpid" 2>/dev/null && ! grep -q 'copy_packet' /data/local/tmp/vpn_tether_ytspeed.log 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
        else
            "$nq" --qnum=$Q --uid=0:3998 --bind-fix4 $(sh "$MODDIR/service.sh" --zapret-strategy "$nk" "$nl" yt) >/dev/null 2>&1 &
            nqpid=$!
            sleep 0.7
        fi
        if kill -0 "$nqpid" 2>/dev/null; then echo "zapret $(yt_one)"; else echo "zapret 000 0 nfqws"; fi
        ;;

    # --- стратегия для каждой сети ----------------------------------------
    znet)
        d=$(cur_net); k=${d%%"|"*}
        echo "C $k|${d#*"|"}"
        [ -f "$ZNETS" ] && grep '|' "$ZNETS" | sed 's/^/N /'
        # прежние рабочие этой сети (сторож пробует их первыми) — WebUI даёт выбрать вручную;
        # здесь же, а не zhist: определение сети (netid.sh) ~1 с, второй раз не нужен
        [ -n "$k" ] && [ -f "$ZHIST" ] && K="$k" awk -F'|' '$1 == ENVIRON["K"] { print "H " $0 }' "$ZHIST"
        ;;
    znet-set)
        st="$2"; a="$3"; yt="$5"; dc="$6"
        # WebUI зовёт без 5-го аргумента — своя стратегия YouTube сети
        # остаётся прежней (раньше молча стиралась); подбор передаёт его, только
        # если YouTube в прогоне мерили (иначе тоже без него)
        # «=» вместо аргумента — то же, что без него; Discord так же (6-й)
        keep_yt=0; { [ $# -lt 5 ] || [ "$yt" = "=" ]; } && { keep_yt=1; yt=""; }
        keep_dc=0; { [ $# -lt 6 ] || [ "$dc" = "=" ]; } && { keep_dc=1; dc=""; }
        note=$(printf '%s' "$4" | tr -d '\r\n|' | cut -c1-120)
        # Ручной выбор: не посреди подбора (перезапуск nfqws сбил бы замеры, а итог подбора
        # перезаписал бы выбор) и не в историю: её 8 записей — проверенные, сторож пробует их
        # znet-own говорит сам (0 или 1): он передаёт старую заметку сети, по ней судить нельзя
        manual="$ZNET_MANUAL"
        [ -n "$manual" ] || { manual=0; case "$note" in *вручную*) manual=1 ;; esac; }
        [ "$manual" = 1 ] && zscan_busy && { echo "ERR идёт подбор или проверка обхода — повторите, когда закончится"; exit 1; }
        [ -z "$yt" ] || sh "$MODDIR/service.sh" --check ZAPRET_ARGS "$yt" 2>/dev/null || { echo "ERR недопустимые параметры YouTube"; exit 1; }
        [ -z "$dc" ] || sh "$MODDIR/service.sh" --check ZAPRET_ARGS "$dc" 2>/dev/null || { echo "ERR недопустимые параметры Discord"; exit 1; }
        [ "$yt" = "$a" ] && yt=""
        [ "$dc" = "$a" ] && dc=""
        sh "$MODDIR/service.sh" --check ZAPRET_STRATEGY "$st" 2>/dev/null || { echo "ERR стратегия"; exit 1; }
        sh "$MODDIR/service.sh" --check ZAPRET_ARGS "$a" 2>/dev/null || { echo "ERR недопустимые параметры"; exit 1; }
        if [ "$st" = custom ]; then [ -n "$a" ] || { echo "ERR нет параметров"; exit 1; }; else a=""; fi
        d=$(cur_net); k=${d%%"|"*}; l=${d#*"|"}
        [ -n "$k" ] || { echo "ERR не понял, что за сеть (нет Wi-Fi/мобильной сети или модуль её ещё не видел)"; exit 1; }
        if [ "$keep_yt" = 1 ] && [ -f "$ZNETS" ]; then
            # своей записи нет — как у демона, запись с тем же названием
            yt=$(K="$k" L="$l" awk -F'|' '$1 == ENVIRON["K"] { x = $7; f = 1 } ENVIRON["L"] != "" && $4 == ENVIRON["L"] { y = $7 } END { print (f ? x : y) }' "$ZNETS")
            [ "$yt" = "$a" ] && yt=""
        fi
        if [ "$keep_dc" = 1 ] && [ -f "$ZNETS" ]; then
            dc=$(K="$k" L="$l" awk -F'|' '$1 == ENVIRON["K"] { x = $8; f = 1 } ENVIRON["L"] != "" && $4 == ENVIRON["L"] { y = $8 } END { print (f ? x : y) }' "$ZNETS")
            [ "$dc" = "$a" ] && dc=""
        fi
        {
            [ -f "$ZNETS" ] && K="$k" awk -F'|' '$1 != ENVIRON["K"]' "$ZNETS"
            printf '%s|%s|%s|%s|%s|%s|%s|%s\n' "$k" "$st" "$a" "$l" "$note" "$(date '+%Y-%m-%d %H:%M')" "$yt" "$dc"
        } > "$ZNETS.tmp" && chmod 600 "$ZNETS.tmp" && mv -f "$ZNETS.tmp" "$ZNETS"
        # история сети: сторож при поломке сначала пробует прежние стратегии
        # (та же запись — переносим в конец, держим 8 последних на сеть)
        if [ "$manual" != 1 ]; then {
            [ -f "$ZHIST" ] && K="$k" S="$st" A="$a" Y="$yt" D="$dc" awk -F'|' '!($1 == ENVIRON["K"] && $2 == ENVIRON["S"] && $3 == ENVIRON["A"] && $6 == ENVIRON["Y"] && $7 == ENVIRON["D"])' "$ZHIST"
            printf '%s|%s|%s|%s|%s|%s|%s\n' "$k" "$st" "$a" "$(date '+%Y-%m-%d %H:%M')" "$note" "$yt" "$dc"
        } | K="$k" awk -F'|' '{ l[NR] = $0; key[NR] = $1 } END { for (i = NR; i >= 1; i--) if (key[i] != ENVIRON["K"] || ++n <= 8) keep[i] = 1; for (i = 1; i <= NR; i++) if (keep[i]) print l[i] }' > "$ZHIST.tmp" && \
            chmod 600 "$ZHIST.tmp" && mv -f "$ZHIST.tmp" "$ZHIST"
        fi
        echo "OK $l"
        ;;
    zquick)
        # список один — в scan.sh; FAKE там задан так же
        awk '/^    done <<EOF$/ { f = 1; next } /^EOF$/ { f = 0 } f { gsub(/\$FAKE/, "--dpi-desync-fake-tls=@G"); print }' "$MODDIR/zapret/scan.sh"
        ;;
    znet-own)
        # меняет только своё поле: общая и вторая своя стратегия сети остаются.
        # Записи сети нет — как у демона: запись с тем же названием или общая
        g="$2"; case "$g" in yt|dc) ;; *) echo "ERR группа"; exit 1 ;; esac
        d=$(cur_net); k=${d%%"|"*}; l=${d#*"|"}
        [ -n "$k" ] || { echo "ERR не понял, что за сеть"; exit 1; }
        e=$(K="$k" L="$l" awk -F'|' '$1 == ENVIRON["K"] { x = $0 } ENVIRON["L"] != "" && $4 == ENVIRON["L"] { y = $0 } END { print ((x != "") ? x : y) }' "$ZNETS" 2>/dev/null)
        if [ -n "$e" ]; then
            st=$(printf '%s\n' "$e" | cut -d'|' -f2); a=$(printf '%s\n' "$e" | cut -d'|' -f3); note=$(printf '%s\n' "$e" | cut -d'|' -f5)
            yt=$(printf '%s\n' "$e" | cut -d'|' -f7); dc=$(printf '%s\n' "$e" | cut -d'|' -f8)
        else
            st=$(sh "$MODDIR/service.sh" --get ZAPRET_STRATEGY 2>/dev/null); a=$(sh "$MODDIR/service.sh" --get ZAPRET_ARGS 2>/dev/null); note=""; yt=""; dc=""
        fi
        if [ "$g" = yt ]; then yt="$3"; else dc="$3"; fi
        r=$(ZNET_MANUAL=$([ "$4" = manual ] && echo 1 || echo 0) sh "$MODDIR/webctl.sh" znet-set "$st" "$a" "$note" "$yt" "$dc")
        echo "$r"
        # записи сайтов Discord в ZALT идут раньше его профиля и перекрыли бы новую
        case "$r" in OK*)
            if [ "$g" = dc ] && [ -n "$3" ] && [ -f "$ZALT" ]; then
                K="$k" L="$l" awk -F'|' '!(($1 == ENVIRON["K"] || (ENVIRON["L"] != "" && $2 == ENVIRON["L"])) && $3 ~ /discord|dis[.]gd/)' "$ZALT" > "$ZALT.tmp" && \
                    chmod 600 "$ZALT.tmp" && mv -f "$ZALT.tmp" "$ZALT"
            fi ;;
        esac
        ;;
    zalt)
        # своих записей у сети нет — как у демона, записи сети с тем же названием. Только записи
        # движка $2 (z2 — nfqws2, «z2:<стратегия>»; иначе nfqws1): демон выбирает их порознь
        d=$(cur_net); k=${d%%"|"*}; l=${d#*"|"}
        [ -n "$k" ] && [ -f "$ZALT" ] && K="$k" L="$l" E="$2" awk -F'|' '
            (ENVIRON["E"] == "z2") != ($4 ~ /^z2:/) { next }
            $1 == ENVIRON["K"] { a[++n] = $3 "|" $4 "|" $5 }
            ENVIRON["L"] != "" && $2 == ENVIRON["L"] { b[++m] = $3 "|" $4 "|" $5 }
            END { if (n) { for (i = 1; i <= n; i++) print a[i] } else for (i = 1; i <= m; i++) print b[i] }' "$ZALT"
        ;;
    zalt-clear)
        d=$(cur_net); k=${d%%"|"*}; l=${d#*"|"}
        [ -n "$k" ] || { echo "ERR не понял, что за сеть"; exit 1; }
        for f in "$ZALT" "$ZSKIP"; do
            [ -f "$f" ] || continue
            K="$k" L="$l" F="$f" awk -F'|' '!($1 == ENVIRON["K"] || (ENVIRON["F"] ~ /_alt$/ && ENVIRON["L"] != "" && $2 == ENVIRON["L"]))' "$f" > "$f.tmp" && \
                chmod 600 "$f.tmp" && mv -f "$f.tmp" "$f"
        done
        echo "OK" ;;
    zhist)
        d=$(cur_net); k=${d%%"|"*}
        [ -n "$k" ] && [ -f "$ZHIST" ] && K="$k" awk -F'|' '$1 == ENVIRON["K"]' "$ZHIST"
        ;;
    zevents)
        n="${2:-30}"; case "$n" in ''|*[!0-9]*) n=30 ;; esac
        [ -f "$ZEVENTS" ] && tail -n "$n" "$ZEVENTS"
        ;;
    # --- nfqws2: стратегия сети — имя файла стратегии, свои файлы (с nfqws1 не смешиваются) ---
    znet2)
        d=$(cur_net); k=${d%%"|"*}
        echo "C $k|${d#*"|"}"
        [ -f "$ZNETS2" ] && grep '|' "$ZNETS2" | sed 's/^/N /'
        [ -n "$k" ] && [ -f "$ZHIST2" ] && K="$k" awk -F'|' '$1 == ENVIRON["K"] { print "H " $0 }' "$ZHIST2"
        ;;
    znet2-set)
        n="$2"
        note=$(printf '%s' "$3" | tr -d '\r\n|' | cut -c1-120)
        sh "$MODDIR/service.sh" --check ZAPRET2_STRATEGY "$n" 2>/dev/null && [ -f "$MODDIR/zapret2/strategies/$n.conf" ] || { echo "ERR нет такой стратегии"; exit 1; }
        # ручной выбор — не посреди подбора и не в историю (как у znet-set)
        manual=0; case "$note" in *вручную*) manual=1 ;; esac
        [ "$manual" = 1 ] && zscan_busy && { echo "ERR идёт подбор или проверка обхода — повторите, когда закончится"; exit 1; }
        d=$(cur_net); k=${d%%"|"*}; l=${d#*"|"}
        [ -n "$k" ] || { echo "ERR не понял, что за сеть (нет Wi-Fi/мобильной сети или модуль её ещё не видел)"; exit 1; }
        {
            [ -f "$ZNETS2" ] && K="$k" awk -F'|' '$1 != ENVIRON["K"]' "$ZNETS2"
            printf '%s|%s|%s|%s|%s\n' "$k" "$n" "$l" "$note" "$(date '+%Y-%m-%d %H:%M')"
        } > "$ZNETS2.tmp" && chmod 600 "$ZNETS2.tmp" && mv -f "$ZNETS2.tmp" "$ZNETS2"
        # история сети: та же стратегия — в конец, 8 последних на сеть
        if [ "$manual" != 1 ]; then {
            [ -f "$ZHIST2" ] && K="$k" N="$n" awk -F'|' '$1 == ENVIRON["K"] && $2 == ENVIRON["N"] { next } { print }' "$ZHIST2"
            printf '%s|%s|%s|%s\n' "$k" "$n" "$(date '+%Y-%m-%d %H:%M')" "$note"
        } | K="$k" awk -F'|' '{ l[NR] = $0; key[NR] = $1 } END { for (i = NR; i >= 1; i--) if (key[i] != ENVIRON["K"] || ++c <= 8) keep[i] = 1; for (i = 1; i <= NR; i++) if (keep[i]) print l[i] }' > "$ZHIST2.tmp" &&             chmod 600 "$ZHIST2.tmp" && mv -f "$ZHIST2.tmp" "$ZHIST2"
        fi
        echo "OK $l"
        ;;
    znet2-del)
        [ -n "$2" ] || { echo "ERR ключ"; exit 1; }
        zscan_busy && { echo "ERR идёт подбор или проверка обхода — повторите, когда закончится"; exit 1; }
        [ -f "$ZNETS2" ] || { echo "OK"; exit 0; }
        K="$2" awk -F'|' '$1 != ENVIRON["K"]' "$ZNETS2" > "$ZNETS2.tmp" && chmod 600 "$ZNETS2.tmp" && mv -f "$ZNETS2.tmp" "$ZNETS2"
        echo "OK"
        ;;
    znet-del)
        [ -n "$2" ] || { echo "ERR ключ"; exit 1; }
        zscan_busy && { echo "ERR идёт подбор или проверка обхода — повторите, когда закончится"; exit 1; }
        [ -f "$ZNETS" ] || { echo "OK"; exit 0; }
        K="$2" awk -F'|' '$1 != ENVIRON["K"]' "$ZNETS" > "$ZNETS.tmp" && chmod 600 "$ZNETS.tmp" && mv -f "$ZNETS.tmp" "$ZNETS"
        echo "OK"
        ;;

    # --- диагностика сети (идеи dpi-detector из ZDT-D) ----------------------
    # Всё мимо VPN, обхода и AdGuard (группа dnsproxy). Строки:
    #   R <id>|<ok|warn|bad|info>|<что>|<подробно>
    diag)
        wan=$(sed -n 's/^wan=//p' "$STATUS_FILE" 2>/dev/null)
        [ -n "$wan" ] || { echo "ERR не знаю интерфейс оператора — модуль ещё не видел сеть"; exit 1; }
        CA=/apex/com.android.conscrypt/cacerts
        [ -d "$CA" ] || CA=/system/etc/security/cacerts
        G=3999
        # старый Magisk не знает -g (MT6580): тогда от root, ошибка не должна
        # выглядеть как блокировка
        asg() { su 0 -g $G -c "$1" 2>/dev/null; }
        NOG=0
        su 0 -g $G -c true 2>/dev/null || { NOG=1; asg() { sh -c "$1" 2>/dev/null; }; }
        dcurl() { asg "$(command -v curl) -s --interface $wan --capath $CA $*"; }
        doh_a() { dcurl "-m 6 -H 'accept: application/dns-json' 'https://dns.google/resolve?name=$1&type=A'" | grep -oE '"data":"[0-9.]+"' | grep -oE '[0-9.]+' | head -1; }
        # без -g root перехватывает DNS телефона (мимо — только серверы самого dnsproxy): на время
        # запроса открываем путь к серверу, иначе ответил бы dnsproxy и подмена не была бы видна
        plain_a() {
            local ex="-d $2 -p udp --dport 53 -m owner --uid-owner 0 -j RETURN" ins=0
            # shellcheck disable=SC2086
            [ "$NOG" = 1 ] && iptables -w 2 -t nat -I VPN_PHONE_DNS 1 $ex 2>/dev/null && ins=1
            asg "$BB nslookup $1 $2" | awk '/^Name:/ {n = 1} n && /^Address/ {print $NF; exit}' | grep -E '^[0-9.]+$'
            # shellcheck disable=SC2086
            [ "$ins" = 1 ] && iptables -w 2 -t nat -D VPN_PHONE_DNS $ex 2>/dev/null
            return 0
        }

        # 1. DNS: обычный DNS к 8.8.8.8 (оператор может перехватывать :53).
        # Разные адреса ещё не подмена: CDN (Cloudflare и т.п.) раздаёт разные
        # узлы. Заглушка — частный/служебный адрес или один и тот же адрес у
        # разных заблокированных сайтов (21.10: rutracker 172.67.x против 104.21.x
        # — оба Cloudflare, ложная тревога).
        n=0; bog=""; seen=""; stub=""
        for h in rutracker.org x.com www.linkedin.com www.facebook.com; do
            p=$(plain_a "$h" 8.8.8.8)
            [ -n "$p" ] || continue
            n=$((n + 1))
            case "$p" in 10.*|127.*|0.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*|169.254.*) bog="$bog $h:$p" ;; esac
            case " $seen " in *" $p "*) stub="$p" ;; esac
            seen="$seen $p"
        done
        if [ "$n" = 0 ]; then echo "R dns|info|Подмена DNS|не проверить: обычный DNS не ответил"
        elif [ -n "$bog" ]; then echo "R dns|warn|Подмена DNS|да: обычный DNS отдаёт служебные адреса ($bog) — без DoH заблокированные сайты не откроются"
        elif [ -n "$stub" ]; then echo "R dns|warn|Подмена DNS|да: разные заблокированные сайты получают один адрес $stub (заглушка) — без DoH они не откроются"
        else echo "R dns|ok|Подмена DNS|нет: обычный DNS отдаёт настоящие адреса ($n из $n)"; fi

        # 2. Обрыв на ~16 КБ: качаем 128 КБ с зарубежных хостингов
        cut=0; okn=0; det=""
        for t in "Cloudflare|https://speed.cloudflare.com/__down?bytes=131072" \
                 "Hetzner|https://fsn1-speed.hetzner.com/100MB.bin" \
                 "OVH|https://proof.ovh.net/files/1Mb.dat" \
                 "Linode|https://speedtest.frankfurt.linode.com/100MB-frankfurt.bin" \
                 "Vultr|https://fra-de-ping.vultr.com/vultr.com.100MB.bin"; do
            n="${t%%"|"*}"; u="${t#*"|"}"
            r=$(dcurl "-4 -o /dev/null -m 8 -r 0-131071 -w '%{http_code} %{size_download}' '$u'")
            set -- $r; sz="${2:-0}"
            if [ "$sz" -ge 120000 ] 2>/dev/null; then okn=$((okn + 1))
            elif [ "$sz" -ge 8000 ] 2>/dev/null && [ "$sz" -le 70000 ]; then cut=$((cut + 1)); det="$det $n:$((sz / 1024))КБ"
            else det="$det $n: нет соединения"; fi
        done
        if [ "$cut" -gt 0 ]; then echo "R tcp16|bad|Обрыв на 16–64 КБ|у зарубежных хостингов соединение глохнет после первых килобайт:$det — режут по объёму; поможет только VPN"
        elif [ "$okn" -gt 0 ]; then echo "R tcp16|ok|Обрыв на 16–64 КБ|нет: 128 КБ скачались ($okn из 5)${det:+;$det}"
        else echo "R tcp16|warn|Обрыв на 16–64 КБ|не проверить: хостинги не ответили$det"; fi

        # 3. Белые списки: открываются ли обычные зарубежные сайты и зависит ли
        # это от имени сервера (SNI) на одном и том же адресе
        fo=0; fn=0; ru=0
        for h in example.com en.wikipedia.org github.com www.cloudflare.com; do
            c=$(dcurl "-o /dev/null -m 6 -w '%{http_code}' https://$h/"); fn=$((fn + 1))
            [ -n "$c" ] && [ "$c" != 000 ] && fo=$((fo + 1))
        done
        for h in ya.ru vk.com; do
            c=$(dcurl "-o /dev/null -m 6 -w '%{http_code}' https://$h/"); [ -n "$c" ] && [ "$c" != 000 ] && ru=$((ru + 1))
        done
        ip=$(doh_a www.cloudflare.com)
        s_ru=""; s_xx=""
        if [ -n "$ip" ]; then
            s_ru=$(dcurl "-k -o /dev/null -m 6 --connect-to ya.ru:443:$ip:443 -w '%{time_appconnect}' https://ya.ru/")
            s_xx=$(dcurl "-k -o /dev/null -m 6 --connect-to example.org:443:$ip:443 -w '%{time_appconnect}' https://example.org/")
        fi
        tls_ok() { awk -v t="${1:-0}" 'BEGIN { exit !(t > 0) }'; }
        if [ "$ru" -gt 0 ] && [ "$fo" = 0 ]; then
            if tls_ok "$s_ru" && ! tls_ok "$s_xx"; then echo "R wl|bad|Белые списки|похоже, да: зарубежные сайты не открываются, а на тот же адрес с именем ya.ru рукопожатие проходит — пропускают по SNI"
            else echo "R wl|bad|Белые списки|похоже, да: открываются только российские сайты (зарубежных 0 из $fn)"; fi
        elif [ "$fo" -lt "$fn" ]; then echo "R wl|warn|Белые списки|нет, но открылись не все зарубежные сайты ($fo из $fn)"
        else echo "R wl|ok|Белые списки|нет: зарубежные сайты открываются ($fo из $fn)"; fi

        # 4. Telegram: серверы (по IP) и веб-версия
        tc=0
        for i in 149.154.175.50 149.154.167.51 149.154.175.100 149.154.167.91 91.108.56.130; do
            c=$(dcurl "-o /dev/null -m 4 -w '%{time_connect}' http://$i:443/")
            awk -v t="${c:-0}" 'BEGIN { exit !(t > 0) }' && tc=$((tc + 1))
        done
        w=$(dcurl "-o /dev/null -m 6 -w '%{http_code}' https://web.telegram.org/a/")
        if [ "$tc" = 0 ] && { [ -z "$w" ] || [ "$w" = 000 ]; }; then echo "R tg|bad|Telegram|закрыт по IP: серверы (0 из 5) и веб-версия недоступны — только через VPN"
        elif [ "$tc" -lt 5 ]; then echo "R tg|warn|Telegram|частично: серверов доступно $tc из 5, веб-версия: $([ -n "$w" ] && [ "$w" != 000 ] && echo открывается || echo нет)"
        else echo "R tg|ok|Telegram|серверы доступны (5 из 5)"; fi
        ;;

    # --- гео-DoH: открываются ли сервисы гео-списка (18.11) -----------------
    # Адрес — у dnsproxy модуля (то, что получит телефон); к нему HTTPS с именем сервиса, /cdn-cgi/trace: у сервисов
    # за Cloudflare в ответе страна выхода (loc=) — прокси подтверждён самим сервисом. Без loc прокси — только адрес,
    # общий с подтверждённым (у гео-DoH прокси обычно один на все имена): сравнение с «настоящим» ненадёжно — Google
    # и CDN разным DNS отдают разные адреса (ревью 18.11). Настоящий (dns.google + Cloudflare) или из сетей Google —
    # прокси нет. Зелёный — прокси есть и отвечает, а не «сервис точно пустит» (Gemini о регионе — страницей 200).
    # Все 8 сразу, ~5 с. Строки: H <гео-DoH из status> / R <id>|<ok|warn|bad>|<сервис>|<подробно>
    # geocheck <адрес DoH> — то же, но адреса спрашиваем прямо у этого DoH (кнопка ✓ у гео-DoH в WebUI)
    geocheck-all)
        # «Сравнить все гео-DoH» (WebUI): все серверы по очереди одним заданием. Перебор шёл в странице, а свёрнутое приложение её
        # замораживает (pauseTimers) — сравнение вставало до возврата (21.12). Ход — в файл, страница читает geocheck-all-st
        F=/data/local/tmp/vpn_tether_geoall.txt
        p=$(cat "$F.pid" 2>/dev/null)
        [ -n "$p" ] && kill -0 "$p" 2>/dev/null && { echo "ERR сравнение уже идёт"; exit 1; }
        echo $$ > "$F.pid"; : > "$F"
        trap 'rm -f "$F.pid"' EXIT
        trap 'exit 1' INT TERM HUP
        shift
        for u in "$@"; do
            echo "S $u" >> "$F"
            VT_GEOALL=1 /system/bin/sh "$MODDIR/webctl.sh" geocheck "$u" >> "$F" 2>/dev/null
            echo "E $u" >> "$F"
        done
        cat "$F"
        ;;

    geocheck-all-st)
        # «A run» — задание ещё идёт (страница, открытая заново, подхватывает его ход), «A done» — закончено
        F=/data/local/tmp/vpn_tether_geoall.txt
        p=$(cat "$F.pid" 2>/dev/null)
        if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then echo "A run"; else echo "A done"; fi
        cat "$F" 2>/dev/null
        ;;

    # --- добавка к гео-списку с сайта (dns/geolist.sh, DNS_GEO_AUTO) ----------
    geolist-update)
        # и раскладка по серверам — если гео-DoH сейчас работает (dns_geo_ups в статусе)
        u=$(sed -n 's/^dns_geo_ups=//p' "$STATUS_FILE" 2>/dev/null)
        if [ -n "$u" ]; then /system/bin/sh "$MODDIR/dns/geolist.sh" daily "$u" 1
        else /system/bin/sh "$MODDIR/dns/geolist.sh" update; fi ;;
    geolist)   # M когда|с прокси|всего / G адрес|сервисы (адрес «-» — прокси ни у кого) / L когда|сервисов|имён|откуда / A адрес DoH / N имена
        F=/data/adb/vpn_tether_geo_map.txt
        if [ -s "$F" ] && [ "$(sed -n '2s/^# ups //p' "$F")" = "$(sed -n 's/^dns_geo_ups=//p' "$STATUS_FILE" 2>/dev/null)" ]; then
            sed -n '1s/^# /M /p' "$F"; sed -n '/^#/!s/^\([^|]*\)|\([^|]*\)|.*/G \1|\2/p' "$F"
        fi
        F=/data/adb/vpn_tether_geo_auto.txt
        [ -s "$F" ] || { echo "L"; exit 0; }
        sed -n '1s/^# /L /p; 2s/^# doh /A /p' "$F"
        echo "N $(grep -v '^#' "$F" | tr '\n' ' ')"
        ;;

    geocheck)
        GU="$2"
        if [ -n "$GU" ]; then
            case "$GU" in https://?*) ;; *) echo "ERR нужен адрес https://сервер/dns-query"; exit 1 ;; esac
            case "$GU" in *[!A-Za-z0-9_./:?=%-]*) echo "ERR такой адрес не проверяю"; exit 1 ;; esac
            # свой dnsproxy на 5397 общий с фоновым сравнением (geocheck-all переживает страницу) — не сбивать его (ревью 21.12)
            if [ -z "$VT_GEOALL" ]; then
                p=$(cat /data/local/tmp/vpn_tether_geoall.txt.pid 2>/dev/null)
                [ -n "$p" ] && kill -0 "$p" 2>/dev/null && { echo "ERR идёт сравнение всех гео-DoH — повторите, когда закончится"; exit 1; }
            fi
        else
            pid=$(cat "$DNSPROXY_PID_FILE" 2>/dev/null)
            [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null || { echo "ERR зашифрованный DNS модуля не запущен"; exit 1; }
        fi
        [ -x "$BB" ] || { echo "ERR нет busybox"; exit 1; }
        warpgen_busy && { echo "ERR идёт создание конфига WARP — повторите через минуту"; exit 1; }
        CA=/apex/com.android.conscrypt/cacerts
        [ -d "$CA" ] || CA=/system/etc/security/cacerts
        # от группы dnsproxy — мимо HTTPS-фильтра AdGuard; нет su -g (старый Magisk) — bin/vtgid, как у демона
        G=3999; VG="$MODDIR/bin/vtgid-arm"; case "$(uname -m)" in aarch64|arm64) VG="$MODDIR/bin/vtgid-arm64" ;; esac
        if su 0 -g $G -c true 2>/dev/null; then asg() { su 0 -g $G -c "$1" 2>/dev/null; }
        elif [ -x "$VG" ] && "$VG" $G -c true 2>/dev/null; then asg() { "$VG" $G -c "$1" 2>/dev/null; }
        else
            # без группы curl от root попал бы в очередь подбора со своей стратегией (и испортил бы его вердикт). С группой
            # 3999 — нет: правила подбора ловят только свою группу 3986, а без неё — root, кроме 3999 (scan.sh, SCAN_OWN).
            # Раньше отказ был всегда: 03.12 сторож на новой сети держал проверку сервисов 2 мин («идёт подбор»)
            zscan_busy && { echo "ERR идёт подбор или проверка обхода — повторите, когда закончится"; exit 1; }
            asg() { sh -c "$1" 2>/dev/null; }; echo "R gid|warn|Проверка|без группы dnsproxy: AdGuard может исказить ответы"
        fi
        CURL=$(command -v curl) || { echo "ERR нет curl"; exit 1; }
        T=/data/local/tmp/vpn_tether_geochk.$$
        QP="$DNSPROXY_PORT"; QW=50
        # свой dnsproxy проверки (geocheck <адрес>): порт 5397, «:1515» в /proc/net/udp
        gqk() { for x in $(pgrep -f "dnsproxy.* -p 5397" 2>/dev/null); do kill "$x" 2>/dev/null; done; }
        trap 'rm -f "$T".*; [ -n "$GU" ] && gqk' EXIT
        trap 'exit 1' INT TERM HUP
        if [ -n "$GU" ]; then
            # прямо у гео-DoH — через свой dnsproxy на время проверки: часть DoH отвечает только по HTTP/2 (MALW, WLRus,
            # WebShift; curl на телефонах HTTP/2 не умеет — было «нет адреса», 18.11), dnsproxy умеет. От группы dnsproxy,
            # с системными сертификатами — как у демона (dnsproxy_spawn)
            D="$MODDIR/bin/dnsproxy-arm"; case "$(uname -m)" in aarch64|arm64) D="$MODDIR/bin/dnsproxy-arm64" ;; esac
            [ -x "$D" ] || { echo "ERR нет bin/dnsproxy"; exit 1; }
            gqk; QP=5397; QW=70
            b=""; for x in $(sh "$MODDIR/service.sh" --get DNS_BOOTSTRAP 2>/dev/null); do b="$b -b $x"; done
            # в подоболочке: не задание этого шелла — иначе wait ниже (ждёт проверки сервисов) ждал бы и его, вечно
            ( asg "SSL_CERT_DIR=/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts exec $D -l 127.0.0.1 -p $QP --timeout=6s ${b:--b 77.88.8.8:53} -u '$GU'" >/dev/null 2>&1 & )
            i=0; while ! grep -q ':1515 ' /proc/net/udp 2>/dev/null && [ $i -lt 30 ]; do sleep 0.1; i=$((i + 1)); done
            grep -q ':1515 ' /proc/net/udp 2>/dev/null || { echo "ERR не запустился DNS для проверки"; exit 1; }
        fi
        # адреса A у dnsproxy (модуля или своего проверки); nc ждёт тишины и после ответа — файл опрашиваем, как в doh
        dq() {
            local q="" l f="$T.$2.dns" i=0 np
            for l in $(echo "$1" | tr '.' ' '); do q="$q$(printf '\\%03o' ${#l})$l"; done
            "$BB" printf "\\022\\064\\001\\000\\000\\001\\000\\000\\000\\000\\000\\000${q}\\000\\000\\001\\000\\001" > "$T.$2.q"
            "$BB" nc -u -w 7 127.0.0.1 "$QP" < "$T.$2.q" > "$f" 2>/dev/null &
            np=$!
            while [ ! -s "$f" ] && [ $i -lt $QW ]; do sleep 0.1; i=$((i + 1)); done
            kill "$np" 2>/dev/null
            "$BB" od -An -tu1 "$f" 2>/dev/null | tr -s ' \n' '  ' | \
                awk '{ for (k = 13; k + 13 <= NF; k++) if ($k == 0 && $(k+1) == 1 && $(k+2) == 0 && $(k+3) == 1 && $(k+8) == 0 && $(k+9) == 4) printf "%s%d.%d.%d.%d", (n++ ? " " : ""), $(k+10), $(k+11), $(k+12), $(k+13) }'
        }
        # настоящие адреса: два DoH (один может молчать — тогда сравнивать было бы не с чем)
        ra() {
            local u
            for u in "https://dns.google/resolve?name=$1&type=A" "https://cloudflare-dns.com/dns-query?name=$1&type=A"; do
                asg "$CURL -s -m 5 --capath $CA -H 'accept: application/dns-json' '$u'" | grep -oE '"data":"[0-9.]+"' | grep -oE '[0-9.]+'
            done | tr '\n' ' '
        }
        # адрес в сетях Google (zapret/google-ipv4.txt, goog.json): ingoogle <адрес>
        ingoogle() {
            awk -F/ -v ip="$1" 'function n(a, p) { split(a, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
                BEGIN { x = n(ip) } /^[0-9]/ { s = 2 ^ (32 - $2); if (int(x / s) == int(n($1) / s)) { f = 1; exit } } END { exit f ? 0 : 1 }' \
                "$MODDIR/zapret/google-ipv4.txt" 2>/dev/null
        }
        # сбор: «адрес состояние код мс loc» (состояние: noaddr closed real google probe)
        chk() {   # имя id
            local geo real ip a r code t loc
            geo=$(dq "$1" "$2")
            [ -n "$geo" ] || { echo "- noaddr"; return; }
            ip=${geo%% *}
            case "$ip" in 0.*|127.*) echo "$ip closed"; return ;; esac
            real=$(ra "$1")
            for a in $geo; do case " $real " in *" $a "*) echo "$ip real"; return ;; esac; done
            ingoogle "$ip" && { echo "$ip google"; return; }
            # Gemini: капча — 302 на google.com/sorry; «любой ответ — работает» её не видел (24.12)
            if [ "$2" = gemini ]; then
                r=$(asg "$CURL -sk -m 8 --resolve $1:443:$ip -o /dev/null -A 'Mozilla/5.0 (Linux; Android 15) Chrome/140 Mobile' -w '%{redirect_url}' https://$1/app")
                case "$r" in *google.com/sorry*) echo "$ip captcha"; return ;; esac
            fi
            r=$(asg "$CURL -sk -m 8 --resolve $1:443:$ip -o $T.$2.body -w '%{http_code} %{time_total}' https://$1/cdn-cgi/trace")
            code=${r%% *}; t=${r#* }
            loc=$(sed -n 's/^loc=//p' "$T.$2.body" 2>/dev/null | head -1)
            echo "$ip probe ${code:-000} $(awk -v t="${t:-0}" 'BEGIN { printf "%d", t * 1000 }') $loc"
        }
        if [ -n "$GU" ]; then
            echo "H $(echo "$GU" | sed -E 's#^https://([^/:]+).*#\1#')"
            # DoH через обход: профиль nfqws есть только у серверов из применённых списков (zapret_doh_targets) —
            # нового проверяем мимо обхода, а после «Применить» он пойдёт через него (ревью 18.11)
            if [ "$(sh "$MODDIR/service.sh" --get DNS_VIA_ZAPRET 2>/dev/null)" = 1 ]; then
                al=""; for k in DNS_UPSTREAMS DNS_FALLBACKS DNS_GEO_UPSTREAMS DNS_META_UPSTREAMS; do al="$al $(sh "$MODDIR/service.sh" --get $k 2>/dev/null)"; done
                case " $al " in *" $GU "*) ;; *) echo "R via|warn|Проверка|сервера нет в применённых настройках — проверен мимо обхода DoH; после «Применить» он пойдёт через обход, и ответ может быть другим" ;; esac
            fi
        else echo "H $(sed -n 's/^dns_geo=//p' "$STATUS_FILE" 2>/dev/null)"; fi
        [ "$(sed -n 's/^vpn_up=//p' "$STATUS_FILE" 2>/dev/null)" = 1 ] && \
            echo "R vpn|warn|VPN|включён: приложения ходят через него, а проверка — через DNS модуля и мимо туннеля"
        SVC="chatgpt.com|gpt|ChatGPT gemini.google.com|gemini|Gemini claude.ai|claude|Claude grok.com|grok|Grok open.spotify.com|spotify|Spotify www.notion.so|notion|Notion www.jetbrains.com|jb|JetBrains www.deepl.com|deepl|DeepL"
        # "|" в шаблоне — в кавычках: в mksh голый | — «или»
        for s in $SVC; do
            n=${s%%"|"*}; s=${s#*"|"}
            chk "$n" "${s%%"|"*}" > "$T.${s%%"|"*}.out" &
        done
        wait
        # подтверждённые прокси: сервис за Cloudflare ответил не из России
        ref=""
        for s in $SVC; do
            s=${s#*"|"}; read -r ip st code ms loc < "$T.${s%%"|"*}.out" 2>/dev/null
            [ "$st" = probe ] && [ -n "$loc" ] && [ "$loc" != RU ] && [ "$code" != 000 ] && ref="$ref $ip"
        done
        for s in $SVC; do
            s=${s#*"|"}; id=${s%%"|"*}; nm=${s#*"|"}
            ip=""; st=""; code=""; ms=""; loc=""
            read -r ip st code ms loc < "$T.$id.out" 2>/dev/null
            det="прокси $ip, ответ за $ms мс${loc:+, выход: $loc}"
            case "$st" in
                noaddr) echo "R $id|bad|$nm|нет адреса: гео-DoH молчит или не даёт адрес" ;;
                closed) echo "R $id|bad|$nm|гео-DoH закрыл имя ($ip)" ;;
                real)   echo "R $id|bad|$nm|прокси нет: настоящий адрес $ip, из России закрыт" ;;
                google) echo "R $id|bad|$nm|прокси нет: адрес Google $ip, из России закрыт" ;;
                captcha) echo "R $id|warn|$nm|прокси $ip, но Google просит капчу: с него слишком много запросов. Лучше другой гео-DoH" ;;
                probe)
                    if [ "$loc" = RU ]; then echo "R $id|bad|$nm|прокси нет: сервис видит Россию (адрес $ip)"
                    elif [ -z "$loc" ] && case " $ref " in *" $ip "*) false ;; *) true ;; esac; then
                        # не подтверждён ни сервисом, ни общим адресом — свой адрес сервиса или другой прокси
                        if [ "$code" = 000 ]; then echo "R $id|bad|$nm|адрес $ip не отвечает"
                        else echo "R $id|warn|$nm|адрес $ip — не похоже на прокси гео-DoH, проверить нечем"; fi
                    elif [ "$code" = 000 ]; then echo "R $id|bad|$nm|прокси $ip не отвечает"
                    else
                        case "$code" in 5*) echo "R $id|warn|$nm|$det, ошибка сервера $code"; continue ;; esac
                        if [ "$ms" -gt 2000 ]; then echo "R $id|warn|$nm|$det — медленно"; else echo "R $id|ok|$nm|$det"; fi
                    fi ;;
                *) echo "R $id|bad|$nm|проверка не завершилась" ;;
            esac
        done
        ;;

    # --- DNS Meta "как из Европы" --------------------------------------------
    metatest)
        # Как спрашивает dnsproxy для Meta: DNS_META_UPSTREAMS (Google) с ECS.
        # Через JSON API того же Google — тот же ответ, но без разбора DNS-пакетов.
        # Сравниваем с ответом без ECS (как для России).
        ecs=$(sh "$MODDIR/service.sh" --get DNS_META_ECS 2>/dev/null)
        [ -n "$ecs" ] || { echo "ERR нет DNS_META_ECS"; exit 1; }
        CA=/apex/com.android.conscrypt/cacerts
        [ -d "$CA" ] || CA=/system/etc/security/cacerts
        # мимо AdGuard: его прокси подменяет сертификаты (как в sitetest)
        iptables -w 2 -t nat -I OUTPUT 1 -m owner --uid-owner 0 -p tcp -j RETURN
        trap 'iptables -w 2 -t nat -D OUTPUT -m owner --uid-owner 0 -p tcp -j RETURN 2>/dev/null' EXIT
        trap 'exit 1' INT TERM HUP
        a1() {
            curl -s -m 6 --capath "$CA" "https://dns.google/resolve?name=$1&type=A$2" 2>/dev/null | \
                grep -oE '"data":"[0-9.]+"' | grep -oE '[0-9.]+' | head -1
        }
        echo "ecs $ecs"
        for n in www.instagram.com scontent.cdninstagram.com www.facebook.com static.xx.fbcdn.net; do
            eu=$(a1 "$n" "&edns_client_subnet=$ecs/24")
            ru=$(a1 "$n" "")
            echo "host $n ${eu:--} ${ru:--}"
        done
        ;;

    chain-seg)
        # Замер каскада по участкам (21.12, по Ozymandias 2.1.3): где тормозит — сам WARP или свой сервер. Пинг: телефон →
        # Cloudflare через warp0, → свой сервер через warp0, → Cloudflare через warp1 (вся цепочка); скорость — 8 МБ через
        # warp0 и через warp1. Только по туннелям (--interface, ping -I): оператору и раздаче ничего. 21.12 YOTA, FRA → SG:
        # WARP 107 мс и 11,3 Мбит/с, до сервера 267 мс, цепочка 319 мс и 7,1 Мбит/с (по 2 МБ). 8 МБ, а не 2 (ревью 21.12):
        # 2 МБ одним потоком при пинге 320 мс — ~7 кругов разгона TCP, потолок ~7 Мбит/с при любом канале
        [ "$(sed -n 's/^warp_chain=//p' "$STATUS_FILE" 2>/dev/null)" = up ] && [ -d /sys/class/net/warp0 ] && [ -d /sys/class/net/warp1 ] || \
            { echo "ERR каскад не поднят: замер — когда WARP и свой сервер работают"; exit 1; }
        CURL=$(command -v curl) || { echo "ERR нет curl"; exit 1; }
        G=3999; VG="$MODDIR/bin/vtgid-arm"; case "$(uname -m)" in aarch64|arm64) VG="$MODDIR/bin/vtgid-arm64" ;; esac
        if su 0 -g $G -c true 2>/dev/null; then asg() { su 0 -g $G -c "$1" 2>/dev/null; }
        elif [ -x "$VG" ] && "$VG" $G -c true 2>/dev/null; then asg() { "$VG" $G -c "$1" 2>/dev/null; }
        else asg() { sh -c "$1" 2>/dev/null; }; fi
        # средний пинг, мс (целое) или пусто
        pavg() { ping -c 4 -i 0.3 -W 2 -I "$1" "$2" 2>/dev/null | tail -n 1 | sed -n 's#.*= [0-9.]*/\([0-9.]*\)/.*#\1#p' | awk '{ printf "%d", $1 + 0.5 }'; }
        # Мбит/с по 8 МБ: байты / (всё время − TLS), с одним знаком; пусто — не докачалось (30 с — от 2,2 Мбит/с)
        spd() {
            asg "$CURL -s -k -m 30 --connect-timeout 5 --speed-time 5 --speed-limit 1024 -o /dev/null --interface $1 --resolve speed.cloudflare.com:443:162.159.140.220 -w '%{size_download} %{time_total} %{time_appconnect}' 'https://speed.cloudflare.com/__down?bytes=8000000'" | \
                awk '$1 >= 8000000 && $2 > $3 { printf "%.1f", $1 * 8 / ($2 - $3) / 1000000 }'
        }
        sv=$(/system/bin/ip rule show pref 2970 2>/dev/null | sed -n 's/.*to \([0-9.]*\) .*/\1/p' | head -n 1)
        rw=$(pavg warp0 1.1.1.1); rs=""; [ -n "$sv" ] && rs=$(pavg warp0 "$sv"); rc=$(pavg warp1 1.1.1.1)
        sw=$(spd warp0); sc=$(spd warp1)
        mb() { echo "$1" | tr . ,; }
        mbs() { if [ -n "$1" ]; then echo "$(mb "$1") Мбит/с"; else echo "8 МБ не докачались"; fi; }
        echo "R warp|$([ -n "$rw" ] && [ -n "$sw" ] && echo ok || echo warn)|До Cloudflare через WARP|пинг ${rw:-нет ответа}${rw:+ мс} · $(mbs "$sw")"
        if [ -n "$rs" ]; then echo "R srv|ok|До своего сервера через WARP|пинг $rs мс$([ -n "$rw" ] && echo " (+$((rs - rw)) мс к WARP)")"
        else echo "R srv|info|До своего сервера через WARP|на пинг не отвечает — участок не разделить"; fi
        echo "R chain|$([ -n "$rc" ] && [ -n "$sc" ] && echo ok || echo warn)|Через свой сервер до Cloudflare|пинг ${rc:-нет ответа}${rc:+ мс} · $(mbs "$sc")"
        [ -n "$rs" ] && [ -n "$rc" ] && [ "$rc" -ge "$rs" ] && echo "R leg|info|Свой сервер → Cloudflare|пинг ~$((rc - rs)) мс"
        # где тормозит: сам WARP медленный — сервер не поможет; цепочка вдвое медленнее WARP — узкое место за WARP, но если и
        # пинг цепочки вдвое больше — один поток на длинном пути медленнее сам по себе (far): виноват не сервер, а расстояние
        v=$(awk -v w="$sw" -v c="$sc" -v pw="$rw" -v pc="$rc" 'BEGIN { if (w == "" || c == "") print "?"; else if (w < 3) print "warp"
            else if (c < w / 2) { if (pw != "" && pc != "" && pc >= 2 * pw) printf "far %d %.1f", w / c + 0.5, pc / pw; else printf "srv %d", w / c + 0.5 }
            else printf "ok %d", c * 100 / w + 0.5 }')
        case "$v" in
            warp) echo "R verdict|warn|Где тормозит|сам WARP ($(mb "$sw") Мбит/с) — свой сервер после него быстрее не сделает" ;;
            far*) set -- $v; echo "R verdict|info|Где тормозит|через свой сервер в $2 раза медленнее, но и пинг в $(mb "$3") раза больше — одному потоку на длинном пути столько и выходит; быстрее — сервер ближе к площадке WARP" ;;
            srv*) echo "R verdict|warn|Где тормозит|за WARP: через свой сервер в ${v#srv } раза медленнее$([ -n "$rs" ] && [ -n "$rw" ] && [ $((rs - rw)) -ge 150 ] && echo ", до сервера от площадки WARP +$((rs - rw)) мс") — путь WARP → сервер или сам сервер" ;;
            ok*) echo "R verdict|ok|Где тормозит|сильного провала нет: через свой сервер ${v#ok }% скорости WARP" ;;
            *) echo "R verdict|info|Где тормозит|не понять: замер скорости не докачался" ;;
        esac
        ;;

    speed-hist)
        # история скорости WARP и своего сервера (lib/warp.sh warp_hist_tick): WebUI рисует график по часам
        tail -n 200 /data/adb/vpn_tether_speed_hist 2>/dev/null
        ;;

    warp-stats)
        # как в WG Tunnel: рукопожатие и трафик пира (awg show dump, строка пира)
        case "$(uname -m 2>/dev/null)" in armv*|arm) c=arm ;; *) c=arm64 ;; esac
        [ -x "$MODDIR/bin/awg-$c" ] || { echo "ERR нет awg"; exit 0; }
        # время работы — от запуска amneziawg-go: starttime из /proc/PID/stat (поле 22,
        # такты 100 Гц от загрузки). Не mtime /proc/PID: это время первого обращения
        # к каталогу, после чистки кэша ядром оно новое, и «в работе» сбрасывалось
        p=$(pidof "amneziawg-go-$c" 2>/dev/null | cut -d' ' -f1)
        st=$([ -n "$p" ] && sed 's/.*) //' "/proc/$p/stat" 2>/dev/null | cut -d' ' -f20)
        "$MODDIR/bin/awg-$c" show warp0 dump 2>/dev/null | awk -v now="$(date +%s)" -v st="${st:-0}" -v ut="$(cut -d' ' -f1 /proc/uptime)" \
            'NR == 2 { printf "hs_age=%s\nrx=%s\ntx=%s\nendpoint=%s\npeer=%s\nup=%s\n", ($5 > 0 ? now - $5 : -1), $6, $7, $3, $1, (st > 0 ? int(ut - st / 100) : -1) }'
        ;;

    net-renew)
        # Новая сессия у оператора без перезагрузки: коротко просим только 2G и возвращаем
        # как было. 06.11 на YOTA внешний адрес сменился 7 раз из 7, точка доступа осталась;
        # выключение данных адрес не меняло (0 из 4), а режим полёта снял бы точку.
        # Вывод cmd — только через канал: файл ему не открыть (Failed transaction)
        d=$(cur_net)
        case "$d" in mobile:*) ;; *) echo "ERR нужна мобильная сеть"; exit 1 ;; esac
        # Подбор или проверка идут — останавливаем сами: смена сети их результат всё равно
        # обесценит, а отказ «повторите, когда закончится» не давал сменить адрес (11.11,
        # белый список: сторож и проверка сайтов шли одна за другой). scan.sh по TERM
        # снимает свои правила и результат не сохраняет. Обработчик TERM оболочка выполнит
        # только после текущей команды, а у сторожа это sleep 60 («перепроверка через
        # минуту») или curl до 20 с — поэтому следом снимаем и её (pkill -P: дети scan.sh)
        if zscan_busy; then
            p=$(cat "$ZSCAN.pid" 2>/dev/null)
            kill "$p" 2>/dev/null; pkill -P "$p" 2>/dev/null
            i=0; while [ $i -lt 10 ] && zscan_busy; do sleep 0.5; i=$((i + 1)); done
            zscan_busy && { echo "ERR подбор или проверка обхода не остановились — повторите"; exit 1; }
        fi
        RB=/data/adb/vpn_tether_rat_back   # слот, маска, типы: пока 2G держится
        L="$RB.lock"
        # Блокировка первой: чтение SIM занимает секунды, и второй запуск успевал
        # проскочить (06.11). Старше 2 мин — от оборванного запуска
        if ! mkdir "$L" 2>/dev/null; then
            [ -n "$(find "$L" -mmin -2 2>/dev/null)" ] && { echo "ERR переподключение уже идёт"; exit 1; }
            rmdir "$L" 2>/dev/null; mkdir "$L" 2>/dev/null || { echo "ERR переподключение уже идёт"; exit 1; }
        fi
        unlock() { rmdir "$L" 2>/dev/null; }
        # любой глобальный адрес: при CLAT на самом WAN только IPv6. Зовётся через $(...):
        # присвоения отсюда наружу не выходят
        wan_ip() {
            ip addr show "$(sed -n 's/^wan=//p' "$STATUS_FILE" 2>/dev/null)" scope global 2>/dev/null | \
                awk '/inet6? / {sub(/\/.*/, "", $2); print $2; exit}'
        }
        rat_get() { cmd phone get-allowed-network-types-for-users -s "$slot" 2>&1 | cat; }
        rat_back() {
            n=0
            while [ $n -lt 6 ]; do
                cmd phone set-allowed-network-types-for-users -s "$slot" "$mask" 2>&1 | cat > /dev/null
                [ "$(rat_get)" = "$types" ] && { rm -f "$RB"; return 0; }
                n=$((n + 1)); sleep 2
            done
            return 1
        }
        # файл остался: прошлый запуск оборвался и оставил 2G
        if [ -f "$RB" ]; then
            slot=$(sed -n 1p "$RB"); mask=$(sed -n 2p "$RB"); types=$(sed -n 3p "$RB")
            # запись оборвалась — возвращать нечего, иначе кнопка падала бы каждый раз
            if [ -z "$slot" ] || [ -z "$mask" ] || [ -z "$types" ]; then rm -f "$RB"
            else rat_back || { unlock; echo "ERR тип сети не вернулся — проверьте его в настройках SIM"; exit 1; }
            fi
        fi
        wan=$(sed -n 's/^wan=//p' "$STATUS_FILE" 2>/dev/null)
        was=$(wan_ip)
        # SIM, через которую идёт интернет: настройка «SIM для данных» отстаёт при автопереключении
        sub=$(dumpsys connectivity 2>/dev/null | grep -E "InterfaceName: $wan( |\$)" | head -n 1 | sed -n 's/.*SubscriptionIds: {\([0-9][0-9]*\)}.*/\1/p')
        [ -n "$sub" ] || sub=$(settings get global multi_sim_data_call 2>/dev/null | cat)
        sims=$(content query --uri content://telephony/siminfo --projection _id:sim_id 2>/dev/null | cat)
        slot=$(echo "$sims" | sed -n "s/.*[ ]_id=$sub, sim_id=\([0-9][0-9]*\).*/\1/p" | head -n 1)
        # настройки нет: на одной SIM выбирать не из чего
        if [ -z "$slot" ] && [ "$(echo "$sims" | grep -cE 'sim_id=[0-9]')" = 1 ]; then
            slot=$(echo "$sims" | sed -n 's/.*sim_id=\([0-9][0-9]*\).*/\1/p')
        fi
        types=""; mask=""
        [ -n "$slot" ] && types=$(rat_get)
        # имена из TelephonyManager -> двоичная маска; незнакомое имя — маски нет
        [ -n "$types" ] && mask=$(printf '%s\n' "$types" | tr '|' '\n' | awk '
            BEGIN { b["GPRS"] = 0; b["EDGE"] = 1; b["UMTS"] = 2; b["CDMA"] = 3; b["CDMA - EvDo rev. 0"] = 4; b["CDMA - EvDo rev. A"] = 5
                b["CDMA - 1xRTT"] = 6; b["HSDPA"] = 7; b["HSUPA"] = 8; b["HSPA"] = 9; b["iDEN"] = 10; b["CDMA - EvDo rev. B"] = 11; b["LTE"] = 12
                b["CDMA - eHRPD"] = 13; b["HSPA+"] = 14; b["GSM"] = 15; b["TD_SCDMA"] = 16; b["IWLAN"] = 17; b["LTE_CA"] = 18; b["NR"] = 19 }
            { if ($0 in b) on[b[$0]] = 1; else bad = 1 }
            END { if (bad || !NR) exit 1; s = ""; for (i = 19; i >= 0; i--) s = s ((i in on) ? "1" : "0"); sub(/^0+/, "", s); print s }')
        done2g=0
        if [ -n "$mask" ]; then
            f=$((slot + 1)); r0=$(getprop gsm.network.type | cut -d, -f"$f")
            printf '%s\n' "$slot" "$mask" "$types" > "$RB"; chmod 600 "$RB"
            # что бы ни случилось, тип сети должен вернуться
            trap 'rat_back; unlock' EXIT
            trap 'exit 1' INT TERM HUP
            cmd phone set-allowed-network-types-for-users -s "$slot" 1000000000000011 2>&1 | cat > /dev/null
            # успех — по самому режиму: текст ответа на других прошивках может быть другим
            if [ "$(rat_get)" != "$types" ]; then
                done2g=1; i=0
                while [ $i -lt 8 ]; do sleep 1; i=$((i + 1)); [ "$(getprop gsm.network.type | cut -d, -f"$f")" != "$r0" ] && break; done
            fi
            trap - EXIT INT TERM HUP
            rat_back || { unlock; echo "ERR тип сети не вернулся — проверьте его в настройках SIM"; exit 1; }
        fi
        if [ "$done2g" = 0 ]; then
            # команды нет или старый Android: хотя бы новая сессия, адрес обычно тот же
            trap 'svc data enable; unlock' EXIT
            trap 'exit 1' INT TERM HUP
            svc data disable; sleep 3; svc data enable
            trap - EXIT INT TERM HUP
        fi
        unlock
        # новая сессия уходит от волны: подсказка в WebUI больше не нужна, сторож проверит сразу
        [ -n "$(find "$ZSCAN.wave" -maxdepth 0 -mmin -30 2>/dev/null)" ] && { rm -f "$ZSCAN.wave"; echo "$(date +%H:%M)|сеть переподключена" > "$ZSCAN.wd"; }
        # старая сессия отвалится не сразу: не принять её адрес за новый
        i=0; while [ $i -lt 6 ] && [ "$(wan_ip)" = "$was" ]; do sleep 1; i=$((i + 1)); done
        i=0; now=""
        while [ $i -lt 40 ]; do
            now=$(wan_ip)
            [ -n "$now" ] && break
            sleep 1; i=$((i + 1))
        done
        # выход и Google демон проверяет сам после смены сети (wan_exit_probe), ~30 с:
        # кнопку не держим, WebUI покажет под ней, когда придёт
        if [ -z "$now" ]; then echo "ERR сеть включена, но адреса за 40 с нет"
        elif [ "$now" = "$was" ]; then echo "OK сеть переподключена, внутренний адрес тот же, внешний мог смениться"
        else echo "OK сеть переподключена, внутренний адрес новый"; fi
        ;;
    warp-reconnect)
        # переподключение делает демон (у него состояние туннеля); ждём, пока заберёт
        [ -n "$(daemon_pid)" ] || { echo "ERR демон не запущен"; exit 0; }
        grep -qE '^warp=(up|starting)$' "$STATUS_FILE" 2>/dev/null || { echo "ERR WARP сейчас не поднят — переподключать нечего"; exit 0; }
        f="$MODDIR/warp_reconn_req"; : > "$f"
        i=0
        while [ -f "$f" ] && [ $i -lt 80 ]; do sleep 0.25; i=$((i + 1)); done
        if [ -f "$f" ]; then rm -f "$f"; echo "ERR демон не ответил за 20 с"; exit 0; fi
        echo "OK переподключаю"
        ;;

    warp-mq-reset)
        # аккаунт сломан (Cloudflare отозвал, файл испорчен) — иначе MASQUE пробовал бы его раз в минуту бесконечно
        # (ревью 28.11). Удаляем — при следующем подъёме демон зарегистрирует новый; поднят — переподключаем сразу
        rm -f /data/adb/vpn_tether_warp/masque.json /data/local/tmp/vpn_tether_mq/config.json
        if [ -n "$(daemon_pid)" ] && grep -q '^warp_conf=masque$' "$STATUS_FILE" 2>/dev/null && \
           grep -qE '^warp=(up|starting)$' "$STATUS_FILE" 2>/dev/null; then
            f="$MODDIR/warp_reconn_req"; : > "$f"
            i=0
            while [ -f "$f" ] && [ $i -lt 80 ]; do sleep 0.25; i=$((i + 1)); done
            [ -f "$f" ] && { rm -f "$f"; echo "OK аккаунт удалён — новый создастся при следующем подъёме"; exit 0; }
            echo "OK аккаунт удалён, создаю новый"
        else
            echo "OK аккаунт удалён — новый создастся при следующем подъёме MASQUE (до минуты)"
        fi
        ;;

    fx-status)
        # квота — строка от vtfox: «unlimited» или «лимит остаток срок_сброса»; нет — Mozilla ещё не спрашивали
        [ -s "$FX_DIR/session.json" ] && echo "OK yes $(head -n 1 "$FX_DIR/quota" 2>/dev/null)" || echo "OK no" ;;
    fx-import|fx-logout)
        if [ "$1" = fx-import ]; then
            # пишет сам vtfox: формат и проверка в одном месте; ключ — через stdin, в журнал не попадает
            b="$MODDIR/bin/vtfox-arm"; case "$(uname -m)" in aarch64|arm64) b="$MODDIR/bin/vtfox-arm64" ;; esac
            [ -x "$b" ] || { echo "ERR нет bin/vtfox — переустановите модуль"; exit 1; }
            case "$2$3" in ''|*[!0-9a-fA-F]*) echo "ERR это не сессия Mozilla"; exit 1 ;; esac
            r=$(printf '{"uid":"%s","session_token":"%s"}' "$2" "$3" | "$b" import -root "$FX_DIR")
            [ "$r" = "OK" ] || { echo "${r:-ERR vtfox не запустился}"; exit 1; }
        else
            rm -f "$FX_DIR/session.json" "$FX_DIR/pass.jwt" "$FX_DIR/quota" || { echo "ERR не удалось удалить"; exit 1; }
        fi
        # живой клиент держит прежний аккаунт: снять, демон запустит заново
        for p in $(grep -l "bin/vtfox-" /proc/[0-9]*/cmdline 2>/dev/null); do p="${p#/proc/}"; kill "${p%/cmdline}" 2>/dev/null; done
        echo "OK" ;;

    warp-list|warp-gen|warp-import|warp-del|warp-export|warp-save|warp-saveall|warp-i1gen|warp-i1list|warp-i1del)
        sh "$MODDIR/warp/warp.sh" "${1#warp-}" "$2" "$3" ;;

    *)
        echo "ERR команда"; exit 1 ;;
esac
