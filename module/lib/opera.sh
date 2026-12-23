# shellcheck shell=sh
# lib/opera.sh — запасной выход через прокси Opera для сайтов из OPERA_DOMAINS.
# Часть демона service.sh: подключается из него через ".", сам не запускается.
#
# Опыт 3.13–3.15.1 (Opera убирали в 3.16) и замеры 05.11:
#  - Discover с российского адреса отдаёт закрытые 77.111.247.19 и 244.47, и
#    opera-proxy завершается. Через прокси для API — другие, живые адреса.
#    Бесплатный прокси нужен только для регистрации, трафик идёт прямо в Opera.
#  - Сервер выбирает сам opera-proxy (fastest по http://www.example.com/):
#    своего пула и замеров больше нет. С тестом по умолчанию (Google) он
#    завершался на YOTA.
#  - Только список доменов, адреса общих CDN — мимо: в 3.15 через общие адреса
#    Cloudflare в Opera уехали чужие сервисы (API Claude). «!домен» — и через
#    CDN (4pda.to на Cloudflare): чужие сайты на этом адресе пойдут туда же,
#    TPROXY видит только адрес. По умолчанию такого нет.
#  - hev-socks5-tproxy берёт адрес назначения из сокета, поэтому TPROXY, а не
#    REDIRECT. TPROXY без слушателя дропает пакеты: умер процесс — правила
#    снимаются сразу.
#  - Только TCP и IPv4. VPN поднят — правила снимаются, процессы остаются.
#  - Группы, приложения, телефон и раздача — как у WARP (OPERA_TELEGRAM,
#    OPERA_GOOGLE, OPERA_APPS, OPERA_PHONE, OPERA_TETHER): кому WARP работает хуже,
#    выключает группу там и включает здесь. Звонков (UDP) через Opera нет.
OPERA_PORT=18080            # SOCKS5 opera-proxy
OPERA_TP_PORT=18088         # hev-socks5-tproxy
OPERA_MARK=0x04000000       # zapret 0x40000000, WARP 0x20000000, YouTube 0x10000000, scan.sh 0x08000000
OPERA_TABLE=3997
OPERA_PREF=2990             # раньше правил раздачи (3000) и всех правил netd
OPERA_LOG="/data/local/tmp/vpn_tether_op.log"
OPERA_HEV_LOG="/data/local/tmp/vpn_tether_ophev.log"
OPERA_HEV_CONF="/data/local/tmp/vpn_tether_ophev.yml"
OPERA_CA="/data/local/tmp/vpn_tether_op_ca.pem"
OPERA_API_FILE="/data/adb/vpn_tether_op_api.txt"   # удачные прокси API: запасной список, если ссылка не скачалась
OPERA_API_URL="https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/socks5/data.txt"
OPERA_DQ_DIR="/data/adb/vpn_tether_op_dq"
OPERA_EP_FILE="/data/adb/vpn_tether_op_ep"        # «регион адрес:порт» — на чём Opera последний раз работала
# Второй движок — Firefox VPN (OPERA_ENGINE=firefox, 23.12): bin/vtfox (свой, tools/vtfox) вместо opera-proxy на том же
# порту SOCKS5; hev, правила, списки сайтов и приложений — общие. 23.12 YOTA, МТС, Дом.ру: Opera напрямую закрыта (1 адрес
# из ~112), серверы Firefox (Fastly, 23.235.42.x:2499) живы. Нужен аккаунт Mozilla: сессия — OPERA_FX_DIR/session.json,
# пропуск к серверам на 10 мин vtfox продлевает сам, а молчит API Mozilla — через свой же туннель.
# Через обход, а не мимо, как Opera (своя группа OPERA_FX_GID и профиль, lib/zapret.sh): волнами ТСПУ глушит ClientHello ко
# всей Fastly — без обхода 0 из 24, с ним в те же секунды 48 из 48
OPERA_FX_DIR="/data/adb/vpn_tether_fx"
# Другие порты Firefox VPN не пускает (502). Назначенному в него на них — сразу отказ (RST), а не «10 мин напрямую», как у
# Opera: 23.12 приложение 4PDA ушло напрямую на 31.131.253.250:993, соединилось — и закрытые разделы пропали (сервер видел
# адрес РФ). С отказом оно через 3 с на 443 через Firefox. У Opera приём работал, пока :993 у 4PDA сам молчал
OPERA_FX_TCP="80,443,8080,8443"
OPERA_FX_HOLD=""        # «сессия|сеть|до_когда»: без человека повторять незачем (нет входа, доступ не выдан)
OPERA_XGID=$OPERA_GID   # группа работающего движка
OPERA_TAG="opera"       # для журнала
OPERA_NAME="Opera"
CHAIN_OPERA_IN="VPN_OPERA_IN"     # mangle PREROUTING
CHAIN_OPERA_OUT="VPN_OPERA_OUT"   # mangle OUTPUT
CHAIN_OPERA_TP="VPN_OPERA_TP"     # адреса сайтов -> TPROXY
CHAIN_OPERA_QO="VPN_OPERA_QO"     # filter OUTPUT: QUIC к этим адресам — отказ, браузер уйдёт на TCP
CHAIN_OPERA_QF="VPN_OPERA_QF"     # filter FORWARD: то же для раздачи
CHAIN_OPERA_V6="VPN_OPERA_V6"     # ip6 OUTPUT: отбить, уйдёт на v4
CHAIN_OPERA_V6F="VPN_OPERA_V6F"   # ip6 FORWARD: то же для раздачи
OPERA_DOM_SECS=600
OPERA_STATE="off"       # off | starting | on | fail
OPERA_ENDPOINT=""       # сервер Opera, выбранный opera-proxy
OPERA_CUR_COUNTRY=""    # регион этого запуска: OPERA_COUNTRY или запасной
OPERA_COLO=""           # где выход: площадка Cloudflare (colo=) и страна (loc=) из trace через прокси
OPERA_LOC=""
OPERA_WHERE_N=0         # попыток узнать выход за этот запуск (не больше 3: trace может не отвечать)
OPERA_ERR=""            # почему fail
OPERA_OWN=0             # этот запуск идёт через свой прокси (OPERA_API_PROXY)
OPERA_OWN_BAD=0         # свой прокси не ответил: до смены сети или выключения — бесплатный список
OPERA_RULES_SIG=""      # что стоит: интерфейсы|исключения|адреса, "" = правил нет
OPERA_RETRY=0           # пропустить N итераций до повтора
OPERA_FAILS=0           # неудачных стартов подряд
OPERA_BAD=0             # неудачных проверок подряд
OPERA_START_TS=0
OPERA_TICK=0
OPERA_SU_G=""           # "" = не проверяли, 1 = su -g работает, 0 = нет
OPERA_NOSUPPORT=0       # 1 = ядро без TPROXY или нет бинарей: не пытаться до перечитывания
OPERA_WAN=""
OPERA_NONET=0           # 1 = сети не было на прошлом круге
OPERA_NETCHG=0          # 1 = сменилась сеть (loop.sh, zapret.sh), Opera на ней ещё не проверена
OPERA_NONET_TS=0        # когда для Opera началось «нет сети» (отсчёт 15 с)
OPERA_DOM_TS=0
OPERA_DOM_IPS=""
OPERA_DOM_LAST=""
OPERA_DOM_FLAST=""
OPERA_DOM_SKIP=0
OPERA_NETS=0            # сколько сетей и приложений в правилах (для WebUI)
OPERA_DOM_RETRY=15      # повтор пустого DNS: 30, 60, 120… 600 с — цикл демона ждёт ответ
OPERA_V6_OK=""          # 0 = ip6tables не работает, IPv6 не трогать и не проверять
# Адрес:порт, куда Opera не соединилась, — на OPERA_NODIR_SECS напрямую (все порты, кроме 80/443). 20.12: приложение 4pda
# сначала идёт на 185.236.9.171:993 и уходит на 443, только если соединение не встаёт; hev принимает TCP сразу, а
# opera-proxy потом получает от сервера 500 — приложение раз в ~10 с снова шло на 993 и висело. Напрямую 993 молчит,
# через 5 с — 443 через Opera. Так же 22/25/465/587: Opera их не пускает (502). Признак — строка opera-proxy
# «connect to АДРЕС:ПОРТ failed, bad response from upstream proxy server: 500|502»; 80/443 — нет: там отказ обычно разовый.
# Другие ответы (407, 503…) — сбой самого сервера Opera, не адреса: «весь трафик» ушёл бы мимо Opera (ревью 20.12).
# В режиме «весь трафик» (OPERA_ALL_PHONE — телефону, OPERA_ALL_TETHER — раздаче) напрямую не пускаем: там выход только
# через Opera, мимо него ничего не должно уходить (Kubarev 20.12), — приложение повисит на таком порту, как до правки
OPERA_NODIR=""          # «адрес:порт:до_когда» через пробел
OPERA_NODIR_SEEN=""     # адрес:порт, о которых уже писали в журнал за этот запуск демона
OPERA_NODIR_SECS=600
OPERA_LOG_POS=0         # сколько байт журнала opera-proxy уже прочитано
OPERA_V6_SIG=""         # что стоит в IPv6: сотни вызовов ip6tables — только при смене
OPERA_RULE_ERR=""       # почему не встали правила
OPERA_HEV_WHY=""        # почему не встал hev-socks5-tproxy (для журнала)
OPERA_APP_TS=0
OPERA_APP_UIDS=""
OPERA_EXCL=""

_opera_pids() {
    local f
    [ -n "$1" ] || return 0     # нет бинаря под эту архитектуру: пустой шаблон совпал бы со всеми
    for f in $(grep -l "$1" /proc/[0-9]*/cmdline 2>/dev/null); do
        case "$(tr '\0' ' ' 2>/dev/null < "$f")" in
            "$1"*"$2"*) f="${f#/proc/}"; echo "${f%/cmdline}" ;;
        esac
    done
}
# обоих движков: при смене прежний ещё держит порт
opera_proxy_pids() {
    _opera_pids "$OPERA_BIN" "-bind-address 127.0.0.1:$OPERA_PORT "
    _opera_pids "$OPERA_FX_BIN" "-socks 127.0.0.1:$OPERA_PORT "
}
opera_is_fx() { [ "$OPERA_ENGINE" = "firefox" ]; }
opera_engine_set() {
    if opera_is_fx; then OPERA_XGID=$OPERA_FX_GID; OPERA_TAG="firefox"; OPERA_NAME="Firefox VPN"
    else OPERA_XGID=$OPERA_GID; OPERA_TAG="opera"; OPERA_NAME="Opera"; fi
}
opera_hev_pids()   { _opera_pids "$OPERA_HEV_BIN" "$OPERA_HEV_CONF"; }
# без ss: на Android 8 его нет. hev слушает AF_INET6-сокетом. Состояние LISTEN — 0A,
# но на ядре 4.9 (OnePlus 6T, 07.11) у сокета hev в tcp6 стоит 8A: hev работал, а мы
# считали, что не слушает, и убивали его
_opera_listening() {
    grep -qE "^ *[0-9]+: [0-9A-F]+:$(printf '%04X' "$1") [0-9A-F]+:0000 [08]A " /proc/net/tcp /proc/net/tcp6 2>/dev/null
}
_opera_kill() {
    local p
    for p in "$@"; do kill "$p" 2>/dev/null; done
    [ -n "$*" ] || return 0
    sleep 0.3
    for p in "$@"; do kill -9 "$p" 2>/dev/null; done
}

# Go на Android не видит системные сертификаты: собираем PEM сами
opera_ca_build() {
    local d f n=0
    : > "$OPERA_CA.tmp" 2>/dev/null || return 1
    for d in /apex/com.android.conscrypt/cacerts /system/etc/security/cacerts; do
        for f in "$d"/*.0; do
            [ -f "$f" ] || continue
            sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' "$f" >> "$OPERA_CA.tmp" && n=$((n + 1))
        done
        [ "$n" -gt 0 ] && break
    done
    # серверы Opera на цепочке ISRG Root X2, в Android 8 её нет: x509, 500 на всё
    cat "$MODULE_DIR/warp/isrg-root-x2.pem" >> "$OPERA_CA.tmp" 2>/dev/null
    mv -f "$OPERA_CA.tmp" "$OPERA_CA"
    [ "$n" -gt 0 ]
}

# Мимо перехвата AdGuard, как у dnsproxy. Важно место, а не наличие: AdGuard
# ставит свой переход выше, и opera-proxy видит сертификат AdGuard — x509, 500 на
# всё, код 12 (05.11 после перезагрузки). Не строго первым: первое место у dnsproxy_exempt
opera_exempt() {
    [ "$OPERA_SU_G" = "1" ] || return 0
    local want="-A OUTPUT -m owner --gid-owner $OPERA_XGID -j RETURN"
    $iptables -t nat -S OUTPUT 2>/dev/null | sed -n '2,3p' | grep -qxF -- "$want" && return 0
    opera_exempt_down
    $iptables -t nat -I OUTPUT 1 -m owner --gid-owner "$OPERA_XGID" -j RETURN 2>/dev/null
}
opera_exempt_down() {
    local _n g
    for g in "$OPERA_GID" "$OPERA_FX_GID"; do
        _n=0
        while [ $_n -lt 8 ] && $iptables -t nat -D OUTPUT -m owner --gid-owner "$g" -j RETURN 2>/dev/null; do _n=$((_n + 1)); done
    done
}

# Последний рабочий сервер региона, если он сейчас отвечает по TLS (407 — прокси без
# пароля, то есть адрес открыт). Закрытый ТСПУ не соединяется вовсе — тогда пусто
opera_saved_ep() {   # регион [тайм-аут, с; 4]
    local ep code
    ep=$(sed -n "s/^$1 //p" "$OPERA_EP_FILE" 2>/dev/null | head -n 1)
    case "$ep" in *[0-9].[0-9]*:[0-9]*) ;; *) return 1 ;; esac
    [ -n "$CURL_BIN" ] || return 1
    if [ "$OPERA_SU_G" = "1" ]; then
        code=$($SUG_CMD "$OPERA_GID" -c "$CURL_BIN -sk -o /dev/null -m ${2:-4} -w %{http_code} https://$ep/" 2>/dev/null)
    else
        code=$($CURL_BIN -sk -o /dev/null -m "${2:-4}" -w %{http_code} "https://$ep/" 2>/dev/null)
    fi
    [ -n "$code" ] && [ "$code" != "000" ] || return 1
    echo "$ep"
}

# Firefox VPN: повторять ли, если дальше нужен человек. Держим, пока та же сессия и сеть, но не дольше 30 мин
opera_fx_sig() { echo "$(stat -c %Y_%i "$OPERA_FX_DIR/session.json" 2>/dev/null)|$LAST_WAN_IFACE|$NET_KEY|$OPERA_FX_COUNTRY"; }
opera_fx_held() {
    [ -n "$OPERA_FX_HOLD" ] && [ "${OPERA_FX_HOLD%|*}" = "$(opera_fx_sig)" ] && [ "${OPERA_FX_HOLD##*|}" -gt "$(date +%s)" ]
}
# последняя ошибка vtfox: «причина: текст». Причины, кроме net, повтором не лечатся
opera_fx_err() { sed -n 's/^[^ ]* ERROR //p' "$OPERA_LOG" 2>/dev/null | tail -n 1 | cut -c1-160; }
opera_fx_fail() {   # что случилось
    local e
    e=$(opera_fx_err)
    case "$e" in
        ''|net:*) opera_fail "$1${e:+: ${e#net: }}" ;;
        *)  opera_fail "${e#*: }" "жду вход, другую сеть или 30 мин"
            OPERA_FX_HOLD="$(opera_fx_sig)|$(( $(date +%s) + 1800 ))" ;;
    esac
}
opera_fx_start() {
    local args
    OPERA_FX_HOLD=""
    OPERA_CUR_COUNTRY="$OPERA_FX_COUNTRY"
    mkdir -p "$OPERA_FX_DIR" 2>/dev/null; chmod 700 "$OPERA_FX_DIR" 2>/dev/null
    args="run -root $OPERA_FX_DIR -socks 127.0.0.1:$OPERA_PORT -country $OPERA_FX_COUNTRY -tz $(date +%z)"
    : > "$OPERA_LOG"
    if [ "$OPERA_SU_G" = "1" ]; then
        setsid $SUG_CMD "$OPERA_XGID" -c "SSL_CERT_FILE=$OPERA_CA exec $OPERA_FX_BIN $args" </dev/null >> "$OPERA_LOG" 2>&1 &
    else
        SSL_CERT_FILE="$OPERA_CA" setsid $OPERA_FX_BIN $args </dev/null >> "$OPERA_LOG" 2>&1 &
    fi
    OPERA_START_TS=$(date +%s)
    OPERA_STATE="starting"
    OPERA_ENDPOINT=""; OPERA_COLO=""; OPERA_LOC=""; OPERA_WHERE_N=0; OPERA_ERR=""; OPERA_OWN=0
    log "firefox: подключаюсь ($OPERA_FX_COUNTRY)"
    phone_status_refresh
}

opera_start() {
    local args cc="$OPERA_COUNTRY" ovr="" how="" r
    _opera_kill $(opera_proxy_pids)
    if [ -z "$OPERA_SU_G" ]; then
        OPERA_SU_G=0
        [ -n "$SUG_CMD" ] && $SUG_CMD "$OPERA_GID" -c true >/dev/null 2>&1 && OPERA_SU_G=1
        [ "$OPERA_SU_G" = "1" ] || log "WARNING: $OPERA_TAG: нет ни su -g, ни bin/vtgid — opera-proxy без своей группы, HTTPS-фильтр AdGuard ему помешает"
    fi
    opera_exempt
    opera_ca_build || log "WARNING: $OPERA_TAG: системные сертификаты не найдены"
    opera_is_fx && { opera_fx_start; return 0; }
    # Неудачи подряд: API отдаёт случайный набор серверов, и бывает, что все они закрыты
    # (08.11 вечером с YOTA и с домашнего Wi-Fi закрыты 77.111.244.209/.210/.37, 247.25/.79/.80,
    # открыт 247.34; при смене сети API выдал 247.34 — и Opera заработала и на YOTA).
    # 1-я и 2-я попытки — как обычно, 3-я — последний рабочий сервер региона (если отвечает),
    # 4-я и 5-я — запасные регионы (Азия и Америка 08.11 были открыты), дальше по кругу.
    # 3-я: свой регион мёртв — последний рабочий сервер другого региона. 21.12 YOTA: Америка (77.111.246.x)
    # и Азия не открывали TCP, 68 неудач за 3 ч, а сохранённый европейский 247.26 был жив. Чужим — 2 с (247.26 с TLS
    # ответил за 0,42 с): проверка стоит в цикле демона, все мёртвые — ~8 с, а не 12 (ревью 22.12)
    case $((OPERA_FAILS % 5)) in
        2)
            ovr=$(opera_saved_ep "$OPERA_COUNTRY") || for r in EU AS AM; do
                [ "$r" = "$OPERA_COUNTRY" ] && continue
                ovr=$(opera_saved_ep "$r" 2) && { cc="$r"; break; }
            done
            [ -n "$ovr" ] && how=" (последний рабочий сервер ${ovr%:*}$([ "$cc" != "$OPERA_COUNTRY" ] && echo ", регион $cc"))" ;;
        3|4)
            case "$OPERA_COUNTRY" in AS) set -- EU AM ;; AM) set -- EU AS ;; *) set -- AS AM ;; esac
            [ $((OPERA_FAILS % 5)) = 3 ] && cc="$1" || cc="$2"
            # без case внутри $(…): «)» шаблона в подстановке старые шеллы путают
            case "$cc" in EU) how="Европа" ;; AS) how="Азия" ;; *) how="Америка" ;; esac
            how=" (запасной регион $how)" ;;
    esac
    OPERA_CUR_COUNTRY="$cc"
    args="-bind-address 127.0.0.1:$OPERA_PORT -socks-mode -country $cc -verbosity 20 -cafile $OPERA_CA"
    args="$args -server-selection fastest -server-selection-timeout 3s -server-selection-test-url http://www.example.com/"
    # discover за раз часто отдаёт 2–4 сервера, иногда только мёртвые 77.111.247.79/.80
    # (07.11: 1 запуск из 3); три запроса вместе — 5–6 серверов, +1 с к старту
    args="$args -api-address api2.sec-tunnel.com -discover-repeat 3"
    # API нужен и тут (логин), но сервер — наш, без выбора среди выданных
    [ -n "$ovr" ] && args="$args -override-proxy-address $ovr"
    OPERA_OWN=0
    if [ -n "$OPERA_API_PROXY" ] && [ "$OPERA_OWN_BAD" != "1" ]; then
        # свой прокси вместо списка; в журнал адрес не пишем: в нём может быть пароль
        OPERA_OWN=1
        args="$args -api-proxy $OPERA_API_PROXY"
    else
        args="$args -api-proxy-parallel 24 -api-proxy-list-url $OPERA_API_URL"
        [ -s "$OPERA_API_FILE" ] && args="$args -api-proxy-file $OPERA_API_FILE"
    fi
    : > "$OPERA_LOG"
    # setsid: с nohup opera-proxy умирал вместе с сессией
    if [ "$OPERA_SU_G" = "1" ]; then
        setsid $SUG_CMD "$OPERA_GID" -c "exec $OPERA_BIN $args" </dev/null >> "$OPERA_LOG" 2>&1 &
    else
        setsid $OPERA_BIN $args </dev/null >> "$OPERA_LOG" 2>&1 &
    fi
    OPERA_START_TS=$(date +%s)
    OPERA_STATE="starting"
    OPERA_ENDPOINT=""
    OPERA_COLO=""; OPERA_LOC=""; OPERA_WHERE_N=0
    OPERA_ERR=""
    log "$OPERA_TAG: запускаю opera-proxy$how"
    phone_status_refresh
}

# Готов: запомнить удачный прокси API и сервер
opera_started() {
    local c
    if opera_is_fx; then
        OPERA_ENDPOINT=$(sed -n 's/.* SERVER \([^ ]*\) .*/\1/p' "$OPERA_LOG" 2>/dev/null | tail -n 1)
        OPERA_WAN="$LAST_WAN_IFACE"; OPERA_FAILS=0; OPERA_BAD=0
        log "firefox: готов за $(( $(date +%s) - OPERA_START_TS )) с (сервер ${OPERA_ENDPOINT:-?}, $OPERA_FX_COUNTRY)"
        return 0
    fi
    c=$(sed -n 's/.*Using API proxy candidate: \([^ ]*\).*/\1/p' "$OPERA_LOG" 2>/dev/null | tail -n 1)
    if [ -n "$c" ]; then
        { echo "$c"; grep -vxF -- "$c" "$OPERA_API_FILE" 2>/dev/null; } | head -n 20 > "$OPERA_API_FILE.tmp" && \
            mv -f "$OPERA_API_FILE.tmp" "$OPERA_API_FILE"
        chmod 600 "$OPERA_API_FILE" 2>/dev/null
    fi
    OPERA_ENDPOINT=$(sed -n 's/.*Selected endpoint address: \([^ ]*\).*/\1/p; s/.*Endpoint override: \([^ ]*\).*/\1/p' "$OPERA_LOG" 2>/dev/null | tail -n 1)
    # запомнить рабочий сервер региона — для подстановки, когда API выдаст одни закрытые
    if [ -n "$OPERA_ENDPOINT" ]; then
        # «|| :» — grep без строк (или без файла) не должен отменять mv
        { echo "$OPERA_CUR_COUNTRY $OPERA_ENDPOINT"; grep -v "^$OPERA_CUR_COUNTRY " "$OPERA_EP_FILE" 2>/dev/null || :; } > "$OPERA_EP_FILE.tmp" && \
            mv -f "$OPERA_EP_FILE.tmp" "$OPERA_EP_FILE"
    fi
    OPERA_WAN="$LAST_WAN_IFACE"
    OPERA_FAILS=0; OPERA_BAD=0
    log "$OPERA_TAG: готов за $(( $(date +%s) - OPERA_START_TS )) с (сервер ${OPERA_ENDPOINT:-?}${c:+, API через $c}$([ "$OPERA_OWN" = "1" ] && echo ', API через свой прокси'))"
}

opera_hev_start() {
    local i=0
    _opera_kill $(opera_hev_pids)
    cat > "$OPERA_HEV_CONF" <<EOF
main:
  workers: 1
socks5:
  port: $OPERA_PORT
  address: 127.0.0.1
  udp: 'tcp'
tcp:
  port: $OPERA_TP_PORT
  address: 127.0.0.1
misc:
  log-file: $OPERA_HEV_LOG
  log-level: warn
  limit-nofile: 8192
  connect-timeout: 8000
EOF
    # connect-timeout (по умолчанию 10 с) — сколько hev ждёт, пока Opera подключится к адресу. Приложение к этому
    # времени уже «подключено» (перехват на телефоне) и ждёт ответа: адрес, недоступный через Opera, держал его по 10 с
    # на попытку (03.12: приложение 4PDA — сервер 31.131.253.250:993 не пускал европейские адреса Opera, 13 попыток
    # за 2 мин). Обычному сайту через Opera хватает 0,1–1 с; 8 с — чтобы успел ответ на третий повтор SYN (уходят на 1, 3 и 7 с)
    : > "$OPERA_HEV_LOG"
    # и stdout: ошибку до открытия своего лога hev пишет туда (07.11: у юзера причина была пустой)
    setsid "$OPERA_HEV_BIN" "$OPERA_HEV_CONF" </dev/null >> "$OPERA_HEV_LOG" 2>&1 &
    # до 5 с: на нашем телефоне слушает через 0,1 с, на медленном может дольше
    while [ $i -lt 25 ]; do
        sleep 0.2
        [ -n "$(opera_hev_pids)" ] && _opera_listening "$OPERA_TP_PORT" && return 0
        i=$((i + 1))
    done
    # причина для журнала: процесс умер или жив, но порт не слушает
    if [ -z "$(opera_hev_pids)" ]; then OPERA_HEV_WHY="процесс завершился"
    else OPERA_HEV_WHY="жив, но не слушает порт $OPERA_TP_PORT"; fi
    OPERA_HEV_WHY="$OPERA_HEV_WHY; ядро $(uname -r | cut -c1-30); лог: $(tail -n 2 "$OPERA_HEV_LOG" 2>/dev/null | tr '\n' ' ' | cut -c1-120)"
    return 1
}

# Адреса OPERA_DOMAINS без общих CDN -> OPERA_DOM_IPS (вместе с прошлым набором:
# ответы DNS скачут, открытое соединение не должно терять маршрут)
opera_domains_refresh() {
    local d f ips forced out k=0 pids="" p
    OPERA_DOM_TS=$(date +%s)
    [ -n "$OPERA_DOMAINS" ] || { OPERA_DOM_IPS=""; OPERA_DOM_LAST=""; OPERA_DOM_FLAST=""; OPERA_DOM_SKIP=0; return 0; }
    mkdir -p "$OPERA_DQ_DIR" 2>/dev/null; chmod 700 "$OPERA_DQ_DIR" 2>/dev/null
    rm -f "$OPERA_DQ_DIR"/.dq* "$OPERA_DQ_DIR"/.fq*
    for d in $OPERA_DOMAINS; do
        case "$d" in '!'*) f=.fq; d="${d#?}" ;; *) f=.dq ;; esac
        warp_dq "$d" > "$OPERA_DQ_DIR/$f$k" 2>/dev/null & pids="$pids $!"; k=$((k + 1))
    done
    # wait — по своим pid и до конца: USR1 прерывает wait (см. warp_domains_refresh)
    for p in $pids; do while kill -0 "$p" 2>/dev/null; do wait "$p" 2>/dev/null; done; done
    ips=$(cat "$OPERA_DQ_DIR"/.dq* 2>/dev/null | tr '\n' ' ')
    forced=$(cat "$OPERA_DQ_DIR"/.fq* 2>/dev/null | tr '\n' ' ')
    rm -f "$OPERA_DQ_DIR"/.dq* "$OPERA_DQ_DIR"/.fq*
    out=$(echo $ips $OPERA_DOM_LAST | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort -u | \
        awk 'function n(s,  a) { split(s, a, "."); return ((a[1] * 256 + a[2]) * 256 + a[3]) * 256 + a[4] }
             FNR == NR { if ($1 ~ /^[0-9]/) { split($1, c, "/"); lo[k] = n(c[1]); sz[k] = 2 ^ (32 - c[2]); k++ } next }
             { v = n($1); for (j = 0; j < k; j++) if (v >= lo[j] && v < lo[j] + sz[j]) { skip++; next }; print }
             END { print "skip " skip + 0 }' k=0 "$MODULE_DIR/warp/cdn-ipv4.txt" -)
    OPERA_DOM_LAST="$ips"
    out="$out
$(echo $forced $OPERA_DOM_FLAST | tr ' ' '\n')"
    OPERA_DOM_FLAST="$forced"
    OPERA_DOM_SKIP=$(echo "$out" | sed -n 's/^skip //p')
    OPERA_DOM_IPS=$(echo "$out" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort -u | tr '\n' ' ')
    OPERA_DOM_IPS=${OPERA_DOM_IPS% }
    # DNS ещё не поднялся (после загрузки) — не ждать 10 минут, но и не держать цикл
    if [ -z "$OPERA_DOM_IPS" ] && [ "${OPERA_DOM_SKIP:-0}" = 0 ]; then
        OPERA_DOM_RETRY=$((OPERA_DOM_RETRY * 2))
        [ "$OPERA_DOM_RETRY" -lt "$OPERA_DOM_SECS" ] || OPERA_DOM_RETRY=$OPERA_DOM_SECS
        OPERA_DOM_TS=$((OPERA_DOM_TS - OPERA_DOM_SECS + OPERA_DOM_RETRY))
    else
        OPERA_DOM_RETRY=15
    fi
}

# Что идёт через Opera — как у WARP: группы, сайты, приложения. Включённое в обоих:
# на телефоне WARP (его ip rule раньше), на раздаче — чья цепочка в PREROUTING раньше
opera_wanted() {
    [ "$OPERA_ENABLE" = "1" ] || return 1
    [ -n "$OPERA_DOMAINS$OPERA_APPS" ] || [ "$OPERA_TELEGRAM" = "1" ] || [ "$OPERA_GOOGLE" = "1" ] || \
        [ "$OPERA_ALL_PHONE" = "1" ] || [ "$OPERA_ALL_TETHER" = "1" ]
}
OPERA_ALL_X=""   # «весь трафик» телефона через Opera: uid мимо (warp_all_excl_uids)
opera_dst4() {
    local a
    [ "$OPERA_GOOGLE" = "1" ] && tr -d '\r' < "$MODULE_DIR/warp/google-ipv4.txt" 2>/dev/null | grep -E '^[0-9]+\.'
    [ "$OPERA_TELEGRAM" = "1" ] && tr -d '\r' < "$MODULE_DIR/warp/telegram.txt" 2>/dev/null | grep -E '^[0-9]+\.'
    for a in $OPERA_DOM_IPS; do echo "$a/32"; done
}
opera_dst6() {
    [ "$OPERA_GOOGLE" = "1" ] && tr -d '\r' < "$MODULE_DIR/warp/google-ipv6.txt" 2>/dev/null | grep -E '^[0-9a-f]+:'
    [ "$OPERA_TELEGRAM" = "1" ] && tr -d '\r' < "$MODULE_DIR/warp/telegram.txt" 2>/dev/null | grep -E '^[0-9a-f]+:'
}
# приложения целиком; клиенты Telegram — как у WARP: их запасные узлы вне сетей Telegram
opera_app_uids() {
    local p u out="" tg=""
    [ "$OPERA_TELEGRAM" = "1" ] && [ "$OPERA_PHONE" = "1" ] && tg=$(pkg_with_clones $WARP_TG_PKGS)
    for p in $OPERA_APPS $tg; do
        u=$(pkg_uid "$p")
        case "$u" in ''|*[!0-9]*) continue ;; esac
        [ "$u" -ge 10000 ] || continue
        case " $out " in *" $u "*) ;; *) out="$out $u" ;; esac
    done
    echo "${out# }"
}

opera_rules_off() {
    local _n
    _n=0; while [ $_n -lt 8 ] && $iptables -t mangle -D PREROUTING -j "$CHAIN_OPERA_IN" 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -t mangle -D OUTPUT -j "$CHAIN_OPERA_OUT" 2>/dev/null; do _n=$((_n + 1)); done
    $iptables -t mangle -F "$CHAIN_OPERA_IN" 2>/dev/null;  $iptables -t mangle -X "$CHAIN_OPERA_IN" 2>/dev/null
    $iptables -t mangle -F "$CHAIN_OPERA_OUT" 2>/dev/null; $iptables -t mangle -X "$CHAIN_OPERA_OUT" 2>/dev/null
    $iptables -t mangle -F "$CHAIN_OPERA_TP" 2>/dev/null;  $iptables -t mangle -X "$CHAIN_OPERA_TP" 2>/dev/null
    _n=0; while [ $_n -lt 8 ] && $iptables -D OUTPUT -j "$CHAIN_OPERA_QO" 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -D FORWARD -j "$CHAIN_OPERA_QF" 2>/dev/null; do _n=$((_n + 1)); done
    $iptables -F "$CHAIN_OPERA_QO" 2>/dev/null; $iptables -X "$CHAIN_OPERA_QO" 2>/dev/null
    $iptables -F "$CHAIN_OPERA_QF" 2>/dev/null; $iptables -X "$CHAIN_OPERA_QF" 2>/dev/null
    OPERA_V6_SIG=""
    $ip6tables -D OUTPUT -j "$CHAIN_OPERA_V6" 2>/dev/null
    $ip6tables -D FORWARD -j "$CHAIN_OPERA_V6F" 2>/dev/null
    $ip6tables -F "$CHAIN_OPERA_V6" 2>/dev/null;  $ip6tables -X "$CHAIN_OPERA_V6" 2>/dev/null
    $ip6tables -F "$CHAIN_OPERA_V6F" 2>/dev/null; $ip6tables -X "$CHAIN_OPERA_V6F" 2>/dev/null
    _n=0; while [ $_n -lt 8 ] && $ip rule del fwmark "$OPERA_MARK/$OPERA_MARK" lookup "$OPERA_TABLE" pref "$OPERA_PREF" 2>/dev/null; do _n=$((_n + 1)); done
    $ip route flush table "$OPERA_TABLE" 2>/dev/null
    OPERA_RULES_SIG=""
    OPERA_NETS=0
}

# есть ли TPROXY в ядре: иначе iptables-restore падает, а повторять незачем
opera_tproxy_ok() {
    local c=VPN_OPERA_CHK rc
    $iptables -t mangle -N "$c" 2>/dev/null
    $iptables -t mangle -A "$c" -p tcp -j TPROXY --on-ip 127.0.0.1 --on-port "$OPERA_TP_PORT" --tproxy-mark "$OPERA_MARK/$OPERA_MARK" 2>/dev/null; rc=$?
    $iptables -t mangle -F "$c" 2>/dev/null; $iptables -t mangle -X "$c" 2>/dev/null
    return $rc
}

# opera_rules_on <исключённые uid> <uid приложений> [интерфейсы раздачи...]
# Сети групп — сотни правил: одним iptables-restore, как у WARP. Цепочки
# перезаполняются на месте, ip rule и таблица стоят
opera_rules_on() {
    local excl="$1" uids="$2" f="$OPERA_DQ_DIR/.rules" tp fxr m u i s6; shift 2
    # раздача: то, что уже в WARP, не трогать
    fxr="-p tcp -m mark ! --mark $WARP_MARK/$WARP_MARK -m multiport ! --dports $OPERA_FX_TCP -j REJECT --reject-with tcp-reset"
    tp="-j TPROXY --on-ip 127.0.0.1 --on-port $OPERA_TP_PORT --tproxy-mark $OPERA_MARK/$OPERA_MARK"
    mkdir -p "$OPERA_DQ_DIR" 2>/dev/null
    {
        echo "*mangle"
        for m in "$CHAIN_OPERA_IN" "$CHAIN_OPERA_OUT" "$CHAIN_OPERA_TP"; do echo ":$m - [0:0]"; done
        # уже в WARP: TPROXY привязал бы к пакету сокет, а маршрут выбрал бы warp0 —
        # такой пакет ядро не форвардит, и клиент раздачи остался бы без связи
        echo "-A $CHAIN_OPERA_IN -m mark --mark $WARP_MARK/$WARP_MARK -j RETURN"
        # телефон: метка уже выбрала, что идёт в Opera. 127.0.0.0/8 — мимо: AdGuard
        # перенаправляет приложения на свой порт, метка остаётся, и hev получил бы
        # «127.0.0.1:33611» как адрес сайта (502 на всё, приложение молчит)
        echo "-A $CHAIN_OPERA_IN -i lo ! -d 127.0.0.0/8 -p tcp -m mark --mark $OPERA_MARK/$OPERA_MARK $tp"
        for i in "$@"; do echo "-A $CHAIN_OPERA_IN -i $i -p tcp -j $CHAIN_OPERA_TP"; done
        # закрытые порты Firefox VPN: раздаче — мимо TPROXY, отказ даст FORWARD ниже
        opera_is_fx && echo "-A $CHAIN_OPERA_TP -p tcp -m multiport ! --dports $OPERA_FX_TCP -j RETURN"
        [ "$OPERA_ALL_TETHER" = "1" ] || for m in $(opera_nodir_list); do
            echo "-A $CHAIN_OPERA_TP -p tcp -d ${m%:*} --dport ${m##*:} -j RETURN"
        done
        if [ -n "$*" ] && [ "$OPERA_ALL_TETHER" = "1" ]; then
            # весь TCP раздачи — кроме локальных сетей (WebUI и DNS телефона, локалка клиента)
            echo "-A $CHAIN_OPERA_TP -p tcp -d 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,169.254.0.0/16 -j RETURN"
            echo "-A $CHAIN_OPERA_TP -p tcp $tp"
        elif [ -n "$*" ] && [ "$OPERA_TETHER" = "1" ]; then
            opera_dst4 | while read -r m; do echo "-A $CHAIN_OPERA_TP -p tcp -d $m $tp"; done
        fi
        # ответы hev телефону: сокет наследует метку TPROXY, и SYN-ACK снова попал бы
        # в правило -i lo выше — приложение висит в SYN-SENT (05.11). addrtype в ядре нет
        echo "-A $CHAIN_OPERA_OUT -o lo -j MARK --set-xmark 0x0/$OPERA_MARK"
        echo "-A $CHAIN_OPERA_OUT -o lo -j RETURN"
        [ "$OPERA_ALL_PHONE" = "1" ] || for m in $(opera_nodir_list); do
            echo "-A $CHAIN_OPERA_OUT -p tcp -d ${m%:*} --dport ${m##*:} -j RETURN"
        done
        echo "-A $CHAIN_OPERA_OUT -d 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,169.254.0.0/16,224.0.0.0/4 -j RETURN"
        # сам opera-proxy, nfqws и dnsproxy — мимо, иначе петля
        for u in $OPERA_GID $OPERA_FX_GID $ZAPRET_GID $DNSPROXY_GID; do echo "-A $CHAIN_OPERA_OUT -m owner --gid-owner $u -j RETURN"; done
        # root и системные — мимо: проверка сайтов и подбор идут от root и не
        # должны «открывать» адреса через Opera, иначе врут
        echo "-A $CHAIN_OPERA_OUT -m owner --uid-owner 0-9999 -j RETURN"
        for u in $excl; do echo "-A $CHAIN_OPERA_OUT -m owner --uid-owner $u -j RETURN"; done
        for u in $uids; do echo "-A $CHAIN_OPERA_OUT -p tcp -m owner --uid-owner $u -j MARK --set-xmark $OPERA_MARK/$OPERA_MARK"; done
        [ "$OPERA_PHONE" = "1" ] && opera_dst4 | while read -r m; do
            echo "-A $CHAIN_OPERA_OUT -p tcp -d $m -j MARK --set-xmark $OPERA_MARK/$OPERA_MARK"
        done
        # весь TCP приложений телефона — после групп (у «мимо» группы остаются)
        if [ "$OPERA_ALL_PHONE" = "1" ]; then
            for u in $OPERA_ALL_X; do echo "-A $CHAIN_OPERA_OUT -m owner --uid-owner $u -j RETURN"; done
            echo "-A $CHAIN_OPERA_OUT -p tcp -j MARK --set-xmark $OPERA_MARK/$OPERA_MARK"
        fi
        echo "COMMIT"
        # QUIC в TPROXY не попадёт, а сайт увидел бы адрес оператора: отказ,
        # браузер сразу перейдёт на TCP
        echo "*filter"
        for m in "$CHAIN_OPERA_QO" "$CHAIN_OPERA_QF"; do echo ":$m - [0:0]"; done
        # метка стоит на всём, что телефон шлёт в этот выход: приложения, сайты, «весь трафик».
        # 127.0.0.0/8 — мимо: перенаправление AdGuard на свой порт, метка остаётся
        opera_is_fx && echo "-A $CHAIN_OPERA_QO ! -d 127.0.0.0/8 -p tcp -m mark --mark $OPERA_MARK/$OPERA_MARK -m multiport ! --dports $OPERA_FX_TCP -j REJECT --reject-with tcp-reset"
        echo "-A $CHAIN_OPERA_QO -m owner --uid-owner 0-9999 -j RETURN"
        for u in $excl; do echo "-A $CHAIN_OPERA_QO -m owner --uid-owner $u -j RETURN"; done
        for u in $uids; do echo "-A $CHAIN_OPERA_QO -p udp --dport 443 -m owner --uid-owner $u -j REJECT"; done
        [ "$OPERA_PHONE" = "1" ] && opera_dst4 | while read -r m; do echo "-A $CHAIN_OPERA_QO -p udp --dport 443 -d $m -j REJECT"; done
        if [ -n "$*" ] && [ "$OPERA_ALL_TETHER" = "1" ]; then
            for i in "$@"; do
                echo "-A $CHAIN_OPERA_QF -i $i -d 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10 -j RETURN"
                echo "-A $CHAIN_OPERA_QF -i $i -p udp --dport 443 -j REJECT"
                opera_is_fx && echo "-A $CHAIN_OPERA_QF -i $i $fxr"
            done
        elif [ -n "$*" ] && [ "$OPERA_TETHER" = "1" ]; then
            opera_dst4 | while read -r m; do
                echo "-A $CHAIN_OPERA_QF -p udp --dport 443 -d $m -j REJECT"
                opera_is_fx && for i in "$@"; do echo "-A $CHAIN_OPERA_QF -i $i -d $m $fxr"; done
            done
        fi
        if [ "$OPERA_ALL_PHONE" = "1" ]; then
            for u in $OPERA_ALL_X; do echo "-A $CHAIN_OPERA_QO -m owner --uid-owner $u -j RETURN"; done
            echo "-A $CHAIN_OPERA_QO -o lo -j RETURN"
            echo "-A $CHAIN_OPERA_QO -p udp --dport 443 -j REJECT"
        fi
        echo "COMMIT"
    } > "$f"
    if ! ${iptables%% *}-restore -w 2 --noflush < "$f" 2>"$f.err" && \
       ! ${iptables%% *}-restore --noflush < "$f" 2>"$f.err"; then
        OPERA_RULE_ERR=$(tail -n 1 "$f.err" 2>/dev/null | cut -c1-120)
        rm -f "$f" "$f.err"
        opera_tproxy_ok || return 2
        return 1
    fi
    rm -f "$f" "$f.err"
    # в конец: TPROXY завершает обход таблицы, системные цепочки — раньше
    $iptables -t mangle -C PREROUTING -j "$CHAIN_OPERA_IN" 2>/dev/null || $iptables -t mangle -A PREROUTING -j "$CHAIN_OPERA_IN" 2>/dev/null
    # первой, а не в конец: чужая цепочка с NFQUEUE (модуль nfqttl, 07.11, OnePlus 6T) раньше нашей
    # заканчивает таблицу на каждом пакете — метка Opera не ставилась, 4PDA шёл напрямую
    $iptables -t mangle -C OUTPUT -j "$CHAIN_OPERA_OUT" 2>/dev/null || $iptables -t mangle -I OUTPUT 1 -j "$CHAIN_OPERA_OUT" 2>/dev/null
    # FORWARD — вторым: первым должен стоять kill-switch
    $iptables -C OUTPUT -j "$CHAIN_OPERA_QO" 2>/dev/null || $iptables -I OUTPUT 1 -j "$CHAIN_OPERA_QO" 2>/dev/null
    $iptables -C FORWARD -j "$CHAIN_OPERA_QF" 2>/dev/null || $iptables -I FORWARD 2 -j "$CHAIN_OPERA_QF" 2>/dev/null

    # IPv6 групп и приложений — отбить, уйдёт на v4 (сайты из списка по IPv6 не
    # отбиваются). От адресов сайтов не зависит: их смена сюда не доходит
    s6="$OPERA_TELEGRAM$OPERA_GOOGLE$OPERA_PHONE|$excl|$uids|$*|$OPERA_ALL_PHONE$OPERA_ALL_TETHER|$OPERA_ALL_X"
    [ "$s6" = "$OPERA_V6_SIG" ] && $ip6tables -C OUTPUT -j "$CHAIN_OPERA_V6" 2>/dev/null && \
        $ip6tables -C FORWARD -j "$CHAIN_OPERA_V6F" 2>/dev/null && s6=""
    if [ -n "$s6" ] && [ "$OPERA_V6_OK" != "0" ]; then
    $ip6tables -N "$CHAIN_OPERA_V6" 2>/dev/null; $ip6tables -F "$CHAIN_OPERA_V6" 2>/dev/null
    $ip6tables -A "$CHAIN_OPERA_V6" -m owner --uid-owner 0-9999 -j RETURN 2>/dev/null
    for u in $excl; do $ip6tables -A "$CHAIN_OPERA_V6" -m owner --uid-owner "$u" -j RETURN 2>/dev/null; done
    {
        for u in $uids; do echo "-m owner --uid-owner $u"; done
        [ "$OPERA_PHONE" = "1" ] && opera_dst6 | while read -r m; do echo "-d $m"; done
    } | while read -r m; do
        $ip6tables -A "$CHAIN_OPERA_V6" $m -p tcp -j REJECT --reject-with tcp-reset 2>/dev/null
        $ip6tables -A "$CHAIN_OPERA_V6" $m -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null
    done
    if [ "$OPERA_ALL_PHONE" = "1" ]; then
        # весь трафик телефона — v6 приложений целиком (кроме самого телефона и локальных), уйдут на v4
        $ip6tables -A "$CHAIN_OPERA_V6" -o lo -j RETURN 2>/dev/null
        $ip6tables -A "$CHAIN_OPERA_V6" -d fe80::/10,fc00::/7,ff00::/8 -j RETURN 2>/dev/null
        for u in $OPERA_ALL_X; do $ip6tables -A "$CHAIN_OPERA_V6" -m owner --uid-owner "$u" -j RETURN 2>/dev/null; done
        $ip6tables -A "$CHAIN_OPERA_V6" -p tcp -j REJECT --reject-with tcp-reset 2>/dev/null
        $ip6tables -A "$CHAIN_OPERA_V6" -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null
    fi
    $ip6tables -C OUTPUT -j "$CHAIN_OPERA_V6" 2>/dev/null || $ip6tables -I OUTPUT 1 -j "$CHAIN_OPERA_V6" 2>/dev/null
    $ip6tables -N "$CHAIN_OPERA_V6F" 2>/dev/null; $ip6tables -F "$CHAIN_OPERA_V6F" 2>/dev/null
    for i in "$@"; do
        if [ "$OPERA_ALL_TETHER" = "1" ]; then
            $ip6tables -A "$CHAIN_OPERA_V6F" -i "$i" -d fe80::/10,fc00::/7,ff00::/8 -j RETURN 2>/dev/null
            $ip6tables -A "$CHAIN_OPERA_V6F" -i "$i" -p tcp -j REJECT --reject-with tcp-reset 2>/dev/null
            $ip6tables -A "$CHAIN_OPERA_V6F" -i "$i" -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null
            continue
        fi
        opera_dst6 | while read -r m; do
            $ip6tables -A "$CHAIN_OPERA_V6F" -i "$i" -d "$m" -p tcp -j REJECT --reject-with tcp-reset 2>/dev/null
            $ip6tables -A "$CHAIN_OPERA_V6F" -i "$i" -d "$m" -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null
        done
    done
    $ip6tables -C FORWARD -j "$CHAIN_OPERA_V6F" 2>/dev/null || $ip6tables -I FORWARD 1 -j "$CHAIN_OPERA_V6F" 2>/dev/null
    OPERA_V6_SIG="$s6"
    OPERA_V6_OK=1
    $ip6tables -C OUTPUT -j "$CHAIN_OPERA_V6" 2>/dev/null || OPERA_V6_OK=0
    fi

    # помеченное — доставить локально (в TPROXY)
    $ip route replace local 0.0.0.0/0 dev lo table "$OPERA_TABLE" 2>/dev/null || return 1
    $ip rule show 2>/dev/null | grep -q "^$OPERA_PREF:.*lookup $OPERA_TABLE" || \
        $ip rule add fwmark "$OPERA_MARK/$OPERA_MARK" lookup "$OPERA_TABLE" pref "$OPERA_PREF" 2>/dev/null || return 1
    return 0
}

# хуки и ip rule на месте? (netd перетряхивает цепочки)
opera_rules_ok() {
    $iptables -t mangle -C PREROUTING -j "$CHAIN_OPERA_IN" 2>/dev/null || return 1
    $iptables -t mangle -C OUTPUT -j "$CHAIN_OPERA_OUT" 2>/dev/null || return 1
    $iptables -C OUTPUT -j "$CHAIN_OPERA_QO" 2>/dev/null || return 1
    $iptables -C FORWARD -j "$CHAIN_OPERA_QF" 2>/dev/null || return 1
    if [ "$OPERA_V6_OK" != "0" ]; then
        $ip6tables -C OUTPUT -j "$CHAIN_OPERA_V6" 2>/dev/null || return 1
        $ip6tables -C FORWARD -j "$CHAIN_OPERA_V6F" 2>/dev/null || return 1
    fi
    $ip rule show 2>/dev/null | grep -q "^$OPERA_PREF:.*lookup $OPERA_TABLE" || return 1
    $ip route show table "$OPERA_TABLE" 2>/dev/null | grep -q . || return 1
}

# Прокси пропускает? Через SOCKS opera-proxy, от его группы: мимо перенаправления
opera_probe() {
    local code g="sh -c"
    [ -n "$CURL_BIN" ] || return 0      # нечем проверить — не перезапускать рабочий прокси
    [ "$OPERA_SU_G" = "1" ] && g="$SUG_CMD $OPERA_XGID -c"
    code=$($g "$CURL_BIN -s -o /dev/null -m 6 --socks5-hostname 127.0.0.1:$OPERA_PORT -w %{http_code} http://www.example.com/" 2>/dev/null)
    [ -n "$code" ] && [ "$code" != "000" ]
}

# Где выход Opera: trace Cloudflare через её прокси (как площадка у WARP). Один раз после
# запуска и при проверках, пока не узнали, но не больше 3 раз: каждая попытка держит цикл
# демона до 6 с, а trace через Opera может и не отвечать. Не узнали — просто без подписи
opera_where() {
    local g="sh -c" out
    [ -n "$CURL_BIN" ] && [ "$OPERA_WHERE_N" -lt 3 ] || return 0
    OPERA_WHERE_N=$((OPERA_WHERE_N + 1))
    [ "$OPERA_SU_G" = "1" ] && g="$SUG_CMD $OPERA_XGID -c"
    # -k, как у WARP (warp_probe): нужна только площадка, а корня сертификата 1.1.1.1 нет в
    # хранилище Android 8 (09.11 MT6580: «unable to get local issuer certificate», выход пустой)
    out=$($g "$CURL_BIN -s -k -m 6 --socks5-hostname 127.0.0.1:$OPERA_PORT https://1.1.1.1/cdn-cgi/trace" 2>/dev/null)
    OPERA_COLO=$(echo "$out" | sed -n 's/^colo=\([A-Z]*\).*/\1/p' | head -n 1)
    OPERA_LOC=$(echo "$out" | sed -n 's/^loc=\([A-Z]*\).*/\1/p' | head -n 1)
    [ -n "$OPERA_COLO$OPERA_LOC" ] || return 0
    log "$OPERA_TAG: выход ${OPERA_LOC:-?} (площадка Cloudflare ${OPERA_COLO:-?})"
    phone_status_refresh
}

opera_fail() {   # причина [что дальше — вместо «повтор через»]
    local p
    opera_rules_off
    _opera_kill $(opera_hev_pids)
    _opera_kill $(opera_proxy_pids)
    OPERA_FAILS=$((OPERA_FAILS + 1))
    # первые повторы быстрые: discover отдаёт случайный набор, и бывает, что все
    # его адреса закрыты (код 12, 05.11: 4 старта из 8) — другой старт даёт другой
    case "$OPERA_FAILS" in 1|2|3) p=3 ;; 4) p=15 ;; *) p=60 ;; esac   # итераций по ~2с
    OPERA_RETRY=$p
    OPERA_STATE="fail"
    OPERA_ERR="$1"
    OPERA_ENDPOINT=""
    OPERA_COLO=""; OPERA_LOC=""
    log "WARNING: $OPERA_TAG: $1 — сайты напрямую, ${2:-повтор через ~$((p * 2)) с}"
    phone_status_refresh
}

opera_down() {   # [quiet | nonet — тихо и с адресами сайтов: после обрыва сеть та же]
    opera_rules_off
    _opera_kill $(opera_hev_pids)
    _opera_kill $(opera_proxy_pids)
    opera_exempt_down
    [ "$OPERA_STATE" != "off" ] && [ -z "$1" ] && log "$OPERA_TAG: выключен"
    OPERA_STATE="off"
    # выключили и включили — человек просит попробовать снова
    [ "$1" = "nonet" ] || OPERA_FX_HOLD=""
    OPERA_ENDPOINT=""
    OPERA_CUR_COUNTRY=""
    OPERA_COLO=""; OPERA_LOC=""
    OPERA_ERR=""
    OPERA_RETRY=0
    OPERA_FAILS=0
    OPERA_BAD=0
    OPERA_OWN_BAD=0
    if [ "$1" != "nonet" ]; then
        OPERA_DOM_TS=0; OPERA_DOM_IPS=""; OPERA_DOM_LAST=""; OPERA_DOM_FLAST=""
    fi
    phone_status_refresh
}

# адрес:порт из OPERA_NODIR без срока
opera_nodir_list() {
    local e
    for e in $OPERA_NODIR; do echo "${e%:*}"; done
}

# Новые строки журнала opera-proxy: куда Opera не соединилась — в OPERA_NODIR; истёкшее — вон
opera_nodir_check() {
    local s new="" e ap code out="" now
    opera_is_fx && { OPERA_NODIR=""; return 0; }     # там отказ по порту, см. OPERA_FX_TCP
    now=$(date +%s)
    s=$(wc -c < "$OPERA_LOG" 2>/dev/null) || s=0
    # журнал обнулили (новый запуск) или обрезали (opera_log_trim) — старое не перечитывать
    [ "${s:-0}" -lt "$OPERA_LOG_POS" ] && OPERA_LOG_POS=$s
    if [ "${s:-0}" -gt "$OPERA_LOG_POS" ]; then
        new=$(tail -c +$((OPERA_LOG_POS + 1)) "$OPERA_LOG" 2>/dev/null | head -c 65536 | \
            grep -oE 'connect to [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+ failed, bad response from upstream proxy server: 50[02]' | \
            sed 's/^connect to \([^ ]*\) failed.*: \([0-9]*\)$/\1 \2/' | grep -vE ':(80|443) ' | sort -u)
        OPERA_LOG_POS=$s
    fi
    for e in $OPERA_NODIR; do
        [ "${e##*:}" -gt "$now" ] && out="$out $e"
    done
    [ -n "$new" ] && while read -r ap code; do
        [ -n "$ap" ] || continue
        out=$(for e in $out; do [ "${e%:*}" = "$ap" ] || echo "$e"; done | tr '\n' ' ')
        out="$out $ap:$((now + OPERA_NODIR_SECS))"
        case " $OPERA_NODIR_SEEN " in *" $ap "*) ;; *)
            OPERA_NODIR_SEEN="$OPERA_NODIR_SEEN $ap"
            if [ "$OPERA_ALL_PHONE" = "1" ] && [ "$OPERA_ALL_TETHER" = "1" ]; then
                log "$OPERA_TAG: $ap — $OPERA_NAME не соединяется (ответ $code); весь трафик через $OPERA_NAME — напрямую не пускаю"
            else
                log "$OPERA_TAG: $ap — $OPERA_NAME не соединяется (ответ $code), $((OPERA_NODIR_SECS / 60)) мин напрямую$(
                    [ "$OPERA_ALL_PHONE" = "1" ] && echo " (только раздаче: телефон — весь трафик через $OPERA_NAME)"
                    [ "$OPERA_ALL_TETHER" = "1" ] && echo " (только телефону: раздача — весь трафик через $OPERA_NAME)"): приложение уйдёт на запасной порт"
            fi ;;
        esac
    done <<EOF
$new
EOF
    OPERA_NODIR=$(echo $out)
}

opera_log_trim() {
    local f s
    for f in "$OPERA_LOG" "$OPERA_HEV_LOG"; do
        s=$(wc -c < "$f" 2>/dev/null) || continue
        [ "${s:-0}" -gt 262144 ] || continue
        tail -n 1000 "$f" > "$f.tmp" && cat "$f.tmp" > "$f"
        rm -f "$f.tmp"
    done
}

# Каждая итерация цикла (после phone_dns_reconcile: он считает PHONE_VPN_STABLE)
opera_reconcile() {
    local want=0 sig rc now ifaces="" n c
    opera_engine_set
    if ! opera_wanted; then
        [ "$OPERA_STATE" != "off" ] && opera_down
        return 0
    fi
    [ "$OPERA_NOSUPPORT" = "1" ] && return 0
    if { opera_is_fx && [ -z "$OPERA_FX_BIN" ]; } || { ! opera_is_fx && [ -z "$OPERA_BIN" ]; } || [ -z "$OPERA_HEV_BIN" ]; then
        OPERA_NOSUPPORT=1; OPERA_STATE="fail"; OPERA_ERR="нет bin/$(opera_is_fx && echo vtfox || echo opera-proxy) или bin/hev-socks5-tproxy"
        log "WARNING: $OPERA_TAG: $OPERA_ERR"; phone_status_refresh
        return 0
    fi
    # Нет сети — не запускаем и не проверяем. 09.11 на машине за минуту без сети было три
    # пустых старта, третий уже ушёл в запасной регион. Работающий прокси держим 15 с:
    # в метро сеть моргает на 1–3 с, а новый старт — 6–10 с без сайтов из списка. Дольше —
    # снимаем (неудачи без сети не в счёт), адреса сайтов оставляем: сеть вернётся та же
    # Поднят VPN — не «нет сети»: get_wan_iface при VPN на Wi-Fi часто не находит аплинк (09.11
    # MT6580: «WAN пропал», через 15 с Opera снята). Как до 024be44: процесс живёт всю сессию VPN
    # (правила сняты ниже, want=0) и сразу готов после неё
    if wan_gone && ! vpn_up_now; then
        # отсчёт — свой, не от «WAN пропал»: при VPN WAN «пропадает» на всю сессию, и после
        # выключения VPN Opera снималась сразу (09.11 MT6580, 22:23:15 — за 2 с до «WAN вернулся»)
        [ "$OPERA_NONET" = "1" ] || { OPERA_NONET=1; OPERA_NONET_TS=$(date +%s); }
        case "$OPERA_STATE" in
            off) ;;
            on) [ $(( $(date +%s) - OPERA_NONET_TS )) -ge 15 ] && { opera_down nonet; log "$OPERA_TAG: остановлен (нет сети)"; } ;;
            *) opera_down nonet ;;
        esac
        return 0
    fi
    # Белый список оператора (zapret_whitelist_check): серверы Opera и её API закрыты по
    # адресу, а сеть «есть» — 11.11 opera-proxy перезапускался каждые 6–120 с, перебирая
    # регионы («All API proxy candidates failed»). Не запускаем, пока список не снят;
    # работающий прокси не трогаем — упадёт сам, тогда и остановимся здесь
    if [ "$ZAPRET_WL" = "1" ] && [ "$OPERA_STATE" != "on" ] && ! vpn_up_now; then
        case "$OPERA_STATE" in
            off) ;;
            *) opera_down nonet; log "$OPERA_TAG: остановлен (у оператора белые списки)" ;;
        esac
        OPERA_NONET=1
        return 0
    fi
    # TCP напрямую мёртв или белые списки, всё через WARP (warp_td_check): до серверов Opera не достучаться — и работающий снять,
    # иначе приложения из её групп ждали бы мёртвый прокси, а не шли в WARP
    if [ "$WARP_TD" = "1" ]; then
        [ "$OPERA_STATE" = "off" ] || { opera_down nonet; log "$OPERA_TAG: остановлен ($([ "$WARP_TD_WHY" = wl ] && echo 'белые списки оператора' || echo 'TCP напрямую не работает') — всё через WARP)"; }
        OPERA_NONET=1
        return 0
    fi
    # сеть вернулась, прокси жив — проверить сразу
    [ "$OPERA_NONET" = "1" ] && { OPERA_NONET=0; OPERA_TICK=15; }
    # появление VPN снимает перенаправление сразу, без второго замера
    [ "$PHONE_VPN_STABLE" = "0" ] && [ "$PHONE_VPN_SEEN" = "0" ] && want=1
    # первые 3 минуты после старта — каждый круг: AdGuard встаёт позже и ставит свой
    # переход выше, а ждать проверку раз в 30 с — полминуты без сайтов из списка
    case "$OPERA_STATE" in starting|on)
        [ $(( $(date +%s) - OPERA_START_TS )) -lt 180 ] && opera_exempt ;;
    esac

    case "$OPERA_STATE" in
        off|fail)
            [ "$want" = "1" ] && [ -n "$LAST_WAN_IFACE" ] || return 0
            # другая сеть — прошлые неудачи не в счёт
            { [ "$LAST_WAN_IFACE" != "$OPERA_WAN" ] || [ "$OPERA_NETCHG" = 1 ]; } && { OPERA_WAN="$LAST_WAN_IFACE"; OPERA_NETCHG=0; OPERA_RETRY=0; OPERA_FAILS=0; OPERA_OWN_BAD=0; }
            if [ -n "$OPERA_FX_HOLD" ]; then
                opera_is_fx && opera_fx_held && return 0
                OPERA_FX_HOLD=""; OPERA_RETRY=0; OPERA_FAILS=0
            fi
            if [ "$OPERA_RETRY" -gt 0 ]; then OPERA_RETRY=$((OPERA_RETRY - 1)); return 0; fi
            opera_start
            return 0 ;;
        starting)
            if [ -z "$(opera_proxy_pids)" ]; then
                opera_is_fx && { opera_fx_fail "Firefox VPN не подключился"; return 0; }
                # упал молча — значит, ни один адрес из discover не ответил
                opera_fail "opera-proxy не запустился: $(grep -E 'CRITICAL|ERROR|Discovered endpoints' "$OPERA_LOG" 2>/dev/null | tail -n 1 | sed 's/.*Discovered endpoints: //; s/\. Starting.*//; s#://[^ ]*@#://***@#' | cut -c1-120)"
                return 0
            fi
            if ! _opera_listening "$OPERA_PORT"; then
                # Живой прокси отвечает за 5–10 с. Адреса получены — прокси ни при чём, ждём выбор сервера
                if [ "$OPERA_OWN" = "1" ] && [ $(( $(date +%s) - OPERA_START_TS )) -ge 45 ] && ! grep -q 'Discovered endpoints' "$OPERA_LOG" 2>/dev/null; then
                    OPERA_OWN_BAD=1
                    opera_fail "свой прокси не ответил за 45 с, регистрирую через бесплатный список"
                    return 0
                fi
                [ $(( $(date +%s) - OPERA_START_TS )) -ge 120 ] && opera_fail "$(opera_is_fx && echo vtfox || echo opera-proxy) не зарегистрировался за 2 мин"
                return 0
            fi
            opera_started
            opera_hev_start || { opera_fail "hev-socks5-tproxy не запустился: $OPERA_HEV_WHY"; return 0; }
            OPERA_STATE="on"
            OPERA_TICK=0
            phone_status_refresh
            opera_where ;;
        on)
            [ -n "$(opera_proxy_pids)" ] || { if opera_is_fx; then opera_fx_fail "vtfox завершился"; else opera_fail "opera-proxy завершился"; fi; return 0; }
            if [ -z "$(opera_hev_pids)" ]; then
                opera_rules_off
                log "WARNING: $OPERA_TAG: hev-socks5-tproxy умер, перезапускаю"
                opera_hev_start || { opera_fail "hev-socks5-tproxy не перезапустился: $OPERA_HEV_WHY"; return 0; }
            fi ;;
    esac

    OPERA_TICK=$((OPERA_TICK + 1))
    # сменилась сеть — сервер мог стать недоступен: проверить сразу, и хватит двух промахов вместо трёх. Не только по
    # интерфейсу: 23.12 Wi-Fi -> Wi-Fi (тот же wlan0) — мёртвая Opera держалась 66 с, сайты через неё висели
    if [ "$LAST_WAN_IFACE" != "$OPERA_WAN" ] || [ "$OPERA_NETCHG" = 1 ]; then
        OPERA_WAN="$LAST_WAN_IFACE"; OPERA_NETCHG=0; OPERA_TICK=15
        # прежнее соединение с сервером осталось в старой сети: vtfox по HUP открывает новое, а не ждёт тайм-аута
        opera_is_fx && kill -HUP $(_opera_pids "$OPERA_FX_BIN" "-socks 127.0.0.1:$OPERA_PORT ") 2>/dev/null
        [ "$OPERA_BAD" -ge 1 ] || OPERA_BAD=1
    fi
    if [ "$OPERA_TICK" -ge 15 ]; then   # ~30 с
        OPERA_TICK=0
        opera_exempt
        opera_log_trim
        if [ "$want" = "1" ]; then
            if opera_probe; then
                OPERA_BAD=0
                # vtfox сам переходит на другой адрес сервера (свой закрыт — соседний), страна выхода тогда может смениться
                if opera_is_fx; then
                    c=$(sed -n 's/.* SERVER \([^ ]*\) .*/\1/p' "$OPERA_LOG" 2>/dev/null | tail -n 1)
                    if [ -n "$c" ] && [ "$c" != "$OPERA_ENDPOINT" ]; then
                        log "firefox: сервер теперь $c"
                        OPERA_ENDPOINT="$c"; OPERA_COLO=""; OPERA_LOC=""; OPERA_WHERE_N=0
                    fi
                fi
                [ -n "$OPERA_COLO$OPERA_LOC" ] || opera_where
            else
                OPERA_BAD=$((OPERA_BAD + 1))
                [ "$OPERA_BAD" -ge 3 ] && { opera_fail "прокси не отвечает"; return 0; }
                # через Opera могут идти целые группы: следующая проверка — через ~6 с
                OPERA_TICK=12
            fi
        fi
    fi

    if [ "$want" != "1" ]; then
        [ -n "$OPERA_RULES_SIG" ] && { opera_rules_off; log "$OPERA_TAG: правила сняты (VPN поднят)"; }
        return 0
    fi
    now=$(date +%s)
    [ $((now - OPERA_DOM_TS)) -ge $OPERA_DOM_SECS ] && opera_domains_refresh
    if [ $((now - OPERA_APP_TS)) -ge 30 ]; then
        OPERA_APP_UIDS=$(opera_app_uids); OPERA_EXCL=$(zapret_vpn_uids); OPERA_APP_TS=$now
        OPERA_ALL_X=""; [ "$OPERA_ALL_PHONE" = "1" ] && OPERA_ALL_X=$(warp_all_excl_uids)
    fi
    if [ -z "$OPERA_DOM_IPS$OPERA_APP_UIDS" ] && [ "$OPERA_TELEGRAM$OPERA_GOOGLE$OPERA_ALL_PHONE$OPERA_ALL_TETHER" = "0000" ]; then
        [ -n "$OPERA_RULES_SIG" ] && opera_rules_off
        return 0
    fi
    # раздача — только в режиме «напрямую»: TPROXY забирает пакет до FORWARD, и
    # в blocked клиенты вышли бы мимо kill-switch
    [ "$VPN_TETHER_MODE" = "off" ] && { [ "$OPERA_TETHER" = "1" ] || [ "$OPERA_ALL_TETHER" = "1" ]; } && ifaces="$LAST_TETHER_IFACES"
    opera_nodir_check
    sig="$OPERA_TELEGRAM$OPERA_GOOGLE$OPERA_PHONE|$ifaces|$OPERA_EXCL|$OPERA_APP_UIDS|$OPERA_DOM_IPS|$OPERA_ALL_PHONE$OPERA_ALL_TETHER|$OPERA_ALL_X|$(opera_nodir_list | tr '\n' ' ')"
    [ "$sig" = "$OPERA_RULES_SIG" ] && { [ "$OPERA_TICK" != 0 ] || opera_rules_ok; } && return 0
    # без opera_rules_off: цепочки перезаполняются на месте, ip rule и таблица стоят —
    # новый адрес одного сайта не рвёт соединения других
    opera_rules_on "$OPERA_EXCL" "$OPERA_APP_UIDS" $ifaces; rc=$?
    if [ "$rc" = 0 ]; then
        OPERA_RULES_SIG="$sig"
        n=$(opera_dst4 | grep -c .)
        OPERA_NETS=$(echo $OPERA_APP_UIDS | wc -w)
        { [ "$OPERA_PHONE" = "1" ] || [ -n "$ifaces" ]; } && OPERA_NETS=$((OPERA_NETS + n))
        log "$OPERA_TAG: через $OPERA_NAME ${OPERA_ENDPOINT:-?}: сетей $n, приложений $(echo $OPERA_APP_UIDS | wc -w | tr -d ' '), общих CDN мимо: ${OPERA_DOM_SKIP:-0}, телефон: $OPERA_PHONE, раздача: ${ifaces:-нет}$([ "$OPERA_ALL_PHONE" = 1 ] && echo "; весь TCP телефона (мимо uid: ${OPERA_ALL_X:-нет})")$([ "$OPERA_ALL_TETHER" = 1 ] && [ -n "$ifaces" ] && echo "; весь TCP раздачи")"
        phone_status_refresh
    elif [ "$rc" = 2 ]; then
        opera_rules_off
        OPERA_NOSUPPORT=1; OPERA_STATE="fail"; OPERA_ERR="ядро без TPROXY"
        log "WARNING: $OPERA_TAG: $OPERA_ERR"; phone_status_refresh
    else
        opera_rules_off
        opera_fail "правила не встали: $OPERA_RULE_ERR"
    fi
}
