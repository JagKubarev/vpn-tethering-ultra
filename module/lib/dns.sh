# shellcheck shell=sh
# lib/dns.sh — DNS: перехват DNS клиентов, dnsproxy (запуск, проверки, откат,
# запасные DoH), Meta «из Европы», DNS самого телефона.
# Часть демона service.sh: подключается из него через ".", сам не запускается.
# Настройки (USER CONFIG) и общие переменные — в service.sh.

cleanup_dns_redirect() {
    $iptables -t nat -D PREROUTING -j "$CHAIN_DNS" 2>/dev/null
    $iptables -t nat -F "$CHAIN_DNS" 2>/dev/null
    $iptables -t nat -X "$CHAIN_DNS" 2>/dev/null
    
    $ip6tables -t nat -D PREROUTING -j "$CHAIN_DNS6" 2>/dev/null
    $ip6tables -t nat -F "$CHAIN_DNS6" 2>/dev/null
    $ip6tables -t nat -X "$CHAIN_DNS6" 2>/dev/null
}

# Пересборка «напрямую» со своим DNS: правила и kill-switch уже сняты, а перенаправление на dnsproxy ещё не встало — запрос
# клиента уходил оператору открытым текстом (27.12, 13T с Incy: один на 8.8.4.4 через ~0,03 с после kill-switch). До него
# DNS раздачи закрыт — и к телефону, и форвард: mangle PREROUTING раньше их обоих. Остальной трафик не ждёт
dns_hold_on() {   # интерфейсы раздачи
    local i p
    [ "$DNS_DIRECT" = doh ] && [ -n "$DNSPROXY_BIN" ] || return 0
    dns_hold_off
    $iptables -t mangle -N "$CHAIN_DNS_HOLD" 2>/dev/null
    for i in "$@"; do
        for p in udp tcp; do $iptables -t mangle -A "$CHAIN_DNS_HOLD" -i "$i" -p $p --dport 53 -j DROP 2>/dev/null; done
    done
    $iptables -t mangle -I PREROUTING 1 -j "$CHAIN_DNS_HOLD" 2>/dev/null
}
dns_hold_off() {
    local _n=0
    while [ $_n -lt 8 ] && $iptables -t mangle -D PREROUTING -j "$CHAIN_DNS_HOLD" 2>/dev/null; do _n=$((_n + 1)); done
    $iptables -t mangle -F "$CHAIN_DNS_HOLD" 2>/dev/null
    $iptables -t mangle -X "$CHAIN_DNS_HOLD" 2>/dev/null
    return 0
}

# Старые DNS-потоки раздачи из conntrack — после смены правил DNS. NAT
# решается на первом пакете потока: запрос, пришедший до новых правил (в
# окне между flush_conntrack и установкой — 25.10 при выключении VPN, или
# ещё в прежнем режиме), так и ходит по старому пути. Windows шлёт DNS из
# пула постоянных портов — такая запись продлевается каждым запросом
# (25.10: порт 61415, 7 запросов, 155 с из 180) и DNS ноутбука «как от VPN»,
# пока не переподключишь его или не переключишь DoH. Только порт 53 и только
# подсети раздачи — остальные потоки не трогаем.
dns_conntrack_flush() {
    local iface net p
    [ -n "$CONNTRACK_BIN" ] || return 0
    for iface in "$@"; do
        net=$($ip -4 addr show dev "$iface" 2>/dev/null | awk '/inet /{print $2; exit}')
        case "$net" in */*) ;; *) continue ;; esac
        for p in udp tcp; do
            "$CONNTRACK_BIN" -D -p $p --orig-src "$net" --orig-port-dst 53 >/dev/null 2>&1
        done
    done
}

setup_dns_redirect() {
    local dns_servers=$1
    local dns4="${dns_servers%%"|"*}"
    local dns6="${dns_servers##*"|"}"
    shift
    local tether_ifaces="$*"
    [ -z "$tether_ifaces" ] && return

    cleanup_dns_redirect
    
    local valid_dns4=""
    [ -n "$dns4" ] && [ "$dns4" != "null" ] && valid_dns4=$(_parse_ip4_safe "$dns4" 2>/dev/null)
    
    if [ -n "$valid_dns4" ]; then
        $iptables -t nat -N "$CHAIN_DNS" 2>/dev/null
        $iptables -t nat -F "$CHAIN_DNS"
        $iptables -t nat -C PREROUTING -j "$CHAIN_DNS" 2>/dev/null || \
            $iptables -t nat -I PREROUTING 1 -j "$CHAIN_DNS" 2>/dev/null
        
        local added=0
        for iface in $tether_ifaces; do
            $iptables -t nat -A "$CHAIN_DNS" -i "$iface" -p udp --dport 53 -j DNAT --to-destination "$valid_dns4" 2>/dev/null && added=$((added + 1))
            $iptables -t nat -A "$CHAIN_DNS" -i "$iface" -p tcp --dport 53 -j DNAT --to-destination "$valid_dns4" 2>/dev/null && added=$((added + 1))
        done
        log "DNS IPv4 redirect to $valid_dns4 ($added rules)"
    else
        log "WARNING: No valid IPv4 DNS, using fallback 1.1.1.1"
        $iptables -t nat -N "$CHAIN_DNS" 2>/dev/null
        $iptables -t nat -F "$CHAIN_DNS"
        $iptables -t nat -C PREROUTING -j "$CHAIN_DNS" 2>/dev/null || \
            $iptables -t nat -I PREROUTING 1 -j "$CHAIN_DNS" 2>/dev/null
        for iface in $tether_ifaces; do
            $iptables -t nat -A "$CHAIN_DNS" -i "$iface" -p udp --dport 53 -j DNAT --to-destination "1.1.1.1" 2>/dev/null
            $iptables -t nat -A "$CHAIN_DNS" -i "$iface" -p tcp --dport 53 -j DNAT --to-destination "1.1.1.1" 2>/dev/null
        done
        log "DNS IPv4 redirect to 1.1.1.1 (fallback)"
    fi
    
    local valid_dns6=""
    [ -n "$dns6" ] && [ "$dns6" != "null" ] && [ "$dns6" != "::" ] && valid_dns6=$(_parse_ip6_safe "$dns6" 2>/dev/null)
    
    if [ -n "$valid_dns6" ] && $ip6tables -t nat -L >/dev/null 2>&1; then
        $ip6tables -t nat -N "$CHAIN_DNS6" 2>/dev/null
        $ip6tables -t nat -F "$CHAIN_DNS6"
        $ip6tables -t nat -C PREROUTING -j "$CHAIN_DNS6" 2>/dev/null || \
            $ip6tables -t nat -I PREROUTING 1 -j "$CHAIN_DNS6" 2>/dev/null
        
        local added6=0
        for iface in $tether_ifaces; do
            $ip6tables -t nat -A "$CHAIN_DNS6" -i "$iface" -p udp --dport 53 -j DNAT --to-destination "$valid_dns6" 2>/dev/null && added6=$((added6 + 1))
            $ip6tables -t nat -A "$CHAIN_DNS6" -i "$iface" -p tcp --dport 53 -j DNAT --to-destination "$valid_dns6" 2>/dev/null && added6=$((added6 + 1))
        done
        log "DNS IPv6 redirect to $valid_dns6 ($added6 rules)"
    fi
    dns_conntrack_flush $tether_ifaces
}

# ============================================================================
# DNS через dnsproxy
# ============================================================================
dnsproxy_alive() {
    local pid
    pid=$(cat "$DNSPROXY_PID_FILE" 2>/dev/null)
    [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && \
        grep -q dnsproxy "/proc/$pid/cmdline" 2>/dev/null
}

# dnsproxy слушает 0.0.0.0 (адрес раздачи меняется при каждом старте
# хотспота), поэтому доступ режем фаерволом: только tether-ифейсы и lo.
# Go слушает 0.0.0.0 как dual-stack ([::]:порт), поэтому режем и в ip6tables:
# иначе у оператора с глобальным IPv6 порт был бы открытым резолвером.
dnsproxy_port_guard() {
    local iface t
    for t in "$iptables" "$ip6tables"; do
        $t -N "$CHAIN_DNSP" 2>/dev/null
        $t -F "$CHAIN_DNSP" 2>/dev/null
        $t -A "$CHAIN_DNSP" -i lo -j RETURN 2>/dev/null
        for iface in "$@"; do
            $t -A "$CHAIN_DNSP" -i "$iface" -j RETURN 2>/dev/null
        done
        $t -A "$CHAIN_DNSP" -j DROP 2>/dev/null
        $t -C INPUT -p udp --dport "$DNSPROXY_PORT" -j "$CHAIN_DNSP" 2>/dev/null || \
            $t -I INPUT 1 -p udp --dport "$DNSPROXY_PORT" -j "$CHAIN_DNSP" 2>/dev/null
        $t -C INPUT -p tcp --dport "$DNSPROXY_PORT" -j "$CHAIN_DNSP" 2>/dev/null || \
            $t -I INPUT 1 -p tcp --dport "$DNSPROXY_PORT" -j "$CHAIN_DNSP" 2>/dev/null
    done
}

dnsproxy_port_guard_down() {
    local _n t
    for t in "$iptables" "$ip6tables"; do
        _n=0
        while [ $_n -lt 8 ] && $t -D INPUT -p udp --dport "$DNSPROXY_PORT" -j "$CHAIN_DNSP" 2>/dev/null; do _n=$((_n + 1)); done
        _n=0
        while [ $_n -lt 8 ] && $t -D INPUT -p tcp --dport "$DNSPROXY_PORT" -j "$CHAIN_DNSP" 2>/dev/null; do _n=$((_n + 1)); done
        $t -F "$CHAIN_DNSP" 2>/dev/null
        $t -X "$CHAIN_DNSP" 2>/dev/null
    done
}

dnsproxy_stop() {
    local pid i
    pid=$(cat "$DNSPROXY_PID_FILE" 2>/dev/null)
    if [ -n "$pid" ] && grep -q dnsproxy "/proc/$pid/cmdline" 2>/dev/null; then
        kill "$pid" 2>/dev/null
        i=0
        while [ $i -lt 10 ] && kill -0 "$pid" 2>/dev/null; do sleep 0.2; i=$((i + 1)); done
        kill -9 "$pid" 2>/dev/null
        log "dnsproxy остановлен (pid $pid)"
    fi
    # и всё, что могло остаться от прошлых запусков (обёртка su, гонки)
    for pid in $(dnsproxy_pids); do kill -9 "$pid" 2>/dev/null; done
    rm -f "$DNSPROXY_PID_FILE"
    DNSPROXY_SIG=""
    meta_eu_stop
    # исключение AdGuard (dnsproxy_exempt) здесь не снимаем: группа — не только dnsproxy, но и проверки WARP и своего
    # сервера (warp_probe, warp_chain_probe: curl --interface — перехват AdGuard на 127.0.0.1 с привязкой к туннелю не
    # соединяется), usque, проверки демона. 13.12: DNS выключили (обычный) — исключение снялось, проверки своего
    # сервера молчали, и он снят на 6 мин при живом туннеле. Снимает выход демона (cleanup, loop.sh)
}

# PID-ы процессов, чей argv[0] — наш dnsproxy (grep и обёртки su/sh не в счёт)
# $1 — порт экземпляра (по умолчанию основной)
dnsproxy_pids() {
    local f port="${1:-$DNSPROXY_PORT}"
    for f in $(grep -l "$MODULE_DIR/bin/dnsproxy" /proc/[0-9]*/cmdline 2>/dev/null); do
        # только наш экземпляр (наш порт): чужие dnsproxy с этим же бинарём
        # (тесты, второй модуль) не трогаем и не принимаем за свой pid
        case "$(cat "$f" 2>/dev/null | tr '\0' ' ')" in
            "$MODULE_DIR/bin/dnsproxy"*" -p $port "*) f="${f#/proc/}"; echo "${f%/cmdline}" ;;
        esac
    done
}

# Осиротевшие экземпляры от убитого демона (pid-файл мог потеряться)
dnsproxy_kill_strays() {
    local pid
    for pid in $(dnsproxy_pids) $(dnsproxy_pids "$META_EU_PORT"); do
        kill -9 "$pid" 2>/dev/null && log "Убит осиротевший dnsproxy $pid"
    done
}

# Запуск dnsproxy от root:DNSPROXY_GID (мимо перехвата AdGuard).
# dnsproxy_spawn "<аргументы>" <лог>
dnsproxy_spawn() {
    # Статический Go не находит CA Android 14+ (лежат в APEX conscrypt) ->
    # "x509: certificate signed by unknown authority". Только системные CA:
    # пользовательские (cacerts-added, напр. AdGuard HTTPS-фильтр) не берём.
    local certs="SSL_CERT_DIR=/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts"
    if [ "$DNSPROXY_SU_G" = "1" ]; then
        dnsproxy_exempt force
        $SUG_CMD "$DNSPROXY_GID" -c "$certs exec $DNSPROXY_BIN $1 -o $2" >/dev/null 2>&1 < /dev/null &
    else
        env "$certs" $DNSPROXY_BIN $1 -o "$2" >/dev/null 2>&1 < /dev/null &
    fi
}

# ----------------------------------------------------------------------------
# DNS_META_EU: домены Meta основной dnsproxy отдаёт второму экземпляру
# (127.0.0.1:META_EU_PORT), а тот спрашивает Google с EDNS Client Subnet
# DNS_META_ECS — ответы "как для Европы". Второй живёт и умирает вместе с
# основным (dnsproxy_start/stop). Упал — основной для этих доменов уходит на
# фолбэки: Meta резолвится как обычно, без чёрной дыры.
# Список апстримов — файлом: в аргументах "[/домены/]адрес" — скобки, а
# строка аргументов разбивается шеллом (и ещё раз в su -c).
# ----------------------------------------------------------------------------
META_EU_PORT=5355
META_EU_LOG="/data/local/tmp/vpn_tether_dnsproxy_meta.log"
META_EU_UPS_FILE="/data/local/tmp/vpn_tether_meta_upstreams"
# whatsapp — 08.11, YOTA: web/www.whatsapp.com на адресах обычного DoH (31.13.72.52 от wlrus,
# 157.240.205.60 от Google) — тайм-аут, с ECS — 57.144.75.32: 302/200 за 0,5–2,8 с (тот же
# приём, что адреса 57.144.x в hosts.ini magisk-zapret2)
META_DOMAINS="instagram.com cdninstagram.com instagr.am ig.me facebook.com fbcdn.net fbsbx.com facebook.net fb.com fb.me messenger.com threads.net threads.com meta.com whatsapp.com whatsapp.net wa.me"
DNSPROXY_META_ON=0
# Grok (xAI) — всегда у dns.google, если гео-DoH не подключён (dnsproxy_start). 12.12 YOTA: DNS xAI отвечает по
# подсети спрашивающего — российской 8.6.112.5/8.47.69.5, остальным (и без подсети) 104.18.x; dns.google передаёт
# подсеть телефона, cloudflare-dns.com и DNS оператора — нет. Приложение Grok (Kubarev 12.12): с Google DoH грузится,
# с Cloudflare DoH и обычным DNS — «не удалось загрузить». Почему 8.x пропускают, не знаем: решает xAI
XAI_DOMAINS="x.ai grok.com"
XAI_UPS_FILE="/data/local/tmp/vpn_tether_xai.ups"
# Российские имена — у Яндекс DNS (DNS_RU, dnsproxy_start), шифрованно. Сертификат у него GlobalSign — встроенных в
# dnsproxy корней не хватает, он проходит с SSL_CERT_DIR (хранилище Android, dnsproxy_spawn); 18.12 без него —
# «unknown authority» (это был стенд без переменной, не сертификат Минцифры). По адресу (в сертификате есть и 77.88.8.8,
# и 77.88.8.1): с именем dnsproxy спрашивал его у всех DNS_BOOTSTRAP разом, и отменённые сыпались в журнал ошибками
RU_DOMAINS="ru xn--p1ai su"
RU_UPSTREAMS="tls://77.88.8.8 tls://77.88.8.1 https://77.88.8.8/dns-query https://77.88.8.1/dns-query"
RU_UPS_FILE="/data/local/tmp/vpn_tether_ru.ups"
# Яндекс молчит (dns_ru_check) — строку .ru из dnsproxy убираем: иначе dnsproxy перебирал бы 4 его адреса по очереди (DoT
# ждёт подключения 10 с, --timeout на это не действует, DoH 3 с) и до запасных доходил через ~26 с на каждое новое имя —
# у Android запрос к тому времени уже сдался (стенд 19.12 с мёртвыми адресами: 29 с, затем «using fallback»)
DNS_RU_DOWN=0           # 1 — Яндекс не ответил, .ru через основной DoH
DNS_RU_TS=0             # время последней проверки; 0 — проверить в ближайший проход (в журнале dnsproxy ошибки Яндекса)
DNS_RU_OKS=0            # ответов подряд, пока DNS_RU_DOWN=1 (вернуть строку — после двух)

meta_eu_stop() {
    local pid
    for pid in $(dnsproxy_pids "$META_EU_PORT"); do kill -9 "$pid" 2>/dev/null; done
    DNSPROXY_META_ON=0
}

# Гео-DoH в запасных (-f) — нет (18.11): -f dnsproxy спрашивает все сразу на любом сбое основного, берёт
# первый ответ, а гео-DoH чужим именам отдают свои прокси (quic.best на www.googleapis.com — 201.58.191.60,
# TTL 600: API YouTube 10 мин мёртв при живом основном). Даже если записаны в DNS_FALLBACKS. Заменой
# основного (dns_try_alt) — да, но после обычных: тогда молчат все обычные
dns_not_geo() { local u; for u in "$@"; do case " $DNS_GEO_UPSTREAMS " in *" $u "*) ;; *) echo "$u" ;; esac; done; }

# Серверы -> аргументы -u. Один dns.google — оба его адреса сразу, первый ответ (--upstream-mode=parallel). dnsproxy пробует
# адреса имени по возрастанию, 8.8.4.4 всегда первым, и молчит он — запросы ждут до 9 с, хотя 8.8.8.8 жив. 24.12 YOTA,
# 18:02–18:06: 8.8.4.4 — TLS 6 из 22 (с обходом, без него и без имени), 8.8.8.8 — 21 из 21. Два -u в обычном режиме не лечат
# (часть запросов по 9 с), сразу — 25 из 25 за 0,5 с (measurements/2026-12-24-dnsproxy). Режим общий на весь dnsproxy: Яндекс
# (.ru) тоже спрашивает все свои адреса сразу. Несколько серверов (свой список, VPN) — как раньше: ответы бы смешались
DNS_G_URL="https://dns.google/dns-query"
dns_ups_args() {
    local u
    [ "$*" = "$DNS_G_URL" ] && { echo "--upstream-mode=parallel -u https://8.8.8.8/dns-query -u https://8.8.4.4/dns-query"; return; }
    for u in "$@"; do echo "-u $u"; done | tr '\n' ' '
}

# журнал dnsproxy со stdin -> G: не ответили оба адреса Google, Y: не ответил адрес Яндекса (параллельный режим)
dns_par_dead() {
    grep "ERROR response received addr=https://" | grep -v 'context canceled"$' | \
        grep -oE 'addr=https://(8\.8\.8\.8|8\.8\.4\.4|77\.88\.8\.[18]):' | sort -u | tr '\n' ' ' | \
        sed -E 's/.*8\.8\.4\.4:.*8\.8\.8\.8:/G&/; s/77\.88/Y&/'
}

meta_eu_start() {
    local args u i
    meta_eu_stop
    args="-l 127.0.0.1 -p $META_EU_PORT --edns --edns-addr=$DNS_META_ECS --timeout=3s --refuse-any"
    args="$args $(dns_ups_args $DNS_META_UPSTREAMS)"
    for u in $(dns_not_geo $DNS_FALLBACKS); do args="$args -f $u"; done
    for u in $DNS_BOOTSTRAP $DNS_BOOTSTRAP_ENC; do args="$args -b $u"; done
    : > "$META_EU_LOG"
    dnsproxy_spawn "$args" "$META_EU_LOG"
    i=0
    while [ $i -lt 25 ]; do
        sleep 0.2
        if [ -n "$(dnsproxy_pids "$META_EU_PORT")" ] && \
           udp_listening "$META_EU_PORT"; then
            DNSPROXY_META_ON=1
            return 0
        fi
        i=$((i + 1))
    done
    log "WARNING: dnsproxy для Meta (ECS) не поднялся: $(tail -n 2 "$META_EU_LOG" 2>/dev/null | tr '\n' ' ' | cut -c1-160) — Meta резолвится как обычно"
    meta_eu_stop
    return 1
}

# Из цикла, раз в ~30с: второй экземпляр умер при живом основном
meta_eu_watchdog() {
    [ "$DNSPROXY_META_ON" = "1" ] || return 0
    dnsproxy_alive || return 0
    [ -n "$(dnsproxy_pids "$META_EU_PORT")" ] && return 0
    log "WATCHDOG: dnsproxy для Meta (ECS) умер, перезапускаю"
    meta_eu_start && log "dnsproxy для Meta (ECS) снова поднят"
}

# Исключение dnsproxy из перехвата AdGuard: RETURN по GID первым в nat OUTPUT.
# AdGuard при перезапуске вставляет свой jump в позицию 1 — поэтому проверяем
# именно позицию, а не наличие.
dnsproxy_exempt() {   # [force] — без него не чаще раза в ~10с (зовут 2 раза за цикл)
    local t want
    # не DNSPROXY_SU_G: его ставит dnsproxy_start, а с обычным DNS с запуска его нет — группу берут и WARP, и проверки
    [ -n "$DNSPROXY_GID" ] && [ -n "$SUG_CMD" ] || return 0
    if [ "$1" != "force" ]; then
        DNS_EXEMPT_TICK=$((DNS_EXEMPT_TICK + 1))
        [ "$DNS_EXEMPT_TICK" -ge 10 ] || return 0
    fi
    DNS_EXEMPT_TICK=0
    want="-A OUTPUT -m owner --gid-owner $DNSPROXY_GID -j RETURN"
    for t in "$iptables" "$ip6tables"; do
        # проверки демона (CHECK_GID) — тоже мимо AdGuard: в первых трёх правилах (выше перехода AdGuard, его он ставит
        # и сверху; первое место у dnsproxy, второе-третье — у vtfox, opera_exempt), иначе — заново наверх
        if ! $t -t nat -S OUTPUT 2>/dev/null | sed -n '2,4p' | grep -qxF -- "-A OUTPUT -m owner --gid-owner $CHECK_GID -j RETURN"; then
            local _c=0
            while [ $_c -lt 8 ] && $t -t nat -D OUTPUT -m owner --gid-owner "$CHECK_GID" -j RETURN 2>/dev/null; do _c=$((_c + 1)); done
            $t -t nat -I OUTPUT 1 -m owner --gid-owner "$CHECK_GID" -j RETURN 2>/dev/null
        fi
        [ "$($t -t nat -S OUTPUT 2>/dev/null | sed -n 2p)" = "$want" ] && continue
        local _n=0
        while [ $_n -lt 8 ] && $t -t nat -D OUTPUT -m owner --gid-owner "$DNSPROXY_GID" -j RETURN 2>/dev/null; do _n=$((_n + 1)); done
        $t -t nat -I OUTPUT 1 -m owner --gid-owner "$DNSPROXY_GID" -j RETURN 2>/dev/null
    done
}

dnsproxy_exempt_down() {
    local t _n
    [ -n "$DNSPROXY_GID" ] || return 0
    for t in "$iptables" "$ip6tables"; do
        _n=0
        while [ $_n -lt 8 ] && $t -t nat -D OUTPUT -m owner --gid-owner "$DNSPROXY_GID" -j RETURN 2>/dev/null; do _n=$((_n + 1)); done
        _n=0
        while [ $_n -lt 8 ] && $t -t nat -D OUTPUT -m owner --gid-owner "$CHECK_GID" -j RETURN 2>/dev/null; do _n=$((_n + 1)); done
    done
}

# Настоящий DNS-запрос к dnsproxy, ~5с максимум. 0 = апстрим ответил.
# Имя случайное (p<9 цифр>.example.com): cache-optimistic отдаёт из кэша даже
# протухшее, и запрос example.com "проходил" при мёртвом апстриме.
# NOERROR и NXDOMAIN = апстрим живой; SERVFAIL/тишина = нет.
#
# Медленный ответ = отказ. Замер (comss режется, Google жив): dnsproxy отвечал
# через фолбэк за ~9с — "успех" для проверки, но клиенты (Android ~5с) к тому
# времени уже сдаются. Порог DNS_PROBE_SLOW_MS включает ~1с, которую nc
# ждёт после ответа.
#
# Время меряется до ПРИХОДА ответа, а не до выхода nc: busybox nc сам по себе
# добавляет ~2с (ждёт -w и при подключении, и после ответа) — замер на
# кэшированном имени = ровно 2000мс. nc пишет в файл в фоне, мы раз в 50мс
# смотрим, появился ли ответ. Часы — /proc/uptime (сотые доли секунды):
# маленькие числа, считаются и в 32-битной арифметике (mksh), в отличие
# от date +%s%N.
DNS_PROBE_LAST_MS=""
uptime_ms() {
    local u
    read -r u _ < /proc/uptime
    u="${u%.*}${u#*.}"
    u="${u#${u%%[!0]*}}"
    echo $(( ${u:-0} * 10 ))
}

# слушает ли кто UDP-порт. ss нет на Android 8 (MT6580): рабочий dnsproxy считался
# не поднявшимся и убивался по кругу
udp_listening() {   # порт
    # только /proc: ss -lun на части прошивок падает (issue #27); слушающий сокет — локальный порт и пустой удалённый
    grep -qE ":$(printf '%04X' "$1") 0+:0000 " /proc/net/udp /proc/net/udp6 2>/dev/null
}

dnsproxy_probe() {   # [адрес] — по умолчанию dnsproxy; с адресом — :53 от группы dnsproxy
    local lbl f nc_pid t0 now out nc ex=""
    [ -n "$BUSYBOX" ] || return 0   # нечем проверить — не блокируем запуск
    lbl=$(printf 'p%09d' $(( ($(date +%s) % 100000) * 10000 + RANDOM % 10000 )))
    f="/data/local/tmp/vpn_tether_probe.$$"
    : > "$f"
    nc="$BUSYBOX nc -u -w $DNS_PROBE_TIMEOUT 127.0.0.1 $DNSPROXY_PORT"
    if [ -n "$1" ]; then
        # мимо перехвата DNS телефона: от root он ушёл бы в тот же dnsproxy
        nc="$BUSYBOX nc -u -w $DNS_PROBE_TIMEOUT $1 53"
        if [ "$DNSPROXY_SU_G" = "1" ]; then
            nc="$SUG_CMD $DNSPROXY_GID -c '$nc'"
        else
            # без su -g root перехватывается (кроме серверов самого dnsproxy): адрес оператора
            # открываем только на время проверки — насовсем нельзя, на него ходит резолвер (netd)
            ex="-d $1 -p udp --dport 53 -m owner --uid-owner 0 -j RETURN"
            # shellcheck disable=SC2086
            $iptables -t nat -I "$CHAIN_PHONE_DNS" 1 $ex 2>/dev/null || ex=""
        fi
    fi
    printf '\022\064\001\000\000\001\000\000\000\000\000\000\012%s\007example\003com\000\000\001\000\001' "$lbl" | \
        eval "$nc" > "$f" 2>/dev/null &
    nc_pid=$!
    t0=$(uptime_ms)
    while :; do
        [ -s "$f" ] && break
        now=$(uptime_ms)
        [ $((now - t0)) -ge $((DNS_PROBE_TIMEOUT * 1000)) ] && break
        sleep 0.05
    done
    now=$(uptime_ms)
    kill "$nc_pid" 2>/dev/null
    # shellcheck disable=SC2086
    [ -n "$ex" ] && $iptables -t nat -D "$CHAIN_PHONE_DNS" $ex 2>/dev/null
    out=$($BUSYBOX od -An -tx1 -N4 "$f" 2>/dev/null)
    rm -f "$f"
    # " 12 34 81 83": id, флаги (rcode = младшие 4 бита 4-го байта)
    set -- $out
    if [ "$1$2" != "1234" ]; then
        DNS_PROBE_LAST_MS="нет ответа за ${DNS_PROBE_TIMEOUT}с"
        return 1
    fi
    case $(( 0x${4:-ff} & 15 )) in
        0|3) ;;                                   # NOERROR / NXDOMAIN — апстрим жив
        *) DNS_PROBE_LAST_MS="rcode $(( 0x$4 & 15 ))"; return 1 ;;
    esac
    DNS_PROBE_LAST_MS=$((now - t0))
    [ "$DNS_PROBE_LAST_MS" -le "$DNS_PROBE_SLOW_MS" ] && return 0
    return 2
}

# Первое соединение холодное (bootstrap + TLS) — "медленно" ещё не приговор:
# повторяем один раз по уже прогретому. Нет ответа вовсе — без повтора.
dnsproxy_probe_cold() {
    dnsproxy_probe
    case $? in
        0) return 0 ;;
        2) dnsproxy_probe; return $? ;;
        *) return 1 ;;
    esac
}

# dnsproxy_start <тег режима> <апстримы...>
# Перезапускает только при смене режима/апстримов. 0 = порт слушается.
dnsproxy_start() {
    local tag="$1"; shift
    local ups="$*" sig args u i

    [ -n "$DNSPROXY_BIN" ] || { log "WARNING: нет bin/dnsproxy, DNS по-старому"; return 1; }
    sig="$tag|$ups"
    local route_now
    route_now=$(route_id)
    if [ "$sig" = "$DNSPROXY_SIG" ] && dnsproxy_alive; then
        [ "$DNSPROXY_STARTED_ROUTE" = "$route_now" ] && return 0
        # Тот же режим, но у root другой маршрут (VPN поднялся/пропал, или без
        # VPN сменился WAN), а DoH-соединение dnsproxy осталось на прежнем.
        # Раньше перезапуск делал только phone_dns_reconcile — уже ПОСЛЕ
        # apply_state, и проверка в apply_dns_mode шла через старое
        # соединение -> ложный откат на 30с (лог 1.3.2, 09:24:30-09:25:06).
        log "dnsproxy: маршрут сменился ($DNSPROXY_STARTED_ROUTE -> $route_now) — перезапуск"
        dns_route_changed
    fi
    dnsproxy_stop

    # timeout 3с: при "молчащем" апстриме (белые списки) запрос висел ~15с.
    # cache-max-ttl: comss отдаёт TTL ~2,5 ч вместо 20-60 с у оригинала (CDN
    # Авито, Google и т.п.) — смена узла CDN доезжала бы до клиентов часами.
    args="-l 0.0.0.0 -p $DNSPROXY_PORT --cache --cache-optimistic --cache-max-ttl=600 --timeout=3s --refuse-any"
    local fb g2=""
    if [ "$tag" = "direct-doh" ]; then args="$args $(dns_ups_args $ups)"; else for u in $ups; do args="$args -u $u"; done; fi
    case "$args" in *--upstream-mode=parallel*) g2=" (8.8.8.8 и 8.8.4.4 сразу)" ;; esac
    fb=$(dns_not_geo $DNS_FALLBACKS)
    if [ -n "$DNS_ALT_UPS" ] && [ "$ups" = "$DNS_ALT_UPS" ]; then
        # на запасном: остальные запасные и сам основной — его фолбэки
        fb=$(for u in $(dns_not_geo $DNS_FALLBACKS) $DNS_UPSTREAMS; do [ "$u" = "$DNS_ALT_UPS" ] || echo "$u"; done | awk '!s[$0]++')
        fb=$(echo $fb)
    fi
    # фолбэком не повторяем то, что уже основное (comss есть и в DNS_FALLBACKS)
    local fbl=""
    for u in $fb; do
        case " $ups " in *" $u "*) continue ;; esac
        [ -n "$g2" ] && [ "$u" = "https://8.8.8.8/dns-query" ] && continue
        fbl="$fbl $u"
    done
    for u in $DNS_BOOTSTRAP $DNS_BOOTSTRAP_ENC; do args="$args -b $u"; done

    : > "$DNSPROXY_LOG"

    if [ -z "$DNSPROXY_SU_G" ]; then
        DNSPROXY_SU_G=0
        [ -n "$DNSPROXY_GID" ] && [ -n "$SUG_CMD" ] && $SUG_CMD "$DNSPROXY_GID" -c true >/dev/null 2>&1 && DNSPROXY_SU_G=1
        [ -n "$DNSPROXY_GID" ] && [ "$DNSPROXY_SU_G" = "0" ] && \
            log "WARNING: нет ни su -g, ни bin/vtgid — dnsproxy без своего GID, HTTPS-фильтр AdGuard сломает DoH"
    fi

    # Meta "как из Европы" — только у экземпляра без VPN (direct-doh: раздача
    # напрямую и DNS телефона). Через VPN Meta и так открывается, а ECS
    # Амстердама с выходом VPN в другой стране только запутал бы CDN.
    local meta=""
    if [ "$DNS_META_EU" = "1" ] && [ "$tag" = "direct-doh" ]; then
        if meta_eu_start; then
            printf '[/%s/]127.0.0.1:%s\n' "$(echo $META_DOMAINS | tr ' ' '/')" "$META_EU_PORT" > "$META_EU_UPS_FILE"
            args="$args -u $META_EU_UPS_FILE"
            meta=" + Meta через ECS $DNS_META_ECS"
        fi
    fi

    # гео-список — гео-DoH (17.11): без VPN и при DNS_VPN=geo (через туннель). Основной сам гео-DoH — не нужно.
    # Файл — только пока он в аргументах: по нему dns_geo_check решает, подключён ли гео
    rm -f "$DNS_GEO_FILE"
    case "$tag" in
        direct-doh|vpn-geo)
            if [ "$DNS_GEO_OFF" != 1 ]; then
                # новый — проверка ИИ (dns_geo_check) на ближайшем проходе, а не через 10 мин от прежнего
                # и «выбран сейчас»: первые 10 мин — смена только после 3 провалов (dns_geo_check); без отметки при
                # запуске хватало одного (19.11, Redmi и MT6580 на медленной сети)
                # после перезапуска — выбор прошлого (dns_geo_load), а не первый по списку: 20.11 13T semqka молчала с
                # 16:40, перезапуск в 17:05 снова взял её, и до 17:09 (3 провала) гео-имена без адресов
                # Восстановленный уже работал до перезапуска — правило «3 провала в первые 10 мин» (оно для только что
                # выбранного) не для него: 20.11 мёртвый восстановленный держался 3 мин 22 с. Ему — как выбранному 10 мин назад
                if [ -z "$DNS_GEO_ACT" ]; then
                    DNS_GEO_SINCE=$(date +%s); DNS_GEO_AI_LAST=0; DNS_GEO_FAILS=0
                    if dns_geo_load; then DNS_GEO_SINCE=$((DNS_GEO_SINCE - 600)); else DNS_GEO_ACT=$(echo $DNS_GEO_UPSTREAMS | awk '{ print $1 }'); fi
                fi
                u=$(dns_geo_names)
                if [ -n "$DNS_GEO_ACT" ] && [ -n "$u" ] && [ "$ups" != "$DNS_GEO_ACT" ]; then
                    dns_geo_lines "$DNS_GEO_ACT" > "$DNS_GEO_FILE"
                    args="$args -u $DNS_GEO_FILE"
                    meta="$meta + гео ($(echo "$u" | tr '/' '\n' | grep -c .) имён) через $(dns_hosts_of $(sed 's/^.*\]//' "$DNS_GEO_FILE"))"
                fi
            elif [ "$DNS_GEO_STRICT" = 1 ] && [ -n "$DNS_GEO_UPSTREAMS" ]; then
                # молчат все гео-DoH, строгий режим: гео-имена — на закрытый локальный порт (UDP 9: ICMP «порт закрыт»
                # сразу, без таймаута) — клиенту «нет адреса», а не настоящий адрес, который приложения запомнят
                u=$(dns_geo_names)
                if [ -n "$u" ]; then
                    printf '[/%s/]127.0.0.1:9\n' "$u" > "$DNS_GEO_FILE"
                    args="$args -u $DNS_GEO_FILE"
                    meta="$meta + гео ($(echo "$u" | tr '/' '\n' | grep -c .) имён): гео-DoH молчат — адресов не даю"
                fi
            fi ;;
    esac
    # Гео-DoH (или закрытый порт строгого режима) ошибся на запросе — dnsproxy спрашивает запасные (-f), и те
    # отдавали гео-имени настоящий адрес (проверено на 13T 18.11: chatgpt.com с адресом). При DNS_GEO_STRICT
    # запасные — файлом с той же строкой гео-имён: им тоже гео-DoH, при отказе клиенту «нет адреса» (SERVFAIL)
    rm -f "$DNS_GEO_FB_FILE"
    if [ "$DNS_GEO_STRICT" = 1 ] && [ -n "$fbl" ] && [ -s "$DNS_GEO_FILE" ]; then
        { for u in $fbl; do echo "$u"; done; cat "$DNS_GEO_FILE"; } > "$DNS_GEO_FB_FILE"
        args="$args -f $DNS_GEO_FB_FILE"
    else
        for u in $fbl; do args="$args -f $u"; done
    fi

    # Grok — у dns.google (см. XAI_DOMAINS), только без VPN (через VPN подсеть не российская) и когда имена не
    # уходят в гео-DoH (они в dns/geo.txt; при гео — его ответ, при строгом без гео — «нет адреса»)
    rm -f "$XAI_UPS_FILE"
    if [ "$tag" = "direct-doh" ] && [ ! -s "$DNS_GEO_FILE" ] && ! echo " $ups " | grep -q "dns\.google/"; then
        printf '[/%s/]https://dns.google/dns-query\n' "$(echo $XAI_DOMAINS | tr ' ' '/')" > "$XAI_UPS_FILE"
        args="$args -u $XAI_UPS_FILE"
        meta="$meta + Grok через dns.google"
    fi

    # .ru, .рф, .su — у Яндекс DNS (DNS_RU), только без VPN: у публичных DoH платёжные страницы банков бывают «без адреса»
    rm -f "$RU_UPS_FILE"
    if [ "$DNS_RU" = 1 ] && [ "$DNS_RU_DOWN" != 1 ] && [ "$tag" = "direct-doh" ]; then
        printf '[/%s/]%s\n' "$(echo $RU_DOMAINS | tr ' ' '/')" "$RU_UPSTREAMS" > "$RU_UPS_FILE"
        args="$args -u $RU_UPS_FILE"
        meta="$meta + .ru через Яндекс DNS"
    fi

    # веб-Telegram через WARP: имена с 149.154.167.99 (через WARP молчит) — на
    # живой фронтенд 149.154.167.220 (warp/telegram-web-hosts.txt, 30.10)
    local tgw="$MODULE_DIR/warp/telegram-web-hosts.txt"
    if [ "$tag" = "direct-doh" ] && [ "$WARP_ENABLE" = "1" ] && [ "$WARP_TELEGRAM" = "1" ] && [ -f "$tgw" ]; then
        args="$args --hosts-file-enabled --hosts-files=$tgw"
        meta="$meta + веб-Telegram на 149.154.167.220"
    fi

    # WhatsApp и картинки Instagram на YOTA: адреса, закрытые ТСПУ, — на живые (dns/yota-alt.txt, yalt_tick). Только YOTA:
    # у других операторов эти адреса не проверены. Сеть спрашиваем здесь: NET_KEY при запуске и смене WAN ещё прежний;
    # netid.sh не быстрый — только если YOTA есть среди SIM (getprop)
    DNS_YALT_ON=0
    if [ "$tag" = "direct-doh" ] && [ "$DNS_META_EU" = "1" ] && [ -f "$DNS_YALT_LIST" ] && [ -n "$LAST_WAN_IFACE" ] && \
        getprop | grep -q '^\[gsm\.\(sim\.\)*operator\.numeric\]:.*25011'; then
        case "$(sh "$ZAPRET_NETID" "$LAST_WAN_IFACE" 2>/dev/null | head -1)" in "mobile:25011|"*)
            DNS_YALT_ON=1
            yalt_hosts > "$DNS_YALT_RUN.tmp" && mv "$DNS_YALT_RUN.tmp" "$DNS_YALT_RUN"
            args="$args --hosts-file-enabled --hosts-files=$DNS_YALT_RUN"
            meta="$meta + адреса Meta: $(awk '{ printf "%s%s", (NR > 1 ? ", " : ""), $1 }' "$DNS_YALT_RUN")" ;;
        esac
    fi

    dnsproxy_spawn "$args" "$DNSPROXY_LOG"

    # $! тут — su/env, а не сам dnsproxy: ищем по argv[0]
    i=0
    while [ $i -lt 25 ]; do
        sleep 0.2
        u=$(dnsproxy_pids | head -1)
        [ -n "$u" ] && echo "$u" > "$DNSPROXY_PID_FILE"
        if [ -n "$u" ] && udp_listening "$DNSPROXY_PORT"; then
            DNSPROXY_SIG="$sig"
            DNSPROXY_STARTED_ROUTE="$route_now"
            log "dnsproxy запущен (pid $u, gid $([ "$DNSPROXY_SU_G" = 1 ] && echo "${DNSPROXY_GID:-0}" || echo 0)$([ "$DNSPROXY_SU_G" = 1 ] && [ "$SUG_CMD" != "su -g" ] && echo ' через vtgid'), $tag): $ups$g2$meta"
            return 0
        fi
        i=$((i + 1))
    done
    log "ERROR: dnsproxy не поднялся: $(tail -n 3 "$DNSPROXY_LOG" 2>/dev/null | tr '\n' ' ')"
    dnsproxy_stop
    # сигнатуру — обратно: перезапуски обнуляют её перед стартом, и сторож
    # с пустой поднимал бы dnsproxy без апстримов — DNAT навсегда (ревью DNS)
    DNSPROXY_SIG="$sig"
    return 1
}

# VPN сейчас поднят (у tun есть адрес)
vpn_up_now() {
    $ip addr show "$TUN_NAME" 2>/dev/null | grep -q "inet "
}

# Каким путём сейчас ходит трафик root (а значит, DoH-соединение dnsproxy):
# "vpn" — через tun; "wan:<ифейс>" — напрямую. При VPN смена WAN dnsproxy не
# касается (это забота VPN-клиента), без VPN — касается (Wi-Fi <-> мобилка).
# Без VPN — интерфейс и адрес на нём: другая точка на той же wlan0 — тоже новый путь. 03.12 20:23 DOM.ru -> Altai
# (wlan0 -> wlan0) dnsproxy не перезапустился, проверка шла по соединению прошлой сети, 10 с молчала — и основной
# DoH ушёл на запасной на 25 мин
route_id() {
    if vpn_up_now; then echo vpn; else echo "wan:$LAST_WAN_IFACE${LAST_WAN_IP:+@$LAST_WAN_IP}"; fi
}

# Трафик root (dnsproxy) идёт в tun? Если VPN-приложение в per-app режиме
# или исключает системные uid, cache/doh в VPN-режиме ушли бы мимо VPN.
root_routed_via_tun() {
    $ip route get 1.1.1.1 uid 0 2>/dev/null | grep -q "dev $TUN_NAME"
}

dns_redirect_to_proxy() {
    local iface added=0
    cleanup_dns_redirect
    $iptables -t nat -N "$CHAIN_DNS" 2>/dev/null
    $iptables -t nat -F "$CHAIN_DNS"
    $iptables -t nat -C PREROUTING -j "$CHAIN_DNS" 2>/dev/null || \
        $iptables -t nat -I PREROUTING 1 -j "$CHAIN_DNS" 2>/dev/null
    # REDIRECT = на основной адрес входящего ифейса (адрес раздачи):порт
    for iface in "$@"; do
        $iptables -t nat -A "$CHAIN_DNS" -i "$iface" -p udp --dport 53 -j REDIRECT --to-ports "$DNSPROXY_PORT" 2>/dev/null && added=$((added + 1))
        $iptables -t nat -A "$CHAIN_DNS" -i "$iface" -p tcp --dport 53 -j REDIRECT --to-ports "$DNSPROXY_PORT" 2>/dev/null && added=$((added + 1))
    done
    log "DNS -> dnsproxy :$DNSPROXY_PORT ($added rules)"
    dns_conntrack_flush "$@"
}

direct_dns_servers() {
    local sys_dns=$(getprop net.dns1 2>/dev/null)
    [ -z "$sys_dns" ] && sys_dns="1.1.1.1"
    echo "${sys_dns}|2606:4700:4700::1111"
}

# apply_dns_mode <vpn|direct> <"v4|v6"> <ifaces...>
# Ставит DNS для клиентов. Любой сбой dnsproxy -> старый DNAT.
apply_dns_mode() {
    local mode="$1" servers="$2"
    # ошибка shift в mksh прерывает функцию, а не уходит в ||
    if [ $# -ge 2 ]; then shift 2; else shift $#; fi
    local ifaces="$*" want="" ups="" dns4

    if [ -z "$ifaces" ]; then
        dnsproxy_release
        DNS_STATE=""
        return 0
    fi
    dns4="${servers%%"|"*}"

    if [ "$mode" = "direct" ]; then
        [ "$DNS_DIRECT" = "doh" ] && { want="doh"; ups="${DNS_ALT_UPS:-$DNS_UPSTREAMS}"; }
    else
        case "$DNS_VPN" in
            cache) want="cache"; ups="$dns4:53" ;;
            doh)   want="doh";   ups="$DNS_VPN_UPSTREAMS" ;;
            # гео-DoH как без VPN, через туннель: клиенты получают те же
            # адреса (прокси), что и без VPN, — после выключения VPN в их кэше
            # нет настоящих адресов ChatGPT/Gemini («недоступно в регионе»).
            # Маршрутизация VPN-клиента по доменам для раздачи — не работает
            geo)   want="geo";   ups="$DNS_UPSTREAMS" ;;
        esac
        if [ -n "$want" ] && ! root_routed_via_tun; then
            log "WARNING: трафик root идёт мимо $TUN_NAME (per-app VPN?) — DNS_VPN=$DNS_VPN выключен, DNAT в DNS VPN"
            want=""
        fi
        # Каждая пересборка VPN = новый экземпляр: keep-alive DoH-соединение
        # могло открыться через WAN, пока tun пропадал, и так бы и осталось.
        # Только если dnsproxy нужен раздаче: иначе (dnat) затёртая сигнатура
        # ломала dnsproxy_restart для экземпляра телефона.
        [ -n "$want" ] && DNSPROXY_SIG=""
    fi

    if [ -n "$want" ] && [ -n "$ups" ]; then
        dnsproxy_port_guard $ifaces
        # Редирект ставим СРАЗУ после старта, проверку — после: иначе на всё
        # время проверки клиенты без редиректа спрашивали dnsmasq раздачи
        # (= DNS оператора). Не прошла — setup_dns_redirect ниже его заменит.
        if dnsproxy_start "$mode-$want" $ups; then
            dns_redirect_to_proxy $ifaces
            dns_hold_off        # до проверки апстрима: она бывает долгой
            DNS_STATE="dnsproxy $want"
            DNS_STATE_MODE="$mode"
            DNS_STATE_IFACES="$ifaces"
            # Апстрим недоступен (белые списки, блокировка) — dnsproxy НЕ гасим:
            # DNS временно на обычный, dns_health вернёт DoH, когда оживёт.
            # Не ответил — ещё раз, до запасного: только что запущенный dnsproxy сначала ищет адрес апстрима и
            # открывает TLS (через обход), на смене настроек ещё и правила пересобираются — 12.12 23:52 dns.google
            # не уложился в 4 с через 8 с после старта, ушли на cloudflare-dns.com, через минуту вернулись (Kubarev:
            # «пугает откатом на запасной»). Мёртвый апстрим так стоит лишь +4 с
            if dnsproxy_probe_cold || dnsproxy_probe_cold; then
                DNS_DEGRADED=0
                dns_wifi_ok
            elif dns_wifi_hold "проверка при настройке" || dns_try_alt "проверка при настройке"; then
                DNS_DEGRADED=0
            else
                dns_degrade "проверка при настройке"
            fi
            return 0
        fi
        log "WARNING: dnsproxy не запустился ($(tail -n 2 "$DNSPROXY_LOG" 2>/dev/null | tr '\n' ' ' | cut -c1-160)), откат на обычный DNAT"
        dnsproxy_stop
        dnsproxy_port_guard_down
    fi
    if [ -n "$want" ] && [ -n "$ups" ] && [ -n "$DNSPROXY_BIN" ]; then
        # сторож повторит раз в ~минуту (раньше — только до пересборки)
        DNS_FAIL_SIG="$mode-$want|$ups"
        DNS_FAIL_WANT="$want"
        DNS_FAIL_RETRY=0
        DNS_STATE_MODE="$mode"
        DNS_STATE_IFACES="$ifaces"
        if [ "$mode" = "direct" ]; then
            # как dns_degrade: DNS раздачи (оператор), а не DNAT на 1.1.1.1 —
            # net.dns1 с Android 8 пустой, а 1.1.1.1:53 ТСПУ отдаёт НСДИ, в
            # белых списках он не отвечает вовсе
            cleanup_dns_redirect
            dns_conntrack_flush $ifaces
        else
            setup_dns_redirect "$servers" $ifaces
        fi
        DNS_STATE="DNAT (dnsproxy упал)"
        return 0
    else
        dnsproxy_release
    fi

    setup_dns_redirect "$servers" $ifaces
    DNS_STATE="DNAT ${dns4:-?}"
    DNS_STATE_MODE="$mode"
    DNS_STATE_IFACES="$ifaces"
    return 0
}

# dnsproxy пишет в лог только старт и ошибки, но за недели набегает.
# Зовётся из dns_health — то есть и когда dnsproxy нужен только телефону.
dnsproxy_log_rotate() {
    if [ "$(wc -c < "$DNSPROXY_LOG" 2>/dev/null || echo 0)" -gt 1048576 ]; then
        tail -c 262144 "$DNSPROXY_LOG" > "$DNSPROXY_LOG.tmp" 2>/dev/null && \
            cat "$DNSPROXY_LOG.tmp" > "$DNSPROXY_LOG"
        rm -f "$DNSPROXY_LOG.tmp"
        DNS_LOG_SEEN=0
    fi
}

# Из цикла: dnsproxy умер -> поднять; не поднялся -> DNAT, клиенты не без DNS,
# и раз в ~минуту пробуем вернуть dnsproxy (раньше DNAT оставался до
# следующей пересборки правил, то есть часто до перезагрузки).
DNS_FAIL_SIG=""
DNS_FAIL_WANT=""
DNS_FAIL_RETRY=0
dns_watchdog() {
    local saved_sig
    # при любом режиме DNS (см. dnsproxy_stop): AdGuard ставит свои переходы наверх
    dnsproxy_exempt
    case "$DNS_STATE" in
        "DNAT (dnsproxy упал)")
            DNS_FAIL_RETRY=$((DNS_FAIL_RETRY + 1))
            [ "$DNS_FAIL_RETRY" -ge 30 ] || return 0
            DNS_FAIL_RETRY=0
            [ -n "$DNS_FAIL_SIG" ] || return 0
            if dnsproxy_start "${DNS_FAIL_SIG%%"|"*}" ${DNS_FAIL_SIG#*"|"}; then
                dnsproxy_port_guard $DNS_STATE_IFACES
                dns_redirect_to_proxy $DNS_STATE_IFACES
                DNS_STATE="dnsproxy $DNS_FAIL_WANT"
                DNS_HEALTH_LAST=0       # dns_health проверит апстрим сразу
                log "WATCHDOG: dnsproxy снова поднят, DNS клиентов -> dnsproxy"
            fi
            return 0 ;;
        dnsproxy*) ;;
        *) return 0 ;;
    esac
    dnsproxy_alive && return 0

    log "WATCHDOG: dnsproxy умер, перезапускаю"
    saved_sig="$DNSPROXY_SIG"
    DNSPROXY_SIG=""
    dnsproxy_start "${saved_sig%%"|"*}" ${saved_sig#*"|"} && return 0

    log "WATCHDOG: dnsproxy не поднялся, DNS клиентов -> DNAT (повтор раз в ~минуту)"
    if [ "$DNS_STATE_MODE" = "direct" ]; then
        # DNS раздачи (оператор), как dns_degrade, — не DNAT на 1.1.1.1
        cleanup_dns_redirect
        dns_conntrack_flush $DNS_STATE_IFACES
    else
        setup_dns_redirect "$(get_vpn_dns)" $DNS_STATE_IFACES
    fi
    dnsproxy_port_guard_down
    DNS_FAIL_SIG="$saved_sig"
    DNS_FAIL_WANT="${DNS_STATE#dnsproxy }"
    DNS_FAIL_RETRY=0
    DNS_STATE="DNAT (dnsproxy упал)"
}

# Раздаче dnsproxy больше не нужен. Если им пользуется телефон — не гасим,
# только сужаем доступ к порту до lo.
dnsproxy_release() {
    if [ "$PHONE_DNS_ON" = "1" ] && dnsproxy_alive; then
        dnsproxy_port_guard
        return 0
    fi
    dnsproxy_stop
    dnsproxy_port_guard_down
}

# dnsproxy_restart <причина> [quiet]
dnsproxy_restart() {
    local sig="$DNSPROXY_SIG"
    [ -n "$sig" ] || return 0
    DNSPROXY_SIG=""
    # Новый маршрут (только что поднятый VPN) первые секунды может не возить
    # трафик: проверка сразу после перезапуска ложно решала "DoH недоступен"
    # (лог 1.3, 07:42:55 -> 07:43:03). Первая проверка — через интервал.
    DNS_HEALTH_LAST=$(date +%s)
    if dnsproxy_start "${sig%%"|"*}" ${sig#*"|"}; then
        [ "$2" = "quiet" ] || log "dnsproxy перезапущен ($1)"
    else
        log "WARNING: dnsproxy не перезапустился ($1)"
    fi
}

# ============================================================================
# Здоровье DoH: апстрим недоступен -> обычный DNS, ожил -> обратно на DoH.
# Без этого при "молчащем" comss (белые списки) клиенты сидели без DNS:
# dnsproxy ждал апстрим ~15с, до фолбэков не доходил (context deadline).
# ============================================================================
# Идемпотентно: правила применяются всегда (пересборка могла заново поставить
# редирект на dnsproxy), в лог — только на переходе.
dns_degrade() {
    if [ "$DNS_DEGRADED" != "1" ]; then
        # Только что сменился маршрут (VPN поднялся/пропал) или стартовал демон:
        # новый путь может заработать не сразу. На обычный DNS всё равно
        # уходим (это безопасно), но перепроверяем через INTERVAL, а не через
        # RECOVER и без условия "нужна активность" — иначе 30с без DoH зря.
        # Окно — минута: проверка основного и запасного при настройке сама идёт ~18 с (03.12 20:18:30–20:18:48),
        # и с прежними 15 с откат после смены сети всегда ждал 30 с
        if [ $(( $(date +%s) - DNS_ROUTE_CHANGED_TS )) -lt 60 ]; then
            DNS_FAST_RECHECK=1
            log "WARNING: DoH не ответил сразу после смены маршрута ($1) — DNS временно обычный, перепроверю через ${DNS_HEALTH_INTERVAL}с"
        else
            log "WARNING: DoH-апстрим не отвечает ($1) — DNS временно обычный (оператор/VPN), проверяю раз в ${DNS_HEALTH_RECOVER}с"
        fi
    fi
    DNS_DEGRADED=1
    case "$DNS_STATE" in
        dnsproxy*)
            if [ "$DNS_STATE_MODE" = "vpn" ]; then
                setup_dns_redirect "$(get_vpn_dns)" $DNS_STATE_IFACES
            else
                # Без перехвата клиенты спрашивают DNS раздачи (dnsmasq ->
                # DNS оператора), а он в белых списках как раз работает.
                cleanup_dns_redirect
                # потоки, уже закреплённые за dnsproxy (у Windows — постоянные
                # порты), иначе так и ходили бы в него с мёртвым апстримом
                dns_conntrack_flush $DNS_STATE_IFACES
            fi ;;
    esac
    [ "$PHONE_DNS_ON" = "1" ] && phone_dns_rules_off
    dns_geo_block_on
    dns_meta_fix_on
    phone_status_refresh
}

# Откат на обычный DNS снимает перехват целиком — и гео-имена шли к оператору: приложения запоминали настоящие
# адреса, и после возврата DoH ИИ ещё «недоступен в регионе» (20.11 13T: 16:55:34–16:56:49). При DNS_GEO_STRICT —
# как при молчащих гео-DoH (127.0.0.1:9 в dnsproxy_start): запрос гео-имени на порт 53 отбиваем (ICMP «порт
# закрыт» — клиенту сразу «нет адреса»). Телефону (OUTPUT, там же запросы dnsmasq раздачи к оператору) и раздаче
# со своим DNS (FORWARD). Имена — как DNS их пишет (длина, метка: |07|chatgpt|03|com|00|), с поддоменами. ~200
# правил — одним iptables-restore. Через VPN не нужно: там DNS туннеля (dns_geo_block_sync снимет)
dns_geo_block_need() {
    [ "$DNS_GEO_STRICT" = 1 ] && [ -n "$DNS_GEO_UPSTREAMS" ] && [ "$DNS_DEGRADED" = 1 ] || return 1
    # раздача на dnsproxy без VPN — или DNS телефона (точка выключена: DNS_STATE пуст, перехват — только телефона)
    case "$DNS_STATE" in dnsproxy*) [ "$DNS_STATE_MODE" != vpn ] && return 0 ;; esac
    [ "$PHONE_DNS_ON" = 1 ]
}
dns_geo_block_rules() {   # правила одним текстом, для iptables-restore
    dns_geo_names | tr '/' '\n' | tr 'A-Z' 'a-z' | sed 's/^[*.]*//' | grep -E '^[a-z0-9-]+(\.[a-z0-9-]+)+$' | \
        awk -v c="$CHAIN_GEO_DNS" '{ k = split($0, l, "."); s = ""; for (i = 1; i <= k; i++) s = s sprintf("|%02x|", length(l[i])) l[i]
            printf "-A %s -m string --algo bm --icase --hex-string \"%s|00|\" -j REJECT\n", c, s }'
}
dns_geo_block_on() {
    local t r c p n=0 cs=OUTPUT
    dns_geo_block_need || return 0
    [ "$DNS_GEO_BLOCK" = 1 ] && $iptables -C OUTPUT -p udp --dport 53 -j "$CHAIN_GEO_DNS" 2>/dev/null && return 0
    # раздаче (FORWARD) — только когда она напрямую на dnsproxy: в режиме VPN её DNS идёт к DNS туннеля (DNAT), а
    # отбой в окно, пока DNS телефона ещё не снят (VPN поднялся, второй замер), отнял бы у клиентов гео-сервисы (ревью)
    case "$DNS_STATE" in dnsproxy*) [ "$DNS_STATE_MODE" != vpn ] && cs="OUTPUT FORWARD" ;; esac
    # конвейером, без файла: в /data/local/tmp пишет и shell (adb) — подложенная ссылка, и root переписал бы чужой файл
    r=$(dns_geo_block_rules); [ -n "$r" ] || return 0
    for t in "$iptables" "$ip6tables"; do
        [ -n "$t" ] || continue
        printf '*filter\n:%s - [0:0]\n%s\nCOMMIT\n' "$CHAIN_GEO_DNS" "$r" | ${t%% *}-restore -w 2 --noflush 2>/dev/null || \
            printf '*filter\n:%s - [0:0]\n%s\nCOMMIT\n' "$CHAIN_GEO_DNS" "$r" | ${t%% *}-restore --noflush 2>/dev/null || continue
        for c in $cs; do
            for p in udp tcp; do
                $t -C $c -p $p --dport 53 -j "$CHAIN_GEO_DNS" 2>/dev/null || $t -I $c 1 -p $p --dport 53 -j "$CHAIN_GEO_DNS" 2>/dev/null
            done
        done
        [ "$t" = "$iptables" ] && n=$(printf '%s\n' "$r" | grep -c '^-A')
    done
    [ "$n" -gt 0 ] 2>/dev/null && DNS_GEO_BLOCK=1
    # в журнал — раз за откат: пересборка (cleanup_all_rules) снимает отбой и ставит заново
    [ "$DNS_GEO_BLOCK_SAID" = 1 ] && return 0
    DNS_GEO_BLOCK_SAID=1
    if [ "$DNS_GEO_BLOCK" = 1 ]; then
        log "DNS: гео-имена ($n) оператору не отдаю — пока DoH не оживёт, сервисам гео-списка «нет адреса» (DNS_GEO_STRICT)"
    else
        log "WARNING: DNS: не поставил отбой гео-имён (нет string в ядре?) — пока DNS обычный, гео-имена идут оператору"
    fi
}
dns_geo_block_off() {
    local t c p k
    for t in "$iptables" "$ip6tables"; do
        [ -n "$t" ] || continue
        $t -L "$CHAIN_GEO_DNS" -n >/dev/null 2>&1 || continue
        for c in OUTPUT FORWARD; do
            for p in udp tcp; do
                k=0; while [ $k -lt 8 ] && $t -D $c -p $p --dport 53 -j "$CHAIN_GEO_DNS" 2>/dev/null; do k=$((k + 1)); done
            done
        done
        $t -F "$CHAIN_GEO_DNS" 2>/dev/null; $t -X "$CHAIN_GEO_DNS" 2>/dev/null
    done
    DNS_GEO_BLOCK=0
}
# отбой — только пока идёт откат без VPN: DoH ожил (dns_restore), DNS сброшен, режим VPN — снять
dns_geo_block_sync() {
    dns_geo_block_need && return 0
    DNS_GEO_BLOCK_SAID=0
    [ "$DNS_GEO_BLOCK" = 1 ] && dns_geo_block_off
    return 0
}

# Откат на обычный DNS — и Мета шла к DNS оператора, а он её подменяет (04.12 YOTA: instagram.com, facebook.com ->
# 127.0.0.1, www.*, web.whatsapp.com, threads.net — «нет адреса»): Chrome «NXDOMAIN», и после возврата DoH ещё
# минуты (отрицательный кэш). Пока откат без VPN — запросы имён Меты (META_DOMAINS, с поддоменами) на порт 53 от
# телефона и dnsmasq раздачи (nat OUTPUT) — на первый обычный DNS из DNS_BOOTSTRAP (77.88.8.8: Yandex DNS отдаёт
# Мете честные 57.144.x, замер 04.12, measurements/2026-12-04-meta-dns). Только UDP: в TCP имя не в первом пакете,
# а DNAT ставится по первому. По IPv6 (ip6 nat есть не везде) — отбой: резолвер переспросит по IPv4. В конец
# OUTPUT: начало — исключения dnsproxy и проверок, их сторож держит первыми
dns_meta_fix_need() {
    [ "$DNS_DEGRADED" = 1 ] || return 1
    case "$DNS_STATE" in dnsproxy*) [ "$DNS_STATE_MODE" != vpn ] && return 0 ;; esac
    [ "$PHONE_DNS_ON" = 1 ]
}
dns_meta_fix_srv() {   # первый IPv4 из DNS_BOOTSTRAP (адрес или адрес:порт)
    local b
    for b in $DNS_BOOTSTRAP; do case "$b" in *[!0-9.:]*) ;; *.*.*.*) echo "${b%:53}"; return 0 ;; esac; done
    return 1
}
dns_meta_fix_rules() {   # цепочка действие
    echo $META_DOMAINS | tr ' ' '\n' | grep -E '^[a-z0-9-]+(\.[a-z0-9-]+)+$' | \
        awk -v c="$1" -v j="$2" '{ k = split($0, l, "."); s = ""; for (i = 1; i <= k; i++) s = s sprintf("|%02x|", length(l[i])) l[i]
            printf "-A %s -p udp --dport 53 -m string --algo bm --icase --hex-string \"%s|00|\" %s\n", c, s, j }'
}
dns_meta_fix_on() {
    local s r ok=0
    dns_meta_fix_need || return 0
    [ "$DNS_META_FIX" = 1 ] && $iptables -t nat -C OUTPUT -p udp --dport 53 -j "$CHAIN_META_DNS" 2>/dev/null && return 0
    s=$(dns_meta_fix_srv) || return 0
    r=$(dns_meta_fix_rules "$CHAIN_META_DNS" "-j DNAT --to-destination $s")
    if printf '*nat\n:%s - [0:0]\n%s\nCOMMIT\n' "$CHAIN_META_DNS" "$r" | ${iptables%% *}-restore -w 2 --noflush 2>/dev/null || \
       printf '*nat\n:%s - [0:0]\n%s\nCOMMIT\n' "$CHAIN_META_DNS" "$r" | ${iptables%% *}-restore --noflush 2>/dev/null; then
        $iptables -t nat -C OUTPUT -p udp --dport 53 -j "$CHAIN_META_DNS" 2>/dev/null || \
            $iptables -t nat -A OUTPUT -p udp --dport 53 -j "$CHAIN_META_DNS" 2>/dev/null && ok=1
    fi
    if [ -n "$ip6tables" ]; then
        r=$(dns_meta_fix_rules "$CHAIN_META_DNS" "-j REJECT")
        printf '*filter\n:%s - [0:0]\n%s\nCOMMIT\n' "$CHAIN_META_DNS" "$r" | ${ip6tables%% *}-restore -w 2 --noflush 2>/dev/null || \
            printf '*filter\n:%s - [0:0]\n%s\nCOMMIT\n' "$CHAIN_META_DNS" "$r" | ${ip6tables%% *}-restore --noflush 2>/dev/null
        $ip6tables -C OUTPUT -p udp --dport 53 -j "$CHAIN_META_DNS" 2>/dev/null || \
            $ip6tables -A OUTPUT -p udp --dport 53 -j "$CHAIN_META_DNS" 2>/dev/null
    fi
    DNS_META_FIX=1
    [ "$DNS_META_FIX_SAID" = 1 ] && return 0
    DNS_META_FIX_SAID=1
    if [ "$ok" = 1 ]; then log "DNS: имена Меты — не оператору (подменяет), а $s, пока DoH не оживёт"
    else log "WARNING: DNS: не поставил перенаправление имён Меты (нет string в ядре?) — пока DNS обычный, Мета идёт оператору"
    fi
}
dns_meta_fix_off() {
    local k
    k=0; while [ $k -lt 8 ] && $iptables -t nat -D OUTPUT -p udp --dport 53 -j "$CHAIN_META_DNS" 2>/dev/null; do k=$((k + 1)); done
    $iptables -t nat -F "$CHAIN_META_DNS" 2>/dev/null; $iptables -t nat -X "$CHAIN_META_DNS" 2>/dev/null
    if [ -n "$ip6tables" ]; then
        k=0; while [ $k -lt 8 ] && $ip6tables -D OUTPUT -p udp --dport 53 -j "$CHAIN_META_DNS" 2>/dev/null; do k=$((k + 1)); done
        $ip6tables -F "$CHAIN_META_DNS" 2>/dev/null; $ip6tables -X "$CHAIN_META_DNS" 2>/dev/null
    fi
    DNS_META_FIX=0
}
dns_meta_fix_sync() {
    dns_meta_fix_need && return 0
    DNS_META_FIX_SAID=0
    [ "$DNS_META_FIX" = 1 ] && dns_meta_fix_off
    return 0
}

# Маршрут root сменился (VPN поднялся/пропал, сменился WAN). Если мы в откате,
# то, возможно, как раз из-за старого пути: перепроверяем через INTERVAL и без
# условия активности, а не через RECOVER (лог 1.4: 15:24:02 rmnet появился,
# а DoH вернулся только в 15:24:36).
dns_route_changed() {
    DNS_ROUTE_CHANGED_TS=$(date +%s)
    # прокси, молчащий с одной сети, бывает жив с другой: «плохие для ИИ» — заново, и проверка ИИ — сразу (ревью 17.11)
    DNS_GEO_BAD=""; DNS_GEO_AI_LAST=0; [ -n "$DNS_GEO_ACT" ] && dns_geo_save
    # и на запасном гео — не ждать 30 мин до пробы первого: его увели с прошлой сети (03.12: bezmezhau «ИИ не
    # открываются» на YOTA в 21:37, на Wi-Fi в 21:47 метку сняли, а гео держался запасного до 22:07). Проба — через
    # минуту (dns_geo_check), первый ещё и проверят на ИИ сразу после возврата
    set -- $DNS_GEO_UPSTREAMS
    [ -n "$DNS_GEO_ACT" ] && [ "$DNS_GEO_ACT" != "$1" ] && DNS_GEO_SINCE=$((DNS_ROUTE_CHANGED_TS - 1800))
    # «молчат все гео-DoH» и «основной молчит — на запасном 30 мин» — тоже вердикты прошлой сети. 03.12 22:20 на мёртвом
    # Wi-Fi соседей вынесены оба, в 22:21 перешли на YOTA — и там гео-именам «нет адреса» (проверка раз в 5 мин), основной
    # на cloudflare, пока DNS не выключили и не включили. Теперь: гео — через минуту (dns_geo_check), основной — после
    # двух удачных проверок (dns_alt_recheck), запасные снова проверяются curl-ом
    [ "$DNS_GEO_OFF" = 1 ] && DNS_GEO_LAST=0
    [ -n "$DNS_ALT_UPS" ] && DNS_ALT_SINCE=0
    # и когда запасные молчали все (DNS_ALT_UPS пуст): в паузе их теперь не пробуем вовсе
    DNS_ALT_SCAN_DEAD=0
    [ "$DNS_DEGRADED" = "1" ] && DNS_FAST_RECHECK=1
}

# Сброс кэша dnsproxy (3.17): кэш живёт в памяти процесса — перезапуск с теми
# же режимом и апстримами (порт свободен ~1с). $1 — причина, для журнала.
# 0 — перезапущен; 1 — dnsproxy не запущен (VPN с DNAT, DNSPROXY_ENABLE=0).
dnsproxy_flush() {
    local tag ups
    [ -n "$DNSPROXY_SIG" ] && dnsproxy_alive || return 1
    tag="${DNSPROXY_SIG%%"|"*}"; ups="${DNSPROXY_SIG#*"|"}"
    log "DNS: сбрасываю кэш dnsproxy ($1)"
    dnsproxy_stop
    # не поднялся — сигнатуру вернуть: dnsproxy_stop её обнулил, и сторож
    # иначе не знал бы, с чем перезапускать
    dnsproxy_start "$tag" $ups || { DNSPROXY_SIG="$tag|$ups"; return 1; }
}

dns_restore() {
    [ "$DNS_DEGRADED" = "1" ] || return 0
    DNS_DEGRADED=0
    log "DoH-апстрим снова отвечает — DNS обратно через dnsproxy"
    case "$DNS_STATE" in dnsproxy*) dns_redirect_to_proxy $DNS_STATE_IFACES ;; esac
    [ "$PHONE_DNS_ON" = "1" ] && phone_dns_rules_on
    dns_geo_block_sync
    dns_meta_fix_sync
    phone_status_refresh
}

# Сколько DNS-запросов прошло через наши редиректы (раздача + телефон).
# nat-счётчик растёт на каждый новый поток, а у DNS каждый запрос — новый
# порт = новый поток. Проверка dnsproxy (127.0.0.1, -o lo -> RETURN) и
# собственные запросы dnsproxy (gid-исключение) сюда не попадают.
dns_activity() {
    local n=0 c
    for c in "$CHAIN_DNS" "$CHAIN_PHONE_DNS"; do
        n=$(( n + $($iptables -t nat -L "$c" -v -x -n 2>/dev/null | awk '/REDIRECT/ {s += $1} END {print s + 0}') ))
    done
    echo "$n"
}

# Байты rx+tx на текущем WAN: грубый признак "модем сейчас и так работает"
wan_bytes() {
    local w="$LAST_WAN_IFACE" rx tx
    # без раздачи apply_state зовётся редко и WAN мог ещё не попасть сюда:
    # тогда счётчик стоял на 0 и проверка восстановления не шла вовсе
    [ -n "$w" ] || w=$(get_wan_iface)
    [ -n "$w" ] || { echo 0; return; }
    rx=$(cat "/sys/class/net/$w/statistics/rx_bytes" 2>/dev/null || echo 0)
    tx=$(cat "/sys/class/net/$w/statistics/tx_bytes" 2>/dev/null || echo 0)
    echo $((rx + tx))
}

# --- ступенька между comss и оператором ------------------------------------
# 20.10: comss ответил за 3680мс (это уже "comss молчит, ответил фолбэк"), и
# модуль увёл DNS к оператору — а тот для заблокированных сайтов может отдать
# заглушку, которая потом сидит в кэше Android/Windows. Теперь: основной
# DoH молчит -> тот же dnsproxy, но основными становятся DNS_FALLBACKS
# (с 3.17 — только DoH с обходом гео-блока). К оператору — только если молчат и они (белые
# списки). Ожил ли основной — проверяем curl-ом раз в DNS_HEALTH_RECOVER,
# не трогая dnsproxy (его кэш не теряется).
# DoH молчит — а DNS оператора? Спрашиваем его напрямую (адреса — из
# LinkProperties WAN, dumpsys; от группы dnsproxy — мимо перехвата DNS
# телефона: dnsmasq раздачи и root ушли бы в тот же dnsproxy, тест 29.10 —
# «оператор молчит» при живом операторе). Молчат все — сети нет вовсе
# (метро 29.10: откат каждые ~2 мин, 3 перезапуска dnsproxy, потом ответы
# оператора). Белые списки: оператор отвечает -> откат, как раньше.
# 0 = «оператор мёртв»; только напрямую, адресов не нашли — 1 (откат как раньше).
DNS_OP_CACHE=""        # «WAN|адреса» — dumpsys тяжёлый: пока оператор отвечает
dns_operator_dead() {
    local w s old="" ms="$DNS_PROBE_LAST_MS" r=1
    [ "$DNS_STATE_MODE" != "vpn" ] || return 1
    w="$LAST_WAN_IFACE"; [ -n "$w" ] || return 1
    # "|" в кавычках: в mksh голый | в шаблоне — «или», кэш не срабатывал никогда
    [ "${DNS_OP_CACHE%%"|"*}" = "$w" ] && old="${DNS_OP_CACHE#*"|"}"
    for s in $old; do
        dnsproxy_probe "$s"; r=$?
        [ "$r" = 1 ] || break
    done
    if [ "$r" = 1 ]; then
        # нет в кэше или из кэша молчат: адреса могли смениться при том же WAN
        # (другая точка на wlan0, переподключение мобильной) — старый адрес
        # роутера молчал бы, и при живом операторе откат не делался бы
        # с таймаутом, как в get_vpn_dns: dumpsys мог повесить цикл (ревью PR #19)
        s=$($TIMEOUT_CMD sh -c "dumpsys connectivity 2>/dev/null" | grep -oE "InterfaceName: [^ ]+|DnsAddresses: \[[^]]*\]" | \
            awk -v w="$w" '$0 == "InterfaceName: " w {f = 1; next} f && /^DnsAddresses/ {print; exit} /^InterfaceName/ {f = 0}' | \
            grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | head -2 | tr '\n' ' ')
        if [ -z "$s" ]; then DNS_OP_CACHE=""; DNS_PROBE_LAST_MS="$ms"; return 1; fi
        DNS_OP_CACHE="$w|$s"
        if [ "$s" != "$old" ]; then
            for s in $s; do
                dnsproxy_probe "$s"; r=$?
                [ "$r" = 1 ] || break
            done
        fi
    fi
    DNS_PROBE_LAST_MS="$ms"
    [ "$r" = 1 ]
}

dns_hosts_of() { echo $* | sed -E 's#[a-z0-9]+://([^/: ]+)[^ ]*#\1#g'; }

# DoH молчит, а телефон на слабом Wi-Fi (25.12, 2,4 ГГц, сигнал −65…−69): пинг до роутера 1,5 с или потери 33–66 %,
# DNS роутера при этом изредка отвечал — «сети нет» не срабатывало, и за минуту модуль перебрал Google, Cloudflare и Quad9
# и ушёл к оператору. Другой сервер тут не поможет: 0 = теряется ещё до роутера, DNS не трогаем (как «сети нет»).
# Роутер не ответил ни на один пинг — может, он вообще не отвечает: не знаем, 1. Дольше 3 мин не ждём (вдруг при
# плохом Wi-Fi закрыт и сам DoH) — дальше как обычно, пока DoH хоть раз не ответит. Около 3 с, только когда DoH уже молчит
dns_wifi_hold() {   # причина
    local rt dev gw out loss rtt now
    now=$(date +%s)
    if [ "$DNS_STATE_MODE" != "vpn" ]; then
        rt=$($ip route get 1.1.1.1 2>/dev/null | head -n 1)
        case "$rt" in
            *" via "*" dev wlan"*)
                gw="${rt#* via }"; gw="${gw%% *}"; dev="${rt#* dev }"; dev="${dev%% *}"
                [ "$DNS_WIFI_KEY" = "$dev|$gw" ] || { DNS_WIFI_KEY="$dev|$gw"; DNS_WIFI_TS=0; }
                if [ "$DNS_WIFI_TS" = 0 ] || [ $((now - DNS_WIFI_TS)) -lt 180 ]; then
                    out=$(ping -c 10 -i 0.2 -w 3 -I "$dev" "$gw" 2>/dev/null)
                    loss=$(printf '%s\n' "$out" | sed -n 's/.*[ ,]\([0-9][0-9]*\)[.0-9]*% packet loss.*/\1/p')
                    rtt=$(printf '%s\n' "$out" | sed -n '/min\/avg/s/.*= *[0-9.]*\/\([0-9]*\).*/\1/p')
                    if [ -n "$loss" ] && [ "$loss" -lt 100 ] && { [ "$loss" -ge 30 ] || [ "${rtt:-0}" -ge 400 ]; }; then
                        [ "$DNS_WIFI_TS" != 0 ] || DNS_WIFI_TS=$now
                        DNS_NONET=1; DNS_NONET_TS=$now
                        if [ "$DNS_WIFI_BAD" != 1 ]; then
                            log "Слабый Wi-Fi: до роутера $gw теряется ${loss}% пакетов, пинг ${rtt:-?} мс — DoH молчит из-за этого ($1), DNS не трогаю"
                            DNS_WIFI_BAD=1; phone_status_refresh
                        fi
                        return 0
                    fi
                fi ;;
        esac
    fi
    [ "$DNS_WIFI_BAD" = 1 ] && { DNS_WIFI_BAD=0; phone_status_refresh; }
    return 1
}
# DoH ответил — ожидание сначала
dns_wifi_ok() {
    DNS_WIFI_TS=0
    [ "$DNS_WIFI_BAD" = 1 ] || return 0
    DNS_WIFI_BAD=0; phone_status_refresh
}

dns_try_alt() {     # 0 = перешли на запасной DoH и он отвечает
    local why="$1" cur="$DNS_ALT_UPS" cands c t i j=0 n=0 st ok="" now t0 pids="" d="/data/local/tmp/vpn_tether_alt.$$"
    [ -n "$DNS_FALLBACKS$DNS_GEO_UPSTREAMS" ] || return 1
    case "$DNSPROXY_SIG" in "direct-doh|"*) ;; *) return 1 ;; esac
    # основным — только один запасной: несколько -u dnsproxy опрашивает по
    # очереди, и часть ответов пришла бы от Google без "разблокирующих" адресов.
    # Кандидаты — запасные, которых нет среди основных (выбран zapret.moe
    # основным — запасной не он же) и кроме текущего: уже на запасном и он
    # замолчал — следующий, а не сразу к оператору.
    # Первый живой по списку: раньше брали только первый, и если он лежал — сразу
    # к оператору (08.11 16:24: not-a-dns молчал 75 с, первым запасным стоял
    # мёртвый dns.geohide.ru:444, а живой zapret.moe — четвёртым). Кандидатов
    # проверяем curl-ом параллельно и ждём, пока не станет известен первый
    # живой по порядку (до ~5 с). Не поднялся на нём dnsproxy — следующий
    # живой по curl (к этому времени проверки закончились), не больше двух
    # попыток. Не ответил никто — dnsproxy не трогаем, проверка снова в следующем круге отката
    # (раз в ~40 с; 35 с — чтобы не в быстрой перепроверке после смены сети).
    # за обычными запасными — гео-DoH (17.11): молчат все обычные (ограничения сети) — у них больше шансов, чем
    # у оператора, даже с их прокси для Google. Гео-DoH из DNS_FALLBACKS — тоже здесь, после обычных (18.11)
    cands=$(for c in $(dns_not_geo $DNS_FALLBACKS) $DNS_GEO_UPSTREAMS; do case " $DNS_UPSTREAMS $cur " in *" $c "*) ;; *) echo "$c" ;; esac; done | awk '!s[$0]++')
    [ -n "$cands" ] || return 1
    now=$(date +%s)
    if [ $((now - DNS_ALT_SCAN_DEAD)) -ge 35 ] && command -v curl >/dev/null 2>&1; then
        rm -f "$d".*
        i=0
        for c in $cands; do
            i=$((i + 1))
            # DoT/DoQ (tls://, quic://) curl-ом не проверить — «жив», решит проба dnsproxy
            ( case "$c" in https://*) dns_doh_alive "$c" any ;; esac && : > "$d.$i.y" || : > "$d.$i.n" ) &
            pids="$pids $!"
        done
        t0=$(uptime_ms)
        while :; do
            i=0; st=dead
            for c in $cands; do
                i=$((i + 1))
                if [ -e "$d.$i.y" ]; then ok="$c"; j=$i; st=done; break; fi
                [ -e "$d.$i.n" ] || { st=wait; break; }
            done
            [ "$st" = wait ] || break
            [ $(( $(uptime_ms) - t0 )) -ge 5000 ] && break
            sleep 0.1
        done
        # вышло время, а кто-то раньше по списку ещё висит (su + curl -m 4) — первый
        # уже ответивший живой, где бы он ни стоял
        i=0
        [ -n "$ok" ] || for c in $cands; do
            i=$((i + 1))
            [ -e "$d.$i.y" ] && { ok="$c"; j=$i; break; }
        done
        [ -n "$ok" ] || DNS_ALT_SCAN_DEAD=$now
    fi
    # Вслепую первый по списку — только когда проверить нечем. Раньше — и когда curl живых не нашёл: 30.12 в волну YOTA
    # за 8 мин 6 таких походов на cloudflare-dns.com, все зря — 12 перезапусков dnsproxy, и к оператору на ~8 с позже
    [ -n "$ok" ] || command -v curl >/dev/null 2>&1 || for c in $cands; do ok="$c"; break; done
    while [ -n "$ok" ] && [ "$n" -lt 2 ]; do
        n=$((n + 1))
        # до dnsproxy_start: по нему он собирает фолбэки запасного
        DNS_ALT_UPS="$ok"
        if dnsproxy_start "direct-doh" "$ok" && dnsproxy_probe_cold; then
            local keep="" hold="$DNS_ALT_HOLD" early=0
            dns_alt_reap $pids; rm -f "$d".*
            now=$(date +%s)
            for t in $DNS_ALT_TRIPS; do [ $((now - t)) -lt 1800 ] && keep="$keep $t"; done
            # DoH через обход, а обход ещё не поднят (запуск демона: DNS настраивается раньше nfqws, 18.11 22:23:41
            # против 22:23:48) — основной проверяли без обхода. Не «поездка», и проверить снова — через минуту
            # только «ещё запускается» (off — до первого запуска или пересборки, starting): упал, нет NFQUEUE, пауза
            # белых списков (fail, nokernel, wl) — надолго, там обычная защита от дёргающегося основного (ревью 18.11)
            if [ "$DNS_VIA_ZAPRET" = 1 ] && [ "$ZAPRET_ENABLE" = 1 ]; then
                case "$ZAPRET_STATE" in off|starting) early=1 ;; esac
            fi
            # сеть сменилась меньше минуты назад — новая точка первые секунды почти не возит (03.12 Wi-Fi Altai: основной
            # молчал 10 с, MASQUE поднимался 34 с, и DNS на 30 мин уходил на запасной): основной не виноват — так же
            [ "$early" = 0 ] && [ $((now - DNS_ROUTE_CHANGED_TS)) -lt 60 ] && early=2
            # уход с основного — «поездка»; смена одного запасного на другой — нет:
            # иначе основной считался бы «дёргающимся» и ждал 30 мин вместо 10
            [ -n "$cur" ] || [ "$early" != 0 ] || keep="$keep $now"
            DNS_ALT_TRIPS="$keep"
            [ "$(echo $DNS_ALT_TRIPS | wc -w)" -ge 2 ] && hold="$DNS_ALT_HOLD_FLAP"
            log "WARNING: DoH-апстрим не отвечает ($why) — DNS через запасные DoH ($(dns_hosts_of $ok)); на $(dns_hosts_of $DNS_UPSTREAMS) вернусь не раньше чем через $(case "$early" in (1) echo '1 мин (обход DoH ещё не поднят — проверю через него)' ;; (2) echo '1 мин (сеть только что сменилась)' ;; (*) echo "$((hold / 60)) мин" ;; esac)$([ "$early" = 0 ] && [ "$hold" = "$DNS_ALT_HOLD_FLAP" ] && echo ' (он дёргается)')"
            DNS_ALT_LAST=$now
            DNS_ALT_SINCE=$now
            [ "$early" != 0 ] && DNS_ALT_SINCE=$((now - hold + 60))
            # молчит Google DoH — что именно у Google молчит (yt_google_probe: HTTPS / QUIC / HTTP / Яндекс)
            case " $DNS_UPSTREAMS " in *dns.google*) yt_google_probe "DoH dns.google молчит" ;; esac
            DNS_ALT_OKS=0
            phone_status_refresh
            return 0
        fi
        # следующий живой по curl после него (без проверки curl-ом j=0 — некого)
        ok=""; i=0
        [ "$j" -gt 0 ] && for c in $cands; do
            i=$((i + 1))
            [ "$i" -gt "$j" ] && [ -e "$d.$i.y" ] && { ok="$c"; j=$i; break; }
        done
    done
    dns_alt_reap $pids; rm -f "$d".*
    # curl их видел, а dnsproxy на них не поднялся (фронтенд жив, DoH нет) — тоже
    # пропускаем круг отката-другой: иначе каждый раз снова проверка и два запуска
    # (было 5 мин, но тогда в паузе пробовали первого вслепую; теперь — никого, и 5 мин у оператора — много)
    [ -n "$pids" ] && [ "$n" -gt 0 ] && DNS_ALT_SCAN_DEAD=$((now + 60))
    # запасные тоже молчат — обратно на основной, дальше откат к оператору
    DNS_ALT_UPS=""
    dnsproxy_start "direct-doh" $DNS_UPSTREAMS
    return 1
}

# Недождавшиеся проверки запасных — не нужны: их curl доработает сам (-m 4).
# -9, как в yt_dead_off: TERM подоболочке «( … ) &» доходит до trap демона ->
# cleanup_on_exit (правила, dnsproxy, WARP сняты, а демон работает дальше)
dns_alt_reap() {
    local p
    for p in "$@"; do yt_bg_alive "$p" && kill -9 "$p" 2>/dev/null; done
}

# DoH-сервер отвечает? Напрямую curl-ом, от группы dnsproxy (мимо AdGuard).
# dns_doh_alive <url> [any]; any — жив при любом ответе HTTP (TLS с этим именем
# прошёл, сервер на месте): для выбора запасного, geohide.ru по HTTP/1.1 даёт
# 503, а dnsproxy (HTTP/2) отвечает (30.10) — решит проба dnsproxy.
dns_doh_alive() {
    local u="$1" code
    # проверить нечем (не https / нет curl) — «не жив»: запасной работает, а
    # «жив» гонял бы на мёртвый основной раз в ~30 мин (сценарное ревью)
    case "$u" in https://*) ;; *) return 1 ;; esac
    command -v curl >/dev/null 2>&1 || return 1
    case "$u" in *\?*) u="$u&" ;; *) u="$u?" ;; esac
    u="${u}dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE"
    # /apex — с Android 10; на 8.1 (MT6580) его нет, и curl не проверил бы сертификат
    local ca=/apex/com.android.conscrypt/cacerts
    [ -d "$ca" ] || ca=/system/etc/security/cacerts
    # --no-alpn: curl без HTTP/2, а серверы только с HTTP/2 с ALPN «http/1.1»
    # рвут TLS (DNS4EU) — без ALPN пускают. Жив: 200; 505 (Quad9: HTTP/1.1 не
    # поддерживает) и «HTTP/0.9» (DNS4EU: сразу кадры HTTP/2) — TLS с этим именем
    # прошёл, сервер на месте. Подмена ТСПУ и тишина TLS не проходят (02.11, 13T)
    if [ "$DNSPROXY_SU_G" = "1" ]; then
        code=$($SUG_CMD "$DNSPROXY_GID" -c "$CURL_BIN -s -o /dev/null -m 4 --no-alpn --capath $ca -H 'accept: application/dns-message' -w '%{http_code} %{errormsg}' '$u'" 2>/dev/null)
    else
        code=$(curl -s -o /dev/null -m 4 --no-alpn --capath $ca -H 'accept: application/dns-message' -w '%{http_code} %{errormsg}' "$u" 2>/dev/null)
    fi
    case "$code" in 200*|505*|*"HTTP/0.9"*) return 0 ;; esac
    [ "$2" = "any" ] && case "$code" in ""|000*) ;; *) return 0 ;; esac
    return 1
}

# Основной DoH отвечает? (первый из DNS_UPSTREAMS)
dns_primary_alive() {
    set -- $DNS_UPSTREAMS
    # dns.google — хватит любого из двух адресов (dns_ups_args)
    if [ "$*" = "$DNS_G_URL" ]; then dns_doh_alive https://8.8.8.8/dns-query || dns_doh_alive https://8.8.4.4/dns-query; return; fi
    dns_doh_alive "$1"
}

# Гео-DoH отвечает? Не example.com, а имя из гео-списка (по кругу, раз в минуту другое), и живой — только если в
# ответе есть записи (ANCOUNT, байты 6–7 заголовка DNS > 0). 19.11 YOTA ~17:25–17:31 fuckingspeedtest отдавал
# example.com и chatgpt.com, а Gemini, Grok, Spotify, Notion, JetBrains молчали — для «example.com и любой ответ
# HTTP» он был жив. По размеру ответа не судить: NXDOMAIN с SOA тоже длиннее запроса. Запросы готовые (A, без
# EDNS, base64url): gemini.google.com, open.spotify.com, www.notion.so, grok.com, chatgpt.com. Ответ не 200
# (geohide по HTTP/1.1 — 503, а через dnsproxy работает) — записи так не проверить: жив, как у dns_doh_alive any.
# dns_geo_alive <url> [сдвиг] — сдвиг: другое имя для повторной проверки в ту же минуту
DNS_GEO_PROBES="AAABAAABAAAAAAAABmdlbWluaQZnb29nbGUDY29tAAABAAE AAABAAABAAAAAAAABG9wZW4Hc3BvdGlmeQNjb20AAAEAAQ AAABAAABAAAAAAAAA3d3dwZub3Rpb24Cc28AAAEAAQ AAABAAABAAAAAAAABGdyb2sDY29tAAABAAE AAABAAABAAAAAAAAB2NoYXRncHQDY29tAAABAAE"
dns_geo_alive() {
    local u="$1" k="${2:-0}" p code n r
    case "$u" in https://*) ;; *) return 1 ;; esac
    command -v curl >/dev/null 2>&1 || return 1
    set -- $DNS_GEO_PROBES
    n=$(( ($(date +%s) / 60 + k) % $# + 1 )); eval "p=\${$n}"
    case "$u" in *\?*) u="$u&" ;; *) u="$u?" ;; esac
    u="${u}dns=$p"
    local ca=/apex/com.android.conscrypt/cacerts
    [ -d "$ca" ] || ca=/system/etc/security/cacerts
    # ответ и код HTTP (-w — в конце, 3 цифры) одним потоком байтов через od, без файла в /data/local/tmp
    if [ "$DNSPROXY_SU_G" = "1" ]; then
        r=$($SUG_CMD "$DNSPROXY_GID" -c "$CURL_BIN -s -m 4 --no-alpn --capath $ca -H 'accept: application/dns-message' -w '%{http_code}' '$u' | od -An -tu1 -v" 2>/dev/null)
    else
        r=$(curl -s -m 4 --no-alpn --capath $ca -H 'accept: application/dns-message' -w '%{http_code}' "$u" 2>/dev/null | od -An -tu1 -v 2>/dev/null)
    fi
    set -- $r
    [ $# -ge 3 ] || return 1
    eval "code=\$(( (\${$(($# - 2))} - 48) * 100 + (\${$(($# - 1))} - 48) * 10 + \${$#} - 48 ))"
    case "$code" in
        # заголовок DNS 12 байт + 3 цифры кода; записей в ответе (ANCOUNT) — байты 7 и 8
        200) [ $# -ge 15 ] && [ $(( $7 * 256 + $8 )) -gt 0 ] ;;
        0) return 1 ;;
        *) return 0 ;;
    esac
}

# ============================================================================
# Гео-DoH (17.11): имена гео-списка (dns/geo.txt + DNS_GEO_DOMAINS) dnsproxy спрашивает у одного гео-DoH —
# DNS_GEO_ACT, первого живого из DNS_GEO_UPSTREAMS, — остальные у основного (dnsproxy_start, строка
# «[/имена/]адрес», как у Meta). Раньше гео-DoH отвечал на всё и подменял не только ИИ.
# ============================================================================
dns_geo_names() {   # -> имена через «/»
    { [ -f "$DNS_GEO_LIST" ] && grep -v '^#' "$DNS_GEO_LIST"
      [ "$DNS_GEO_AUTO" = 1 ] && [ -s "$DNS_GEO_AUTO_FILE" ] && grep -v '^#' "$DNS_GEO_AUTO_FILE"
      for u in $DNS_GEO_DOMAINS; do echo "$u"; done; } | \
        awk 'NF && !s[$1]++ { printf "%s%s", (n++ ? "/" : ""), $1 }'
}
# Первый живой гео-DoH по порядку (dns_geo_alive: записи в ответе на имя из гео-списка), как dns_try_alt: curl-ом
# параллельно, до ~5 с; кого ждать дольше — первый уже ответивший. dns_first_alive "<кроме, через пробел>" <адреса...> -> адрес или пусто
dns_first_alive() {
    local skip="$1" c i st ok="" t0 pids="" d="/data/local/tmp/vpn_tether_geo.$$"
    shift
    command -v curl >/dev/null 2>&1 || return 0
    rm -f "$d".*
    i=0
    for c in "$@"; do
        i=$((i + 1)); case " $skip " in *" $c "*) continue ;; esac
        # вывод — мимо: иначе $(...) ждал бы и недождавшиеся curl
        ( dns_geo_alive "$c" && : > "$d.$i.y" || : > "$d.$i.n" ) >/dev/null 2>&1 &
        pids="$pids $!"
    done
    t0=$(uptime_ms)
    while :; do
        i=0; st=dead
        for c in "$@"; do
            i=$((i + 1)); case " $skip " in *" $c "*) continue ;; esac
            [ -e "$d.$i.y" ] && { ok="$c"; st=done; break; }
            [ -e "$d.$i.n" ] || { st=wait; break; }
        done
        [ "$st" = wait ] || break
        [ $(( $(uptime_ms) - t0 )) -ge 5000 ] && break
        sleep 0.1
    done
    i=0
    [ -n "$ok" ] || for c in "$@"; do i=$((i + 1)); [ -e "$d.$i.y" ] && { ok="$c"; break; }; done
    dns_alt_reap $pids; rm -f "$d".*
    echo "$ok"
}
# Адреса chatgpt.com (IPv4, через пробел) у DoH — запрос RFC 8484 от группы dnsproxy; записи A — «0 1 0 1» (тип, класс),
# TTL, «0 4», адрес. dns_doh_chatgpt <адрес DoH> [готовый запрос другого имени]
dns_doh_chatgpt() {
    local u="$1" ca run="sh -c"
    case "$u" in *\?*) u="$u&" ;; *) u="$u?" ;; esac
    ca=/apex/com.android.conscrypt/cacerts; [ -d "$ca" ] || ca=/system/etc/security/cacerts
    [ "$DNSPROXY_SU_G" = "1" ] && run="$SUG_CMD $DNSPROXY_GID -c"
    $run "$CURL_BIN -s -m 5 --no-alpn --capath $ca -H 'accept: application/dns-message' '${u}dns=${2:-AAABAAABAAAAAAAAB2NoYXRncHQDY29tAAABAAE}'" 2>/dev/null | \
        od -An -tu1 | tr -s ' \n' '  ' | \
        awk '{ for (k = 13; k + 13 <= NF; k++) if ($k == 0 && $(k+1) == 1 && $(k+2) == 0 && $(k+3) == 1 && $(k+8) == 0 && $(k+9) == 4) printf "%s%d.%d.%d.%d", (n++ ? " " : ""), $(k+10), $(k+11), $(k+12), $(k+13) }'
}
# Гео-DoH открывает ИИ? (17.11, шаг 3: zapret.moe отвечал, а ИИ через него молчали.) Спрашиваем у него chatgpt.com:
# адрес тот же, что у Google (эталон: настоящие адреса — Cloudflare, 17.11 это 8.6.112.5 и 8.47.69.5, вне «обычных»
# 104.16/13 и 172.64/13; Google не ответил — по этим диапазонам) — прокси для ИИ у него нет. Адрес прокси — HTTPS к
# нему с этим именем: любой ответ HTTP (и 403 Cloudflare: curl-ом ChatGPT через любой прокси — 403, 08.11) — прокси
# жив, тишина — нет. Gemini так не проверить: «регион не поддерживается» Google отдаёт обычной страницей.
# dns_geo_ai_ok <адрес DoH> -> 0 открывает, 1 нет, 2 не знаю (проверить нечем, DoH не ответил)
dns_geo_ai_ok() {
    local ips ref ip code run="sh -c"
    case "$1" in https://*) ;; *) return 2 ;; esac
    [ -n "$CURL_BIN" ] && command -v od >/dev/null 2>&1 || return 2
    [ "$DNSPROXY_SU_G" = "1" ] && run="$SUG_CMD $DNSPROXY_GID -c"
    # гео-DoH не ответил — не «нет», а «не знаю»: его молчание ловит проверка живости. 17.11 MT6580 (загрузка ~10):
    # запрос DoH 8–9 с, и «нет» по тайм-ауту за час выключило бы весь гео
    ips=$(dns_doh_chatgpt "$1")
    [ -n "$ips" ] || return 2
    ref=$(dns_doh_chatgpt https://dns.google/dns-query)
    for ip in $ips; do case " $ref " in *" $ip "*) return 1 ;; esac; done
    ip=${ips%% *}
    case "$ip" in 104.1[6-9].*|104.2[0-3].*|172.6[4-9].*|172.7[01].*|8.6.112.*|8.47.69.*|0.*|127.*) return 1 ;; esac
    code=$($run "$CURL_BIN -sk -o /dev/null -m 10 --resolve chatgpt.com:443:$ip -w '%{http_code}' https://chatgpt.com/" 2>/dev/null)
    case "$code" in ''|000*) return 1 ;; esac
    return 0
}
# Gemini через этот гео-DoH — страница или капча? 24.12: через прокси zapret.moe, bezmezhau, pereval и dagami Google
# отдавал 302 на google.com/sorry (капча: с адреса прокси слишком много запросов), через semqka и magicdns — страницу, а
# модуль считал живыми все. dns_geo_gemini <адрес DoH> -> 0 страница через прокси, 1 капча, 2 не знаю или прокси нет
dns_geo_gemini() {
    local ip r run="sh -c"
    case "$1" in https://*) ;; *) return 2 ;; esac
    [ -n "$CURL_BIN" ] || return 2
    [ "$DNSPROXY_SU_G" = "1" ] && run="$SUG_CMD $DNSPROXY_GID -c"
    ip=$(dns_doh_chatgpt "$1" AAABAAABAAAAAAAABmdlbWluaQZnb29nbGUDY29tAAABAAE); ip=${ip%% *}
    case "$ip" in ''|0.*|127.*) return 2 ;; esac
    # настоящий адрес Google — прокси для Gemini у него нет
    awk -F/ -v ip="$ip" 'function n(a, p) { split(a, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
        BEGIN { x = n(ip) } /^[0-9]/ { s = 2 ^ (32 - $2); if (int(x / s) == int(n($1) / s)) { f = 1; exit } } END { exit f ? 0 : 1 }' \
        "$MODULE_DIR/zapret/google-ipv4.txt" 2>/dev/null && return 2
    r=$($run "$CURL_BIN -sk -o /dev/null -m 8 --resolve gemini.google.com:443:$ip -A 'Mozilla/5.0 (Linux; Android 15) Chrome/140 Mobile' -w '%{http_code} %{redirect_url}' https://gemini.google.com/app" 2>/dev/null)
    case "$r" in ''|000*) return 2 ;; *google.com/sorry*) return 1 ;; esac
    return 0
}
# Раскладка «сервис → гео-DoH, у которого для него есть прокси» (24.12, dns/geolist.sh map): годна, пока собрана для этого
# же списка серверов. Имена без раскладки (свои, прокси ни у кого, раскладки ещё нет) — у DNS_GEO_ACT, как раньше все
dns_geo_map_valid() {
    [ -s "$DNS_GEO_MAP_FILE" ] && [ "$(sed -n '2s/^# ups //p' "$DNS_GEO_MAP_FILE" 2>/dev/null)" = "$(echo $DNS_GEO_UPSTREAMS)" ]
}
dns_geo_lines() {   # <адрес для остальных> -> строки «[/имена/]адрес» для dnsproxy
    { dns_geo_map_valid && grep -v '^[#-]' "$DNS_GEO_MAP_FILE" | sed 's/^/M|/'; dns_geo_names | tr '/' '\n'; } | \
        awk -F'|' -v act="$1" '$1 == "M" { n = split($5, a, " "); for (i = 1; i <= n; i++) o[a[i]] = $2; next }
            $1 != "" { u = ($1 in o) ? o[$1] : act; if (!(u in l)) k[++c] = u; l[u] = l[u] "/" $1 }
            END { for (i = 1; i <= c; i++) printf "[%s/]%s\n", l[k[i]], k[i] }'
}
# Сервер из раскладки даёт свои сервисы? Каждый раз другой сервис: адрес у этого DoH и любой ответ сайта через него.
# dns_geo_srv_ok <адрес DoH>
dns_geo_srv_ok() {
    local l ip r run="sh -c"
    [ "$DNSPROXY_SU_G" = "1" ] && run="$SUG_CMD $DNSPROXY_GID -c"
    l=$(awk -F'|' -v u="$1" -v k="$(($(date +%s) / 60))" '$1 == u { a[n++] = $2 " " $3 } END { if (n) print a[k % n] }' "$DNS_GEO_MAP_FILE" 2>/dev/null)
    [ -n "$l" ] || return 0
    ip=$(dns_doh_chatgpt "$1" "${l#* }"); ip=${ip%% *}; l=${l%% *}
    [ -n "$ip" ] || return 1
    r=$($run "$CURL_BIN -sk -o /dev/null -m 8 --resolve $l:443:$ip -w '%{http_code}' https://$l/cdn-cgi/trace" 2>/dev/null)
    case "$r" in ''|000*) return 1 ;; esac
    return 0
}
# В фоне: сервисы замолчавшего сервера (или один сервис) — на другие. Новый файл подхватит dns_geo_auto_check.
# Через 3 ч (переезжал один Gemini — через сутки) — раскладка целиком: сервер мог ожить. Уже назначенный срок не
# отодвигаем: капча у всех серверов звала бы сюда раз в 30 мин, и суточный сбор не наступил бы никогда (ревью 24.12)
dns_geo_redo() {   # адрес [сервис]
    local t w=10800
    t=$(date +%s); DNS_GEO_MNEXT=$((t + 300)); [ -n "$2" ] && w=86400
    { [ "$DNS_GEO_REMAP" = 0 ] || [ "$DNS_GEO_REMAP" -gt $((t + w)) ]; } && DNS_GEO_REMAP=$((t + w))
    [ "$DNS_GEO_AUTO_NEXT" -gt "$DNS_GEO_REMAP" ] && DNS_GEO_AUTO_NEXT=$DNS_GEO_REMAP
    ( r=$(VT_GEO_SITE="$DNS_GEO_AUTO" /system/bin/sh "$MODULE_DIR/dns/geolist.sh" redo "$(echo $DNS_GEO_UPSTREAMS)" "$1" "$2" 2>/dev/null | tail -n 1)
      case "$r" in
          OK*) log "DNS: раскладка гео-DoH без $(dns_hosts_of $1)${2:+ для $2}: прокси есть для ${r#OK } сервисов" ;;
          *)   log "DNS: раскладка гео-DoH не изменилась (${r#ERR })" ;;
      esac ) >/dev/null 2>&1 &
}
# Из цикла: серверы раскладки по одному в минуту, только при запросах DNS (как dns_geo_check). Не дал сервис 3 проверки
# подряд — его сервисы на другие, остальные не трогаем. Раз в 30 мин и сразу после смены DNS_GEO_ACT — ChatGPT (сервер жив,
# но даёт настоящий адрес или прокси молчит: любой ответ сайта этого не видит — уходят все его сервисы) и капча Gemini
# (уходит только Gemini); то и другое — два раза подряд
dns_geo_map_check() {
    local now act u
    [ "$DNS_GEO_OFF" != 1 ] && [ -s "$DNS_GEO_FILE" ] && [ "$DNS_DEGRADED" = 0 ] && [ "$DNS_NONET" != 1 ] && [ -n "$CURL_BIN" ] || return 0
    now=$(date +%s)
    [ "$now" -ge "$DNS_GEO_MNEXT" ] && [ $((now - DNS_ROUTE_CHANGED_TS)) -ge 60 ] && [ $((now - ${DNS_NONET_TS:-0})) -ge 60 ] || return 0
    case "$DNSPROXY_SIG" in "direct-doh|"*|"vpn-geo|"*) ;; *) return 0 ;; esac
    dnsproxy_alive && dns_geo_map_valid || return 0
    act=$(dns_activity)
    [ "$act" = "$DNS_GEO_MSEEN" ] && [ -z "$DNS_GEO_MFAIL_U" ] && return 0
    DNS_GEO_MSEEN="$act"; DNS_GEO_MNEXT=$((now + 60))
    if [ -z "$DNS_GEO_MFAIL_U" ] && [ $((now - DNS_GEO_GEM_LAST)) -ge 1800 ]; then
        DNS_GEO_GEM_LAST=$now
        u=$(sed -n 's/|chatgpt\.com|.*//p' "$DNS_GEO_MAP_FILE")
        dns_geo_ai_ok "$u"
        if [ $? = 1 ] && ! dns_operator_dead; then
            dns_geo_ai_ok "$u"
            if [ $? = 1 ]; then
                log "WARNING: DNS: через гео-DoH $(dns_hosts_of $u) не открывается ChatGPT — перевожу его сервисы на другие"
                dns_geo_redo "$u"
                return 0
            fi
        fi
        u=$(sed -n 's/|gemini\.google\.com|.*//p' "$DNS_GEO_MAP_FILE")
        dns_geo_gemini "$u"; [ $? = 1 ] || return 0
        dns_geo_gemini "$u"; [ $? = 1 ] || return 0
        log "DNS: через гео-DoH $(dns_hosts_of $u) Gemini просит капчу — ищу для него другой"
        dns_geo_redo "$u" gemini.google.com
        return 0
    fi
    u="$DNS_GEO_MFAIL_U"
    if [ -z "$u" ]; then
        set -- $(grep -v '^[#-]' "$DNS_GEO_MAP_FILE" | cut -d'|' -f1 | sort -u)
        [ $# -gt 0 ] || return 0
        DNS_GEO_MIDX=$((DNS_GEO_MIDX % $# + 1)); eval "u=\${$DNS_GEO_MIDX}"
    fi
    if dns_geo_srv_ok "$u"; then DNS_GEO_MFAIL_U=""; DNS_GEO_MFAILS=0; return 0; fi
    dns_operator_dead && return 0   # молчит связь, а не сервер
    DNS_GEO_MFAIL_U="$u"; DNS_GEO_MFAILS=$((DNS_GEO_MFAILS + 1))
    [ "$DNS_GEO_MFAILS" -ge 3 ] || return 0
    DNS_GEO_MFAIL_U=""; DNS_GEO_MFAILS=0
    log "WARNING: DNS: гео-DoH $(dns_hosts_of $u) не открывает свои сервисы — перевожу их на другие"
    dns_geo_redo "$u"
}
# Добавка к гео-списку с сайта (dns/geolist.sh): раз в сутки, в фоне; не вышло — через 6 ч. Записал её демон или кнопка
# WebUI — имена и раскладку подхватываем здесь: в строках dnsproxy другое — перезапуск. Зовётся раз в ~30 с
dns_geo_auto_check() {
    local now u a=0 m=0 w=600
    [ "$DNS_GEO_OFF" != 1 ] && [ -s "$DNS_GEO_FILE" ] && [ "$DNS_DEGRADED" = 0 ] && [ "$DNS_NONET" != 1 ] || return 0
    case "$DNSPROXY_SIG" in "direct-doh|"*|"vpn-geo|"*) ;; *) return 0 ;; esac
    if [ "$(dns_geo_lines "$DNS_GEO_ACT")" != "$(cat "$DNS_GEO_FILE" 2>/dev/null)" ]; then
        log "DNS: гео-имена: новый список или раскладка по серверам"
        dnsproxy_restart "гео-список" quiet; phone_status_refresh; return 0
    fi
    now=$(date +%s)
    [ "$DNS_GEO_AUTO" = 1 ] && [ -z "$(find "$DNS_GEO_AUTO_FILE" -mmin -1440 2>/dev/null)" ] && a=1
    # раскладки для этого списка серверов ещё нет — не ждать 10 мин; не собралась — через час
    if ! dns_geo_map_valid; then m=1; w=120
    elif [ -z "$(find "$DNS_GEO_MAP_FILE" -mmin -1440 2>/dev/null)" ] || { [ "$DNS_GEO_REMAP" -gt 0 ] && [ "$now" -ge "$DNS_GEO_REMAP" ]; }; then m=1; fi
    [ "$a$m" != 00 ] && [ "$now" -ge "$DNS_GEO_AUTO_NEXT" ] && [ $((now - DNS_ROUTE_CHANGED_TS)) -ge "$w" ] || return 0
    DNS_GEO_AUTO_NEXT=$((now + (w == 120 ? 3600 : 21600))); DNS_GEO_REMAP=0
    ( u=$(VT_GEO_SITE="$DNS_GEO_AUTO" /system/bin/sh "$MODULE_DIR/dns/geolist.sh" daily "$(echo $DNS_GEO_UPSTREAMS)" "$a" 2>/dev/null)
      if [ "$a" = 1 ]; then
          m=$(echo "$u" | head -n 1)
          case "$m" in
              OK*) m=${m#OK }; log "DNS: гео-список с сайта zapret.moe проверен: к списку модуля добавлено имён ${m%%"|"*}" ;;
              *)   log "DNS: гео-список с сайта не взят (${m#ERR }) — остаётся прежний, повтор через 6 ч" ;;
          esac
      fi
      m=$(echo "$u" | tail -n 1)
      case "$m" in
          OK*) m=${m#OK }; log "DNS: раскладка по гео-DoH: прокси есть для ${m%%"|"*} сервисов из ${m#*"|"}" ;;
          *)   log "DNS: раскладка по гео-DoH не собрана (${m#ERR }) — остаётся прежняя" ;;
      esac ) >/dev/null 2>&1 &
}
# Из цикла: гео-DoH отвечает? Раз в DNS_GEO_CHECK, только при запросах DNS (батарея, как dns_health) и
# пока гео-строка нужна (без VPN или DNS_VPN=geo). Жив — любой ответ HTTP, как при выборе запасного: geohide по
# HTTP/1.1 даёт 503, а dnsproxy (HTTP/2) отвечает. Не ответил — следующий живой; первые 10 мин после
# переключения — только после 3 проверок подряд (17.11 MT6580: zapret.moe и bezmezhau по ~4 с, гео менялся раз в
# 2 мин). Раз в 5 мин — открывает ли ИИ (dns_geo_ai_ok; до 21.12 раз в 10: прокси zapret.moe молчал ~3–5 мин при
# живом DoH); не открывает — час его не берём (DNS_GEO_BAD). На запасном — раз в 30 мин проба вернуться к первому. Молчат все — гео-имена в основной (DNS_GEO_OFF), раз в 5 мин
dns_geo_check() {
    local now act ok first bad e r why="" ai=0 was=0
    [ -n "$DNS_GEO_UPSTREAMS" ] && [ "$DNS_DEGRADED" = 0 ] || return 0
    case "$DNSPROXY_SIG" in "direct-doh|"*|"vpn-geo|"*) ;; *) return 0 ;; esac
    [ "$DNS_GEO_OFF" = 1 ] || [ -s "$DNS_GEO_FILE" ] || return 0
    # сначала срок, процессы (dnsproxy_alive, счётчики) — потом: зовут каждый проход цикла (~2 с)
    now=$(date +%s)
    # минуту после старта и смены маршрута — нет: путь (и обход для DoH) ещё поднимается — 17.11 оба телефона в первые
    # 10–15 с «потеряли» zapret.moe, а он отвечал 200 за 0,5 с
    [ $((now - DNS_ROUTE_CHANGED_TS)) -ge 60 ] || return 0
    # «сети нет» (dns_health: молчат и DoH, и DNS оператора) и минуту после — ничего не решаем: молчит связь, а не
    # гео-DoH. 18.11 метро 09:30: проверка признала мёртвыми все гео-DoH и до 09:35 отправила ИИ в основной
    [ "$DNS_NONET" = 1 ] && return 0
    [ $((now - ${DNS_NONET_TS:-0})) -ge 60 ] || return 0
    if [ "$DNS_GEO_OFF" = 1 ]; then r=300; else r="$DNS_GEO_CHECK"; fi
    [ $((now - DNS_GEO_LAST)) -ge "$r" ] || return 0
    dnsproxy_alive || return 0
    act=$(dns_activity)
    [ "$act" = "$DNS_GEO_SEEN" ] && return 0
    DNS_GEO_SEEN="$act"; DNS_GEO_LAST=$now
    # не открывавшие ИИ — час мимо («адрес|время»)
    bad=""; e=""
    for r in $DNS_GEO_BAD; do [ $((now - ${r##*"|"})) -lt 3600 ] && { e="$e $r"; bad="$bad ${r%"|"*}"; }; done
    DNS_GEO_BAD="$e"
    set -- $DNS_GEO_UPSTREAMS; first="$1"
    if [ "$DNS_GEO_OFF" = 1 ]; then
        ok=$(dns_first_alive "$bad" $DNS_GEO_UPSTREAMS)
        [ -n "$ok" ] || return 0
        log "DNS: гео-DoH $(dns_hosts_of $ok) отвечает — гео-имена снова через него"
    # не ответил — сразу вторая проверка: одна медленная секунда — не повод (как у основного)
    elif dns_geo_alive "$DNS_GEO_ACT" || dns_geo_alive "$DNS_GEO_ACT" 1; then
        DNS_GEO_FAILS=0
        if [ $((now - DNS_GEO_AI_LAST)) -ge 300 ]; then
            DNS_GEO_AI_LAST=$now
            dns_geo_ai_ok "$DNS_GEO_ACT" || dns_geo_ai_ok "$DNS_GEO_ACT"; r=$?
            if [ "$r" = 1 ]; then
                why="отвечает, но ИИ через него не открываются (chatgpt.com)"; ai=1
                case " $bad " in *" $DNS_GEO_ACT "*) was=1 ;; esac
                DNS_GEO_BAD="$DNS_GEO_BAD $DNS_GEO_ACT|$now"; bad="$bad $DNS_GEO_ACT"; dns_geo_save
            fi
        fi
        if [ -z "$why" ]; then
            case " $bad " in *" $first "*) return 0 ;; esac
            [ "$DNS_GEO_ACT" != "$first" ] && [ $((now - DNS_GEO_SINCE)) -ge 1800 ] && dns_geo_alive "$first" || return 0
            ok="$first"
            log "DNS: первый гео-DoH $(dns_hosts_of $first) снова отвечает — гео-имена обратно через него"
        fi
    else
        # молчит и DNS оператора — молчит связь, а не гео-DoH: основная проверка (DNS_NONET) могла ещё не заметить
        # провал, а эта успела бы перебрать весь список и выключить гео-DoH (ревью 18.11)
        dns_operator_dead && return 0
        # «подряд» — не дальше 10 мин: проверки только при запросах DNS, и неудачи утром и вечером — не пара
        [ $((now - DNS_GEO_FAIL_TS)) -ge 600 ] && DNS_GEO_FAILS=0
        DNS_GEO_FAILS=$((DNS_GEO_FAILS + 1)); DNS_GEO_FAIL_TS=$now
        [ $((now - DNS_GEO_SINCE)) -lt 600 ] && [ "$DNS_GEO_FAILS" -lt 3 ] && return 0
        # и позже — не по одной неудаче: 19.11 YOTA fuckingspeedtest иногда отвечает дольше 4 с, и за утро гео
        # 5 раз уходил на запасной и через 30 мин возвращался (каждый раз перезапуск dnsproxy и пустой кэш)
        [ "$DNS_GEO_FAILS" -lt 2 ] && return 0
        why="не отвечает"
    fi
    if [ -n "$why" ]; then
        ok=$(dns_first_alive "$DNS_GEO_ACT $bad" $DNS_GEO_UPSTREAMS)
        if [ -n "$ok" ]; then
            log "WARNING: DNS: гео-DoH $(dns_hosts_of $DNS_GEO_ACT) $why — гео-имена через $(dns_hosts_of $ok)"
        elif [ "$ai" = 1 ]; then
            # ИИ через него нет, а замены нет — оставляем: Spotify, Notion и прочие из списка через него могут работать,
            # в основном они точно закрыты (ревью 17.11). В журнал — один раз, пока он в «плохих»
            [ "$was" = 1 ] || log "WARNING: DNS: гео-DoH $(dns_hosts_of $DNS_GEO_ACT) $why, других живых нет — оставляю его для остальных сервисов списка"
            return 0
        else
            log "WARNING: DNS: гео-DoH $(dns_hosts_of $DNS_GEO_ACT) $why, других живых нет — $([ "$DNS_GEO_STRICT" = 1 ] && echo "сервисам гео-списка (ИИ и др.) адресов не даю, пока гео-DoH не оживёт" || echo "гео-имена (ИИ и др.) пока через основной, настоящими адресами")"
            DNS_GEO_OFF=1; DNS_GEO_ACT=""; DNS_GEO_FAILS=0; rm -f "$DNS_GEO_FILE"; dns_geo_save
            dnsproxy_restart "гео-DoH" quiet
            phone_status_refresh
            return 0
        fi
    fi
    dns_geo_switch "$ok" "$now"
}
dns_geo_switch() {   # адрес время
    # новому — проверка ИИ на ближайшей проверке; прежнего с его сервисами по раскладке проверить сразу (dns_geo_map_check)
    [ -n "$DNS_GEO_ACT" ] && { DNS_GEO_MFAIL_U="$DNS_GEO_ACT"; DNS_GEO_MFAILS=2; DNS_GEO_MNEXT=0; DNS_GEO_GEM_LAST=0; }
    DNS_GEO_OFF=0; DNS_GEO_ACT="$1"; DNS_GEO_SINCE=$2; DNS_GEO_FAILS=0; DNS_GEO_AI_LAST=0; dns_geo_save
    dnsproxy_restart "гео-DoH" quiet
    phone_status_refresh
}
# Выбор гео-DoH и «не открывали ИИ» (DNS_GEO_BAD, у каждого время — час и так) — в файл: перезапуск демона брал
# первый по списку и забывал плохие (20.11: commonnet в 16:51 «ИИ не открываются», в 17:09 после перезапуска снова
# он). Строки: список DNS_GEO_UPSTREAMS, выбранный, плохие. Список поменяли (порядок в WebUI) — файл не в счёт
dns_geo_save() {
    printf '%s\n%s\n%s\n' "$(echo $DNS_GEO_UPSTREAMS)" "$DNS_GEO_ACT" "$(echo $DNS_GEO_BAD)" > "$DNS_GEO_STATE_FILE" 2>/dev/null
}
dns_geo_load() {
    local l="" a="" b=""
    [ -s "$DNS_GEO_STATE_FILE" ] || return 1
    { read -r l; read -r a; read -r b; } < "$DNS_GEO_STATE_FILE" 2>/dev/null
    [ "$l" = "$(echo $DNS_GEO_UPSTREAMS)" ] || return 1
    DNS_GEO_BAD="$b"
    # выбранный — из списка и не из плохих (у плохого срок мог выйти — тогда снова можно). 0 — восстановлен
    # пустой (все гео-DoH молчали) — не «восстановлен»: иначе гео-строки нет, а dns_geo_check без неё не проверяет (ревью)
    [ -n "$a" ] || return 1
    case " $DNS_GEO_UPSTREAMS " in *" $a "*) ;; *) return 1 ;; esac
    case " $b " in *" $a|"*) return 1 ;; esac
    DNS_GEO_ACT="$a"
}

dns_alt_recheck() {
    local hold="$DNS_ALT_HOLD"
    [ -n "$DNS_ALT_UPS" ] && [ "$DNS_DEGRADED" = "0" ] || return 1
    # только экземпляр direct: VPN-режим (cache/doh) затёрся бы wlrus
    case "$DNSPROXY_SIG" in "direct-doh|"*) ;; *) return 1 ;; esac
    [ $(( $1 - DNS_ALT_LAST )) -ge "$DNS_HEALTH_RECOVER" ] || return 1
    DNS_ALT_LAST=$1
    # основной должен ответить 2 проверки подряд, и не раньше срока: иначе
    # при "дёргающемся" comss dnsproxy перезапускался туда-обратно каждые 30-40с
    if dns_primary_alive; then DNS_ALT_OKS=$((DNS_ALT_OKS + 1)); else DNS_ALT_OKS=0; return 1; fi
    [ "$(echo $DNS_ALT_TRIPS | wc -w)" -ge 2 ] && hold="$DNS_ALT_HOLD_FLAP"
    [ "$DNS_ALT_OKS" -ge 2 ] && [ $(( $1 - DNS_ALT_SINCE )) -ge "$hold" ] || return 1
    DNS_ALT_UPS=""
    DNS_ALT_OKS=0
    if dnsproxy_start "direct-doh" $DNS_UPSTREAMS; then
        log "DoH-апстрим $(dns_hosts_of $DNS_UPSTREAMS) снова отвечает — DNS обратно через него (dnsproxy перезапущен, кэш пустой)"
    fi
    DNS_HEALTH_LAST=0
    phone_status_refresh
    return 0
}

# Из цикла. Пока DoH работает — проверка раз в DNS_HEALTH_INTERVAL, при
# неудаче сразу вторая (одна медленная секунда в автобусе — не повод).
# В деградации — раз в DNS_HEALTH_RECOVER. И то и другое — только если
# DNS/сеть реально используются (см. ниже).
# Сети нет совсем: проверке судить не о чем, а откат увёл бы DNS на оператора в первые
# секунды после возврата сети (06.11: каждая смена сети — «DoH не отвечает: rcode 2»)
dns_wan_gone() {
    [ "$WAN_DOWN_LOGGED" = "1" ] && return 0
    # любой глобальный адрес: при CLAT у самого WAN нет IPv4
    [ -n "$LAST_WAN_IFACE" ] && ! $ip addr show "$LAST_WAN_IFACE" scope global 2>/dev/null | grep -q "inet"
}
# Яндекс DNS (DNS_RU) отвечает? Проверка — по ошибкам Яндекса в журнале dnsproxy (DNS_RU_TS=0), при старте и, пока он
# молчит, раз в минуту. Не ответил ни один из двух адресов дважды подряд — dnsproxy без строки .ru (имена — основному DoH
# с его запасными); ответил два раза подряд — строку вернуть. Только без VPN (строка есть только в direct-doh), не в откате
# DoH и не без сети: тогда dnsproxy не используется или молчит всё
# Свой, не dns_doh_alive: Яндекс отвечает DoH только по HTTP/2, а у curl телефона и модуля его нет — на HTTP/1.1 сервер
# закрывает соединение (curl: «Empty reply from server», 19.12). Это и есть «жив»: TLS с проверкой сертификата прошёл и
# сервер на месте; блок ТСПУ — тишина, сброс или обрыв TLS. Проверить нечем (нет curl) — «жив»: строку не трогаем
dns_ru_alive() {
    local a code ca=/apex/com.android.conscrypt/cacerts
    [ -n "$CURL_BIN" ] || return 0
    [ -d "$ca" ] || ca=/system/etc/security/cacerts
    for a in 77.88.8.8 77.88.8.1; do
        if [ "$DNSPROXY_SU_G" = "1" ]; then
            code=$($SUG_CMD "$DNSPROXY_GID" -c "$CURL_BIN -s -o /dev/null -m 4 --capath $ca -w '%{http_code} %{errormsg}' 'https://$a/dns-query?dns=AAABAAABAAAAAAAAAnlhAnJ1AAABAAE'" 2>/dev/null)
        else
            code=$($CURL_BIN -s -o /dev/null -m 4 --capath $ca -w '%{http_code} %{errormsg}' "https://$a/dns-query?dns=AAABAAABAAAAAAAAAnlhAnJ1AAABAAE" 2>/dev/null)
        fi
        case "$code" in 200*|*"Empty reply"*) return 0 ;; esac
    done
    return 1
}
# Замена закрытых адресов на YOTA (dns/yota-alt.txt). Одного прибитого адреса мало: закроют и его. Двух в ответе DNS — тоже:
# AdGuard принимает соединение на телефоне сам, приложение отказа не видит и к соседнему не идёт (WhatsApp, 24.12)
DNS_YALT_LIST="$MODULE_DIR/dns/yota-alt.txt"
DNS_YALT_RUN="/data/local/tmp/vpn_tether_yalt_hosts"   # «адрес имя» — то, что отдаёт dnsproxy
DNS_YALT_ON=0           # 1 — подмена в аргументах dnsproxy (dnsproxy_start)
DNS_YALT_TS=0           # время последней проверки
yalt_hosts() {   # hosts: прежний выбор, если адрес ещё в списке, иначе первый из строки
    awk -v run="$DNS_YALT_RUN" 'BEGIN { while ((getline l < run) > 0) { split(l, a, " "); cur[a[2]] = a[1] } }
        $1 == "tcp" || $1 == "tls" { p = $3; for (i = 3; i <= NF; i++) if ($i == cur[$2]) p = $i; print p, $2 }' "$DNS_YALT_LIST"
}
yalt_ok() {   # tcp|tls имя адрес — жив ли; группа проверок: мимо AdGuard, tls — через обход (правило в zapret_rules_on)
    local c o
    if [ "$1" = tls ]; then c="-k --resolve $2:443:$3 -w '%{http_code}' https://$2/"
    else c="-w '%{time_connect}' http://$3:443/"; fi
    c="$CURL_BIN -s -o /dev/null -m 4 --interface $LAST_WAN_IFACE $c"
    if [ "$DNSPROXY_SU_G" = 1 ]; then o=$($SUG_CMD "$CHECK_GID" -c "$c" </dev/null 2>/dev/null); else o=$(eval "$c" </dev/null 2>/dev/null); fi
    case "$o" in *[1-9]*) return 0 ;; esac
    return 1
}
yalt_probe() {   # в фоне: новый hosts — в .new. Молчат все адреса имени — прежний (нет сети или волна)
    local a n k x p
    while read -r a n; do
        [ -n "$n" ] || continue
        set -- $(awk -v n="$n" '$2 == n && ($1 == "tcp" || $1 == "tls")' "$DNS_YALT_LIST")
        k=$1; p=$a
        if [ -n "$k" ] && ! yalt_ok "$k" "$n" "$a" && ! yalt_ok "$k" "$n" "$a"; then
            shift 2
            for x in "$@"; do [ "$x" != "$a" ] && yalt_ok "$k" "$n" "$x" && { p=$x; break; }; done
            # сосед ответил — ещё раз прежний: связь могла вернуться посреди проверки (метро), тогда менять незачем
            [ "$p" != "$a" ] && yalt_ok "$k" "$n" "$a" && p=$a
        fi
        echo "$p $n"
    done < "$DNS_YALT_RUN" > "$DNS_YALT_RUN.probe"
    mv "$DNS_YALT_RUN.probe" "$DNS_YALT_RUN.new"
}
yalt_tick() {   # now
    [ "$DNS_YALT_ON" = 1 ] && [ "$DNS_DEGRADED" = 0 ] && [ "$DNS_NONET" != 1 ] || return 0
    case "$DNSPROXY_SIG" in "direct-doh|"*) ;; *) return 0 ;; esac
    if [ -f "$DNS_YALT_RUN.new" ]; then
        if [ -s "$DNS_YALT_RUN.new" ] && ! cmp -s "$DNS_YALT_RUN.new" "$DNS_YALT_RUN"; then
            log "DNS: адрес не отвечает — беру соседний: $(awk 'NR == FNR { o[$2] = $1; next } o[$2] != $1 { print $2, o[$2], "->", $1 }' "$DNS_YALT_RUN" "$DNS_YALT_RUN.new" | tr '\n' ';')"
            mv "$DNS_YALT_RUN.new" "$DNS_YALT_RUN"
            dnsproxy_restart "замена адресов" quiet
        fi
        rm -f "$DNS_YALT_RUN.new"
    fi
    [ $(($1 - DNS_YALT_TS)) -ge 300 ] || return 0
    # обход ещё не поднялся (старт демона) или на паузе: tls молчал бы на всех адресах, и замена ждала бы 5 мин (24.12)
    [ "$ZAPRET_ENABLE" != 1 ] || [ "$ZAPRET_STATE" = on ] || return 0
    DNS_YALT_TS=$1
    yalt_probe </dev/null >/dev/null 2>&1 &
}
dns_ru_check() {   # now
    [ "$DNS_RU" = 1 ] && [ "$DNS_DEGRADED" = 0 ] && [ "$DNS_NONET" != 1 ] || return 0
    case "$DNSPROXY_SIG" in "direct-doh|"*) ;; *) return 0 ;; esac
    if [ "$DNS_RU_DOWN" = 1 ]; then [ $(($1 - DNS_RU_TS)) -ge 60 ] || return 0
    else [ "$DNS_RU_TS" = 0 ] || return 0; fi
    DNS_RU_TS=$1
    if [ "$DNS_RU_DOWN" = 1 ]; then
        if dns_ru_alive; then DNS_RU_OKS=$((DNS_RU_OKS + 1)); else DNS_RU_OKS=0; fi
        [ "$DNS_RU_OKS" -ge 2 ] || return 0
        DNS_RU_DOWN=0; DNS_RU_OKS=0
        dnsproxy_restart "Яндекс DNS снова отвечает" quiet
        log "Яндекс DNS снова отвечает — .ru, .рф, .su опять через него (dnsproxy перезапущен, кэш пустой)"
    elif ! dns_ru_alive && ! dns_ru_alive; then
        DNS_RU_DOWN=1; DNS_RU_OKS=0
        dnsproxy_restart "Яндекс DNS молчит" quiet
        log "WARNING: Яндекс DNS не отвечает (77.88.8.8 и 77.88.8.1, 2 проверки) — .ru, .рф, .su через основной DoH, проверка раз в минуту"
    fi
}
dns_health() {
    local now period sz par
    dns_geo_block_sync
    dns_meta_fix_sync
    case "$DNS_STATE" in dnsproxy*) ;; *) [ "$PHONE_DNS_ON" = "1" ] || { DNS_DEGRADED=0; dns_wifi_ok; return 0; } ;; esac
    dnsproxy_alive || return 0
    dnsproxy_log_rotate
    # журнал считаем и тут: ошибки за обрыв иначе сочлись бы новыми и сняли паузу после возврата
    dns_wan_gone && { DNS_LOG_SEEN=$(wc -c < "$DNSPROXY_LOG" 2>/dev/null || echo 0); return 0; }
    now=$(date +%s)
    dns_alt_recheck "$now" && return 0

    # Пассивный сигнал: в логе dnsproxy появились "exchange failed" — у
    # клиентов уже сыпятся ошибки, проверяем сейчас, не ждём интервал.
    sz=$(wc -c < "$DNSPROXY_LOG" 2>/dev/null || echo 0)
    # «сети нет» (DNS_NONET) — «exchange failed» сыплются на каждый запрос клиентов:
    # не повод проверять в каждом проходе цикла (проверка там до ~17 с)
    if [ "$DNS_DEGRADED" = "0" ] && [ "$DNS_NONET" != 1 ] && [ "$sz" -gt "$DNS_LOG_SEEN" ] 2>/dev/null; then
        if tail -c $((sz - DNS_LOG_SEEN)) "$DNSPROXY_LOG" 2>/dev/null | grep -q "exchange failed"; then
            DNS_HEALTH_LAST=0; DNS_UPS_ERR_TS=$now
            # ошибки и у Яндекса (строка .ru) — проверить его сейчас
            tail -c $((sz - DNS_LOG_SEEN)) "$DNSPROXY_LOG" 2>/dev/null | grep -q "exchange failed.*upstream=[a-z]*://77\.88\.8\.[18]" && DNS_RU_TS=0
        fi
        # в параллельном режиме (dns_ups_args) «exchange failed» нет, есть ошибка от каждого адреса; «context canceled» —
        # не ошибка (другой ответил раньше). Молчит один адрес Google — не повод, оба — то же, что «exchange failed»
        # Яндекс — не чаще раза в минуту: молчит один его адрес — ошибка на каждом запросе .ru, хотя второй отвечает
        par=$(tail -c $((sz - DNS_LOG_SEEN)) "$DNSPROXY_LOG" 2>/dev/null | dns_par_dead)
        case "$par" in *G*) DNS_HEALTH_LAST=0; DNS_UPS_ERR_TS=$now ;; esac
        case "$par" in *Y*) [ $((now - DNS_RU_TS)) -ge 60 ] && DNS_RU_TS=0 ;; esac
    fi
    DNS_LOG_SEEN="$sz"
    dns_ru_check "$now"
    yalt_tick "$now"

    period="$DNS_HEALTH_INTERVAL"
    [ "$DNS_DEGRADED" = "1" ] && [ "$DNS_FAST_RECHECK" != "1" ] && period="$DNS_HEALTH_RECOVER"
    # сети нет: вернётся — dnsproxy заработает и без нас, ждём только белые
    # списки (оператор отвечает) — с периодом отката
    # (до правки метро и было откатом с этим периодом)
    [ "$DNS_NONET" = 1 ] && period="$DNS_HEALTH_RECOVER"
    # Белый список (zapret_whitelist_check, сам проверяет раз в минуту): все DoH закрыты по
    # адресу на часы, а каждая перепроверка — до трёх перезапусков dnsproxy (основной,
    # запасной, снова основной). 11.11 при периоде 30 с — больше 40 перезапусков за 10 мин
    # (только удлиняем: DNS_HEALTH_RECOVER в конфиге может быть и больше)
    [ "$ZAPRET_WL" = "1" ] && [ "$DNS_DEGRADED" = "1" ] && [ "$DNS_FAST_RECHECK" != "1" ] && [ "$period" -lt 180 ] && period=180
    [ $((now - DNS_HEALTH_LAST)) -lt "$period" ] && return 0

    # Проверяем только при реальном использовании: иначе DoH-запрос раз в
    # несколько секунд круглосуточно не даёт модему уснуть (батарея) и
    # тратит трафик, даже когда телефон лежит с погашенным экраном.
    #  - DoH работает: счётчики наших DNS-редиректов не изменились = за это
    #    время никто DNS не спрашивал -> защищать нечего, пропускаем;
    #  - откат: редиректов нет, смотрим трафик на WAN — почти ноль = модем
    #    простаивает, будить его ради проверки не будем.
    # DNS_HEALTH_LAST не трогаем: при первом же запросе проверка пойдёт сразу.
    if [ "$DNS_DEGRADED" = "0" ]; then
        local act
        act=$(dns_activity)
        [ "$act" = "$DNS_ACT_LAST" ] && return 0
        DNS_ACT_LAST="$act"
    elif [ "$DNS_FAST_RECHECK" = "1" ]; then
        # быстрая перепроверка после смены маршрута — без условия активности
        DNS_FAST_RECHECK=0
    else
        local wb
        wb=$(wan_bytes)
        if [ $((wb - DNS_WAN_LAST)) -lt "$DNS_HEALTH_IDLE_BYTES" ] && [ $((wb - DNS_WAN_LAST)) -ge 0 ]; then
            return 0
        fi
        DNS_WAN_LAST="$wb"
    fi
    DNS_HEALTH_LAST=$now

    # В откате dnsproxy никто не пользуется, а его DoH-соединение, пока
    # апстрим резали, зависло: первая проверка после возврата comss всё равно
    # получала "context deadline", и возврат на DoH опаздывал на целый цикл
    # (тест на демоне: 60с вместо ≤30с). Свежий экземпляр — свежее соединение.
    if [ "$DNS_DEGRADED" = "1" ]; then
        # Откат после запасных: перезапуск шёл бы снова на запасных, и основной
        # не проверялся бы вовсе, пока не оживут они (23.10: оператор 22:55-23:03,
        # wlrus мог ожить раньше). Основной отвечает (curl) — пробуем через него.
        if [ -n "$DNS_ALT_UPS" ] && case "$DNSPROXY_SIG" in "direct-doh|"*) true ;; *) false ;; esac && dns_primary_alive; then
            DNS_ALT_UPS=""
            DNS_ALT_OKS=0
            dnsproxy_start "direct-doh" $DNS_UPSTREAMS
        else
            dnsproxy_restart "проверка восстановления" quiet
        fi
        dnsproxy_alive || { DNS_HEALTH_LAST=$(date +%s); return 0; }
    fi

    if dnsproxy_probe_cold; then
        [ "$DNS_NONET" = 1 ] && log "DoH снова отвечает (сеть вернулась)"
        DNS_NONET=0
        dns_wifi_ok
        dns_restore
    elif [ "$DNS_DEGRADED" = "0" ]; then
        # одна неудача — не повод (одна плохая секунда в автобусе), сразу вторая
        if ! dnsproxy_probe; then
            # сеть пропала во время проверки
            dns_wan_gone && { DNS_HEALTH_LAST=$(date +%s); return 0; }
            local why="2 проверки подряд: $DNS_PROBE_LAST_MS$(case "$DNS_PROBE_LAST_MS" in [0-9]*) echo 'мс, медленно' ;; esac)"
            if dns_operator_dead; then
                # сети нет вовсе (метро): оператор тоже молчит — откат ничего не даст,
                # а стоил бы кэша dnsproxy (3 перезапуска) и ответов оператора потом
                [ "$DNS_NONET" = 1 ] || log "DoH молчит ($why), но и DNS оператора молчит — сети нет, DNS не трогаю"
                DNS_NONET=1
                DNS_NONET_TS=$now
            elif dns_wifi_hold "$why"; then
                :
            elif [ "$DNS_NONET" = 1 ] || [ $((now - DNS_NONET_TS)) -lt 300 ] || [ $((now - DNS_ROUTE_CHANGED_TS)) -lt 15 ]; then
                # сеть только что вернулась (оператор ожил), а DoH-соединение
                # dnsproxy висит на старом пути (тест 29.10 13:06: через 2 с после
                # возврата — откат на оператора на 36 с, окно для гео-ошибок):
                # сначала свежий dnsproxy, откат — только если и он молчит.
                # И в 5 мин после «сети нет»: метро 29.10 14:13:33 — DNS_NONET
                # сбросился в 14:12:00, сеть мигнула снова, и 10 мин на запасном.
                # И сразу после смены маршрута: старое соединение DoH на старом пути
                DNS_NONET=0
                dnsproxy_restart "сеть вернулась" quiet
                # не поднялся — проверять нечего (4 с впустую), сразу дальше
                if dnsproxy_alive && dnsproxy_probe_cold; then
                    log "DoH снова отвечает (сеть вернулась)"
                else
                    dns_try_alt "$why" || dns_degrade "$why"
                fi
            else
                dns_try_alt "$why" || dns_degrade "$why"
            fi
        else
            [ "$DNS_NONET" = 1 ] && log "DoH снова отвечает (сеть вернулась)"
            DNS_NONET=0
            dns_wifi_ok
        fi
    else
        # в откате основной не ожил — может, ожили запасные
        dns_try_alt "проверка восстановления" && dns_restore
    fi
    DNS_HEALTH_LAST=$(date +%s)
}

# ============================================================================
# DNS самого телефона (DNS_PHONE)
# ============================================================================
# Обычные (порт 53, без шифрования) DNS-серверы, к которым ходит сам dnsproxy: bootstrap и
# апстримы вида 1.2.3.4, 1.2.3.4:53, udp://… tcp://… (DoH/DoT — мимо: не порт 53).
# Без аргумента — их IPv4; «other» — код 0, если среди них есть имя или IPv6 (адрес не исключить)
dnsproxy_plain_ips() {
    local u
    for u in $DNS_BOOTSTRAP $DNS_UPSTREAMS $DNS_FALLBACKS $DNS_GEO_UPSTREAMS $DNS_META_UPSTREAMS $DNS_VPN_UPSTREAMS; do
        case "$u" in udp://*|tcp://*) u=${u#*://} ;; *://*) continue ;; esac
        u=${u%%/*}
        case "$u" in *:*:*|\[*) echo "x $u"; continue ;; *:*) u=${u%:*} ;; esac
        case "$u" in '') continue ;; *[!0-9.]*) echo "x $u" ;; *) echo "4 $u" ;; esac
    done | sort -u | if [ "$1" = other ]; then grep -q '^x '; else sed -n 's/^4 //p'; fi
}

phone_dns_rules_on() {
    local t _a
    PHONE_DNS_V6=0
    for t in "$iptables" "$ip6tables"; do
        # ip6 nat есть не во всех ядрах (на OnePlus 13T, A15 — нет)
        if ! $t -t nat -L "$CHAIN_PHONE_DNS" -n >/dev/null 2>&1; then
            $t -t nat -N "$CHAIN_PHONE_DNS" 2>/dev/null || continue
        fi
        $t -t nat -F "$CHAIN_PHONE_DNS" 2>/dev/null
        # сам dnsproxy (bootstrap :53) — мимо, иначе петля
        [ -n "$DNSPROXY_GID" ] && \
            $t -t nat -A "$CHAIN_PHONE_DNS" -m owner --gid-owner "$DNSPROXY_GID" -j RETURN 2>/dev/null
        # нет ни su -g (Magisk < 26), ни bin/vtgid: dnsproxy работает от root. Мимо — только root к его
        # обычным DNS-серверам (bootstrap, апстримы без шифрования), а не весь root: на Android 8
        # системный резолвер (netd) спрашивает от root за все приложения, и 09.11 на MT6580
        # мимо DoH шёл DNS всех приложений, кроме Chrome со своим резолвером
        # Обычный DNS по имени или по IPv6 адресом не исключить, и IPv6 — как раньше: весь root мимо
        if [ "$DNSPROXY_SU_G" != "1" ]; then
            if [ "$t" = "$ip6tables" ] || dnsproxy_plain_ips other; then
                $t -t nat -A "$CHAIN_PHONE_DNS" -m owner --uid-owner 0 -j RETURN 2>/dev/null
            else
                for _a in $(dnsproxy_plain_ips); do
                    $t -t nat -A "$CHAIN_PHONE_DNS" -d "$_a" -p udp --dport 53 -m owner --uid-owner 0 -j RETURN 2>/dev/null
                    $t -t nat -A "$CHAIN_PHONE_DNS" -d "$_a" -p tcp --dport 53 -m owner --uid-owner 0 -j RETURN 2>/dev/null
                done
            fi
        fi
        $t -t nat -A "$CHAIN_PHONE_DNS" -o lo -j RETURN 2>/dev/null
        $t -t nat -A "$CHAIN_PHONE_DNS" -p udp --dport 53 -j REDIRECT --to-ports "$DNSPROXY_PORT" 2>/dev/null
        $t -t nat -A "$CHAIN_PHONE_DNS" -p tcp --dport 53 -j REDIRECT --to-ports "$DNSPROXY_PORT" 2>/dev/null
        $t -t nat -C OUTPUT -j "$CHAIN_PHONE_DNS" 2>/dev/null || \
            $t -t nat -I OUTPUT 1 -j "$CHAIN_PHONE_DNS" 2>/dev/null
        [ "$t" = "$ip6tables" ] && PHONE_DNS_V6=1
    done
    # исключение dnsproxy из AdGuard обратно на первое место
    dnsproxy_exempt force
}

phone_dns_rules_off() {
    local t _n
    for t in "$iptables" "$ip6tables"; do
        _n=0
        while [ $_n -lt 8 ] && $t -t nat -D OUTPUT -j "$CHAIN_PHONE_DNS" 2>/dev/null; do _n=$((_n + 1)); done
        $t -t nat -F "$CHAIN_PHONE_DNS" 2>/dev/null
        $t -t nat -X "$CHAIN_PHONE_DNS" 2>/dev/null
    done
}

# Каждая итерация цикла (и при выключенном хотспоте). Состояние VPN берём
# сами: apply_state при пустой раздаче вызывается редко. Сглаживание —
# только на появление VPN (см. ниже), пропажа принимается сразу:
# два одинаковых "VPN есть" подряд, чтобы реконнект VPN не дёргал правила.
phone_dns_reconcile() {
    local up=0 want=0
    $ip addr show "$TUN_NAME" 2>/dev/null | grep -q "inet " && up=1
    # VPN поднялся/упал = у root другой маршрут. Keep-alive DoH-соединение
    # dnsproxy остаётся на старом пути и висит до таймаута — в логе 1.2 это
    # ~16с SERVFAIL у клиентов на переключении Incy. Перезапуск сразу, без
    # сглаживания (сглаживание — только для включения/снятия правил ниже).
    # По состоянию, при котором dnsproxy запущен, а не по "переходу между
    # двумя замерами": если apply_state уже перезапустил его под новый
    # маршрут, второй раз не перезапускаем.
    local route
    route=$(route_id)
    if dnsproxy_alive && [ -n "$DNSPROXY_STARTED_ROUTE" ] &&        [ "$route" != "$DNSPROXY_STARTED_ROUTE" ] && [ "$route" != "wan:" ]; then
        dns_route_changed
        case "$DNS_STATE" in
            dnsproxy*) dnsproxy_restart "маршрут: $DNSPROXY_STARTED_ROUTE -> $route" ;;
            *)
                if [ "$up" = "1" ]; then
                    # VPN поднялся, раздача dnsproxy не пользуется: DNS телефона
                    # сейчас уйдёт в VPN, и dnsproxy остановится. Раньше его
                    # перезапускали под VPN и через 2с всё равно гасили.
                    PHONE_VPN_SEEN=1
                else
                    dnsproxy_restart "маршрут: $DNSPROXY_STARTED_ROUTE -> $route"
                fi ;;
        esac
    fi
    # "VPN пропал" — принимаем сразу, "VPN появился" — только 2 раза подряд.
    # Пока ждали второго замера (~2-4с), DNS телефона шёл к оператору, и
    # Android кэшировал настоящие адреса заблокированных/гео-сервисов на их
    # TTL (claude.ai — ~47 мин), обходя comss. Ошибиться в эту сторону
    # безопасно: если VPN тут же вернётся, правило просто снимется.
    if [ "$up" = "0" ] || [ "$up" = "$PHONE_VPN_SEEN" ]; then
        PHONE_VPN_STABLE="$up"
    fi
    PHONE_VPN_SEEN="$up"
    [ -z "$PHONE_VPN_STABLE" ] && return 0

    [ "$DNS_PHONE" = "1" ] && [ "$PHONE_VPN_STABLE" = "0" ] && [ -n "$DNSPROXY_BIN" ] && want=1

    if [ "$want" = "0" ]; then
        if [ "$PHONE_DNS_ON" = "1" ]; then
            phone_dns_rules_off
            PHONE_DNS_ON=0
            log "DNS телефона: как обычно (VPN поднят)"
            case "$DNS_STATE" in dnsproxy*) dnsproxy_port_guard $DNS_STATE_IFACES ;; *) dnsproxy_stop; dnsproxy_port_guard_down ;; esac
            phone_status_refresh
        fi
        PHONE_DNS_RETRY=0
        return 0
    fi

    if [ "$PHONE_DNS_ON" = "1" ]; then
        if dnsproxy_alive; then
            # держим хук и исключение на месте (AdGuard/netd могли перетряхнуть);
            # в деградации хука как раз быть не должно
            if [ "$DNS_DEGRADED" = "0" ]; then
                $iptables -t nat -C OUTPUT -j "$CHAIN_PHONE_DNS" 2>/dev/null || phone_dns_rules_on
            fi
            dnsproxy_exempt
            return 0
        fi
        # dnsproxy умер — не держим DNS телефона в чёрной дыре
        log "WARNING: dnsproxy умер, DNS телефона -> обычный"
        phone_dns_rules_off
        PHONE_DNS_ON=0
        phone_status_refresh
    fi

    if [ "$PHONE_DNS_RETRY" -gt 0 ]; then
        PHONE_DNS_RETRY=$((PHONE_DNS_RETRY - 1))
        return 0
    fi

    # Сети ещё нет (загрузка, авиарежим): проверка DoH заведомо провалится и
    # уведёт в откат — после загрузки 1.4 это давало ~50с "comss не отвечает"
    # (лог 15:23:44 -> 15:24:36). Ждём, пока появится WAN.
    if [ "$route" = "wan:" ]; then
        LAST_WAN_IFACE=$(get_wan_iface)
        [ -n "$LAST_WAN_IFACE" ] || return 0
        # и адрес — он в route_id: иначе первый handle_change дописал бы его и перезапустил dnsproxy зря
        LAST_WAN_IP=$($ip -4 addr show "$LAST_WAN_IFACE" 2>/dev/null | awk '/inet / {print $2; exit}' | cut -d'/' -f1)
    fi

    # Экземпляр с DNS_UPSTREAMS и тегом direct-doh — общий с раздачей в direct
    case "$DNS_STATE" in dnsproxy*) ;; *) dnsproxy_port_guard ;; esac
    if dnsproxy_start "direct-doh" ${DNS_ALT_UPS:-$DNS_UPSTREAMS}; then
        PHONE_DNS_ON=1
        if [ "$DNS_DEGRADED" = "0" ] && { dnsproxy_probe_cold || dns_try_alt "DNS телефона, проверка при включении"; }; then
            phone_dns_rules_on
            log "DNS телефона -> dnsproxy :$DNSPROXY_PORT (VPN не поднят; IPv6: $([ "$PHONE_DNS_V6" = 1 ] && echo да || echo 'нет ip6 nat'))"
            phone_status_refresh
        else
            # апстрим молчит: правила не ставим, dns_health включит их сам
            dns_degrade "DNS телефона, проверка при включении"
            DNS_HEALTH_LAST=$(date +%s)
        fi
    else
        log "WARNING: dnsproxy не запустился, DNS телефона оставляю обычным (повтор через ~1 мин)"
        PHONE_DNS_RETRY=30
        case "$DNS_STATE" in dnsproxy*) ;; *) dnsproxy_stop; dnsproxy_port_guard_down ;; esac
    fi
}

