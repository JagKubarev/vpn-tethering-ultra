# shellcheck shell=sh
# lib/youtube.sh — YouTube: мимо кэшей оператора (YT_GGC_BLOCK), повтор застрявших
# видеосоединений и разрыв запросов без ответа (YT_DEAD_FAILFAST).
# Часть демона service.sh: подключается из него через ".", сам не запускается.
# Настройки (USER CONFIG) и общие переменные — в service.sh.

# --- YT_GGC_BLOCK: googlevideo.com на адреса не из сетей Google -> RST ----
# filter, а не mangle: отказ до NFQUEUE, nfqws этот ClientHello не видит.
# OUTPUT — телефон (если zapret для телефона включён), FORWARD — раздача.
# tun+ — мимо: через VPN кэш оператора не попадается.
GGC_FAILS=0
zapret_ggc_hooks_off() {
    local t="$1" c _n
    for c in OUTPUT FORWARD; do
        _n=0; while [ $_n -lt 8 ] && $t -D "$c" $GGC_MATCH -j "$CHAIN_ZAPRET_GGC" 2>/dev/null; do _n=$((_n + 1)); done
    done
}

zapret_ggc_on() {
    local t f p n st=""
    # ядро без string — нечем узнать googlevideo.com (zapret_caps)
    zapret_cap str || { [ -n "$GGC_STATE" ] && zapret_ggc_off; GGC_STATE=""; return 0; }
    for t in "$iptables" "$ip6tables"; do
        zapret_ggc_hooks_off "$t"
        if [ "$t" = "$iptables" ]; then f="$ZAPRET_DIR/google-ipv4.txt"; else f="$ZAPRET_DIR/google-ipv6.txt"; fi
        if [ "$YT_GGC_BLOCK" != "1" ] || [ ! -s "$f" ]; then
            $t -F "$CHAIN_ZAPRET_GGC" 2>/dev/null; $t -X "$CHAIN_ZAPRET_GGC" 2>/dev/null
            continue
        fi
        $t -N "$CHAIN_ZAPRET_GGC" 2>/dev/null
        $t -F "$CHAIN_ZAPRET_GGC" 2>/dev/null
        $t -A "$CHAIN_ZAPRET_GGC" -o tun+ -j RETURN 2>/dev/null
        $t -A "$CHAIN_ZAPRET_GGC" -o lo -j RETURN 2>/dev/null
        n=0
        while read -r p; do
            case "$p" in ''|'#'*) continue ;; esac
            $t -A "$CHAIN_ZAPRET_GGC" -d "$p" -j RETURN 2>/dev/null && n=$((n + 1))
        done < "$f"
        # список не встал (битый файл) — лучше пропустить всё, чем отбить сервер Google
        if [ "$n" -lt 5 ]; then
            $t -F "$CHAIN_ZAPRET_GGC" 2>/dev/null; $t -X "$CHAIN_ZAPRET_GGC" 2>/dev/null
            continue
        fi
        $t -A "$CHAIN_ZAPRET_GGC" -p tcp -j REJECT --reject-with tcp-reset 2>/dev/null
        $t -I FORWARD 1 $GGC_MATCH -j "$CHAIN_ZAPRET_GGC" 2>/dev/null
        [ "$ZAPRET_PHONE" = "1" ] && $t -I OUTPUT 1 $GGC_MATCH -j "$CHAIN_ZAPRET_GGC" 2>/dev/null
        # хук не встал — не считаем включённым и убираем начатое (цепочку с REJECT,
        # хук в OUTPUT); сторож попробует ещё пару раз (GGC_FAILS), потом сдаётся
        if ! $t -C FORWARD $GGC_MATCH -j "$CHAIN_ZAPRET_GGC" 2>/dev/null; then
            zapret_ggc_hooks_off "$t"; $t -F "$CHAIN_ZAPRET_GGC" 2>/dev/null; $t -X "$CHAIN_ZAPRET_GGC" 2>/dev/null
            [ "$t" = "$iptables" ] && GGC_FAILS=$((GGC_FAILS + 1))
            continue
        fi
        st="$st${st:++}$([ "$t" = "$iptables" ] && echo v4 || echo v6)"
    done
    case "$st" in v4*) GGC_FAILS=0 ;; esac
    [ "$GGC_FAILS" = 3 ] && log "WARNING: zapret: правила «YouTube мимо кэшей оператора» не встали 3 раза — выключено до смены сети"
    [ "$st" != "$GGC_STATE" ] && [ -n "$st" ] && log "zapret: YouTube мимо кэшей оператора включено ($st)"
    GGC_STATE="$st"
}

zapret_ggc_off() {
    local t
    for t in "$iptables" "$ip6tables"; do
        zapret_ggc_hooks_off "$t"
        $t -F "$CHAIN_ZAPRET_GGC" 2>/dev/null; $t -X "$CHAIN_ZAPRET_GGC" 2>/dev/null
    done
    GGC_STATE=""
}

# сколько соединений с кэшами оператора отбито (для status/WebUI)
zapret_ggc_hits() {
    [ -n "$GGC_STATE" ] || { echo 0; return; }
    $iptables -L "$CHAIN_ZAPRET_GGC" -v -x -n 2>/dev/null | awk '/REJECT/ {s += $1} END {print s + 0}'
}

# --- YT_DEAD_FAILFAST: повтор застрявших видеосоединений YouTube ---------------
# Пометка — mangle OUTPUT (телефон, кроме root: это проверки самого модуля) и FORWARD
# (раздача): там ClientHello ещё целый, nfqws его режет позже, в POSTROUTING. По метке
# yt_dead_scan находит видеосоединения в conntrack. Застрявшее рвём (у раздачи — RST на
# повтор клиента), приложение открывает новое: обход проходит не с каждой попытки.
# Отбой мёртвых серверов (RST адресу на 30 мин, перепроверка, проверка молчащих, QUIC, Play)
# убран 15.11: с повтором и разрывом запросов без ответа он только мешал — 12.11 шортсы без
# него стартовали чаще, а отбой в фоне оставлял плеер на закрытом сервере
yt_match_build() {   # zapret_caps зовёт снова, если ядро без connbytes
    YT_MARK_OUT="! -o tun+ -m owner ! --uid-owner 0 $GGC_MATCH -j CONNMARK --set-xmark $YT_CTMARK/$YT_CTMARK"
    YT_MARK_FWD="! -o tun+ $GGC_MATCH -j CONNMARK --set-xmark $YT_CTMARK/$YT_CTMARK"
    # Загрузки Play (gvt1.com) — та же пометка: это те же видеостойки (rr…---sn-….gvt1.com). Без неё соединение с
    # gvt1 было «Google не видео», молчащая стойка уходила в мёртвые фронты — 15 мин RST на SYN вместо малого окна
    # (18.11 ночью: 74.125.11.35, стойка загрузки из redirector.gvt1.com), и Play на ней висел
    # Только стойки (имя rr…---sn-…): фронт redirector.gvt1.com — обычный фронт Google, молчит — ему отказ фронта, а
    # не малое окно на 2 суток всей его /28 (там и другие сервисы Google). И свой бит YT_PLAY_CTMARK — загрузки Play не
    # зовут сторожа «сломалась стратегия» (yt_retry_hits): молчащая стойка Play — не признак (ревью 18.11)
    YT_MARK_OUT_G="! -o tun+ -m owner ! --uid-owner 0 $GVT_MATCH -m string --string ---sn- --algo bm -j CONNMARK --set-xmark $YT_PLAY_XMARK"
    YT_MARK_FWD_G="! -o tun+ $GVT_MATCH -m string --string ---sn- --algo bm -j CONNMARK --set-xmark $YT_PLAY_XMARK"
}
yt_match_build

YT_DEAD_FAILS=0
yt_dead_hooks_off() {
    local c m _n
    _n=0; while [ $_n -lt 8 ] && $iptables -t mangle -D OUTPUT $YT_MARK_OUT 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -t mangle -D FORWARD $YT_MARK_FWD 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -t mangle -D OUTPUT $YT_MARK_OUT_G 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -t mangle -D FORWARD $YT_MARK_FWD_G 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -D FORWARD -p tcp --dport 443 -j "$CHAIN_YT_RST" 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -D OUTPUT -p tcp --dport 443 --syn -j "$CHAIN_YT_FRONT" 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -D FORWARD -p tcp --dport 443 --syn -j "$CHAIN_YT_FRONT" 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -D OUTPUT -p udp --dport 443 -j "$CHAIN_YT_FRONT" 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -D FORWARD -p udp --dport 443 -j "$CHAIN_YT_FRONT" 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -D OUTPUT -p udp --dport 443 -j "$CHAIN_YT_RAMPQ" 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -D FORWARD -p udp --dport 443 -j "$CHAIN_YT_RAMPQ" 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -t mangle -D OUTPUT -p tcp --dport 443 -m owner ! --uid-owner 0 -m connbytes --connbytes 1:6 --connbytes-dir original --connbytes-mode packets -j "$CHAIN_YT_CHD" 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -t mangle -D OUTPUT -p udp --dport 443 -m connbytes --connbytes 1:1 --connbytes-dir original --connbytes-mode packets -j "$CHAIN_YT_GQ" 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -D ADGUARD_OUTPUT -p udp --dport 443 -m connmark --mark "$YT_GQ_MARK/$YT_GQ_MARK" -j RETURN 2>/dev/null; do _n=$((_n + 1)); done
    YT_QWAVE_ADG=0
    _n=0; while [ $_n -lt 8 ] && $iptables -t raw -D OUTPUT $YT_POKE_NT_M -j CT --notrack 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -t raw -D OUTPUT $YT_POKE_NT_M -j NOTRACK 2>/dev/null; do _n=$((_n + 1)); done
    YT_POKE_NT=0
    # от прежних версий (отбой до 15.11): пометка Play и хуки цепочки VPN_YT_DEAD — иначе после
    # обновления без перезагрузки остались бы, и RST мёртвым адресам шёл бы дальше
    _n=0; while [ $_n -lt 8 ] && $iptables -t mangle -D OUTPUT ! -o tun+ -m owner ! --uid-owner 0 $GVT_MATCH -j CONNMARK --set-xmark 0x04000000/0x04000000 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -t mangle -D FORWARD ! -o tun+ $GVT_MATCH -j CONNMARK --set-xmark 0x04000000/0x04000000 2>/dev/null; do _n=$((_n + 1)); done
    for c in OUTPUT FORWARD; do
        for m in "$GGC_MATCH" "$GVT_MATCH" "-p udp --dport 443" "-p udp --dport 443 -m connbytes --connbytes-dir original --connbytes-mode packets --connbytes 1:9"; do
            _n=0; while [ $_n -lt 8 ] && $iptables -D "$c" $m -j VPN_YT_DEAD 2>/dev/null; do _n=$((_n + 1)); done
        done
    done
    $iptables -F VPN_YT_DEAD 2>/dev/null; $iptables -X VPN_YT_DEAD 2>/dev/null
}
# Переход в RST раздаче — снова первым в FORWARD. setup_direct_rules при каждой пересборке (WebUI, смена
# состояния) ставит первым «ESTABLISHED,RELATED → ACCEPT», а хуки yt_dead_on ставятся только при включении
# zapret: пакеты установленных соединений клиента принимались раньше, и RST («запрос без ответа», повтор
# ClientHello) не доходил, хотя в журнале был (17.11: работало 13:48–14:31 и 15:20–15:34, остальное время — нет)
yt_rst_hook_top() {
    local _n=0
    [ "$YT_DEAD_STATE" = on ] || return 0
    $iptables -L "$CHAIN_YT_RST" -n >/dev/null 2>&1 || return 0
    while [ $_n -lt 8 ] && $iptables -D FORWARD -p tcp --dport 443 -j "$CHAIN_YT_RST" 2>/dev/null; do _n=$((_n + 1)); done
    $iptables -I FORWARD 1 -p tcp --dport 443 -j "$CHAIN_YT_RST" 2>/dev/null
}

yt_dead_on() {
    yt_dead_hooks_off
    # без string (zapret_caps) видеосоединения не узнать — выключено
    if [ "$YT_DEAD_FAILFAST" != "1" ] || [ -z "$CONNTRACK_BIN" ] || ! zapret_cap str; then
        yt_dead_off
        return 0
    fi
    YT_DEAD_MODE=retry
    # сети Google числами — для соединений раздачи, где пометку стирает
    # tether_unblock (CONNMARK 0x40/0xffffffff на каждом пакете с TTL≠63)
    awk -F'[./]' '/^[0-9]/ && NF == 5 { s = (($1 * 256 + $2) * 256 + $3) * 256 + $4; printf "%.0f %.0f\n", s, s + 2 ^ (32 - $5) - 1 }' \
        "$ZAPRET_DIR/google-ipv4.txt" > "$YT_GRANGES" 2>/dev/null
    $iptables -t mangle -I FORWARD 1 $YT_MARK_FWD 2>/dev/null
    $iptables -t mangle -I FORWARD 1 $YT_MARK_FWD_G 2>/dev/null
    # раздача: её соединение ss не рвёт (транзит, сокета на телефоне нет) — RST клиенту на его
    # следующий повтор (yt_retry_hits, «запрос без ответа»). Цепочка пуста, пока ничего не застряло
    $iptables -N "$CHAIN_YT_RST" 2>/dev/null
    $iptables -I FORWARD 1 -p tcp --dport 443 -j "$CHAIN_YT_RST" 2>/dev/null
    # мёртвые фронты (yt_front_hit): RST на SYN — и телефону, и раздаче; цепочку заполнит yt_front_sync
    $iptables -N "$CHAIN_YT_FRONT" 2>/dev/null
    $iptables -I OUTPUT 1 -p tcp --dport 443 --syn -j "$CHAIN_YT_FRONT" 2>/dev/null
    $iptables -I FORWARD 1 -p tcp --dport 443 --syn -j "$CHAIN_YT_FRONT" 2>/dev/null
    # и QUIC (QUIC_YT_FAKE, ZAPRET_QUIC_FAKE): без отказа по UDP приложение висит на мёртвом адресе до своего тайм-аута
    $iptables -I OUTPUT 1 -p udp --dport 443 -j "$CHAIN_YT_FRONT" 2>/dev/null
    $iptables -I FORWARD 1 -p udp --dport 443 -j "$CHAIN_YT_FRONT" 2>/dev/null
    # QUIC к стойкам малого окна (YT_RAMP_QUIC): цепочку заполнит yt_ramp_chain
    $iptables -N "$CHAIN_YT_RAMPQ" 2>/dev/null
    $iptables -I OUTPUT 1 -p udp --dport 443 -j "$CHAIN_YT_RAMPQ" 2>/dev/null
    $iptables -I FORWARD 1 -p udp --dport 443 -j "$CHAIN_YT_RAMPQ" 2>/dev/null
    # пустой ACK раздаче (YT_POKE): пакет идёт с адресом WAN и портом после NAT — conntrack телефона своего
    # соединения в нём не узнаёт, заводит новое, и NAT меняет порт: пакет уходит мимо. Мимо conntrack — только
    # 40-байтный голый ACK с меткой модуля (так шлёт лишь vtpoke). Стенд 17.11 (t41): ответ сервера проходит
    # обратный NAT до клиента. Старые ядра без CT — NOTRACK; не встало ни одно — раздаче без пакета
    if [ -n "$VTPOKE_BIN" ] && [ "${YT_POKE:-0}" -gt 0 ]; then
        if $iptables -t raw -I OUTPUT 1 $YT_POKE_NT_M -j CT --notrack 2>/dev/null || \
           $iptables -t raw -I OUTPUT 1 $YT_POKE_NT_M -j NOTRACK 2>/dev/null; then
            YT_POKE_NT=1
        fi
    fi
    YT_DEAD_ON_TS=$(date +%s); YT_FRONT_KEY=""
    # простой соединения = таймаут ESTABLISHED минус остаток (таймер сбрасывает каждый пакет); нет файла — без обрыва
    YT_CT_EST=$(cat /proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established 2>/dev/null)
    case "$YT_CT_EST" in ''|*[!0-9]*) YT_CT_EST=0 ;; esac
    [ "$ZAPRET_PHONE" = "1" ] && $iptables -t mangle -I OUTPUT 1 $YT_MARK_OUT 2>/dev/null && \
        $iptables -t mangle -I OUTPUT 1 $YT_MARK_OUT_G 2>/dev/null
    [ "$ZAPRET_PHONE" = "1" ] && yt_chd_on
    yt_gq_on
    # пометка не встала — не «on»: иначе сторож zapret ставил бы правила по кругу
    if ! $iptables -t mangle -C FORWARD $YT_MARK_FWD 2>/dev/null; then
        YT_DEAD_FAILS=$((YT_DEAD_FAILS + 1))
        [ "$YT_DEAD_FAILS" -ge 3 ] && [ "$YT_DEAD_STATE" != "fail" ] && \
            log "WARNING: zapret: правила повтора застрявших видеосоединений YouTube не встали 3 раза — выключено"
        yt_dead_hooks_off; YT_DEAD_STATE="fail"; return 0
    fi
    YT_DEAD_FAILS=0
    [ "$YT_DEAD_STATE" = "on" ] || \
        log "zapret: повтор застрявших видеосоединений YouTube включён (ClientHello без ответа ${YT_RETRY_AFTER}с — рву соединение, приложение откроет новое; запрос без ответа ${YT_REQ_AFTER}с — тоже$([ "$YT_CT_EST" -gt 300 ] && { [ -n "$VTPOKE_BIN" ] && [ "${YT_POKE:-0}" -gt 0 ] && printf '%s' "; простой телефона$([ "$YT_POKE_NT" = 1 ] && echo ' и раздачи') ${YT_POKE}с — пустой ACK (до ${YT_POKE_MAX}с без данных)$([ "$YT_POKE_NT" = 1 ] || echo ', раздаче — нет: ядро не дало пустить пакет мимо conntrack')"; [ "$YT_IDLE_KILL" -gt 0 ] && { [ -z "$VTPOKE_BIN" ] || [ "${YT_POKE:-0}" -le 0 ]; } && printf '%s' "; простой телефона ${YT_IDLE_KILL}с — рву заранее"; }))"
    YT_DEAD_STATE="on"
}

# Фоновая проверка ещё идёт: PID жив и это наш ребёнок. Закончившаяся
# проверка оставляет PID в переменной, а демон форкает десятки процессов в
# минуту — освободившийся PID быстро достаётся чужому процессу: kill -0 по
# нему «жив» навсегда (проверки больше не запускаются), kill -9 бьёт мимо
# (ревью 25.10). Родителя берём после «) » — имя процесса бывает с пробелами.
yt_bg_alive() {
    local st
    [ -n "$1" ] || return 1
    # "состояние родитель …"; Z — уже закончилась, ждёт, пока её подберут
    st=$(sed 's/.*) //' "/proc/$1/stat" 2>/dev/null | cut -d' ' -f1,2)
    case "$st" in Z*|'') return 1 ;; esac
    [ "${st#* }" = "$$" ]
}

yt_dead_off() {
    yt_race_off
    yt_qrace_off
    yt_dead_hooks_off
    $iptables -F "$CHAIN_YT_RST" 2>/dev/null; $iptables -X "$CHAIN_YT_RST" 2>/dev/null
    $iptables -F "$CHAIN_YT_FRONT" 2>/dev/null; $iptables -X "$CHAIN_YT_FRONT" 2>/dev/null
    $iptables -F "$CHAIN_YT_RAMPQ" 2>/dev/null; $iptables -X "$CHAIN_YT_RAMPQ" 2>/dev/null
    yt_chd_off
    $iptables -t mangle -F "$CHAIN_YT_GQ" 2>/dev/null; $iptables -t mangle -X "$CHAIN_YT_GQ" 2>/dev/null
    YT_QWAVE_UNTIL=0
    YT_FRONT_LIST=""; YT_FRONT_DEAD=""; YT_FRONT_N=0; YT_FRONT_KEY=""; YT_FRONT_HOLD=0; YT_FRONT_HOLD_KEY=""; YT_FRONT_WAVE_HM=""; YT_GDATA_SUM=""
    # и файлы прежнего отбоя (до 15.11)
    rm -f "$YT_SEEN_FILE" "$YT_SEEN_FILE.new" "$YT_SEEN_FILE.req" "$YT_SEEN_FILE.req.new" "$YT_GRANGES" \
        /data/local/tmp/vpn_tether_ytdead /data/local/tmp/vpn_tether_ytdead.tmp "$YT_SEEN_FILE.udp" "$YT_SEEN_FILE.udp.new" \
        /data/local/tmp/vpn_tether_ytrecheck.* /data/local/tmp/vpn_tether_ytsprobe.*
    YT_DEAD_STATE=""; YT_STUCK=""; YT_IDLE_LIST=""
    YT_DEAD_MODE=""; YT_RETRY_CNT=""; YT_RETRY_KILLS=0; YT_RETRY_RJ=""; YT_RETRY_RSTS=0; YT_RAMP_DEAD=""; YT_RAMP_BAD=""
    YT_RAMPQ_SEEN=""; YT_RAMPQ_OPEN=""
}

# Что именно у Google молчит (19.12 YOTA, новый адрес): в волну режут TLS по TCP по адресу — с любым именем, — а QUIC и HTTP
# к тем же адресам отвечают (так Chrome и работает, а приложение без QUIC — нет). По волне фронтов и уходу DoH с dns.google —
# запросы к www.google.com по HTTPS, QUIC (если curl модуля умеет HTTP/3) и HTTP и к ya.ru: в фоне, не чаще раза в 10 мин,
# только через WAN, от группы dnsproxy (мимо AdGuard). Итог — строкой в журнал и в YT_GPROBE_FILE («время https quic http ya
# dns»; dns — UDP: запрос к 8.8.8.8:53, 21.12 для карточки волны в WebUI). Пока волна в WebUI — и по ней (yt_wave_gprobe)
YT_GPROBE_TS=0
YT_GPROBE_FILE="/data/local/tmp/vpn_tether_gprobe"
yt_google_probe() {   # повод
    local now
    now=$(date +%s)
    [ $((now - YT_GPROBE_TS)) -ge 600 ] && [ -n "$CURL_BIN" ] && [ -n "$LAST_WAN_IFACE" ] || return 0
    YT_GPROBE_TS=$now
    (
        g() {   # curl url [формат] — код ответа, 000 — нет ответа
            local f="$3" cmd
            [ -n "$f" ] || f='%{http_code}'
            cmd="$1 -s -k -o /dev/null -m 4 --interface $LAST_WAN_IFACE -w $f $2"
            if [ -n "$SUG_CMD" ] && [ -n "$DNSPROXY_GID" ]; then $SUG_CMD "$DNSPROXY_GID" -c "$cmd" 2>/dev/null; else eval "$cmd" 2>/dev/null; fi
        }
        ok() { [ -n "$1" ] && [ "$1" != 000 ] && [ "$1" != - ] && [ "$1" != rst ]; }
        yn() { if ok "$1"; then echo да; elif [ "$1" = - ]; then echo "не проверить"; elif [ "$1" = rst ]; then echo "не проверить (адрес в нашем отказе)"; else echo нет; fi; }
        # адрес HTTPS-запроса в нашем отказе мёртвым фронтам — ответил бы наш же RST: «не проверить», а не «нет»
        hs=$(g "$CURL_BIN" https://www.google.com/generate_204 "'%{http_code} %{remote_ip}'"); hip=${hs#* }; hs=${hs%% *}
        ok "$hs" || ! printf '%s\n' "$YT_FRONT_LIST" | awk -v a="$hip" '$2 == a { f = 1 } END { exit !f }' || hs=rst
        # В волну с живым QUIC удачный HTTPS снимет отказы (yt_qwave_check), а www.google.com — другой пул, чем адреса API: он
        # мог ожить один. Поэтому смотрим и сами адреса в отказе — три, мимо нашего RST. Молчат все — волна держится (hs=000)
        if ok "$hs" && [ "$YT_QWAVE_UNTIL" -gt "$now" ]; then
            fr=""; n=0
            for a in $(printf '%s\n' "$YT_FRONT_LIST" | awk -v k="${NET_KEY:--}" '$1 == k { print $2 }'); do
                [ $n -lt 3 ] && yt_front_own "$a" && fr="$fr $a" && n=$((n + 1))
            done
            if [ $n = 3 ]; then
                r="-p tcp --dport 443 -m owner --uid-owner 0"
                [ -n "$SUG_CMD" ] && [ -n "$DNSPROXY_GID" ] && r="-p tcp --dport 443 -m owner --gid-owner $DNSPROXY_GID"
                for a in $fr; do $iptables -I OUTPUT 1 -d "$a" $r -j ACCEPT 2>/dev/null; done
                fh=$(for a in $fr; do g "$CURL_BIN --resolve www.google.com:443:$a" https://www.google.com/generate_204 "'%{http_code} '" & done; wait)
                for a in $fr; do $iptables -D OUTPUT -d "$a" $r -j ACCEPT 2>/dev/null; done
                case " $fh" in *" "[1-5][0-9][0-9]*) ;; *) hs=000; log_bg "Google: www.google.com отвечает, а адреса в отказе ещё молчат ($(echo $fr)) — волна держится" ;; esac
            fi
        fi
        ht=$(g "$CURL_BIN" http://www.google.com/generate_204)
        q=-
        # QUIC группе dnsproxy — мимо AdGuard на время запроса: его REJECT UDP 443 всем, кого он фильтрует (21.12 13T: QUIC
        # отказ за 7 мс, «QUIC — нет» при любой волне; с RETURN — 204 за 0,29 с). Без su -g curl от root — правило ни к чему
        r="-p udp --dport 443 -m owner --gid-owner $DNSPROXY_GID -j RETURN"; r4=0; r6=0
        if [ -n "$SUG_CMD" ]; then
            $iptables -L ADGUARD_OUTPUT -n >/dev/null 2>&1 && $iptables -I ADGUARD_OUTPUT 1 $r 2>/dev/null && r4=1
            $ip6tables -L ADGUARD_OUTPUT -n >/dev/null 2>&1 && $ip6tables -I ADGUARD_OUTPUT 1 $r 2>/dev/null && r6=1
        fi
        "$MODULE_DIR/bin/curl" --version 2>/dev/null | grep -q HTTP3 && q=$(g "$MODULE_DIR/bin/curl --http3-only" https://www.google.com/generate_204)
        [ $r4 = 1 ] && $iptables -D ADGUARD_OUTPUT $r 2>/dev/null
        [ $r6 = 1 ] && $ip6tables -D ADGUARD_OUTPUT $r 2>/dev/null
        # UDP не QUIC: запрос DNS (www.google.com, A) к 8.8.8.8:53, от группы dnsproxy — мимо перехвата DNS телефона
        dn=-
        if [ -n "$SUG_CMD" ] && [ -n "$BUSYBOX" ]; then
            dn=$(printf '\022\064\001\000\000\001\000\000\000\000\000\000\003www\006google\003com\000\000\001\000\001' | \
                $SUG_CMD "$DNSPROXY_GID" -c "$BUSYBOX nc -u -w 3 8.8.8.8 53" 2>/dev/null | $BUSYBOX od -An -tx1 -N2 | tr -d ' \n')
            if [ "$dn" = 1234 ]; then dn=200; else dn=000; fi
        fi
        ya=$(g "$CURL_BIN" https://ya.ru/)
        if ok "$hs"; then v="HTTPS отвечает — волна прошла или задела не все адреса"
        elif [ "$hs" = rst ]; then v="HTTPS не проверить: $hip у нас в отказе мёртвым фронтам"
        elif ok "$q" && ok "$ht"; then v="режут TLS по TCP: по QUIC Google работает (Chrome, YouTube по QUIC)"
        elif ok "$ht"; then v="режут TLS по TCP, QUIC тоже не прошёл"
        elif ok "$ya"; then v="Google молчит целиком, остальная сеть есть"
        else v="не отвечает и Яндекс — похоже, связи нет вовсе"; fi
        echo "$(date +%s) ${hs:-000} ${q:-000} ${ht:-000} ${ya:-000} ${dn:-000}" > "$YT_GPROBE_FILE"
        log_bg "Google ($1): HTTPS — $(yn "$hs"), QUIC — $(yn "$q"), HTTP — $(yn "$ht"), DNS по UDP — $(yn "$dn"), Яндекс — $(yn "$ya") → $v"
    ) < /dev/null > /dev/null 2>&1 &
}
# Волна в WebUI (isWave: метка сторожа scan.sh этой сети или проверка выхода — HTTPS молчит, HTTP отвечает; моложе 30 мин,
# мобильная сеть, без VPN) — проверка и по ней, для строки «что отвечает» в карточке волны. 21.12: карточка висела
# по метке сторожа, а последняя проверка была 3,5 ч назад (по молчанию dns.google)
yt_wave_gprobe() {   # now
    local f="${ZSCAN_PID_FILE%.pid}.wave" k="" ts _w _ip _l g h
    [ $(($1 - YT_GPROBE_TS)) -ge 600 ] || return 0
    case "$NET_KEY" in mobile:*) ;; *) return 0 ;; esac
    if [ -n "$(find "$f" -maxdepth 0 -mmin -30 2>/dev/null)" ]; then
        read -r k < "$f" 2>/dev/null
        if [ -z "$k" ] || [ "$k" = "$NET_KEY" ]; then k=1; else k=""; fi
    fi
    if [ -z "$k" ]; then
        IFS='|' read -r ts _w _ip _l g h < "$EXIT_FILE" 2>/dev/null
        case "$ts" in ''|*[!0-9]*) return 0 ;; esac
        [ "$g" = 000 ] && [ -n "$h" ] && [ "$h" != 000 ] && [ $(($1 - ts)) -lt 1800 ] || return 0
    fi
    vpn_up_now && return 0
    yt_google_probe "волна в WebUI"
}

# Итог проверки (YT_GPROBE_FILE: «время https quic http ya») → режим «волна с живым QUIC» (YT_QWAVE_UNTIL, 20 мин от
# проверки): HTTPS не прошёл (или наш отказ), а QUIC — да. В нём отказы молчащим фронтам по TCP ставятся и в волну, пауза
# новых отказов (YT_FRONT_HOLD) снимается, QUIC к сетям Google — мимо AdGuard (yt_qwave_adg). HTTPS прошёл — режим и отказы сняты
yt_qwave_check() {   # now
    local ts hs q _r
    [ -s "$YT_GPROBE_FILE" ] && read -r ts hs q _r < "$YT_GPROBE_FILE" 2>/dev/null
    case "$ts" in ''|*[!0-9]*) ts=0 ;; esac
    if [ "$ts" -gt "$YT_QWAVE_SEEN" ]; then
        YT_QWAVE_SEEN=$ts
        case "$hs/$q" in
            000/000|rst/000|000/-|rst/-|*/) YT_QWAVE_UNTIL=0 ;;
            000/*|rst/*)
                [ "$YT_QWAVE_UNTIL" -gt "$1" ] || \
                    log "YouTube: в волну QUIC к Google работает — отказ молчащим фронтам по TCP ставлю и в волну (приложения уйдут на QUIC)"
                YT_QWAVE_UNTIL=$((ts + 1200)); YT_FRONT_HOLD=0 ;;
            *) if [ "$YT_QWAVE_UNTIL" -gt "$1" ]; then
                   log "YouTube: HTTPS к Google снова отвечает — режим «волна с живым QUIC» снят, отказы фронтам этой сети — тоже"
                   # Отказы поставила волна. 25.12 YOTA: волна прошла, QUIC снова под AdGuard, а TCP к 9 ожившим фронтам наш RST
                   # закрывал бы ещё до 15 мин — приложению под фильтром AdGuard закрыты оба пути. Молчит до сих пор — вернётся
                   YT_FRONT_LIST=$(printf '%s\n' "$YT_FRONT_LIST" | awk -v k="${NET_KEY:--}" 'NF == 3 && $1 != k')
                   YT_FRONT_DEAD=""; YT_FRONT_KEY=""; yt_front_sync "$1"
               fi
               YT_QWAVE_UNTIL=0 ;;
        esac
        phone_status_refresh   # новый итог проверки и режим — в WebUI (gprobe=, qwave=)
    fi
    yt_qwave_adg "$1"
}
# QUIC к сетям Google мимо AdGuard (он закрывает UDP 443 приложениям, которые фильтрует — и Chrome): RETURN в начало
# ADGUARD_OUTPUT по метке соединения YT_GQ_MARK (yt_gq_on), только пока волна с живым QUIC. AdGuard пересоздаёт цепочку
# при перезапуске — сверяем каждый проход. Цена: на это время QUIC к Google AdGuard не фильтрует (реклама Google)
yt_qwave_adg() {   # now
    local r="-p udp --dport 443 -m connmark --mark $YT_GQ_MARK/$YT_GQ_MARK -j RETURN"
    $iptables -L ADGUARD_OUTPUT -n >/dev/null 2>&1 || { YT_QWAVE_ADG=0; return 0; }
    if [ "$1" -lt "$YT_QWAVE_UNTIL" ] && $iptables -t mangle -L "$CHAIN_YT_GQ" -n >/dev/null 2>&1; then
        $iptables -C ADGUARD_OUTPUT $r 2>/dev/null || $iptables -I ADGUARD_OUTPUT 1 $r 2>/dev/null
        [ "$YT_QWAVE_ADG" = 1 ] || { log "YouTube: QUIC к сетям Google — мимо AdGuard, пока идёт волна (TLS по TCP режут)"; YT_QWAVE_ADG=1; phone_status_refresh; }
    elif [ "$YT_QWAVE_ADG" = 1 ]; then
        while $iptables -D ADGUARD_OUTPUT $r 2>/dev/null; do :; done
        log "YouTube: волна прошла — QUIC к Google снова через AdGuard"
        YT_QWAVE_ADG=0; phone_status_refresh
    fi
}
# метка YT_GQ_MARK — первому пакету UDP 443 к сети Google (google-ipv4.txt); без connbytes — нет (130 правил на каждый пакет
# QUIC — дорого), тогда и правила AdGuard нет
yt_gq_on() {
    local n
    zapret_cap cb || return 0
    $iptables -t mangle -N "$CHAIN_YT_GQ" 2>/dev/null; $iptables -t mangle -F "$CHAIN_YT_GQ" 2>/dev/null
    for n in $(grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$' "$ZAPRET_DIR/google-ipv4.txt" 2>/dev/null); do
        $iptables -t mangle -A "$CHAIN_YT_GQ" -d "$n" -j CONNMARK --set-xmark "$YT_GQ_MARK/$YT_GQ_MARK" 2>/dev/null
    done
    $iptables -t mangle -I OUTPUT 1 -p udp --dport 443 -m connbytes --connbytes 1:1 --connbytes-dir original --connbytes-mode packets -j "$CHAIN_YT_GQ" 2>/dev/null
}

# Адрес — сервисы самого Google, не Google Cloud (warp/google-ipv4.txt: goog.json минус cloud.json). Нет файла — как раньше, да
yt_front_own() {   # адрес
    [ -s "$MODULE_DIR/warp/google-ipv4.txt" ] || return 0
    awk -F'[./]' -v a="$1" 'BEGIN { split(a, o, "."); x = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4] }
        /^[0-9]/ && NF == 5 { s = (($1 * 256 + $2) * 256 + $3) * 256 + $4; if (x >= s && x < s + 2 ^ (32 - $5)) { f = 1; exit } }
        END { exit !f }' "$MODULE_DIR/warp/google-ipv4.txt" 2>/dev/null
}
# --- Мёртвые фронты (YT_DEAD_FAILFAST): быстрый отказ, по сети, на YT_FRONT_TTL ------------------
# Адрес Google (не видео), где у телефона дважды за YT_RETRY_WIN сервер после рукопожатия не прислал ни байта
# данных (ClientHello не подтверждён или подтверждён и тишина, 1 с или 6×RTT; и закрывающиеся), — новым
# соединениям к нему RST на SYN (CHAIN_YT_FRONT: OUTPUT и FORWARD), висящие — ss -K: приложение сразу берёт
# другой адрес из ответа DNS. 15.11 YOTA: у youtubei.googleapis.com 8 адресов, мёртв 172.217.114.4 (через
# WARP жив — блок по адресу на пути, малое окно не лечит); с отказом за 9 мин шортсов одна попытка к нему и
# 0 зависаний API против 4 соединений, висевших до 8 мин. Свой список у каждой сети и короткий срок: ТСПУ
# разные, адрес, мёртвый здесь, в другой сети или через час может быть жив. Не больше 16 на сеть; первые
# 30 с после включения — мимо (прежний отброс ловил там живые адреса)
yt_front_hit() {   # адрес now
    local p k="${NET_KEY:--}"
    case "$1" in *[!0-9.]*|'') return 0 ;; esac
    [ $(($2 - YT_DEAD_ON_TS)) -ge 30 ] || return 0
    # пауза после волны — только в сети, где была волна (отказы тоже по сетям)
    [ "$k" != "$YT_FRONT_HOLD_KEY" ] || [ "$2" -ge "$YT_FRONT_HOLD" ] || return 0
    printf '%s\n' "$YT_FRONT_LIST" | awk -v k="$k" -v d="$1" '$1 == k && $2 == d { f = 1 } END { exit !f }' && return 0
    p=$(printf '%s\n' "$YT_FRONT_DEAD" | awk -v d="$1" -v now="$2" -v w="$YT_RETRY_WIN" '$1 == d && now - $2 <= w { print $2; exit }')
    YT_FRONT_DEAD=$(printf '%s\n' "$YT_FRONT_DEAD" | awk -v d="$1" -v now="$2" -v w="$YT_RETRY_WIN" 'NF == 2 && $1 != d && now - $2 <= w')
    if [ -z "$p" ]; then
        YT_FRONT_DEAD="$YT_FRONT_DEAD
$1 $2"
        return 0
    fi
    # Волна: молчит не адрес, а весь Google (16.11 YOTA, 09:00 и 13:40 — за 5 мин в отказ ушли все 8 адресов API
    # и фронты youtube.com; автопроверка потом видела «HTTPS молчит, HTTP отвечает» — это и наш RST). Отказ
    # тогда только мешает: после волны приложение ещё до 15 мин не пускали бы к ожившим адресам. Третий адрес
    # сети за 2 мин — снимаем её отказы и 10 мин новых не ставим
    # Google Cloud в счёт не идёт — там чужие сайты: 23.12 YOTA, 4 адреса api.mixpanel.com (закрыты по адресу, молчит и
    # порт 80) дали 6 «волн» за 1,5 ч при живом Google, и отказов мёртвым фронтам YouTube по 10–30 мин не было
    p=0
    if yt_front_own "$1"; then
        p=$(printf '%s\n' "$YT_FRONT_LIST" | awk -v k="$k" -v t="$YT_FRONT_TTL" -v now="$2" '$1 == k && $3 - t > now - 120 { print $2 }' | \
            { n=0; while read -r fa; do yt_front_own "$fa" && n=$((n + 1)); done; echo $n; })
    fi
    # Волна с живым QUIC (YT_QWAVE_UNTIL, yt_qwave_check) — отказы по TCP не снимаем, а ставим дальше: приложение с RST
    # сразу уходит на QUIC, а не висит на молчащем TCP (19.12: Play и Google Play Services по 45 пакетов на 1 ответ)
    if [ "$p" -ge 2 ] && [ "$2" -ge "$YT_QWAVE_UNTIL" ]; then
        # Снова волна в той же сети до 10 мин после конца паузы — это та же волна, а не новая: 19.12 YOTA одна волна
        # 18:19–21:00 в журнале шла «волнами» каждые 10–13 мин — пауза 600 с кончалась, за 9–371 с молчали ещё 3 адреса.
        # Тогда пауза 30 мин: реже ставить и снимать отказы, пока волна не прошла
        if [ "$k" = "$YT_FRONT_HOLD_KEY" ] && [ "$YT_FRONT_HOLD" -gt 0 ] && [ $(($2 - YT_FRONT_HOLD)) -le 600 ]; then
            YT_FRONT_HOLD=$(($2 + 1800)); YT_FRONT_DEAD=""
            YT_FRONT_LIST=$(printf '%s\n' "$YT_FRONT_LIST" | awk -v k="$k" 'NF == 3 && $1 != k')
            log "YouTube: волна Google продолжается (с $YT_FRONT_WAVE_HM; снова $((p + 1)) адреса за 2 мин, последний $1) — отказы сети сняты, 30 мин новых не ставлю"
        else
            YT_FRONT_HOLD=$(($2 + 600)); YT_FRONT_HOLD_KEY="$k"; YT_FRONT_DEAD=""; YT_FRONT_WAVE_HM=$(date +%H:%M)
            YT_FRONT_LIST=$(printf '%s\n' "$YT_FRONT_LIST" | awk -v k="$k" 'NF == 3 && $1 != k')
            log "YouTube: молчат сразу несколько адресов Google ($((p + 1)) за 2 мин, последний $1) — похоже на волну ТСПУ, а не на мёртвый адрес: отказы сети сняты, 10 мин новых не ставлю"
        fi
        YT_FRONT_KEY=""; yt_front_sync "$2"
        # после yt_front_sync: отказы этой сети уже сняты из цепочки — проверку не отобьёт наш RST
        yt_google_probe "волна фронтов"
        return 0
    fi
    [ "$(printf '%s\n' "$YT_FRONT_LIST" | awk -v k="$k" '$1 == k' | wc -l)" -lt 16 ] || return 0
    YT_FRONT_LIST="$YT_FRONT_LIST
$k $1 $(($2 + YT_FRONT_TTL))"
    ss -K -tn dst "$1" dport = :443 >/dev/null 2>&1
    log "YouTube: $1 — сервер Google дважды молчит после рукопожатия — отказ новым соединениям к нему на $((YT_FRONT_TTL / 60)) мин (приложение возьмёт другой адрес)"
    # в волну с живым QUIC — проверка снова (не чаще раза в 10 мин): волна держится — продлится и режим
    [ "$2" -lt "$YT_QWAVE_UNTIL" ] && yt_google_probe "волна фронтов, QUIC жив"
    YT_FRONT_KEY=""   # собрать цепочку заново
    yt_front_sync "$2"
}
# цепочка CHAIN_YT_FRONT — по списку текущей сети без истёкших; другая сеть — её адреса. Не ip: local
# в этих шеллах видна и в вызываемых функциях — update_status (phone_status_refresh) взял бы $ip за /system/bin/ip.
# REJECT tcp-reset — только с -p tcp, иначе «Invalid argument» (и 2>/dev/null его прятал)
yt_front_sync() {   # now
    local k="${NET_KEY:--}" fa
    YT_FRONT_TS=$1
    # та же сеть и ничего не истекло — цепочка уже верна
    [ "$k" = "$YT_FRONT_KEY" ] && ! printf '%s\n' "$YT_FRONT_LIST" | awk -v now="$1" 'NF == 3 && $3 <= now { f = 1 } END { exit !f }' && return 0
    printf '%s\n' "$YT_FRONT_LIST" | awk -v now="$1" -v k="$k" 'NF == 3 && $3 <= now && $1 == k { print $2 }' | \
        while read -r fa; do log "YouTube: $fa — срок отказа истёк, снова пускаю (если по-прежнему молчит — вернётся)"; done
    YT_FRONT_LIST=$(printf '%s\n' "$YT_FRONT_LIST" | awk -v now="$1" 'NF == 3 && $3 > now')
    YT_FRONT_KEY="$k"
    $iptables -F "$CHAIN_YT_FRONT" 2>/dev/null
    # мёртв он на прямом пути (замер — по соединениям через WAN): через VPN и WARP — не трогаем
    $iptables -A "$CHAIN_YT_FRONT" -o tun+ -j RETURN 2>/dev/null
    $iptables -A "$CHAIN_YT_FRONT" -o warp+ -j RETURN 2>/dev/null
    # приложения телефона: метку получили в mangle OUTPUT, но «-o» здесь ещё видит прежний интерфейс — 23.12 приложение с
    # выходом через WARP получало RST (3 из 3), с этим правилом 200. То же у Firefox VPN
    $iptables -A "$CHAIN_YT_FRONT" -m mark --mark $WARP_MARK/$WARP_MARK -j RETURN 2>/dev/null
    $iptables -A "$CHAIN_YT_FRONT" -m mark --mark $OPERA_MARK/$OPERA_MARK -j RETURN 2>/dev/null
    # проверки модуля (connmark 0x08000000 ставится в mangle OUTPUT — до этой цепочки) видят сеть как есть, без нашего RST
    $iptables -A "$CHAIN_YT_FRONT" -m connmark --mark 0x08000000/0x08000000 -j RETURN 2>/dev/null
    YT_FRONT_N=0
    for fa in $(printf '%s\n' "$YT_FRONT_LIST" | awk -v k="$k" '$1 == k { print $2 }'); do
        # только TCP: 19.12 YOTA (новый адрес, волна) youtubei.googleapis.com на 172.217.114.4 и .116.4 по TCP молчал, а по
        # QUIC отвечал 204 — так Chrome и живёт в волну. Отказ по UDP (с 17.12) отрезал приложению этот путь; видеостойкам
        # QUIC режет отдельно CHAIN_YT_RAMPQ (там он и правда мёртв)
        $iptables -A "$CHAIN_YT_FRONT" -d "$fa" -p tcp -j REJECT --reject-with tcp-reset 2>/dev/null && YT_FRONT_N=$((YT_FRONT_N + 1))
    done
    phone_status_refresh
}
# Сменился адрес или WAN (loop.sh, net_diff): отказы, пауза после волны и режим «волна с живым QUIC» — вердикт прошлого адреса.
# ТСПУ YOTA наказывает адрес (смена адреса лечит волну), а NET_KEY при «Переподключить сеть» тот же: без сброса новый адрес
# до 30 мин жил бы без отказов, со старыми отказами и с «волна продолжается» от прошлого (ревью 19.12). Правило AdGuard
# снимет yt_qwave_adg на следующем проходе; старый итог проверки (YT_QWAVE_SEEN) режим не вернёт
yt_front_netchg() {
    local now
    now=$(date +%s)
    # в журнал — только если было что снимать: истёкшие пауза и режим остаются в переменных прошлым временем (ревью 19.12)
    if [ -n "$YT_FRONT_LIST$YT_FRONT_DEAD" ] || [ "$YT_FRONT_HOLD" -gt "$now" ] || [ "$YT_QWAVE_UNTIL" -gt "$now" ]; then
        log "YouTube: сменилась сеть или адрес — отказы фронтам Google, пауза после волны и режим «волна с живым QUIC» прошлого адреса сняты"
    fi
    YT_FRONT_LIST=""; YT_FRONT_DEAD=""; YT_FRONT_HOLD=0; YT_FRONT_HOLD_KEY=""; YT_FRONT_WAVE_HM=""; YT_QWAVE_UNTIL=0
    YT_FRONT_KEY=""; yt_front_sync "$now"
    yt_rampq_reset
}

# --- YT_CH_DELAY: первая отправка ClientHello с googlevideo.com — DROP (см. service.sh) -------------
# Хук из yt_dead_on (снимает yt_dead_hooks_off), только телефон: у раздачи connmark стирает tether_unblock. Пакеты 3–6
# соединения (ClientHello из одного или двух сегментов) со строкой googlevideo.com, пока у соединения нет YT_CHD_MARK:
# пометить и отбросить — повтор ядра (через ~0,25 с, тот же сегмент) уже с пометкой и уходит в nfqws как обычно.
# uid 0 (nfqws, проверки модуля) мимо, VPN (tun) и WARP (connmark WARP_MARK) мимо. Ядро без string/connbytes/connmark — правило не встанет, без паузы
# Пауза нужна, если видеопрофиль кэшей — с прежними подделками (плохой ack). 20.12 подделки со сдвигом
# seq (профиль кэшей zapret2_gv_cache) обрыв на 2-й секунде снимают сами: 0/180 без паузы против 26/180 у прежних. Профиль —
# из аргументов запущенного nfqws2 (ZAPRET_ARGS_RUN): от первого --hostlist-domains=googlevideo до следующего --new —
# профиль кэшей (стоит впереди), иначе свой профиль стратегии или ядро; не Z2_CUSTOM — его перезаписывают стратегии сайтов (ZAPRET_ALT), загруженные после основной (ревью 20.12)
yt_chd_need() {
    local p
    p=${ZAPRET_ARGS_RUN#*--hostlist-domains=googlevideo}
    [ "$p" = "$ZAPRET_ARGS_RUN" ] && return 0   # видеопрофиля нет — с паузой, как было
    p=${p%% --new *}
    case "$p" in *tcp_seq=-10000*) return 1 ;; esac
    return 0
}
# nfqws перезапущен с другими аргументами (стратегия из WebUI, своя для сети), а правила обхода не пересобирались — пауза
# по новому видеопрофилю: иначе оставалась бы от прежней стратегии (ревью 20.12)
yt_chd_redo() {
    [ "$YT_DEAD_STATE" = on ] && [ "$ZAPRET_PHONE" = 1 ] || return 0
    yt_chd_off; yt_chd_on
}
yt_chd_on() {
    [ "$YT_CH_DELAY" = 1 ] && yt_chd_need || return 0
    $iptables -t mangle -N "$CHAIN_YT_CHD1" 2>/dev/null; $iptables -t mangle -F "$CHAIN_YT_CHD1" 2>/dev/null
    # и видеометку (YT_CTMARK) сразу: её ставит YT_MARK_OUT только в пакетах 1–6, а с паузой (повтор, проба хвоста у
    # ClientHello из двух сегментов) имя могло прийти позже — 19.12 14:33–14:37 четыре видеостойки ушли в отказ фронтов
    $iptables -t mangle -A "$CHAIN_YT_CHD1" -j CONNMARK --set-xmark "$YT_CHD_MARK/$YT_CHD_MARK" 2>/dev/null || { yt_chd_off; return 0; }
    $iptables -t mangle -A "$CHAIN_YT_CHD1" -j CONNMARK --set-xmark "$YT_CTMARK/$YT_CTMARK" 2>/dev/null
    $iptables -t mangle -A "$CHAIN_YT_CHD1" -j DROP 2>/dev/null
    $iptables -t mangle -N "$CHAIN_YT_CHD" 2>/dev/null; $iptables -t mangle -F "$CHAIN_YT_CHD" 2>/dev/null
    $iptables -t mangle -A "$CHAIN_YT_CHD" -o tun+ -j RETURN 2>/dev/null
    # WARP — по метке соединения: свою метку пакету WARP ставит ниже в этом же mangle OUTPUT, и на warp0 пакет уходит
    # уже после нас — «-o warp+» здесь ещё не совпадает (ревью 19.12)
    $iptables -t mangle -A "$CHAIN_YT_CHD" -m connmark --mark "${WARP_MARK:-0x20000000}/${WARP_MARK:-0x20000000}" -j RETURN 2>/dev/null
    # Только кэши оператора — адреса вне сетей Google (google-ipv4.txt): там обрыв на 2-й секунде и доказан (кэш YOTA
    # 23/130 без паузы, 1/180 с ней). Стойкам Google — без паузы (CHAIN_YT_CHDR: сразу пометка «уже отброшено»): 19.12
    # шортс (74.125.11.36) и стрим (74.125.111.132) с паузой не открылись — соединение закрывалось на 112 Б раньше, чем
    # модуль замечал молчащую стойку и давал ей малое окно; без паузы шли сразу. Почему так — не выяснено
    local n
    # уже помеченные (отброшено или сеть Google) — сразу мимо, не через список сетей на каждом пакете
    $iptables -t mangle -A "$CHAIN_YT_CHD" -m connmark --mark "$YT_CHD_MARK/$YT_CHD_MARK" -j RETURN 2>/dev/null
    $iptables -t mangle -N "$CHAIN_YT_CHDR" 2>/dev/null; $iptables -t mangle -F "$CHAIN_YT_CHDR" 2>/dev/null
    for n in $(grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$' "$ZAPRET_DIR/google-ipv4.txt" 2>/dev/null); do
        $iptables -t mangle -A "$CHAIN_YT_CHDR" -d "$n" -j CONNMARK --set-xmark "$YT_CHD_MARK/$YT_CHD_MARK" 2>/dev/null
    done
    $iptables -t mangle -A "$CHAIN_YT_CHD" -j "$CHAIN_YT_CHDR" 2>/dev/null
    $iptables -t mangle -A "$CHAIN_YT_CHD" -m connmark --mark "$YT_CHD_MARK/$YT_CHD_MARK" -j RETURN 2>/dev/null
    $iptables -t mangle -A "$CHAIN_YT_CHD" -m connbytes --connbytes 3:6 --connbytes-dir original --connbytes-mode packets \
        -m string --string googlevideo.com --algo bm -j "$CHAIN_YT_CHD1" 2>/dev/null || { yt_chd_off; return 0; }
    # только первые 6 пакетов соединения: ClientHello в них, а список сетей Google (130 правил) иначе проходил бы каждый
    # пакет каждого HTTPS-соединения не к Google — им пометка не ставится (ревью 19.12)
    $iptables -t mangle -I OUTPUT 1 -p tcp --dport 443 -m owner ! --uid-owner 0 -m connbytes --connbytes 1:6 --connbytes-dir original --connbytes-mode packets -j "$CHAIN_YT_CHD" 2>/dev/null
}
yt_chd_off() {
    local _n=0
    while [ $_n -lt 8 ] && $iptables -t mangle -D OUTPUT -p tcp --dport 443 -m owner ! --uid-owner 0 -m connbytes --connbytes 1:6 --connbytes-dir original --connbytes-mode packets -j "$CHAIN_YT_CHD" 2>/dev/null; do _n=$((_n + 1)); done
    $iptables -t mangle -F "$CHAIN_YT_CHD" 2>/dev/null; $iptables -t mangle -X "$CHAIN_YT_CHD" 2>/dev/null
    $iptables -t mangle -F "$CHAIN_YT_CHD1" 2>/dev/null; $iptables -t mangle -X "$CHAIN_YT_CHD1" 2>/dev/null
    $iptables -t mangle -F "$CHAIN_YT_CHDR" 2>/dev/null; $iptables -t mangle -X "$CHAIN_YT_CHDR" 2>/dev/null
}

# --- YT_HOLD_MAX: googlevideo.com напрямую до запуска nfqws — DROP (см. service.sh) ---------------
# Весь TCP 443 со строкой googlevideo.com (без connbytes: повторы ClientHello тоже), только напрямую — VPN и WARP мимо.
# Ставит старт демона и выход при перезапуске (restart_flag_fresh), снимает yt_hold_check: обход включился или срок
yt_hold_on() {
    [ "$ZAPRET_ENABLE" = 1 ] && [ "${YT_HOLD_MAX:-0}" -gt 0 ] || return 0
    $iptables -N "$CHAIN_YT_HOLD" 2>/dev/null
    $iptables -F "$CHAIN_YT_HOLD" 2>/dev/null
    $iptables -A "$CHAIN_YT_HOLD" -o tun+ -j RETURN 2>/dev/null
    $iptables -A "$CHAIN_YT_HOLD" -o warp+ -j RETURN 2>/dev/null
    $iptables -A "$CHAIN_YT_HOLD" -m mark --mark $WARP_MARK/$WARP_MARK -j RETURN 2>/dev/null   # как в yt_front_sync
    $iptables -A "$CHAIN_YT_HOLD" -m mark --mark $OPERA_MARK/$OPERA_MARK -j RETURN 2>/dev/null
    # ядро без string — нечем узнать имя, удержания нет
    $iptables -A "$CHAIN_YT_HOLD" -p tcp --dport 443 -m string --string googlevideo.com --algo bm -j DROP 2>/dev/null || { yt_hold_off; return 0; }
    $iptables -C OUTPUT -p tcp --dport 443 -j "$CHAIN_YT_HOLD" 2>/dev/null || \
        { [ "$ZAPRET_PHONE" = 1 ] && $iptables -I OUTPUT 1 -p tcp --dport 443 -j "$CHAIN_YT_HOLD" 2>/dev/null; }
    $iptables -C FORWARD -p tcp --dport 443 -j "$CHAIN_YT_HOLD" 2>/dev/null || \
        $iptables -I FORWARD 1 -p tcp --dport 443 -j "$CHAIN_YT_HOLD" 2>/dev/null
    YT_HOLD_TS=$(date +%s)
}
yt_hold_off() {
    local _n=0
    while [ $_n -lt 8 ] && $iptables -D OUTPUT -p tcp --dport 443 -j "$CHAIN_YT_HOLD" 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -D FORWARD -p tcp --dport 443 -j "$CHAIN_YT_HOLD" 2>/dev/null; do _n=$((_n + 1)); done
    $iptables -F "$CHAIN_YT_HOLD" 2>/dev/null; $iptables -X "$CHAIN_YT_HOLD" 2>/dev/null
    YT_HOLD_TS=0
}
# из цикла (zapret_reconcile): обход включился — снять; не включился за YT_HOLD_MAX — тоже (видео без обхода лучше, чем никакого)
yt_hold_check() {
    [ "$YT_HOLD_TS" -gt 0 ] || return 0
    if [ "$ZAPRET_STATE" = on ] && zapret_alive; then
        log "YouTube: обход включился через $(( $(date +%s) - YT_HOLD_TS )) с — googlevideo снова пускаю"
        yt_hold_off
    elif [ $(( $(date +%s) - YT_HOLD_TS )) -ge "${YT_HOLD_MAX:-60}" ]; then
        log "YouTube: обход не включился за ${YT_HOLD_MAX:-60} с — googlevideo пускаю без него"
        yt_hold_off
    fi
}

# --- YT_WSSIZE_RAMP: малое окно для молчащих стоек (см. service.sh) -------------------
yt_ramp_on() { [ "$YT_WSSIZE_RAMP" = 1 ] && [ "$YT_DEAD_FAILFAST" = 1 ] && [ -n "$ZAPRET_ARGS_RUN" ]; }
# цепочка CHAIN_YT_RAMP по списку текущей сети: все исходящие пакеты к стойкам — в nfqws2 (без
# connbytes: vt_wssize_ramp правит окно в каждом пакете соединения); 0.0.0.0/32 — заглушка файла
yt_ramp_chain() {
    local n
    $iptables -t mangle -N "$CHAIN_YT_RAMP" 2>/dev/null
    $iptables -t mangle -F "$CHAIN_YT_RAMP" 2>/dev/null
    # QUIC к тем же стойкам — отказ (YT_RAMP_QUIC); через VPN и WARP — мимо
    $iptables -N "$CHAIN_YT_RAMPQ" 2>/dev/null
    $iptables -F "$CHAIN_YT_RAMPQ" 2>/dev/null
    yt_ramp_on || return 0
    # соединения гонки (YT_RACE) — мимо малого окна: дальше обычными правилами очереди. Профиль nfqws2 у них тот же
    # (выбирается по адресу), поэтому метка и на пакете: по ней vt_wssize_ramp их не трогает
    $iptables -t mangle -A "$CHAIN_YT_RAMP" -m connmark --mark "$YT_RACE_MARK/$YT_RACE_MARK" -j MARK --set-xmark "$YT_RACE_MARK/$YT_RACE_MARK" 2>/dev/null
    $iptables -t mangle -A "$CHAIN_YT_RAMP" -m connmark --mark "$YT_RACE_MARK/$YT_RACE_MARK" -j RETURN 2>/dev/null
    YT_RACE_SIG=""; YT_QRACE_SIG=""; YT_RACE_T_SIG=""      # список стоек поменялся — перенаправление гонок собрать заново
    if [ "${YT_RAMP_QUIC:-0}" = 1 ]; then
        $iptables -A "$CHAIN_YT_RAMPQ" -o tun+ -j RETURN 2>/dev/null
        $iptables -A "$CHAIN_YT_RAMPQ" -o warp+ -j RETURN 2>/dev/null
        $iptables -A "$CHAIN_YT_RAMPQ" -m mark --mark $WARP_MARK/$WARP_MARK -j RETURN 2>/dev/null   # как в yt_front_sync
    fi
    for n in $(grep -v '^0\.0\.0\.0/32$' "$YT_RAMP_RUN" 2>/dev/null); do
        case "$n" in *[!0-9./]*|'') continue ;; esac
        $iptables -t mangle -A "$CHAIN_YT_RAMP" -d "$n" -j NFQUEUE --queue-num "$ZAPRET_QNUM" --queue-bypass 2>/dev/null
        [ "${YT_RAMP_QUIC:-0}" = 1 ] && $iptables -A "$CHAIN_YT_RAMPQ" -d "$n" -p udp -j REJECT --reject-with icmp-port-unreachable 2>/dev/null
    done
    # временно открытые (yt_rampq_hit) — выше отказов
    [ "${YT_RAMP_QUIC:-0}" = 1 ] && [ "$YT_RAMPQ_KEY" = "${NET_KEY:--}" ] && \
        for n in $(printf '%s\n' "$YT_RAMPQ_OPEN" | awk 'NF == 2 { print $1 }'); do
            $iptables -I "$CHAIN_YT_RAMPQ" 1 -d "$n" -p udp -j RETURN 2>/dev/null
        done
    return 0
}
# --- YT_RAMPQ_HITS: стойка малого окна молчит по TCP и на запросы видео — на время пустить к ней QUIC (см. service.sh) ---
# пробьёт ли подделка QUIC ТСПУ: у профиля QUIC стратегии (первый, по ipset.list) нет подделок с TTL ниже 9. Стенд 23.12: TTL 7–8 —
# 0 из 26, от 9 и без ограничения — 45 из 45. Нет профиля QUIC или подделка приложениям выключена — тоже нет
yt_rampq_fake_ok() {
    [ "$QUIC_BLOCK_YT" = 1 ] && [ "$QUIC_YT_FAKE" = 1 ] || return 1
    printf '%s\n' "$ZAPRET_ARGS_RUN" | awk '{
        n = split($0, s, / --new /)
        for (i = 1; i <= n && !d; i++) {
            if (s[i] !~ /filter-l7=quic/ || s[i] !~ /\/ipset\.list/) continue
            d = 1; m = split(s[i], t, " ")
            for (j = 1; j <= m; j++) {
                if (t[j] !~ /^--lua-desync=fake:/) continue
                f = 1; k = split(t[j], a, ":")
                for (x = 1; x <= k; x++) {
                    if (a[x] ~ /^ip_ttl=/ && substr(a[x], 8) + 0 < 9) bad = 1
                    if (a[x] ~ /^ip_autottl=/) { v = a[x]; sub(/^[^,]*,/, "", v); if (v + 0 < 9) bad = 1 }
                }
            }
        }
    } END { exit !(f && !bad) }'
}
# сменился адрес (yt_front_netchg): молчание стоек было вердиктом прошлого адреса — штраф ТСПУ на нём и остался
yt_rampq_reset() {
    local n c=0
    for n in $(printf '%s\n' "$YT_RAMPQ_OPEN" | awk 'NF == 2 { print $1 }'); do
        $iptables -D "$CHAIN_YT_RAMPQ" -d "$n" -p udp -j RETURN 2>/dev/null
        c=$((c + 1))
    done
    [ "$c" -gt 0 ] && log "YouTube: сменилась сеть или адрес — QUIC к стойкам малого окна снова закрыт (было открыто: $c)"
    YT_RAMPQ_SEEN=""; YT_RAMPQ_OPEN=""; YT_RACE_MISS_TS=$(date +%s)
}
yt_rampq_hit() {   # адрес now
    local net n
    [ "${YT_RAMP_QUIC:-0}" = 1 ] && [ "${YT_RAMPQ_HITS:-0}" -gt 0 ] && yt_ramp_on || return 0
    yt_rampq_sync "$2"
    net=$(echo "$1" | awk -F. '{ printf "%d.%d.%d.%d/28", $1, $2, $3, $4 - $4 % 16 }')
    grep -qx "$net" "$YT_RAMP_RUN" 2>/dev/null || return 0      # не в списке — QUIC и так не закрыт
    printf '%s\n' "$YT_RAMPQ_OPEN" | awk -v n="$net" '$1 == n { f = 1 } END { exit !f }' && return 0
    YT_RAMPQ_SEEN=$(printf '%s\n' "$YT_RAMPQ_SEEN" | awk -v now="$2" -v w="$YT_RAMPQ_WIN" 'NF == 2 && now - $2 <= w'; echo "$net $2")
    n=$(printf '%s\n' "$YT_RAMPQ_SEEN" | awk -v n="$net" '$1 == n { c++ } END { print c + 0 }')
    [ "$n" -ge "$YT_RAMPQ_HITS" ] || return 0
    yt_rampq_fake_ok || return 0
    $iptables -I "$CHAIN_YT_RAMPQ" 1 -d "$net" -p udp -j RETURN 2>/dev/null || return 0
    YT_RAMPQ_SEEN=$(printf '%s\n' "$YT_RAMPQ_SEEN" | awk -v n="$net" 'NF == 2 && $1 != n')
    YT_RAMPQ_OPEN="$YT_RAMPQ_OPEN
$net $(($2 + YT_RAMPQ_HOLD))"
    log "YouTube: $1 — стойка $net не ответила на $n запроса по TCP за $((YT_RAMPQ_WIN / 60)) мин — пускаю к ней QUIC на $((YT_RAMPQ_HOLD / 3600)) ч"
}
# срок вышел — снова отказ; другая сеть — забыть всё (правила при этом собирает yt_ramp_chain, но список стоек мог совпасть);
# сменились стратегия или режим QUIC, и подделка больше не пробивает, — тоже
yt_rampq_sync() {   # now
    local n k="${NET_KEY:--}" x=""
    [ "$YT_RAMPQ_KEY" = "$k" ] || { YT_RAMPQ_SEEN=""; x=1; }
    if [ "$YT_RAMPQ_ARGS" != "$QUIC_BLOCK_YT$QUIC_YT_FAKE$ZAPRET_ARGS_RUN" ]; then
        YT_RAMPQ_ARGS="$QUIC_BLOCK_YT$QUIC_YT_FAKE$ZAPRET_ARGS_RUN"
        yt_rampq_fake_ok || x=1
    fi
    if [ -n "$YT_RAMPQ_OPEN" ]; then
        for n in $(printf '%s\n' "$YT_RAMPQ_OPEN" | awk -v now="$1" -v x="$x" 'NF == 2 && (x == 1 || $2 <= now) { print $1 }'); do
            $iptables -D "$CHAIN_YT_RAMPQ" -d "$n" -p udp -j RETURN 2>/dev/null
            YT_RAMPQ_OPEN=$(printf '%s\n' "$YT_RAMPQ_OPEN" | awk -v n="$n" 'NF == 2 && $1 != n')
        done
    fi
    YT_RAMPQ_KEY="$k"
}
# список текущей сети (YT_RAMP_RUN) из YT_RAMP_FILE — записи моложе YT_RAMP_HOURS; из файла удаляю старше
# недели (или срока, если он длиннее): укоротили срок на пробу и вернули — стойки не узнавать заново; поменялся — цепочка
# заново, а файл nfqws2 перечитывает сам
yt_ramp_sync() {   # now
    local k="${NET_KEY:--}"
    YT_RAMP_KEY="$k"; YT_RAMP_TS=$1
    local ttl=$((${YT_RAMP_HOURS:-48} * 3600)) keep=604800
    [ "$ttl" -gt "$keep" ] && keep=$ttl
    if [ -f "$YT_RAMP_FILE" ]; then
        awk -F'|' -v now="$1" -v ttl="$keep" 'NF == 3 && now - $3 < ttl' "$YT_RAMP_FILE" > "$YT_RAMP_FILE.new" 2>/dev/null
        if cmp -s "$YT_RAMP_FILE.new" "$YT_RAMP_FILE"; then rm -f "$YT_RAMP_FILE.new"; else chmod 600 "$YT_RAMP_FILE.new"; mv -f "$YT_RAMP_FILE.new" "$YT_RAMP_FILE"; fi
    fi
    { echo 0.0.0.0/32; K="$k" awk -F'|' -v now="$1" -v ttl="$ttl" '$1 == ENVIRON["K"] && now - $3 < ttl { print $2 }' "$YT_RAMP_FILE" 2>/dev/null | sort -u; } > "$YT_RAMP_RUN.new"
    YT_RAMP_N=$(( $(wc -l < "$YT_RAMP_RUN.new") - 1 ))
    if cmp -s "$YT_RAMP_RUN.new" "$YT_RAMP_RUN"; then rm -f "$YT_RAMP_RUN.new"; return 0; fi
    mv -f "$YT_RAMP_RUN.new" "$YT_RAMP_RUN"
    yt_ramp_chain
    # «не помогает» (yt_ramp_hit) — только для стоек, что ещё в списке
    local n b=""
    for n in $YT_RAMP_BAD; do grep -qx "$n" "$YT_RAMP_RUN" && b="$b $n"; done
    YT_RAMP_BAD="$b"
    # число стоек в статусе (WebUI): сам он пишется только по событиям
    phone_status_refresh
}
# nfqws2 запущен заново: настоящий масштаб окна каждого соединения к стойкам (vt_wssize_ramp) остался в
# прежнем — без него сервер видит окно в ~128 раз меньше, и видео ползёт. Соединения телефона рвём (ss -K),
# раздаче — RST на следующий пакет клиента; приложение откроет новые
yt_ramp_kill() {
    local n c=0 t=0 l src sp dip now wip="$LAST_WAN_IP"
    # список стоек — текущей сети: при смене сети nfqws2 перезапускается раньше, чем yt_dead_scan его обновит,
    # и рвались бы соединения к стойкам прежней сети (ревью 15.11)
    [ "$YT_RAMP_KEY" = "${NET_KEY:--}" ] || yt_ramp_sync "$(date +%s)"
    for n in $(grep -v '^0\.0\.0\.0/32$' "$YT_RAMP_RUN" 2>/dev/null); do
        case "$n" in *[!0-9./]*|'') continue ;; esac
        c=$((c + $(ss -K -tn state established dst "$n" dport = :443 2>/dev/null | awk 'NR > 1' | wc -l)))
    done
    # Раздача: её соединения ss не видит (транзит) — из conntrack (клиент раздачи наружу через WAN: ответ идёт
    # на адрес телефона) к стойкам списка; каждому — RST на следующий пакет клиента (CHAIN_YT_RST, 5 мин,
    # снимает yt_retry_hits — как у застрявших). Клиент сразу откроет новое, и его SYN пройдёт малое окно.
    # Цепочку создаём здесь же: при запуске демона nfqws2 стартует раньше yt_dead_on, а соединения в
    # conntrack — от прежнего
    # адрес WAN — как в yt_dead_scan: при запуске демона LAST_WAN_IP бывает ещё пуст, а в сети с CLAT IPv4 у v4-<WAN>
    [ -n "$wip" ] || wip=$($ip -4 addr show "$LAST_WAN_IFACE" 2>/dev/null | awk '/inet / {sub(/\/.*/, "", $2); print $2; exit}')
    [ -n "$wip" ] || wip=$($ip -4 addr show "v4-$LAST_WAN_IFACE" 2>/dev/null | awk '/inet / {sub(/\/.*/, "", $2); print $2; exit}')
    if [ -n "$wip" ] && [ -n "$CONNTRACK_BIN" ]; then
        now=$(date +%s)
        $iptables -N "$CHAIN_YT_RST" 2>/dev/null
        for l in $($CONNTRACK_BIN -L -p tcp --dport 443 2>/dev/null | awk -v wip="$wip" -v rf="$YT_RAMP_RUN" '
            FILENAME == rf {
                if ($1 ~ /^[0-9.]+\/[0-9]+$/ && $1 != "0.0.0.0/32") {
                    split($1, a, "/"); split(a[1], o, "."); b = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]
                    nb[++nn] = b; ne[nn] = b + 2 ^ (32 - a[2]) - 1
                }
                next
            }
            / ESTABLISHED / {
                src = ""; dst = ""; rdst = ""; sp = ""
                for (i = 1; i <= NF; i++) {
                    split($i, kv, "=")
                    if (kv[1] == "src" && src == "") src = kv[2]
                    else if (kv[1] == "dst") { if (dst == "") dst = kv[2]; else if (rdst == "") rdst = kv[2] }
                    else if (kv[1] == "sport" && sp == "") sp = kv[2]
                }
                if (src == wip || rdst != wip) next
                split(dst, o, "."); x = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]
                for (j = 1; j <= nn; j++) if (x >= nb[j] && x <= ne[j]) { print src "_" sp "_" dst; break }
            }' "$YT_RAMP_RUN" -); do
            src=${l%%_*}; l=${l#*_}; sp=${l%%_*}; dip=${l#*_}
            case "$src" in *[!0-9.]*|'') continue ;; esac
            case "$sp" in *[!0-9]*|'') continue ;; esac
            case "$dip" in *[!0-9.]*|'') continue ;; esac
            # 5 мин, а не 20 с, как у застрявших: соединение в пуле простаивает минутами, и без пакета клиента
            # правило снялось бы, не сработав (порт клиента в правиле — чужое не заденет)
            $iptables -I "$CHAIN_YT_RST" -s "$src" -d "$dip" -p tcp --sport "$sp" --dport 443 -j REJECT --reject-with tcp-reset 2>/dev/null && {
                YT_RETRY_RJ="$YT_RETRY_RJ
$((now + 300)) $src $sp $dip"
                t=$((t + 1))
            }
        done
    fi
    [ $((c + t)) -gt 0 ] && log "YouTube: nfqws2 перезапущен — порвано соединений к стойкам малого окна: телефона $c, раздачи $t (RST на следующий пакет клиента; их окно он больше не пересчитывает)"
    return 0
}
# --- YT_RACE: гонка соединений вместо малого окна — телефону (см. service.sh) ---------------
# nat OUTPUT -> CHAIN_YT_RACE: TCP 443 приложений к стойкам малого окна -> vtrace на 127.0.0.1. Хук — в конце OUTPUT, после
# AdGuard: что он берёт себе, фильтрует он, а к нам приходит уже его соединение. Не root (проверки модуля меряют сами
# стойки), не «мимо обхода» и VPN-клиенты, не WARP и Firefox VPN (по их меткам), наружу — только через WAN
yt_race_rules_off() {
    local _n l
    # хук — по строке правила: интерфейс в нём мог быть и от прошлого запуска
    $iptables -t nat -S OUTPUT 2>/dev/null | sed -n "s/^-A \(OUTPUT .*-j $CHAIN_YT_RACE\)\$/\1/p" | while read -r l; do
        # shellcheck disable=SC2086
        $iptables -t nat -D $l 2>/dev/null
    done
    $iptables -t nat -F "$CHAIN_YT_RACE" 2>/dev/null; $iptables -t nat -X "$CHAIN_YT_RACE" 2>/dev/null
    _n=0; while [ $_n -lt 8 ] && $iptables -t nat -D OUTPUT -m owner --gid-owner "$YT_RACE_GID" -j RETURN 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -t mangle -D OUTPUT $YT_RACE_CM 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -t mangle -D OUTPUT $YT_RACE_CM_G 2>/dev/null; do _n=$((_n + 1)); done
}
yt_race_off() {
    # первый вызов — при запуске демона: хвост прошлого
    [ "$YT_RACE_STATE" = off ] && return 0
    yt_race_rules_off
    # shellcheck disable=SC2046
    _opera_kill $(_opera_pids "$VTRACE_BIN" "")
    [ "$YT_RACE_STATE" = on ] && log "YouTube: гонка соединений выключена — стойкам снова малое окно"
    YT_RACE_STATE=off; YT_RACE_SIG=""; YT_RACE_IF=""
}
# на месте ли хук и исключение: RETURN группе vtrace — выше AdGuard (он перехватывает и root: 22.12 все соединения vtrace
# ушли к нему, 0 ответов из 16), хук — ниже
yt_race_nat_ok() {   # интерфейс
    $iptables -t nat -S OUTPUT 2>/dev/null | awk -v g="--gid-owner $YT_RACE_GID -j RETURN" -v h="-j $CHAIN_YT_RACE" -v o="-o $1 " '
        / -j ADGUARD_OUTPUT$/ { if (!e) bad = 1 }
        index($0, g) { e = 1 }
        index($0, h) && index($0, o) { if (e) k = 1 }
        END { exit !(k && !bad) }'
}
yt_race_rules_on() {   # интерфейс
    local n u wo
    wo=$(printf '0x%x' $((${WARP_MARK:-0x20000000} | OPERA_MARK)))
    yt_race_rules_off
    $iptables -t nat -N "$CHAIN_YT_RACE" 2>/dev/null
    $iptables -t nat -A "$CHAIN_YT_RACE" -m mark ! --mark "0x0/$wo" -j RETURN 2>/dev/null || return 1
    $iptables -t nat -A "$CHAIN_YT_RACE" -m connmark ! --mark "0x0/$wo" -j RETURN 2>/dev/null || return 1
    # Play и загрузчик системы — мимо гонки, с малым окном: у гонки его нет, и стойка полосами молчит на запрос — 56 из 613
    # соединений против 0 из 628 с окном на рукопожатии и запросе (26.12, vt_wssize_ramp req)
    for u in $ZAPRET_EXCL_RUN $YT_RACE_PLAY; do
        $iptables -t nat -A "$CHAIN_YT_RACE" -m owner --uid-owner "$u" -j RETURN 2>/dev/null || return 1
    done
    for n in $(grep -v '^0\.0\.0\.0/32$' "$YT_RAMP_RUN" 2>/dev/null); do
        case "$n" in *[!0-9./]*|'') continue ;; esac
        $iptables -t nat -A "$CHAIN_YT_RACE" -d "$n" -p tcp -j REDIRECT --to-ports "$YT_RACE_PORT" 2>/dev/null || return 1
    done
    # метки: гонка (мимо малого окна) и видео (YT_CTMARK, у загрузок Play — свой бит): общие правила пометки root не берут
    $iptables -t mangle -A OUTPUT $YT_RACE_CM 2>/dev/null || return 1
    $iptables -t mangle -A OUTPUT $YT_RACE_CM_G 2>/dev/null
    # исключение — сразу перед AdGuard, а не первым: первые строки держат за собой dnsproxy и vtfox (opera_exempt)
    n=$($iptables -t nat -S OUTPUT 2>/dev/null | grep '^-A ' | grep -n ' -j ADGUARD_OUTPUT$' | head -n 1 | cut -d: -f1)
    if [ -n "$n" ]; then $iptables -t nat -I OUTPUT "$n" -m owner --gid-owner "$YT_RACE_GID" -j RETURN 2>/dev/null || return 1
    else $iptables -t nat -A OUTPUT -m owner --gid-owner "$YT_RACE_GID" -j RETURN 2>/dev/null || return 1; fi
    $iptables -t nat -A OUTPUT -o "$1" -p tcp --dport 443 -m owner ! --uid-owner 0 -j "$CHAIN_YT_RACE" 2>/dev/null
}
# Гонка, на которую стойка не ответила вовсе (все соединения, полные 3 с), — тоже запрос без ответа для QUIC (yt_rampq_hit): в
# yt_dead_scan её соединения не считаются. Брошенные приложением раньше — мимо. Связь молчит целиком — не считаем
yt_race_miss() {   # now
    local a l t="$YT_RACE_MISS_TS"
    YT_RACE_MISS_TS=$(($1 - 1))
    l=$(tail -n 20 "$YT_RACE_LOG" 2>/dev/null | awk -v t="$t" -v now="$1" '$1 > t && $1 < now && $6 == 0 && $8 >= 2900 && $2 ~ /^[0-9.]+$/ { print $2 }')
    [ -n "$l" ] || return 0
    $TIMEOUT_CMD ping -c 1 -W 1 -I "$YT_RACE_IF" 77.88.8.8 >/dev/null 2>&1 || return 0
    for a in $l; do yt_rampq_hit "$a" "$1"; done
}
# из цикла (~2 с), после yt_dead_scan. vtrace упал — перенаправление снимаю сразу: стойкам остаётся малое окно, его
# правила всё время на месте; новая попытка через минуту
yt_race_sync() {
    local now ifc sig i
    if [ "$YT_RACE" != 1 ] || [ -z "$VTRACE_BIN" ] || [ -z "$SUG_CMD" ] || [ "$ZAPRET_PHONE" != 1 ] || ! yt_ramp_on || \
       ! zapret_cap own || [ "$ZAPRET_STATE" != on ] || [ "$YT_DEAD_STATE" != on ] || [ -z "$LAST_WAN_IFACE" ] || [ "$YT_RAMP_N" -le 0 ]; then
        [ "$YT_RACE_STATE" = off ] || { yt_race_off; phone_status_refresh; }
        return 0
    fi
    now=$(date +%s)
    if [ "$YT_RACE_STATE" = on ] && ! _opera_listening "$YT_RACE_PORT"; then
        yt_race_rules_off
        YT_RACE_STATE=fail; YT_RACE_TS=$now; YT_RACE_SIG=""; YT_RACE_IF=""
        log "WARNING: YouTube: vtrace (гонка соединений) остановился — стойкам снова малое окно, повтор через минуту"
        phone_status_refresh
        return 0
    fi
    [ "$YT_RACE_STATE" = on ] && yt_race_miss "$now"
    # 6 гонок подряд без единого ответа, и не меньше чем к 3 адресам, — дело не в случае: перехватили сами соединения,
    # нет связи. Малое окно вместо гонки на 10 мин. Адреса — потому что есть и мёртвые стойки (22.12: 5 из 16 молчали
    # и гонке, и малому окну), а плеер стучится в одну по кругу. Считаем только гонки после включения
    if [ "$YT_RACE_STATE" = on ] && tail -n 6 "$YT_RACE_LOG" 2>/dev/null | awk -v t="$YT_RACE_TS" '$1 > t && $6 == 0 { n++; if (!($2 in a)) { a[$2] = 1; d++ } } END { exit !(n == 6 && d >= 3) }'; then
        yt_race_rules_off
        YT_RACE_STATE=fail; YT_RACE_TS=$((now + 540)); YT_RACE_SIG=""; YT_RACE_IF=""
        log "WARNING: YouTube: 6 гонок соединений подряд без ответа — стойкам малое окно, повтор через 10 мин"
        phone_status_refresh
        return 0
    fi
    [ "$YT_RACE_STATE" = fail ] && [ $((now - YT_RACE_TS)) -lt 60 ] && return 0
    # uid Play — в подписи: до первой разблокировки телефона папка данных не видна, uid пустой
    YT_RACE_PLAY="$(pkg_uid com.android.vending) $(pkg_uid com.android.providers.downloads)"
    sig="$LAST_WAN_IFACE|$LAST_WAN_IP|$ZAPRET_EXCL_RUN|$YT_RACE_PLAY"
    YT_RACE_TICK=$((YT_RACE_TICK + 1))
    # раз в ~30 с — на месте ли хук (netd и AdGuard пересобирают nat)
    if [ "$YT_RACE_STATE" = on ] && [ "$sig" = "$YT_RACE_SIG" ]; then
        [ $((YT_RACE_TICK % 15)) -eq 0 ] || return 0
        yt_race_nat_ok "$YT_RACE_IF" && return 0
    fi
    # IPv4 в сети с CLAT — у v4-<WAN>
    ifc="$LAST_WAN_IFACE"
    $ip -4 addr show "$ifc" 2>/dev/null | grep -q "inet " || ifc="v4-$LAST_WAN_IFACE"
    $ip -4 addr show "$ifc" 2>/dev/null | grep -q "inet " || return 0     # сеть ещё поднимается
    if [ "$ifc" != "$YT_RACE_IF" ] || ! _opera_listening "$YT_RACE_PORT"; then
        yt_race_rules_off
        # shellcheck disable=SC2046
        _opera_kill $(_opera_pids "$VTRACE_BIN" "")
        # shellcheck disable=SC2086
        setsid $SUG_CMD "$YT_RACE_GID" -c "exec $VTRACE_BIN $ifc $YT_RACE_PORT $YT_RACE_ARGS" </dev/null >>"$YT_RACE_LOG" 2>&1 &
        i=0; while [ $i -lt 10 ] && ! _opera_listening "$YT_RACE_PORT"; do sleep 0.2; i=$((i + 1)); done
    fi
    if _opera_listening "$YT_RACE_PORT" && yt_race_rules_on "$ifc"; then
        [ "$YT_RACE_STATE" = on ] || log "YouTube: гонка соединений включена (телефон, стоек $YT_RAMP_N, через $ifc) — вместо малого окна"
        i="$YT_RACE_STATE"; [ "$i" = on ] || { YT_RACE_TS=$now; YT_RACE_MISS_TS=$now; }; YT_RACE_STATE=on; YT_RACE_SIG="$sig"; YT_RACE_IF="$ifc"
        [ "$i" = on ] || phone_status_refresh
    else
        yt_race_rules_off
        # shellcheck disable=SC2046
        _opera_kill $(_opera_pids "$VTRACE_BIN" "")
        [ "$YT_RACE_STATE" = fail ] || log "WARNING: YouTube: гонка соединений не запустилась (vtrace или правила) — стойкам малое окно, повторяю раз в минуту"
        YT_RACE_STATE=fail; YT_RACE_TS=$now; YT_RACE_SIG=""; YT_RACE_IF=""
        phone_status_refresh
    fi
}
# --- YT_RACE_TETHER: те же гонки — клиентам раздачи напрямую (см. service.sh) ---------------
# nat PREROUTING -> CHAIN_YT_RACE_T: TCP и UDP 443 к стойкам малого окна -> тем же vtrace и vtqrace. Они слушают только 127.0.0.1,
# поэтому DNAT и route_localnet на интерфейсе раздачи; сами клиенты на 127.0.0.0/8 телефона не попадут — отказ в raw (CHAIN_YT_RACE_LO).
# Наружу выходит уже телефон, мимо FORWARD и kill-switch, поэтому только VPN_TETHER_MODE=off, а при переходе в VPN — yt_race_t_cut
yt_race_t_off() {
    local l i
    $iptables -t nat -S PREROUTING 2>/dev/null | sed -n "s/^-A \(PREROUTING .*-j $CHAIN_YT_RACE_T\)\$/\1/p" | while read -r l; do
        # shellcheck disable=SC2086
        $iptables -t nat -D $l 2>/dev/null
    done
    $iptables -t nat -F "$CHAIN_YT_RACE_T" 2>/dev/null; $iptables -t nat -X "$CHAIN_YT_RACE_T" 2>/dev/null
    # сначала route_localnet, потом отказ: в обратном порядке 127.0.0.1 на миг открыт клиентам
    $iptables -t raw -S PREROUTING 2>/dev/null | sed -n "s/^-A \(PREROUTING .*-j $CHAIN_YT_RACE_LO\)\$/\1/p" | while read -r l; do
        i=${l#*-i }; i=${i%% *}
        [ -f "/proc/sys/net/ipv4/conf/$i/route_localnet" ] && echo 0 > "/proc/sys/net/ipv4/conf/$i/route_localnet"
        # shellcheck disable=SC2086
        $iptables -t raw -D $l 2>/dev/null
    done
    $iptables -t raw -F "$CHAIN_YT_RACE_LO" 2>/dev/null; $iptables -t raw -X "$CHAIN_YT_RACE_LO" 2>/dev/null
    YT_RACE_T_STATE=off; YT_RACE_T_SIG=""
}
# раздача уходит в VPN или под запрет: открытые соединения гонок жили бы напрямую — снять вместе с программами
# (телефону цикл поднимет их снова). По YT_RACE_T_LIVE, а не по состоянию: правила уже сняты (выключили, сбой, пересборка),
# а начатые через них соединения ещё идут
yt_race_t_cut() {
    [ "$YT_RACE_T_LIVE" = 1 ] || return 0
    YT_RACE_T_LIVE=0
    # сначала программы, и сразу -9: _opera_kill ждёт 0,3 с, и до правил открытые соединения успевали слать дальше (27.12)
    # shellcheck disable=SC2046
    kill -9 $(_opera_pids "$VTRACE_BIN" "") $(_opera_pids "$VTQRACE_BIN" "") 2>/dev/null
    yt_race_t_off
    [ "$YT_RACE_STATE" = on ] && yt_race_off
    [ "$YT_QRACE_STATE" = on ] && yt_qrace_off
    return 0
}
yt_race_t_on() {   # tcp udp (1 — заворачивать), дальше интерфейсы раздачи
    local n i wo t="$1" u="$2"
    shift 2
    wo=$(printf '0x%x' $((${WARP_MARK:-0x20000000} | OPERA_MARK)))
    yt_race_t_off
    YT_RACE_T_LIVE=1
    $iptables -t raw -N "$CHAIN_YT_RACE_LO" 2>/dev/null
    $iptables -t raw -A "$CHAIN_YT_RACE_LO" -j DROP 2>/dev/null || return 1
    $iptables -t nat -N "$CHAIN_YT_RACE_T" 2>/dev/null
    $iptables -t nat -A "$CHAIN_YT_RACE_T" -m mark ! --mark "0x0/$wo" -j RETURN 2>/dev/null || return 1
    $iptables -t nat -A "$CHAIN_YT_RACE_T" -m connmark ! --mark "0x0/$wo" -j RETURN 2>/dev/null || return 1
    for n in $(grep -v '^0\.0\.0\.0/32$' "$YT_RAMP_RUN" 2>/dev/null); do
        case "$n" in *[!0-9./]*|'') continue ;; esac
        [ "$t" = 1 ] && { $iptables -t nat -A "$CHAIN_YT_RACE_T" -d "$n" -p tcp --dport 443 -j DNAT --to-destination "127.0.0.1:$YT_RACE_PORT" 2>/dev/null || return 1; }
        [ "$u" = 1 ] && { $iptables -t nat -A "$CHAIN_YT_RACE_T" -d "$n" -p udp --dport 443 -j DNAT --to-destination "127.0.0.1:$YT_QRACE_PORT" 2>/dev/null || return 1; }
    done
    for i in "$@"; do
        $iptables -t raw -I PREROUTING 1 -i "$i" -d 127.0.0.0/8 -j "$CHAIN_YT_RACE_LO" 2>/dev/null || return 1
        echo 1 > "/proc/sys/net/ipv4/conf/$i/route_localnet" 2>/dev/null || return 1
        $iptables -t nat -A PREROUTING -i "$i" -j "$CHAIN_YT_RACE_T" 2>/dev/null || return 1
    done
}
yt_race_t_ok() {   # интерфейсы раздачи
    local i
    for i in "$@"; do
        [ "$(cat "/proc/sys/net/ipv4/conf/$i/route_localnet" 2>/dev/null)" = 1 ] || return 1
        $iptables -t raw -C PREROUTING -i "$i" -d 127.0.0.0/8 -j "$CHAIN_YT_RACE_LO" 2>/dev/null || return 1
        $iptables -t nat -C PREROUTING -i "$i" -j "$CHAIN_YT_RACE_T" 2>/dev/null || return 1
    done
}
# из цикла, после yt_race_sync и yt_qrace_sync: что из них работает, то и раздаче
yt_race_t_sync() {
    local t=0 u=0 sig i now
    if [ "$YT_RACE_TETHER" = 1 ] && [ "$VPN_TETHER_MODE" = off ] && [ -n "$LAST_TETHER_IFACES" ]; then
        [ "$YT_RACE_STATE" = on ] && t=1
        # QUIC раздачи закрыт настройкой — не обходим её
        [ "$YT_QRACE_STATE" = on ] && { [ "$ZAPRET_QUIC_BLOCK" != 1 ] || [ "$ZAPRET_QUIC_FAKE" = 1 ]; } && u=1
    fi
    if [ $t$u = 00 ]; then
        [ "$YT_RACE_T_STATE" = off ] && return 0
        i="$YT_RACE_T_STATE"; yt_race_t_off
        [ "$i" = on ] && log "YouTube: гонки раздаче выключены"
        [ -z "$i" ] || phone_status_refresh
        return 0
    fi
    now=$(date +%s)
    [ "$YT_RACE_T_STATE" = fail ] && [ $((now - YT_RACE_T_TS)) -lt 60 ] && return 0
    sig="$t$u|$LAST_TETHER_IFACES"
    YT_RACE_T_TICK=$((YT_RACE_T_TICK + 1))
    if [ "$YT_RACE_T_STATE" = on ] && [ "$sig" = "$YT_RACE_T_SIG" ]; then
        [ $((YT_RACE_T_TICK % 15)) -eq 0 ] || return 0
        # shellcheck disable=SC2086
        yt_race_t_ok $LAST_TETHER_IFACES && return 0
    fi
    i="$YT_RACE_T_STATE"
    # shellcheck disable=SC2086
    if yt_race_t_on $t $u $LAST_TETHER_IFACES; then
        YT_RACE_T_STATE=on; YT_RACE_T_SIG="$sig"
        [ "$i" = on ] || log "YouTube: гонки раздаче включены ([$LAST_TETHER_IFACES], TCP: $t, QUIC: $u)"
    else
        yt_race_t_off; YT_RACE_T_STATE=fail; YT_RACE_T_TS=$now
        [ "$i" = fail ] || log "WARNING: YouTube: гонки раздаче не включились (правила или route_localnet) — ей малое окно, повторяю раз в минуту"
    fi
    [ "$i" = "$YT_RACE_T_STATE" ] || phone_status_refresh
}
# --- YT_QRACE: гонка QUIC к тем же стойкам — клиентам YouTube на телефоне (см. service.sh) ---------------
# nat OUTPUT -> CHAIN_YT_QRACE: UDP 443 клиентов YouTube к стойкам малого окна -> vtqrace на 127.0.0.1. Отказ QUIC стойкам
# (CHAIN_YT_RAMPQ) и AdGuard — позже, в filter, перенаправленного уже не видят; самой vtqrace там нужен свой пропуск. Хук —
# перед AdGuard: QUIC клиентов YouTube с подделкой и так идёт мимо него (quic_adguard)
yt_qrace_rules_off() {
    local _n l
    $iptables -t nat -S OUTPUT 2>/dev/null | sed -n "s/^-A \(OUTPUT .*-j $CHAIN_YT_QRACE\)\$/\1/p" | while read -r l; do
        # shellcheck disable=SC2086
        $iptables -t nat -D $l 2>/dev/null
    done
    $iptables -t nat -F "$CHAIN_YT_QRACE" 2>/dev/null; $iptables -t nat -X "$CHAIN_YT_QRACE" 2>/dev/null
    _n=0; while [ $_n -lt 8 ] && $iptables -t nat -D OUTPUT -m owner --gid-owner "$YT_QRACE_GID" -j RETURN 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -D OUTPUT $YT_QRACE_PASS 2>/dev/null; do _n=$((_n + 1)); done
    _n=0; while [ $_n -lt 8 ] && $iptables -D "$CHAIN_YT_RAMPQ" $YT_QRACE_FAKE 2>/dev/null; do _n=$((_n + 1)); done
}
yt_qrace_stop() {   # новое состояние; правила и программу — прочь
    yt_qrace_rules_off
    # shellcheck disable=SC2046
    _opera_kill $(_opera_pids "$VTQRACE_BIN" "")
    YT_QRACE_STATE="$1"; YT_QRACE_SIG=""; YT_QRACE_IF=""
}
yt_qrace_off() {
    local s="$YT_QRACE_STATE"
    [ "$s" = off ] && return 0      # пусто — запуск демона: хвост прошлого
    yt_qrace_stop off
    [ "$s" = on ] && log "YouTube: гонка QUIC выключена"
    return 0
}
yt_qrace_listening() {
    grep -qE "^ *[0-9]+: 0100007F:$(printf '%04X' "$YT_QRACE_PORT") " /proc/net/udp 2>/dev/null
}
# на месте ли всё: хук и исключение — выше AdGuard, пропуск vtqrace в filter — выше AdGuard и отказа стойкам
yt_qrace_ok() {   # интерфейс
    $iptables -t nat -S OUTPUT 2>/dev/null | awk -v g="--gid-owner $YT_QRACE_GID -j RETURN" -v h="-j $CHAIN_YT_QRACE" -v o="-o $1 " '
        / -j ADGUARD_OUTPUT$/ { if (!e || !k) bad = 1 }
        index($0, g) { e = 1 }
        index($0, h) && index($0, o) { if (e) k = 1 }
        END { exit !(k && !bad) }' || return 1
    $iptables -S OUTPUT 2>/dev/null | awk -v g="--gid-owner $YT_QRACE_GID -j ACCEPT" -v r="-j $CHAIN_YT_RAMPQ" '
        index($0, g) { a = 1 }
        / -j ADGUARD_OUTPUT$/ || index($0, r) { if (!a) bad = 1 }
        END { exit !(a && !bad) }' || return 1
    # shellcheck disable=SC2086
    $iptables -C "$CHAIN_YT_RAMPQ" $YT_QRACE_FAKE 2>/dev/null
}
yt_qrace_rules_on() {   # интерфейс, uid клиентов YouTube
    local n u wo
    wo=$(printf '0x%x' $((${WARP_MARK:-0x20000000} | OPERA_MARK)))
    yt_qrace_rules_off
    $iptables -t nat -N "$CHAIN_YT_QRACE" 2>/dev/null
    $iptables -t nat -A "$CHAIN_YT_QRACE" -m mark ! --mark "0x0/$wo" -j RETURN 2>/dev/null || return 1
    $iptables -t nat -A "$CHAIN_YT_QRACE" -m connmark ! --mark "0x0/$wo" -j RETURN 2>/dev/null || return 1
    for n in $(grep -v '^0\.0\.0\.0/32$' "$YT_RAMP_RUN" 2>/dev/null); do
        case "$n" in *[!0-9./]*|'') continue ;; esac
        $iptables -t nat -A "$CHAIN_YT_QRACE" -d "$n" -p udp -j REDIRECT --to-ports "$YT_QRACE_PORT" 2>/dev/null || return 1
    done
    # shellcheck disable=SC2086
    $iptables -I OUTPUT 1 $YT_QRACE_PASS 2>/dev/null || return 1
    # подделки nfqws2 к тем же стойкам: сокет у них не vtqrace, узнаются по метке
    # shellcheck disable=SC2086
    $iptables -I "$CHAIN_YT_RAMPQ" 1 $YT_QRACE_FAKE 2>/dev/null || return 1
    # перед AdGuard, а не первым: первые строки держат за собой dnsproxy и vtfox (как в yt_race_rules_on)
    n=$($iptables -t nat -S OUTPUT 2>/dev/null | grep '^-A ' | grep -n ' -j ADGUARD_OUTPUT$' | head -n 1 | cut -d: -f1)
    [ -n "$n" ] || n=$(($($iptables -t nat -S OUTPUT 2>/dev/null | grep -c '^-A ') + 1))
    $iptables -t nat -I OUTPUT "$n" -m owner --gid-owner "$YT_QRACE_GID" -j RETURN 2>/dev/null || return 1
    for u in $2; do
        n=$((n + 1))
        $iptables -t nat -I OUTPUT "$n" -o "$1" -p udp --dport 443 -m owner --uid-owner "$u" -j "$CHAIN_YT_QRACE" 2>/dev/null || return 1
    done
}
# из цикла (~2 с), после yt_race_sync. Не работает — стойкам остаётся обычный порядок: отказ QUIC, дальше TCP
yt_qrace_sync() {
    local now ifc sig i u play uids=""
    if [ "$YT_QRACE" = 1 ]; then
        play=$(pkg_uid com.android.vending)     # Google Play — мимо: к стойкам он идёт по TCP (24.12)
        for u in $QUIC_FAKE_UIDS; do [ "$u" = "$play" ] || uids="$uids $u"; done
    fi
    if [ "$YT_QRACE" != 1 ] || [ -z "$VTQRACE_BIN" ] || [ -z "$SUG_CMD" ] || [ "$ZAPRET_PHONE" != 1 ] || ! yt_ramp_on || \
       ! zapret_cap own || ! zapret_cap cb || [ "$ZAPRET_STATE" != on ] || [ "$YT_DEAD_STATE" != on ] || [ -z "$LAST_WAN_IFACE" ] || \
       [ "$YT_RAMP_N" -le 0 ] || [ -z "$uids" ]; then
        [ "$YT_QRACE_STATE" = off ] || { yt_qrace_off; phone_status_refresh; }
        return 0
    fi
    now=$(date +%s)
    if [ "$YT_QRACE_STATE" = on ] && ! yt_qrace_listening; then
        yt_qrace_stop fail; YT_QRACE_TS=$now
        log "WARNING: YouTube: vtqrace (гонка QUIC) остановился — повтор через минуту"
        phone_status_refresh
        return 0
    fi
    # 6 гонок подряд без ответа не меньше чем к 3 адресам — QUIC здесь закрыт целиком или нет связи: 10 мин без гонки,
    # чтобы приложение получало отказ сразу, а не ждало свой тайм-аут
    if [ "$YT_QRACE_STATE" = on ] && grep ' портов ' "$YT_QRACE_LOG" 2>/dev/null | tail -n 6 | awk -v t="$YT_QRACE_TS" '
        $1 > t && $6 == 0 { n++; sub(/:.*/, "", $2); if (!($2 in a)) { a[$2] = 1; d++ } } END { exit !(n == 6 && d >= 3) }'; then
        yt_qrace_stop fail; YT_QRACE_TS=$((now + 540))
        log "WARNING: YouTube: 6 гонок QUIC подряд без ответа — повтор через 10 мин"
        phone_status_refresh
        return 0
    fi
    [ "$YT_QRACE_STATE" = fail ] && [ $((now - YT_QRACE_TS)) -lt 60 ] && return 0
    # YT_DEAD_ON_TS: yt_dead_on ставит отказ стойкам первым в OUTPUT — выше нашего пропуска
    sig="$LAST_WAN_IFACE|$LAST_WAN_IP|$uids|$YT_DEAD_ON_TS|$QUIC_BLOCK_YT$QUIC_YT_FAKE$ZAPRET_ARGS_RUN"
    YT_QRACE_TICK=$((YT_QRACE_TICK + 1))
    if [ "$YT_QRACE_STATE" = on ] && [ "$sig" = "$YT_QRACE_SIG" ]; then
        [ $((YT_QRACE_TICK % 15)) -eq 0 ] || return 0
        yt_qrace_ok "$YT_QRACE_IF" && return 0
    fi
    # у стратегии нет подделки QUIC, которая пробивает ТСПУ, — гонка бесполезна
    if ! yt_rampq_fake_ok; then
        [ "$YT_QRACE_STATE" = off ] || { yt_qrace_off; phone_status_refresh; }
        return 0
    fi
    # IPv4 в сети с CLAT — у v4-<WAN>
    ifc="$LAST_WAN_IFACE"
    $ip -4 addr show "$ifc" 2>/dev/null | grep -q "inet " || ifc="v4-$LAST_WAN_IFACE"
    $ip -4 addr show "$ifc" 2>/dev/null | grep -q "inet " || return 0     # сеть ещё поднимается
    # без /proc/net/nf_conntrack (бывает не у всех ядер) vtqrace не узнает адрес сервера
    if [ -r /proc/net/nf_conntrack ] && { [ "$ifc" != "$YT_QRACE_IF" ] || ! yt_qrace_listening; }; then
        yt_qrace_rules_off
        # shellcheck disable=SC2046
        _opera_kill $(_opera_pids "$VTQRACE_BIN" "")
        # shellcheck disable=SC2086
        setsid $SUG_CMD "$YT_QRACE_GID" -c "exec $VTQRACE_BIN $ifc $YT_QRACE_PORT $YT_QRACE_ARGS" </dev/null >>"$YT_QRACE_LOG" 2>&1 &
        i=0; while [ $i -lt 10 ] && ! yt_qrace_listening; do sleep 0.2; i=$((i + 1)); done
    fi
    if [ -r /proc/net/nf_conntrack ] && yt_qrace_listening && yt_qrace_rules_on "$ifc" "$uids"; then
        i="$YT_QRACE_STATE"; YT_QRACE_STATE=on; YT_QRACE_SIG="$sig"; YT_QRACE_IF="$ifc"
        [ "$i" = on ] || { YT_QRACE_TS=$now; log "YouTube: гонка QUIC включена (телефон, стоек $YT_RAMP_N, через $ifc, uid:$uids)"; phone_status_refresh; }
    else
        i="$YT_QRACE_STATE"; yt_qrace_stop fail; YT_QRACE_TS=$now
        [ "$i" = fail ] || log "WARNING: YouTube: гонка QUIC не запустилась ($([ -r /proc/net/nf_conntrack ] && echo 'vtqrace или правила' || echo 'у ядра нет /proc/net/nf_conntrack')) — пробую раз в минуту"
        [ "$i" = fail ] || phone_status_refresh
    fi
}

# Сервер напрямую принял ClientHello и молчит («dead», yt_retry_hits; только соединения с пометкой
# googlevideo.com — без неё у раздачи в счёт шли бы любые сети Google, вплоть до DoH 8.8.8.8). Второй раз
# за YT_RETRY_WIN у того же адреса — его стойку (/28: YOTA режет стойками, 29–30.10) в список сети на YT_RAMP_HOURS (2 суток),
# не больше 128 на сеть (32 на YOTA набиралось за час — вытеснялись ещё закрытые). Стойка уже в списке
# (дольше YT_RETRY_WIN) и снова дважды молчит — малое окно ей не помогает: запись не продлеваем, в журнал
yt_ramp_hit() {   # адрес now
    local p net e k="${NET_KEY:--}"
    yt_ramp_on || return 0
    # Только сети Google. Кэш оператора (YOTA 188.170.166.x, Дом.ру 80.64.175.x) на возобновлённой TLS-сессии
    # отвечает ~400 Б — для «запроса без ответа» это «ни байта данных», и он попадал сюда. Стенд 17.11 (кэш YOTA,
    # 4 адреса): без малого окна первый запрос за 0,12–0,15 с (16 из 16), с ним 0,38–0,48 с, а после простоя
    # умирало больше (15 с: 5 из 24 запросов против 0, 60 с: 6 против 3)
    awk -v ip="$1" 'BEGIN { split(ip, o, "."); x = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4] }
        x >= $1 && x <= $2 { f = 1; exit } END { exit !f }' "$YT_GRANGES" 2>/dev/null || return 0
    p=$(printf '%s\n' "$YT_RAMP_DEAD" | awk -v d="$1" -v now="$2" -v w="$YT_RETRY_WIN" '$1 == d && now - $2 <= w { print $2; exit }')
    YT_RAMP_DEAD=$(printf '%s\n' "$YT_RAMP_DEAD" | awk -v d="$1" -v now="$2" -v w="$YT_RETRY_WIN" 'NF == 2 && $1 != d && now - $2 <= w')
    if [ -z "$p" ]; then
        YT_RAMP_DEAD="$YT_RAMP_DEAD
$1 $2"
        return 0
    fi
    net=$(echo "$1" | awk -F. '{ printf "%d.%d.%d.%d/28", $1, $2, $3, $4 - $4 % 16 }')
    if grep -qx "$net" "$YT_RAMP_RUN" 2>/dev/null; then
        e=$(K="$k" N="$net" awk -F'|' '$1 == ENVIRON["K"] && $2 == ENVIRON["N"] { print $3 }' "$YT_RAMP_FILE" 2>/dev/null)
        # только что в списке: молчали соединения, открытые до него
        [ $(($2 - ${e:-0})) -le "$YT_RETRY_WIN" ] && return 0
        case " $YT_RAMP_BAD " in *" $net "*) ;; *)
            YT_RAMP_BAD="$YT_RAMP_BAD $net"
            log "YouTube: $1 — стойка $net молчит и с малым окном — запись не продлеваю (снимется через ${YT_RAMP_HOURS:-48} ч после добавления)" ;;
        esac
        return 0
    fi
    { K="$k" N="$net" awk -F'|' '!($1 == ENVIRON["K"] && $2 == ENVIRON["N"])' "$YT_RAMP_FILE" 2>/dev/null; echo "$k|$net|$2"; } | \
        K="$k" awk -F'|' '$1 != ENVIRON["K"] { print; next } { l[++n] = $0 } END { for (i = (n > 128 ? n - 127 : 1); i <= n; i++) print l[i] }' > "$YT_RAMP_FILE.new" && \
        chmod 600 "$YT_RAMP_FILE.new" && mv -f "$YT_RAMP_FILE.new" "$YT_RAMP_FILE"
    log "YouTube: $1 — сервер дважды принял ClientHello и молчит: стойке $net малое окно на ${YT_RAMP_HOURS:-48} ч (wssize_ramp)"
    yt_ramp_sync "$2"
}

# Застрявшее видеосоединение YouTube (см. YT_RETRY_MAX в service.sh) — рвём только его, приложение
# откроет новое. Раздача — транзитом, ss её сокет не видит: RST на повтор ClientHello клиента.
# YT_RETRY_MAX провалов адреса за YT_RETRY_WIN с, пока видео нигде не идёт, — сигнал сторожу: застряло
# всё подряд — это сломанная стратегия, а не сервер
#   yt_retry_hits ВЫВОД_AWK NOW АДРЕС_ТЕЛЕФОНА
yt_retry_hits() {
    local hit dip src sp c l kd via gv
    # правила RST раздачи — на 20 с: клиент повторяет ClientHello через 1–4 с, дольше не нужно
    if [ -n "$YT_RETRY_RJ" ]; then
        for l in $(printf '%s\n' "$YT_RETRY_RJ" | awk -v now="$2" 'NF == 4 && $1 <= now { print $2 "_" $3 "_" $4 }'); do
            src=${l%%_*}; l=${l#*_}; sp=${l%%_*}; dip=${l#*_}
            $iptables -D "$CHAIN_YT_RST" -s "$src" -d "$dip" -p tcp --sport "$sp" --dport 443 -j REJECT --reject-with tcp-reset 2>/dev/null
        done
        YT_RETRY_RJ=$(printf '%s\n' "$YT_RETRY_RJ" | awk -v now="$2" 'NF == 4 && $1 > now')
    fi
    for hit in $(printf '%s\n' "$1" | awk '$1 == "HIT" { print $3 "_" $4 "_" $5 "_" $2 "_" $6 "_" $7 }'); do
        dip=${hit%%_*}; l=${hit#*_}; src=${l%%_*}; l=${l#*_}; sp=${l%%_*}; l=${l#*_}; kd=${l%%_*}; l=${l#*_}; via=${l%%_*}; gv=${l#*_}
        case "$dip" in *[!0-9.]*|'') continue ;; esac
        case "$sp" in *[!0-9]*|'') continue ;; esac
        case "$src" in *[!0-9.]*|'') continue ;; esac
        # принял и молчит напрямую, видеосервер (пометка) — кандидат в малое окно (YT_WSSIZE_RAMP)
        [ "$kd" = dead ] && [ "$via" = direct ] && { [ "$gv" = gv ] || [ "$gv" = gp ]; } && yt_ramp_hit "$dip" "$2"
        if [ -n "$3" ] && [ "$src" = "$3" ]; then
            ss -K -tn dst "$dip" dport = :443 sport = :"$sp" >/dev/null 2>&1; YT_RETRY_KILLS=$((YT_RETRY_KILLS + 1))
        elif [ "$kd" = stuck ]; then
            # раздача, ClientHello не подтверждён: клиент сам его повторит — на повтор RST, и он
            # откроет новое соединение. «Принял и молчит» так не порвать: клиент ждёт и ничего не шлёт
            $iptables -I "$CHAIN_YT_RST" -s "$src" -d "$dip" -p tcp --sport "$sp" --dport 443 -j REJECT --reject-with tcp-reset 2>/dev/null && {
                YT_RETRY_RJ="$YT_RETRY_RJ
$(($2 + 20)) $src $sp $dip"
                YT_RETRY_RSTS=$((YT_RETRY_RSTS + 1))
            }
        fi
        c=$(printf '%s\n' "$YT_RETRY_CNT" | awk -v d="$dip" -v now="$2" -v w="$YT_RETRY_WIN" '$1 == d && now - $3 <= w { print $2 }')
        c=$(( ${c:-0} + 1 ))
        YT_RETRY_CNT=$(printf '%s\n' "$YT_RETRY_CNT" | awk -v d="$dip" -v now="$2" -v w="$YT_RETRY_WIN" 'NF == 3 && $1 != d && now - $3 <= w')
        if [ "$c" -lt "$YT_RETRY_MAX" ]; then
            YT_RETRY_CNT="$YT_RETRY_CNT
$dip $c $2"
            continue
        fi
        # видео нигде не идёт — похоже на сломанную стратегию, а не на сервер: сигнал сторожу.
        # Идёт — это закрытый сервер, плеер уйдёт с него сам; с сигналом на каждый такой адрес
        # сторож проверял стратегию каждые 3 мин (14.11)
        # загрузки Play (gp) — не в счёт: молчащая стойка Play при неидущем YouTube о стратегии не говорит
        [ "$gv" = gp ] || [ $(($2 - YT_DATA_TS)) -le 60 ] || YT_RETRY_ESC=$((YT_RETRY_ESC + 1))
    done
}

# Раз в ~1,3 с (дважды за круг демона): видеосоединения с googlevideo.com из conntrack
# (помечены; у раздачи пометку может стереть tether_unblock — тогда любые к сетям Google).
# ClientHello ушёл (>=600 байт), а от сервера ни байта данных:
#   1 пакет (только SYN-ACK) — ClientHello не подтверждён sa с (YT_RETRY_AFTER, 6×RTT);
#   больше — подтвердил, но молчит da с (YT_DEAD_AFTER, 12×RTT) -> yt_retry_hits.
# Запрос без ответа (YT_REQ_AFTER) — у любого видеосоединения, см. ниже
yt_dead_scan() {
    [ "$YT_DEAD_STATE" = "on" ] || return 0
    local now out k sa da ds rqh rqd rqa rqp rqb rqv rqw rqs rqc rqe rqn rqk rqt n t keep=""
    # не ip: локальная ip затирала бы $ip (/system/bin/ip) — адрес WAN ниже не узнавался
    now=$(date +%s)
    # малое окно: другая сеть — её список стоек; раз в 5 мин — старые записи вон
    if [ "$YT_RAMP_KEY" != "${NET_KEY:--}" ] || [ $((now - YT_RAMP_TS)) -ge 300 ]; then
        yt_ramp_on && yt_ramp_sync "$now"
    fi
    [ -n "$YT_RAMPQ_OPEN" ] && yt_rampq_sync "$now"
    # Пороги от RTT канала. 08.11, «медленный Wi-Fi» (netem: RTT ~380 мс, потери 4%): около половины
    # «мёртвых» были живыми — ответ не успевал за 2–3 с после одной потери. RTT — медиана активных
    # HTTPS-сокетов телефона (ss, раз в 30 с; данные за последние 30 с; меньше 5 мс — AdGuard)
    if [ $((now - YT_RTT_TS)) -ge 30 ]; then
        YT_RTT_TS=$now
        YT_RTT_MS=$(ss -tin state established '( dport = :443 )' 2>/dev/null | awk '
            { r = ""; l = 999999
              for (i = 1; i <= NF; i++) { if ($i ~ /^rtt:/) { split(substr($i, 5), a, "/"); r = a[1] } else if ($i ~ /^lastrcv:/) l = substr($i, 9) + 0 }
              if (r != "" && r + 0 >= 5 && l <= 30000) print int(r) }' | sort -n | awk '{ v[NR] = $1 } END { if (NR >= 3) print v[int((NR + 1) / 2)] }')
    fi
    # «не подтвердил» — 6×RTT, «принял и молчит» — 12×RTT, но не меньше заданного: ложный разрыв
    # стоит одного соединения
    k=0; [ -n "$YT_RTT_MS" ] && k=$(( (6 * YT_RTT_MS + 999) / 1000 ))
    sa=$YT_RETRY_AFTER; [ "$k" -gt "$sa" ] && sa=$k
    k=0; [ -n "$YT_RTT_MS" ] && k=$(( (12 * YT_RTT_MS + 999) / 1000 ))
    da=$YT_DEAD_AFTER; [ "$k" -gt "$da" ] && da=$k
    # в журнал — только смена «обычные / поднятые», и не чаще раза в 10 мин: RTT около
    # границы двигал порог каждые 30 с (под netem — 7 строк за 8 мин)
    if [ "$sa" -gt "$YT_RETRY_AFTER" ] || [ "$da" -gt "$YT_DEAD_AFTER" ]; then k=up; else k=base; fi
    if [ "$k" != "${YT_SA_LAST:-base}" ] && [ $((now - YT_RTT_LOG_TS)) -ge 600 ]; then
        if [ "$k" = up ]; then
            log "YouTube: RTT соединений ${YT_RTT_MS} мс — повтор ждёт ответа сервера ${sa} с (ClientHello) и ${da} с (данные), обычно ${YT_RETRY_AFTER} и ${YT_DEAD_AFTER}"
        else
            log "YouTube: RTT соединений ${YT_RTT_MS:-?} мс — пороги повтора обычные (${YT_RETRY_AFTER} и ${YT_DEAD_AFTER} с)"
        fi
        YT_SA_LAST=$k; YT_RTT_LOG_TS=$now
    fi
    # «запрос без ответа» (YT_REQ_AFTER): не меньше 8×RTT — при потере запроса клиент повторит его
    # через RTO, и живой сервер подтвердит позже; на медленном канале порог растёт сам
    rqe=$YT_REQ_AFTER
    if [ "$rqe" -gt 0 ] && [ -n "$YT_RTT_MS" ]; then
        k=$(( (8 * YT_RTT_MS + 999) / 1000 )); [ "$k" -gt "$rqe" ] && rqe=$k
    fi
    [ -f "$YT_SEEN_FILE" ] || : > "$YT_SEEN_FILE"
    [ -f "$YT_SEEN_FILE.req" ] || : > "$YT_SEEN_FILE.req"
    # адрес телефона в мобильной сети: его соединения помечены надёжно,
    # подстраховка "по сетям Google" — только для раздачи
    local wip="$LAST_WAN_IP"
    [ -n "$wip" ] || wip=$($ip -4 addr show "$LAST_WAN_IFACE" 2>/dev/null | awk '/inet / {sub(/\/.*/, "", $2); print $2; exit}')
    # IPv6-only сеть с CLAT: IPv4 у v4-<WAN>, иначе запасной поиск выключен
    [ -n "$wip" ] || wip=$($ip -4 addr show "v4-$LAST_WAN_IFACE" 2>/dev/null | awk '/inet / {sub(/\/.*/, "", $2); print $2; exit}')
    # стойки малого окна текущей сети (для «запроса без ответа» без данных); нет — пустой файл
    local rrf=/dev/null pk=0
    yt_ramp_on && [ -f "$YT_RAMP_RUN" ] && rrf="$YT_RAMP_RUN"
    # пустой ACK телефону — только если есть vtpoke и он не отказал (иначе обрыв простоя, как раньше)
    # (после сбоя — снова в другой сети или через 5 мин: при смене сети интерфейс бывает на миг не тот)
    [ -n "$VTPOKE_BIN" ] && { [ "${YT_POKE_FAIL:-0}" -eq 0 ] || [ "${NET_KEY:--}" != "$YT_POKE_FAIL_NET" ] || [ $((now - YT_POKE_FAIL)) -ge 300 ]; } && pk="${YT_POKE:-0}"
    out=$($CONNTRACK_BIN -L -p tcp --dport 443 2>/dev/null | awk -v now="$now" -v after="$da" -v sa="$sa" -v hs="$YT_HS_MAX" -v sf="$YT_SEEN_FILE" -v rf="$YT_SEEN_FILE.req" -v rq="$rqe" -v gr="$YT_GRANGES" -v wip="$wip" -v zp="$ZAPRET_PHONE" -v ik="$YT_IDLE_KILL" -v cte="$YT_CT_EST" -v rr="$rrf" -v pk="$pk" -v pm="$YT_POKE_MAX" -v pt="$YT_POKE_NT" -v ps="${YT_PLAY_STALL:-0}" -v ys="${YT_RAMP_STALL:-0}" -v rpk="${YT_RAMP_POKE:-0}" '
        FILENAME == gr { gs[++ng] = $1; ge[ng] = $2; next }
        FILENAME == sf { seen[$1] = $2; rep[$1] = $4; next }
        FILENAME == rf { rbr[$1] = $2; rob0[$1] = $3; rop0[$1] = $4; rtq0[$1] = $5; rlg0[$1] = $6; ldt0[$1] = $7; lpr0[$1] = $8; lpk0[$1] = $9; lpd0[$1] = $10; lpp0[$1] = $11; lpn0[$1] = $12; lbo0[$1] = $13; lpo0[$1] = $14; pts0[$1] = $15; next }
        FILENAME == rr { if (split($1, a, "[./]") == 5) { s = ((a[1] * 256 + a[2]) * 256 + a[3]) * 256 + a[4]; rps[++nrp] = s; rpe[nrp] = s + 2 ^ (32 - a[5]) - 1 }; next }
        / (ESTABLISHED|FIN_WAIT|CLOSE_WAIT|LAST_ACK|TIME_WAIT|CLOSE) / {
            est = ($0 ~ / ESTABLISHED /)
            src = ""; dst = ""; rsrc = ""; rdst = ""; sp = ""; nd0 = 0; rdp = ""; po = -1; bo = -1; pr = -1; br = -1; mk = 0
            for (i = 1; i <= NF; i++) {
                split($i, kv, "=")
                if (kv[1] == "src") { if (src == "") src = kv[2]; else if (rsrc == "") rsrc = kv[2] }
                else if (kv[1] == "dst") { if (dst == "") dst = kv[2]; else if (rdst == "") rdst = kv[2] }
                else if (kv[1] == "sport" && sp == "") sp = kv[2]
                # второй dport — порт ответа, то есть порт после NAT (раздача): для пустого ACK
                else if (kv[1] == "dport") { if (nd0++ == 1) rdp = kv[2] }
                else if (kv[1] == "packets") { if (po < 0) po = kv[2]; else if (pr < 0) pr = kv[2] }
                else if (kv[1] == "bytes") { if (bo < 0) bo = kv[2]; else if (br < 0) br = kv[2] }
                else if (kv[1] == "mark") mk = kv[2]
            }
            # приложение -> AdGuard (REDIRECT): отвечает сам AdGuard, о сервере это ничего не говорит
            if (rsrc != dst) next
            # googlevideo.com (метка); без метки — только если сервер в сетях Google
            yt = (int(mk / 268435456) % 2 == 1)
            # закрывающиеся — только в мёртвые фронты (ниже): приложение (AdGuard) бросало попытки к мёртвому
            # фронту через ~4 с, и второе зависание до счёта не доживало (стенд 15.11, 22:01)
            if (!est && (yt || src != wip)) next
            if (!yt) {
                # без метки — только наружу через WAN (ответ идёт на адрес телефона). Через VPN метки
                # нет никогда: и раздача (ответ на адрес tun), и сам телефон (src — адрес tun) попадали
                # сюда — ss -K по общим адресам Google (ревью 25.10). Телефон без метки — не видео
                # (фронты, API; у YouTube через AdGuard это соединения AdGuard) — только в мёртвые фронты
                if (wip == "" || rdst != wip) next
                # DoH Google (dnsproxy) — не фронт: у него свои запасные серверы
                if (dst ~ /^8\.8\.[48]\./) next
                # без метки — только «застрял/молчит» — остальное не перебираем
                if (bo < 600 || pr < 1 || br > 80 * pr || pr > 32 || bo > 65536) next
                split(dst, o, "."); n = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]; g = 0
                for (j = 1; j <= ng; j++) if (n >= gs[j] && n <= ge[j]) { g = 1; break }
                if (!g) next
            }
            # соединение гонки (YT_RACE_MARK): пока сервер молчит, им занимается vtrace — сам закроет через 3 с, и молчание
            # тут обычное дело (отвечает примерно каждое второе). После первых данных — как все видеосоединения
            rc = (int(mk / 16777216) % 2 == 1)
            k = src ":" sp ">" dst
            t0 = (k in seen) ? seen[k] : now
            d = (k in rep) ? rep[k] : 0
            # Запрос ушёл, ответа нет (YT_REQ_AFTER; разрыв — ниже, в шелле). После последних данных
            # сервера клиент отправил больше 80 байт полезного (байты минус ~64 на пакет: его ACK
            # запросом не считаются) и rq с ни байта от сервера. Так висит шортс, который открывается,
            # если перелистнуть и вернуться (15.11): плеер бросает запрос и открывает новое соединение.
            # Простаивающее в пуле соединение (последним говорил сервер) сюда не попадает. Состояние (.req) —
            # у всех видеосоединений: по нему и пустой ACK (YT_POKE), даже если «запрос без ответа» выключен (rq 0)
            if (yt) {
                rnb = (k in rbr && rbr[k] == br)
                rob = rnb ? rob0[k] : bo; rop = rnb ? rop0[k] : po
                pay = (bo - rob) - 64 * (po - rop)
                rtq = (rnb && rtq0[k] > 0) ? rtq0[k] : ((pay > 80) ? now : 0)
                # Загрузка Play (gp): кусок запрашивается сразу за рукопожатием, и первый проход видит соединение уже
                # с запросом — он уходит в «базу», и отсчёт не начинался. 19.11 YOTA: из 4–5 параллельных кусков один
                # (рукопожатие 4,5 КБ, запрос ~930 Б) молчал 18–35 с, Play висел на 98–99% до «Отмены». От сервера
                # только рукопожатие (меньше 8 КБ; удачные мелкие куски — 9–12 КБ) — отсчёт с первого появления
                if (rtq == 0 && est && int(mk / 33554432) % 2 == 1 && br < 8192) rtq = now
                # То же у видео на телефоне: при возобновлённой TLS-сессии рукопожатие и запрос укладываются в 0,3 с. 22.12
                # 23:11 YOTA: от сервера 203 Б, запрос 3,5 КБ подтверждён, дальше тишина — плеер ждал 7 с сам. ClientHello
                # conntrack считает дважды (сам пакет и пересланный nfqws2): открытое про запас — до ~4,2 КБ, с мелким запросом —
                # до ~5,2 КБ, с запросом видео — от ~7 КБ. 23.12 (measurements/2026-12-23-short-answer): с порогом 4000 из 27
                # разрывов 6 ложные — сервер уже ответил или запроса не было
                if (rtq == 0 && est && src == wip && int(mk / 33554432) % 2 == 0 && br < 8192 && bo - 64 * po > 6000) rtq = now
                rlg = rnb ? rlg0[k] : 0
                # br > 100: от сервера были данные, не только SYN-ACK (тот случай — «застрял»)
                # раздаче на 1 с раньше: ей RST — только на повтор запроса, а повторы всё реже
                # (~0,4 / 1,2 / 2,8 / 6 / 12 с); с порогом 3 правило вставало после повтора на 2,8 с,
                # и RST доставался следующему — шортс на втором телефоне висел ~15 с (15.11)
                rql = (src == wip) ? rq : rq - 1; if (rql < 1) rql = 1
                # От сервера ни байта данных — только SYN-ACK и пустые подтверждения (16.11: «от сервера 112–228 Б»
                # у 7 из 25): ClientHello принят, ответа нет — стойку режут по адресу, живой сервер отвечает за RTT.
                # На 1 с раньше — кроме стоек малого окна: там ответ приходит каплями по 1–2 байта (~0,9 с,
                # persist-таймер сервера) и в conntrack выглядит так же
                nd = (br <= 60 * pr)
                if (nd && rql > 1) {
                    split(dst, o, "."); n = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]; inr = 0
                    for (j = 1; j <= nrp; j++) if (n >= rps[j] && n <= rpe[j]) { inr = 1; break }
                    if (!inr) rql--
                }
                if (rq > 0 && !rlg && rtq > 0 && now - rtq >= rql && br > 100 && !(rc && nd)) {
                    print "REQ", dst, now - rtq, pay, br, (int(mk / 536870912) % 2 == 1) ? "warp" : "direct", (src == wip) ? "phone" : "tether", sp, src, nd, (int(mk / 33554432) % 2 == 1) ? "play" : "yt"
                    rlg = 1
                }
                # когда от сервера в последний раз пришли данные (не только пустые пакеты — их шлёт и он в ответ
                # на наш пустой ACK, YT_POKE): для простоя «без данных» ниже
                ldt = (k in ldt0 && ldt0[k] > 0) ? ldt0[k] : now
                # и сколько пакетов от сервера было на тот момент: для «замолчало посреди ответа» на стойках малого окна ниже
                prd = (k in lpd0 && lpd0[k] != "") ? lpd0[k] + 0 : pr
                if ((k in rbr) && br - rbr[k] > 60 * (pr - lpr0[k])) { ldt = now; prd = pr }
                lpk = (k in lpk0) ? lpk0[k] + 0 : 0
                # пустые ACK (YT_POKE) без ответа подряд: lpp — сколько пакетов от сервера было при последнем, lpn — сколько
                # их уже без ответа; lbo, lpo — сколько отправил клиент к последним данным сервера
                lpp = (k in lpp0) ? lpp0[k] + 0 : pr; lpn = (k in lpn0) ? lpn0[k] + 0 : 0
                if (pr != lpp) lpn = 0
                # (пустой пакет — до 80 Б: на повтор клиента сервер отвечает с SACK, 64 Б)
                if (!(k in rbr) || !(k in lbo0) || lbo0[k] == "" || br - rbr[k] > 80 * (pr - lpr0[k])) { lbo = bo; lpo = po } else { lbo = lbo0[k]; lpo = lpo0[k] }
                # запрос после последних данных сервера (больше 80 Б полезного) и с какого времени он ждёт
                pnd = ((bo - lbo) - 64 * (po - lpo) > 80)
                pts = pnd ? ((pts0[k] > 0) ? pts0[k] : now) : 0
                # Загрузка Play (gp) замолчала посреди куска (YT_PLAY_STALL): от сервера больше 8 КБ, потом ps с ни байта
                # данных. Только телефону напрямую (ss -K): раздаче RST нужен повтор клиента, а тот молча ждёт
                if (ps > 0 && est && !rlg && int(mk / 33554432) % 2 == 1 && br >= 8192 && src == wip && int(mk / 536870912) % 2 == 0 && now - ldt >= ps) {
                    print "PSTALL", dst, now - ldt, br, sp, "play"
                    rlg = 1
                }
                # Видео YouTube замолчало посреди ответа (YT_RAMP_STALL) — только стойки малого окна. 17.12 YOTA, шортсы без
                # QUIC: 5 таких из 118 соединений, все к стойкам из списка (у ChatGPT на 74.125.160.210 с окном 31 из 60
                # загрузок, без окна 0 из 60): последний сегмент полный, дальше от сервера ни пакета — и на пустой ACK
                # (YT_POKE) тоже, а простаивающее соединение на него отвечает. Плеер ждал 10 с и закрывал сам (или бросал).
                # Признак: от сервера больше 64 КБ, ys с без данных, пустой ACK после них ушёл ≥1 с назад — и ни пакета с тех пор
                if (ys > 0 && est && !rlg && int(mk / 33554432) % 2 == 0 && br >= 65536 && src == wip && int(mk / 536870912) % 2 == 0 && now - ldt >= ys && lpk > ldt && now - lpk >= 1 && pr == prd) {
                    split(dst, o, "."); n = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]
                    for (j = 1; j <= nrp; j++) if (n >= rps[j] && n <= rpe[j]) { print "PSTALL", dst, now - ldt, br, sp, "yt"; rlg = 1; break }
                }
                # Стойка малого окна не отвечает на пустой ACK — соединение мёртвое (живое отвечает за RTT). 22.12 YOTA: после
                # 17 с простоя сервер подтвердил запрос и замолчал; подтверждение сбрасывало отсчёт «запроса без ответа» выше,
                # и плеер ждал 16 с сам. На стенде так 3 из 22 (простой 18 с, малое окно). Запрос ждёт ответа — хватает одного
                # ACK без ответа, просто простой — двух подряд: пусть плеер не возьмёт мёртвое из пула. А бывает, на ACK сервер
                # отвечает, данных же нет (там же, 74.125.153.7: 9 с и дольше) — тогда ждём 5 с (паузы ТСПУ — до 5 с)
                if (ys > 0 && est && !rlg && br > 80 * pr && src == wip && int(mk / 536870912) % 2 == 0) {
                    dd = (lpn > 0 && now - lpk >= (rq > 2 ? rq - 1 : 1))
                    if ((dd && (pnd || lpn >= 2)) || (pts > 0 && now - pts >= 5)) {
                        split(dst, o, "."); n = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]
                        for (j = 1; j <= nrp; j++) if (n >= rps[j] && n <= rpe[j]) { print "PSTALL", dst, pnd ? now - pts : now - ldt, br, sp, pnd ? "req" : "idle"; rlg = 1; break }
                    }
                }
                nr[k] = br " " rob " " rop " " rtq " " rlg " " ldt " " pr " " lpk " " prd " " lpp " " lpn " " lbo " " lpo " " pts
            }
            # видео идёт: сумма байт от видеосерверов (больше рукопожатия) — сигнал сторожу только
            # без живого видео; шелл сравнит с прошлым кругом: важен прирост, а не накопленное
            # за жизнь соединения (старое простаивающее держало бы «видео идёт» вечно)
            if (yt && br > hs && br > 80 * pr) {
                dsum += br
                # и отдельно — с серверов Google напрямую (не кэш оператора 188.170.x: он в волну играет
                # сам; не через WARP или VPN: волна — на прямом пути, а через туннель видео идёт и в неё)
                if (wip != "" && rdst == wip && int(mk / 536870912) % 2 == 0) {
                    split(dst, o, "."); n = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]
                    for (j = 1; j <= ng; j++) if (n >= gs[j] && n <= ge[j]) { gsum += br; break }
                }
            }
            # Простаивает (YT_IDLE_KILL): прямое (ответ на адрес WAN, не WARP) к серверу Google, сервер уже слал
            # данные, ik с ни пакета. $3 — остаток таймера conntrack; у соединения с неподтверждёнными данными
            # таймер 300 с (это «запрос без ответа» выше) — такие мимо
            # Телефону вместо обрыва — пустой ACK (YT_POKE, pk с тишины; pm — сколько держать без данных от сервера).
            # Не чаще раза в pk с на соединение: если сервер не ответил, таймер conntrack не сброшен, и без этого пакет
            # уходил бы на каждом проходе (~1,3 с). Не только сетям Google — и кэшу оператора (метка googlevideo.com):
            # 17.11 на кэше YOTA после 60 с простоя без пакета умерло 3 запроса из 24, с пакетом (15 с) — 0
            # Раздаче (pt — правило notrack стоит) — тот же пакет с адресом WAN и портом после NAT (rdp): стенд 17.11
            # (t41, клиент в netns за NAT): после 15 с простоя умерло 0 из 36 против 15 из 36, после 60 с — 0 против 20
            # Телефону к стойке малого окна — раньше (YT_RAMP_POKE): по ответу на него YT_RAMP_STALL выше отличает
            # мёртвое посреди ответа от живого
            pkx = pk
            if (yt && est && pk > rpk && rpk > 0 && src == wip) {
                split(dst, o, "."); n = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]
                for (j = 1; j <= nrp; j++) if (n >= rps[j] && n <= rpe[j]) { pkx = rpk; break }
            }
            if (yt && est && pk > 0 && (src == wip || (pt == 1 && rdp ~ /^[0-9]+$/)) && cte > 300 && $3 > 300 && cte - $3 >= pkx && br > 80 * pr && wip != "" && rdst == wip && int(mk / 536870912) % 2 == 0 && (k in nr) && now - ldt < pm && now - lpk >= pkx) {
                print "POKE", dst, (src == wip) ? sp : rdp, wip
                nr[k] = br " " rob " " rop " " rtq " " rlg " " ldt " " pr " " now " " prd " " pr " " (lpn + 1) " " lbo " " lpo " " pts
            }
            # Только сетям Google, не кэшу оператора (в отличие от пустого ACK — тот ничего не рвёт): кэш YOTA 15 с
            # простоя переживает (стенд 17.11: 0 из 24 умерло). И только телефону, когда vtpoke не отправляет (pk 0):
            # раздаче с 17.11 не рвём — смерть потока после простоя видели только на YOTA, а в других сетях это
            # просто лишние разрывы; с 15:34 17.11 RST раздаче не доходили вовсе (yt_rst_hook_top), и видео шло хорошо
            if (yt && est && ik > 0 && src == wip && pk == 0 && cte > 300 && $3 > 300 && cte - $3 >= ik && br > 80 * pr && wip != "" && rdst == wip && int(mk / 536870912) % 2 == 0) {
                split(dst, o, "."); n = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]
                for (j = 1; j <= ng; j++) if (n >= gs[j] && n <= ge[j]) { print "IDLE", dst, cte - $3, sp, src; break }
            }
            # от сервера — только пустые пакеты: ни одного байта данных. Пустой
            # пакет — до 80 байт (IP 20 + TCP до 60: метки времени, SACK; SACK
            # бывает из-за нарезки обходом). Порог по общему объёму (а не на пакет) путал
            # с мёртвыми простаивающие соединения с коротким ответом (возобновлённая TLS-сессия)
            # и не выгрузка: при ней сервер тоже шлёт одни ACK (Drive, Фото, загрузка
            # в YouTube — облачное ревью PR #22). У мёртвого — ClientHello с повторами
            # (до ~27 КБ) и пара десятков пакетов от сервера, у выгрузки за 3 с — больше
            if (rc || bo < 600 || pr < 1 || br > 80 * pr || pr > 32 || bo > 65536) next
            kind = (pr <= 1) ? "stuck" : "dead"
            # Телефон, без метки: ClientHello к сети Google ушёл, а от сервера после рукопожатия ни байта
            # (застрял — sa, принял и молчит — after) — кандидат в мёртвые фронты (yt_front_hit). 15.11:
            # фронт API 172.217.114.4 так держал соединения AdGuard до 8 мин, а 7 соседних адресов из
            # ответа DNS были живы
            if (!yt && src == wip) {
                # пометку видео телефону ставит правило только при ZAPRET_PHONE=1 — иначе «без пометки» и видео
                if (zp != "1" || int(mk / 536870912) % 2 == 1) next
                # проверки самого модуля (бит 0x08000000: подбор, «Проверить сайт», замер YouTube, регистрация WARP)
                # нарочно пробуют и неработающие приёмы — их молчание не признак. 20.11 подбор из 70 стратегий
                # отправил так в отказ 3 фронта youtube.com/i.ytimg.com, и дальше все стратегии упирались в наш RST
                if (int(mk / 134217728) % 2 == 1) next
                # от сервера ни байта данных: не больше 4 пакетов, все пустые (ответ на SYN, подтверждения;
                # у пустого до 60 байт). У выгрузки, долгого запроса, возобновлённой сессии сервер успел
                # прислать хоть что-то (ServerHello) — их не берём (ревью 15.11: бэкап Фото на слабой сети
                # иначе мог попасть под отказ). При таком признаке живой фронт отвечает за RTT — порог sa
                if (pr > 4 || br > 60 * pr) next
                if (now - t0 >= sa && d == 0) { print "FRONT", dst, sp; d = 1 }
                ns[k] = t0 " " kind " " d
                next
            }
            # застрявшие — только точно googlevideo.com
            if (kind == "stuck" && !yt) next
            # и не в WARP (connmark WARP_MARK 0x20000000): там застревает туннель, а не стойка
            if (kind == "stuck" && int(mk / 536870912) % 2 == 1) next
            # Раздача (src не телефон) — +2 с: Wi-Fi до клиента в RTT телефона (ss) не виден,
            # а отсчёт идёт от появления соединения, ClientHello клиента сам может опоздать
            lim = (kind == "stuck") ? sa : after
            if (src != wip) lim += 2
            # gp — загрузка Play (gvt1, бит YT_PLAY_CTMARK 0x02000000): малое окно — как видео, сигнала сторожу — нет
            if (now - t0 >= lim && d == 0) { print "HIT", kind, dst, src, sp, (int(mk / 536870912) % 2 == 1) ? "warp" : "direct", yt ? ((int(mk / 33554432) % 2 == 1) ? "gp" : "gv") : "net"; d = 1 }
            ns[k] = t0 " " kind " " d
        }
        END { for (k in ns) print k, ns[k] > (sf ".new"); for (k in nr) print k, nr[k] > (rf ".new"); printf "DATA %.0f\n", dsum; printf "GDATA %.0f\n", gsum }
    ' "$YT_GRANGES" "$YT_SEEN_FILE" "$YT_SEEN_FILE.req" "$rrf" - 2>/dev/null)
    if [ -f "$YT_SEEN_FILE.new" ]; then mv -f "$YT_SEEN_FILE.new" "$YT_SEEN_FILE"; else : > "$YT_SEEN_FILE"; fi
    if [ -f "$YT_SEEN_FILE.req.new" ]; then mv -f "$YT_SEEN_FILE.req.new" "$YT_SEEN_FILE.req"; else : > "$YT_SEEN_FILE.req"; fi
    # Связь молчит целиком (метро, слабый сигнал или Wi-Fi): «запрос без ответа», «ClientHello без ответа», простой и
    # мёртвые фронты тогда говорят о канале, а не о сервере. Рвать всё подряд хуже — 17.11 в метро плеер терял все
    # соединения разом и следующее видео не играл, — а стойки и фронты зря попадали бы в списки. Один пинг на проход
    # и только если есть что рвать: 77.88.8.8 (DNS Яндекса — открыт и при белом списке оператора), до 1 с.
    # Нет ответа — пропускаем: связь вернётся, соединения оживут или зависнут снова и будут порваны тогда.
    # И только если за проход на интерфейс почти ничего не пришло (меньше 2 КБ): в сети, где ICMP закрыт (бывает
    # в офисном и гостевом Wi-Fi), пинг не проходит никогда — без этого зависания там не рвались бы вовсе
    rqa=$(cat "/sys/class/net/$LAST_WAN_IFACE/statistics/rx_bytes" 2>/dev/null); rqa=${rqa:-0}
    rqp=$((rqa - ${YT_WAN_RX:-0})); YT_WAN_RX=$rqa
    if [ "$rqp" -lt 2048 ] && printf '%s\n' "$out" | grep -q -e '^REQ ' -e '^HIT ' -e '^FRONT ' -e '^IDLE ' -e '^PSTALL ' && command -v ping >/dev/null 2>&1; then
        rqh="$LAST_WAN_IFACE"
        $ip -4 addr show "$rqh" 2>/dev/null | grep -q "inet $wip/" || rqh="v4-$LAST_WAN_IFACE"
        if $TIMEOUT_CMD ping -c 1 -W 1 -I "$rqh" 77.88.8.8 >/dev/null 2>&1; then
            [ "$YT_LINK_DEAD" = 1 ] && log "YouTube: связь снова отвечает — зависшие соединения снова рву"
            YT_LINK_DEAD=0
        else
            [ "$YT_LINK_DEAD" = 1 ] || log "YouTube: связь молчит целиком (нет ответа и от 77.88.8.8 через $rqh) — зависшие соединения не рву, жду"
            YT_LINK_DEAD=1
            # пометку «уже обработано» (rlg в .req, d в seen) awk уже записал — снимаем у отложенных, иначе соединение,
            # что так и висит после возврата связи, не порвалось бы никогда (ревью 17.11)
            rqk=$(printf '%s\n' "$out" | awk -v w="$wip" '$1 == "REQ" { printf " %s:%s>%s", $9, $8, $2 }
                $1 == "HIT" { printf " %s:%s>%s", $4, $5, $3 } $1 == "FRONT" { printf " %s:%s>%s", w, $3, $2 }
                $1 == "PSTALL" { printf " %s:%s>%s", w, $5, $2 }')
            if [ -n "$rqk" ]; then
                awk -v ks="$rqk " 'index(ks, " " $1 " ") { $4 = 0 } { print }' "$YT_SEEN_FILE" > "$YT_SEEN_FILE.new" 2>/dev/null && mv -f "$YT_SEEN_FILE.new" "$YT_SEEN_FILE"
                awk -v ks="$rqk " 'index(ks, " " $1 " ") { $6 = 0 } { print }' "$YT_SEEN_FILE.req" > "$YT_SEEN_FILE.req.new" 2>/dev/null && mv -f "$YT_SEEN_FILE.req.new" "$YT_SEEN_FILE.req"
            fi
            out=$(printf '%s\n' "$out" | grep -v -e '^REQ ' -e '^HIT ' -e '^FRONT ' -e '^IDLE ' -e '^PSTALL ')
        fi
    fi
    # трафик идёт (больше 2 КБ за проход) — связь жива, даже если пинг до этого не проходил
    [ "$rqp" -ge 2048 ] && [ "$YT_LINK_DEAD" = 1 ] && { log "YouTube: связь снова отвечает — зависшие соединения снова рву"; YT_LINK_DEAD=0; }
    # «запрос ушёл, ответа нет» (YT_REQ_AFTER): соединение телефона напрямую — рвём, плеер сразу
    # откроет новое (15.11: 16 таких за 7 мин, зависание шортса в 12:49:45 — запрос ~12 КБ к фронту
    # 173.194.165.4). Раздачу ss не порвёт — ей RST на повтор запроса; через WARP — только журнал
    for rqh in $(printf '%s\n' "$out" | awk '$1 == "REQ" { print $2 "_" $3 "_" $4 "_" $5 "_" $6 "_" $7 "_" $8 "_" $9 "_" $10 "_" $11 }'); do
        rqd=${rqh%%_*}; rqh=${rqh#*_}; rqa=${rqh%%_*}; rqh=${rqh#*_}; rqp=${rqh%%_*}; rqh=${rqh#*_}; rqb=${rqh%%_*}; rqh=${rqh#*_}
        rqv=${rqh%%_*}; rqh=${rqh#*_}; rqw=${rqh%%_*}; rqh=${rqh#*_}; rqs=${rqh%%_*}; rqh=${rqh#*_}; rqc=${rqh%%_*}; rqh=${rqh#*_}; rqn=${rqh%%_*}
        # в журнал — «Play:» у загрузок Play (метка gvt1), иначе «YouTube:»
        rqt="YouTube"; [ "${rqh#*_}" = play ] && rqt="Play"
        case "$rqd$rqs$rqc" in *[!0-9.]*|'') continue ;; esac
        # от сервера ни байта данных — это «принял ClientHello и молчит»: и в малое окно (yt_ramp_hit, два раза за
        # YT_RETRY_WIN — стойке). Иначе такие соединения рвались здесь за 2 с, а «принял и молчит» (HIT, 3 с), который
        # заносит стойку, до них не доходил (16.11: 3 из 7 таких стоек не попали в список)
        [ "$rqn" = 1 ] && [ "$rqv" = direct ] && yt_ramp_hit "$rqd" "$now"
        if [ "$rqv" = direct ] && [ "$rqw" = phone ] && [ -n "$rqs" ]; then
            [ "$rqt" = YouTube ] && yt_rampq_hit "$rqd" "$now"
            ss -K -tn dst "$rqd" dport = :443 sport = :"$rqs" >/dev/null 2>&1
            YT_REQ_KILLS=$((YT_REQ_KILLS + 1))
            # Play: запрос сразу за рукопожатием (отсчёт с появления соединения) — «~0 Б после данных» читалось бы как «запроса не было»
            if [ "$rqt" = Play ] && [ "${rqp#-}" -le 80 ] 2>/dev/null; then
                log "Play: $rqd — запрос сразу за рукопожатием без ответа ${rqa}с (от сервера $rqb Б) — рву соединение"
            else
                log "$rqt: $rqd — запрос без ответа ${rqa}с (~${rqp} Б после последних данных сервера, от сервера $rqb Б) — рву соединение"
            fi
        elif [ "$rqv" = direct ] && [ "$rqw" = tether ] && [ -n "$rqs" ]; then
            # раздача: от сервера ни байта, даже ACK — клиент повторит запрос и на повтор получит RST
            # (правило на одно соединение, 20 с, снимает yt_retry_hits — как у застрявших)
            $iptables -I "$CHAIN_YT_RST" -s "$rqc" -d "$rqd" -p tcp --sport "$rqs" --dport 443 -j REJECT --reject-with tcp-reset 2>/dev/null && {
                YT_RETRY_RJ="$YT_RETRY_RJ
$(($now + 20)) $rqc $rqs $rqd"
                YT_REQ_KILLS=$((YT_REQ_KILLS + 1))
                log "$rqt: $rqd — запрос клиента раздачи $rqc без ответа ${rqa}с (~${rqp} Б, от сервера $rqb Б) — RST на его повтор"
            }
        else
            log "$rqt: наблюдение: $rqd — запрос без ответа ${rqa}с (~${rqp} Б после последних данных сервера, от сервера $rqb Б, $rqv, $rqw)"
        fi
    done
    # загрузка Play замолчала посреди куска (PSTALL, YT_PLAY_STALL): рвём — Play откроет новое и докачает с того же места;
    # видео YouTube со стойки малого окна (YT_RAMP_STALL) — так же, плеер перезапросит
    for rqh in $(printf '%s\n' "$out" | awk '$1 == "PSTALL" { print $2 "_" $3 "_" $4 "_" $5 "_" $6 }'); do
        rqd=${rqh%%_*}; rqh=${rqh#*_}; rqa=${rqh%%_*}; rqh=${rqh#*_}; rqb=${rqh%%_*}; rqh=${rqh#*_}; rqs=${rqh%%_*}; rqt=${rqh#*_}
        case "$rqd$rqa$rqb$rqs" in *[!0-9.]*|'') continue ;; esac
        ss -K -tn dst "$rqd" dport = :443 sport = :"$rqs" >/dev/null 2>&1
        YT_REQ_KILLS=$((YT_REQ_KILLS + 1))
        if [ "$rqt" = req ]; then
            yt_rampq_hit "$rqd" "$now"
            log "YouTube: $rqd — запрос подтверждён, но без ответа ${rqa} с (от сервера $rqb Б, стойка малого окна) — рву, плеер перезапросит"
        elif [ "$rqt" = idle ]; then
            log "YouTube: $rqd — простаивающее соединение умерло (${rqa} с без данных, два пустых ACK без ответа) — рву заранее"
        elif [ "$rqt" = yt ]; then
            log "YouTube: $rqd — видео замолчало посреди ответа (${rqa} с без данных, на пустой ACK ни пакета, скачано $((rqb / 1024)) КБ, стойка малого окна) — рву, плеер перезапросит"
        else
            log "Play: $rqd — кусок замолчал на середине (${rqa} с без данных, скачано $((rqb / 1024)) КБ) — рву, Play докачает"
        fi
    done
    # простаивающие видеосоединения телефона (YT_POKE): по пустому ACK в каждое — одним вызовом vtpoke. Интерфейс —
    # тот, где адрес WAN (в сети с CLAT IPv4 у v4-<WAN>)
    k=$(printf '%s\n' "$out" | awk '$1 == "POKE" && $2 ~ /^[0-9.]+$/ && $3 ~ /^[0-9]+$/ && $4 ~ /^[0-9.]+$/ { printf " %s %s %s 443", $4, $3, $2; n++ } END { if (n) print "" }')
    if [ -n "$k" ]; then
        rqh="$LAST_WAN_IFACE"
        $ip -4 addr show "$rqh" 2>/dev/null | grep -q "inet $wip/" || rqh="v4-$LAST_WAN_IFACE"
        # shellcheck disable=SC2086
        "$VTPOKE_BIN" "$rqh" $k >/dev/null 2>&1
        rqa=$?
        if [ "$rqa" -ge 126 ]; then
            # не открылся сырой сокет или интерфейс (255), не запустился (126/127) — 5 мин или до другой сети
            # обрыв простоя, как без vtpoke; в журнал — только первый сбой подряд
            [ "${YT_POKE_FAIL:-0}" -eq 0 ] && log "WARNING: YouTube: vtpoke не отправляет (код $rqa, интерфейс $rqh) — простаивающие видеосоединения пока рву, как раньше; попробую снова через 5 мин или в другой сети"
            YT_POKE_FAIL=$now; YT_POKE_FAIL_NET="${NET_KEY:--}"
        else
            [ "${YT_POKE_FAIL:-0}" -ne 0 ] && log "YouTube: vtpoke снова отправляет — простаивающие видеосоединения телефона держу пустым ACK"
            YT_POKE_FAIL=0
            YT_POKES=$((YT_POKES + $(echo $k | wc -w) / 4 - rqa))
        fi
    fi
    # простаивающие видеосоединения телефона (YT_IDLE_KILL — только когда vtpoke не отправляет): ss -K. Раздаче с
    # 17.11 не рвём (её держит пустой ACK). Порванные помним, пока запись conntrack висит — без повторов в журнале
    if [ -n "$YT_IDLE_LIST" ]; then
        k=$(printf '%s\n' "$out" | awk '$1 == "IDLE" { printf " %s:%s>%s", $5, $4, $2 }')
        YT_IDLE_LIST=$(printf '%s\n' "$YT_IDLE_LIST" | awk -v ks="$k " 'NF == 2 && index(ks, " " $1 " ")')
    fi
    for rqh in $(printf '%s\n' "$out" | awk '$1 == "IDLE" { print $2 "_" $3 "_" $4 "_" $5 }'); do
        rqd=${rqh%%_*}; rqh=${rqh#*_}; rqa=${rqh%%_*}; rqh=${rqh#*_}; rqs=${rqh%%_*}; rqc=${rqh#*_}
        case "$rqd$rqa$rqs$rqc" in *[!0-9.]*|'') continue ;; esac
        # ключ — с начала строки списка (иначе 2.18.x:порт нашёлся бы внутри 172.18.x:порт)
        case "
$YT_IDLE_LIST" in *"
$rqc:$rqs>$rqd "*) continue ;; esac
        [ "$rqc" = "$wip" ] || continue
        ss -K -tn dst "$rqd" dport = :443 sport = :"$rqs" >/dev/null 2>&1
        log "YouTube: $rqd — видеосоединение простаивало ${rqa}с — рву заранее"
        YT_IDLE_KILLS=$((YT_IDLE_KILLS + 1))
        YT_IDLE_LIST="$YT_IDLE_LIST
$rqc:$rqs>$rqd $now"
    done
    # мёртвые фронты: кандидаты из conntrack, истёкшие и другая сеть — раз в 30 с
    yt_qwave_check "$now"
    for rqh in $(printf '%s\n' "$out" | awk '$1 == "FRONT" { print $2 }'); do yt_front_hit "$rqh" "$now"; done
    { [ -n "$YT_FRONT_LIST" ] && [ $((now - YT_FRONT_TS)) -ge 30 ]; } || [ "${NET_KEY:--}" != "$YT_FRONT_KEY" ] && yt_front_sync "$now"
    ds=$(printf '%s\n' "$out" | sed -n 's/^DATA //p')
    [ "${ds:-0}" -gt "$YT_DATA_SUM" ] && YT_DATA_TS=$now
    YT_DATA_SUM=${ds:-0}
    # Волна прошла: метка сторожа (scan.sh, .wave) держит «Волну» в WebUI 30 мин и паузу проверок 15 мин, хотя
    # Google часто оживает раньше (16.11: волна в 13:40, в 14:05 видео шло, а WebUI показывал волну). Снимаем,
    # как только с серверов Google снова пошло видео (прирост от 256 КБ за круг) — не раньше минуты после метки
    ds=$(printf '%s\n' "$out" | sed -n 's/^GDATA //p')
    # (на первом проходе после запуска прошлой суммы нет — всё скачанное раньше выглядело бы приростом)
    if [ -n "$YT_GDATA_SUM" ] && [ $(( ${ds:-0} - YT_GDATA_SUM )) -ge 262144 ] && [ -f "${ZSCAN_PID_FILE%.pid}.wave" ]; then
        k=$(stat -c %Y "${ZSCAN_PID_FILE%.pid}.wave" 2>/dev/null)
        [ -n "$k" ] && [ $((now - k)) -ge 60 ] && rm -f "${ZSCAN_PID_FILE%.pid}.wave" && \
            log "YouTube: видео с серверов Google снова идёт — волна прошла, метку снимаю"
    fi
    YT_GDATA_SUM=${ds:-0}
    yt_retry_hits "$out" "$now" "$wip"
    # сигнал сторожу (держим последние 2 мин): только адреса, которым не помогли и YT_RETRY_MAX
    # повторов, пока видео нигде не идёт (yt_retry_hits) — застревает треть попыток (14.11 YOTA)
    keep=""
    for t in $YT_STUCK; do [ $((now - t)) -lt 120 ] && keep="$keep $t"; done
    n=$YT_RETRY_ESC; YT_RETRY_ESC=0
    while [ "$n" -gt 0 ]; do keep="$keep $now"; n=$((n - 1)); done
    YT_STUCK="$keep"
}

# Кэш оператора и «быстрый запуск» YouTube (onesie). На Дом.ру, у МТС и на части сетей YOTA кэш оператора принимает этот
# запрос, молчит ~4 с и отдаёт пустой ответ — ролик стоит без описания и только потом играет (23.12, 26.12). Обойти это модуль
# не может, поэтому только предупреждает (WebUI, журнал), вердикт — на сеть. С устройств раздачи этого не видно.
# Признак — журнал самого YouTube: начало ролика (loadOnesieVideo или playNextInQueue — взят заранее), за ним ошибка YT.onesie
# (срыв) или onPlaying быстрее 2 с (успех).
# Считаю только срыв, которого ролик ждал: ошибка раньше 1 с — от прошлого ролика, после onPlaying — от взятого заранее, старт
# они не задерживают. И не раньше YT_OC_SETTLE после смены сети: 26.12 YouTube, открытый на Дом.ру, и через
# 5 мин после перехода на Сибсети слал запуски кэшу Дом.ру (перезапуск приложения — срывов 0), и предупреждение вышло ложным.
# logcat читаем до 3 мин и только пока YouTube качает, а вердикту сети больше YT_OC_AGE.
yt_oc_uids() {
    local p
    for p in $(pkg_with_clones $QUIC_YT_PKGS); do
        case "$p" in *music*|*vending*) continue ;; *youtube*) pkg_uid "$p" ;; esac
    done | sort -u | tr '\n' ' '
}
yt_oc_read() {   # номер_круга срывов успехов — в фоне; в YT_OC_RUN.new: «номер срывов успехов»
    timeout 180 logcat -b main -v epoch -T 1 -s YT.onesie:E YT.mlplayer:E 2>/dev/null | {
        awk -v n="$1" -v b="$2" -v g="$3" '
            /YT\.mlplayer/ && /loadOnesieVideo\(|playNextInQueue\(/ { p = $1; next }
            /YT\.onesie/ && /net\.read error|Fatal error occurred during Onesie/ && p && $1 - p >= 1 { b++; p = 0 }
            /YT\.mlplayer/ && /onPlaying\(/ && p { if ($1 - p < 2) g++; p = 0 }
            !p && ((b >= 3 && b > g) || (g >= 5 && !b) || b + g >= 12) { exit }
            END { print n, b + 0, g + 0 }' > "$YT_OC_RUN.tmp"
        mv -f "$YT_OC_RUN.tmp" "$YT_OC_RUN.new"
    }
}
yt_oc_tick() {   # раз в ~10 с
    local now sig n b g v u
    if [ -z "$NET_KEY" ] || [ -z "$LAST_WAN_IFACE" ] || vpn_up_now || [ "$WARP_ALL_PHONE$WARP_STATE" = 1up ] || \
       [ "$WARP_GOOGLE$WARP_PHONE$WARP_STATE" = 11up ] || [ "$OPERA_ALL_PHONE$OPERA_STATE" = 1on ] || [ "$OPERA_GOOGLE$OPERA_PHONE$OPERA_STATE" = 11on ]; then
        sig=""
    else
        sig="$NET_KEY"      # без адреса: новый IP в той же сети — тот же кэш, а пауза YT_OC_SETTLE началась бы заново
        # само приложение отправлено в WARP или Firefox VPN
        u=""; [ "$WARP_STATE" = up ] && u="$WARP_APPS"; [ "$OPERA_STATE" = on ] && u="$u $OPERA_APPS"
        for n in $u; do case "$n" in *youtube.music*) ;; *youtube*) sig="" ;; esac; done
    fi
    if [ "$sig" != "$YT_OC_SIG" ]; then     # другая сеть или YouTube пошёл не напрямую: начатый счёт — не про неё
        YT_OC_SIG="$sig"; YT_OC_SEQ=$((YT_OC_SEQ + 1)); YT_OC_B=0; YT_OC_G=0; v=""; YT_OC_TS=0; YT_OC_NET_TS=$(date +%s)
        if [ -n "$sig" ]; then
            n=$(K="$NET_KEY" awk -F'|' '$1 == ENVIRON["K"] { print $2, $3 }' "$YT_OC_FILE" 2>/dev/null | tail -n 1)
            case "${n#* }" in ''|*[!0-9]*) ;; *) v=${n% *}; YT_OC_TS=${n#* } ;; esac
        fi
        [ "$v" = "$YT_OC_V" ] || { YT_OC_V="$v"; phone_status_refresh; }
    fi
    [ -n "$sig" ] || return 0
    now=$(date +%s)
    if [ -f "$YT_OC_RUN.new" ]; then
        read -r n b g < "$YT_OC_RUN.new" 2>/dev/null; rm -f "$YT_OC_RUN.new"; YT_OC_BUSY=0
        if [ "$n" = "$YT_OC_SEQ" ]; then
            YT_OC_B=${b:-0}; YT_OC_G=${g:-0}; v=""
            if [ "$YT_OC_B" -ge 3 ] && [ "$YT_OC_B" -gt "$YT_OC_G" ]; then v=dead
            elif [ "$YT_OC_G" -ge 5 ] && [ "$YT_OC_B" = 0 ]; then v=ok
            elif [ $((YT_OC_B + YT_OC_G)) -ge 12 ]; then v=ok; fi     # срывы вперемешку: предупреждать не о чем
            if [ -n "$v" ]; then
                { K="$NET_KEY" awk -F'|' '$1 != ENVIRON["K"]' "$YT_OC_FILE" 2>/dev/null | tail -n 63; echo "$NET_KEY|$v|$now"; } > "$YT_OC_FILE.tmp" && \
                    mv -f "$YT_OC_FILE.tmp" "$YT_OC_FILE"
                if [ "$v" != "${YT_OC_V:-ok}" ]; then
                    if [ "$v" = dead ]; then
                        log "YouTube: кэш оператора в этой сети не отвечает на быстрый запуск (срывов $YT_OC_B из $((YT_OC_B + YT_OC_G))) — ролики стартуют на ~4 с позже. Модуль ни при чём, исправить это с телефона нельзя"
                    else
                        log "YouTube: быстрый запуск в этой сети снова работает (срывов $YT_OC_B из $((YT_OC_B + YT_OC_G)))"
                    fi
                fi
                YT_OC_TS=$now; YT_OC_B=0; YT_OC_G=0
                [ "$v" = "$YT_OC_V" ] || { YT_OC_V="$v"; phone_status_refresh; }
            fi
        fi
    fi
    [ $((now - YT_OC_TS)) -ge "$YT_OC_AGE" ] && [ $((now - YT_OC_BUSY)) -ge 200 ] && [ $((now - YT_OC_NET_TS)) -ge "$YT_OC_SETTLE" ] || return 0
    u=$(yt_oc_uids); [ -n "$u" ] || return 0
    awk -v u="$u" 'BEGIN { split(u, a, " "); for (i in a) w[a[i]] = 1 } $3 ~ /:01BB$/ && ($8 in w) { f = 1; exit } END { exit !f }' \
        /proc/net/udp /proc/net/udp6 /proc/net/tcp /proc/net/tcp6 2>/dev/null || return 0
    YT_OC_BUSY=$now
    yt_oc_read "$YT_OC_SEQ" "$YT_OC_B" "$YT_OC_G" </dev/null >/dev/null 2>&1 &
}
