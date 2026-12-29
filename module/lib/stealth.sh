# shellcheck shell=sh
# lib/stealth.sh — скрыть раздачу от оператора (TETHER_STEALTH): TTL, чужие модули.
# Часть демона service.sh: подключается из него через ".", сам не запускается.
# Настройки (USER CONFIG) и общие переменные — в service.sh.

# ============================================================================
# TETHER_STEALTH — скрыть раздачу от оператора
# ============================================================================
CHAIN_TTL="VPN_TETHER_TTL"   # filter FORWARD -o <мобильная сеть>: TTL раздачи
STEALTH_STATE=""             # "" | on
STEALTH_TICK=0
STEALTH_FOREIGN_LOGGED=0     # сколько чужих пакетов было, когда писали в лог
STEALTH_IFS="rmnet+ ccmni+ rev_rmnet+"
# TTL, с которым всё уходит в мобильную сеть. 13.12: было 63 у всех (телефону ip_default_ttl 63, раздача 64 → 63) —
# «не скрывает» на МТС и Билайне (отзывы 4PDA: шейп раздачи, PS3 без интернета, на телефоне 0,3 Мбит/с вместе с
# nfqttl). Обычный Android шлёт 64, и nfqttl, с которым шейпа нет, выпускает всё с 64. Теперь: с исправлением TTL
# раздачи (TTLFIX_ON) телефон — 64, раздача переписывается в 65 (после пересылки — 64); без него — прежние 63
STEALTH_TTL=63
RESETPROP=""
for _r in /data/adb/ksu/bin/resetprop /data/adb/magisk/resetprop /data/adb/ap/bin/resetprop; do
    [ -x "$_r" ] && RESETPROP="$_r" && break
done
[ -z "$RESETPROP" ] && command -v resetprop >/dev/null 2>&1 && RESETPROP=resetprop
STEALTH_RIVALS=""           # другие включённые модули, которые трогают TTL/раздачу
# TETHER_TTL_FIX (03.12): TTL раздачи не 64 (Windows — 128) переписывает свой nfqws2 (Lua vt_ttl): iptables-цели TTL в
# ядре Android обычно нет (13T, 6.6 GKI). В отличие от nfqttl — только такие пакеты и из raw PREROUTING последним
# правилом: после очереди пакет идёт дальше по mangle/nat/filter, обход, WARP и Firefox VPN его видят как обычно
CHAIN_TTLFIX="VPN_TETHER_TTLFIX"   # raw PREROUTING -i <раздача>
CHAIN_TTLIN="VPN_TETHER_TTLIN"     # raw PREROUTING -i <мобильная сеть>, TTL 1 к раздаче (ttlfix_in_hooks)
TTLFIX_QNUM=205                    # наши очереди: 200 nfqws, 202–204 проверки, 205 TTL, 206 порт Telegram v6 (warp.sh)
TTLFIX_PID_FILE=/data/local/tmp/vpn_tether_ttlfix.pid
TTLFIX_LOG=/data/local/tmp/vpn_tether_ttlfix.log
TTLFIX_ON=0                        # 1 — nfqws2 TTL запущен и правила стоят
TTLFIX_IFS=""                      # интерфейсы раздачи, на которых стоит хук
TTLFIX_RETRY_TS=0                  # nfqws2 для TTL не запустился — следующая попытка не раньше (ревью 03.12)
STEALTH_RIVAL_RULES=0       # чужие правила TTL в iptables (вне нашей цепочки)
STEALTH_RIVALS_LOGGED="-"

# Кто ещё скрывает раздачу — не по имени модуля, а по тому, что он делает:
# в его скриптах/system.prop TTL, hop limit или проверка раздачи у оператора.
# Два таких модуля мешают друг другу (21.10: tether_unblock на каждом пакете
# с TTL≠63 писал CONNMARK 0x40/0xffffffff и стирал наши метки раздачи).
stealth_find_rivals() {
    local d f n out=""
    for d in /data/adb/modules/*; do
        [ -d "$d" ] || continue
        [ "$d" = "$MODULE_DIR" ] && continue
        [ -f "$d/disable" ] && continue
        [ -f "$d/remove" ] && continue
        for f in "$d/service.sh" "$d/post-fs-data.sh" "$d/system.prop" "$d/late_start.sh" "$d/boot-completed.sh"; do
            [ -f "$f" ] || continue
            if grep -qE 'ip_default_ttl|--ttl-set|-j TTL|--hl-set|hop_limit|noprovisioning|tether_dun_required' "$f" 2>/dev/null; then
                n=$(sed -n 's/^name=//p' "$d/module.prop" 2>/dev/null | head -n 1 | tr -d '\r|')
                out="${out:+$out, }${n:-${d##*/}}"
                break
            fi
        done
    done
    STEALTH_RIVALS="$out"
    # правила с TTL не из нашей цепочки (модуль мог уже не значиться, а правила — остаться)
    STEALTH_RIVAL_RULES=$({ $iptables -S 2>/dev/null; $iptables -t mangle -S 2>/dev/null; } | \
        grep -E -- '-m ttl|-j TTL' | grep -vc -- "$CHAIN_TTL")
    if [ "$STEALTH_RIVALS|$STEALTH_RIVAL_RULES" != "$STEALTH_RIVALS_LOGGED" ]; then
        STEALTH_RIVALS_LOGGED="$STEALTH_RIVALS|$STEALTH_RIVAL_RULES"
        if [ -n "$STEALTH_RIVALS" ]; then
            log "WARNING: TTL/раздачу меняет ещё и модуль: $STEALTH_RIVALS — с включённым «Скрыть раздачу» он лишний и мешает (стирает метки соединений раздачи). Отключи или удали его"
        elif [ "$STEALTH_RIVAL_RULES" -gt 0 ]; then
            log "WARNING: в iptables чужие правила TTL ($STEALTH_RIVAL_RULES) — их ставит другой модуль или приложение"
        fi
    fi
}

# --- TETHER_TTL_FIX -----------------------------------------------------------
ttlfix_pid() {
    local p
    p=$(cat "$TTLFIX_PID_FILE" 2>/dev/null)
    [ -n "$p" ] && kill -0 "$p" 2>/dev/null || return 1
    case "$(cat "/proc/$p/cmdline" 2>/dev/null | tr '\0' ' ')" in *"--qnum=$TTLFIX_QNUM "*) echo "$p" ;; *) return 1 ;; esac
}
ttlfix_kill() {
    local p
    p=$(ttlfix_pid) && kill "$p" 2>/dev/null
    rm -f "$TTLFIX_PID_FILE"
}
ttlfix_start() {
    local p
    ttlfix_kill
    : > "$TTLFIX_LOG"
    # --reasm-disable: без него nfqws2 держал ClientHello / QUIC Initial из нескольких пакетов (Kyber) до сборки и
    # отправлял их сам — из OUTPUT, без метки WARP: в «весь трафик раздачи» QUIC ноутбука уходил напрямую (новая запись
    # conntrack — из OUTPUT, вся связь мимо WARP); 18.12 за 90 с: 43 UDP и 24 TCP пакета ноутбука из OUTPUT, 25 новых связей
    "$NFQWS2_BIN" --qnum=$TTLFIX_QNUM --uid=0:3998 --reasm-disable --lua-init=@"$ZAPRET2_DIR/lua/zapret-lib.lua" \
        --lua-init=@"$ZAPRET2_DIR/lua/vpn-tether.lua" --in-range=a --out-range=a --payload=all \
        --lua-desync=vt_ttl:ttl=65 >> "$TTLFIX_LOG" 2>&1 &
    p=$!
    sleep 0.5
    kill -0 "$p" 2>/dev/null || { log "WARNING: скрытие раздачи: nfqws2 для TTL не запустился: $(tail -n 2 "$TTLFIX_LOG" 2>/dev/null | tr '\n' ' ' | cut -c1-160)"; return 1; }
    echo "$p" > "$TTLFIX_PID_FILE"
}
# все хуки, и от убитого демона: интерфейсы раздачи могли смениться
ttlfix_unhook() {
    local t r
    for t in "$iptables" "$ip6tables"; do
        $t -t raw -S PREROUTING 2>/dev/null | grep -- "-j $CHAIN_TTLFIX\$" | sed 's/^-A /-D /' | while read -r r; do
            # shellcheck disable=SC2086
            $t -t raw $r 2>/dev/null
        done
    done
}
# хуки — последним правилом raw PREROUTING на интерфейсах раздачи (LAST_TETHER_IFACES), не к самому телефону.
# TTL от 31 (13.12: и 64 — в 65, чтобы вышло 64, как у телефона; было — только больше 64) и не уже 65. До 30 не
# трогаем — traceroute с ноутбука (TTL 1…30) становился бы 64 и терял хопы (ревью 03.12). 14.12: было «меньше 64 не
# трогаем» — роутер или репитер за телефоном (ТВ-приставки, PS3 через него) выпускал 63 или 127→126, и они уходили
# оператору с 62; nfqttl2 переписывает всё — с ним «работало», с нами нет
# TCP, UDP и ICMP (ping с Windows иначе выходил с 127); в IPv6 без ICMPv6 — NDP требует hop limit 255
ttlfix_hooks() {
    local t i x
    ttlfix_unhook
    for t in "$iptables" "$ip6tables"; do
        [ "$t" = "$ip6tables" ] && x="-m hl --hl-lt 31" || x="-m ttl --ttl-lt 31"
        $t -t raw -N "$CHAIN_TTLFIX" 2>/dev/null
        $t -t raw -F "$CHAIN_TTLFIX" 2>/dev/null
        $t -t raw -A "$CHAIN_TTLFIX" $x -j RETURN 2>/dev/null
        [ "$t" = "$ip6tables" ] && x="-m hl --hl-eq 65" || x="-m ttl --ttl-eq 65"
        $t -t raw -A "$CHAIN_TTLFIX" $x -j RETURN 2>/dev/null
        $t -t raw -A "$CHAIN_TTLFIX" -m addrtype --dst-type LOCAL -j RETURN 2>/dev/null
        $t -t raw -A "$CHAIN_TTLFIX" -p tcp -j NFQUEUE --queue-num $TTLFIX_QNUM --queue-bypass 2>/dev/null
        $t -t raw -A "$CHAIN_TTLFIX" -p udp -j NFQUEUE --queue-num $TTLFIX_QNUM --queue-bypass 2>/dev/null
        [ "$t" = "$iptables" ] && $t -t raw -A "$CHAIN_TTLFIX" -p icmp -j NFQUEUE --queue-num $TTLFIX_QNUM --queue-bypass 2>/dev/null
        for i in $LAST_TETHER_IFACES; do
            $t -t raw -A PREROUTING -i "$i" -j "$CHAIN_TTLFIX" 2>/dev/null
        done
    done
    TTLFIX_IFS="$LAST_TETHER_IFACES"
}
# Входящие от оператора с TTL 1 к устройствам раздачи (так МТС ломал раздачу, nfqttl это чинит): ядро при пересылке
# их выбросило бы — в ту же очередь (TTL 65). Таких единицы. Первыми в raw PREROUTING: последним должен быть хук раздачи
ttlfix_in_hooks() {
    local o
    ttlfix_in_unhook
    $iptables -t raw -N "$CHAIN_TTLIN" 2>/dev/null
    $iptables -t raw -F "$CHAIN_TTLIN" 2>/dev/null
    # без «адрес свой — мимо» (ревью 14.12): raw — до обратного NAT, у ответа устройству раздачи адрес ещё телефона,
    # и такое правило пропускало всё (на 13T addrtype в ядре нет — там и работало). TTL 1 к самому телефону — единицы
    $iptables -t raw -A "$CHAIN_TTLIN" -j NFQUEUE --queue-num $TTLFIX_QNUM --queue-bypass 2>/dev/null
    for o in $STEALTH_IFS; do
        $iptables -t raw -I PREROUTING 1 -i "$o" -m ttl --ttl-lt 2 -j "$CHAIN_TTLIN" 2>/dev/null
    done
}
ttlfix_in_unhook() {
    local r
    $iptables -t raw -S PREROUTING 2>/dev/null | grep -- "-j $CHAIN_TTLIN\$" | sed 's/^-A /-D /' | while read -r r; do
        # shellcheck disable=SC2086
        $iptables -t raw $r 2>/dev/null
    done
}
# хуки на месте: на каждом интерфейсе в обеих таблицах и последним правилом raw PREROUTING (иначе правила
# netd, вставшие после нашего, пакеты из очереди не увидят: вердикт очереди заканчивает таблицу)
ttlfix_hooks_ok() {
    local t i
    [ -n "$TTLFIX_IFS" ] || return 0
    for t in "$iptables" "$ip6tables"; do
        $t -t raw -L "$CHAIN_TTLFIX" -n >/dev/null 2>&1 || continue   # нет ip6tables или raw — не считаем пропажей
        for i in $TTLFIX_IFS; do
            $t -t raw -C PREROUTING -i "$i" -j "$CHAIN_TTLFIX" 2>/dev/null || return 1
        done
        $t -t raw -S PREROUTING 2>/dev/null | tail -n 1 | grep -q -- "-j $CHAIN_TTLFIX\$" || return 1
    done
}
ttlfix_off() {
    local t
    ttlfix_unhook
    ttlfix_in_unhook
    $iptables -t raw -F "$CHAIN_TTLIN" 2>/dev/null; $iptables -t raw -X "$CHAIN_TTLIN" 2>/dev/null
    for t in "$iptables" "$ip6tables"; do
        $t -t raw -F "$CHAIN_TTLFIX" 2>/dev/null; $t -t raw -X "$CHAIN_TTLFIX" 2>/dev/null
    done
    ttlfix_kill
    [ "$TTLFIX_ON" = 1 ] && log "Скрытие раздачи: TTL раздачи больше не переписываю"
    TTLFIX_ON=0; TTLFIX_IFS=""
}
ttlfix_on() {
    if [ -z "$NFQWS2_BIN" ] || [ ! -f "$ZAPRET2_DIR/lua/vpn-tether.lua" ]; then
        [ "$TTLFIX_ON" = 1 ] || log "WARNING: скрытие раздачи: переписать TTL раздачи нечем — нет nfqws2"
        return 1
    fi
    ttlfix_pid >/dev/null || ttlfix_start || { TTLFIX_ON=0; return 1; }
    ttlfix_in_hooks
    ttlfix_hooks
    [ "$TTLFIX_ON" = 1 ] || log "Скрытие раздачи: TTL раздачи переписываю в 65 — в мобильную сеть всё уходит с 64, как у телефона (nfqws2, очередь $TTLFIX_QNUM; раздача: ${LAST_TETHER_IFACES:-пока нет})"
    TTLFIX_ON=1
}
# из цикла и после смены раздачи: процесс жив, хуки на текущих интерфейсах
ttlfix_reconcile() {
    [ "$TTLFIX_ON" = 1 ] || return 0
    local now n
    if ! ttlfix_pid >/dev/null; then
        # не запускается (битый Lua и т. п.) — не чаще раза в 5 мин, а не на каждом такте (ревью 03.12)
        now=$(date +%s)
        [ "$now" -ge "$TTLFIX_RETRY_TS" ] || return 0
        log "WATCHDOG: скрытие раздачи: nfqws2 для TTL пропал, запускаю заново"
        ttlfix_start || { TTLFIX_RETRY_TS=$((now + 300)); return 0; }
        TTLFIX_RETRY_TS=0
    fi
    if [ "$TTLFIX_IFS" != "$LAST_TETHER_IFACES" ]; then
        # раздача только что появилась (или демон стартовал при включённой): до хука её пакеты уходили со своим TTL —
        # счётчик чужого TTL с нуля, иначе он жёлтый до перезапуска из-за первых секунд (14.12: 12 пак. за 5 с старта)
        # сколько ушло до хука — в журнал: оператор их видел (ревью 14.12)
        if [ -z "$TTLFIX_IFS" ]; then
            n=$(stealth_foreign)
            [ "${n:-0}" -gt 0 ] 2>/dev/null && log "Скрытие раздачи: до правки TTL ушло с чужим TTL $n пак. — счётчик с нуля"
            $iptables -Z "$CHAIN_TTL" 2>/dev/null
        fi
        ttlfix_hooks
    elif ! ttlfix_hooks_ok; then
        log "WATCHDOG: скрытие раздачи: хук TTL пропал или не последний, ставлю заново"; ttlfix_hooks
    fi
    $iptables -t raw -C PREROUTING -i rmnet+ -m ttl --ttl-lt 2 -j "$CHAIN_TTLIN" 2>/dev/null || ttlfix_in_hooks
}

stealth_rules_on() {
    local o
    $iptables -N "$CHAIN_TTL" 2>/dev/null
    $iptables -F "$CHAIN_TTL" 2>/dev/null
    $iptables -A "$CHAIN_TTL" -m ttl --ttl-eq "$STEALTH_TTL" -j RETURN 2>/dev/null
    if [ "$TETHER_TTL_STRICT" = "1" ]; then
        $iptables -A "$CHAIN_TTL" -j REJECT --reject-with icmp-port-unreachable 2>/dev/null
    else
        # только счётчик: сколько пакетов раздачи выдали бы её оператору
        $iptables -A "$CHAIN_TTL" -j RETURN 2>/dev/null
    fi
    for o in $STEALTH_IFS; do
        $iptables -C FORWARD -o "$o" -j "$CHAIN_TTL" 2>/dev/null || \
            $iptables -I FORWARD 1 -o "$o" -j "$CHAIN_TTL" 2>/dev/null
    done
}

# Хуки — выше «ESTABLISHED,RELATED -j ACCEPT» в FORWARD: ниже него счётчик и отбой видят только первые пакеты
# соединений (ревью 03.12: 11 пакетов раздачи с TTL 127 на выходе — счётчик 1; та же беда у RST, yt_rst_hook_top)
stealth_hook_top() {
    local o _n
    [ "$STEALTH_STATE" = on ] || return 0
    for o in $STEALTH_IFS; do
        _n=0; while [ $_n -lt 8 ] && $iptables -D FORWARD -o "$o" -j "$CHAIN_TTL" 2>/dev/null; do _n=$((_n + 1)); done
        $iptables -I FORWARD 1 -o "$o" -j "$CHAIN_TTL" 2>/dev/null
    done
}
# хук счётчика стоит и выше ESTABLISHED (или ESTABLISHED нет)
stealth_hook_ok() {
    $iptables -S FORWARD 2>/dev/null | awk -v c="$CHAIN_TTL" '
        $0 ~ ("-j " c "$") && !h { h = NR } /ESTABLISHED/ && !e { e = NR }
        END { exit !(h && (!e || h < e)) }'
}

stealth_rules_off() {
    local o _n
    for o in $STEALTH_IFS; do
        _n=0; while [ $_n -lt 8 ] && $iptables -D FORWARD -o "$o" -j "$CHAIN_TTL" 2>/dev/null; do _n=$((_n + 1)); done
    done
    $iptables -F "$CHAIN_TTL" 2>/dev/null; $iptables -X "$CHAIN_TTL" 2>/dev/null
}

# сколько пакетов раздачи ушло в мобильную сеть с TTL не STEALTH_TTL
stealth_foreign() {
    [ "$STEALTH_STATE" = "on" ] || { echo 0; return; }
    $iptables -L "$CHAIN_TTL" -v -x -n 2>/dev/null | awk 'NR > 2 && !/TTL match/ {s += $1} END {print s + 0}'
}

stealth_apply() {
    if [ "$TETHER_STEALTH" = "1" ]; then
        # сначала исправление TTL раздачи: от него зависит, 64 или 63 (STEALTH_TTL)
        if [ "$TETHER_TTL_FIX" = 1 ]; then ttlfix_on; else ttlfix_off; fi
        local t0="$STEALTH_TTL"
        if [ "$TTLFIX_ON" = 1 ]; then STEALTH_TTL=64; else STEALTH_TTL=63; fi
        echo "$STEALTH_TTL" > /proc/sys/net/ipv4/ip_default_ttl 2>/dev/null
        echo "$STEALTH_TTL" > /proc/sys/net/ipv6/conf/all/hop_limit 2>/dev/null
        echo "$STEALTH_TTL" > /proc/sys/net/ipv6/conf/default/hop_limit 2>/dev/null
        [ -n "$RESETPROP" ] && "$RESETPROP" net.tethering.noprovisioning true >/dev/null 2>&1
        if [ "$STEALTH_STATE" != "on" ] || [ "$t0" != "$STEALTH_TTL" ]; then
            settings put global tether_dun_required 0 >/dev/null 2>&1
            log "Скрытие раздачи: TTL телефона $STEALTH_TTL$([ "$STEALTH_TTL" = 64 ] && echo ', раздача выходит с тем же' || echo ' (без исправления TTL раздачи: устройства с TTL 64 выходят с теми же 63)'), проверка раздачи у оператора отключена$([ -n "$RESETPROP" ] || echo ' (НЕТ resetprop — проверка не отключена)'), чужой TTL раздачи: $([ "$TETHER_TTL_STRICT" = 1 ] && echo отбиваю || echo считаю)"
        fi
        stealth_rules_on
        STEALTH_STATE="on"
        stealth_find_rivals
    elif [ "$STEALTH_STATE" = "on" ]; then
        stealth_off
        log "Скрытие раздачи выключено: TTL 64, проверка раздачи у оператора — как в системе"
    else
        # хуки от убитого (kill -9) демона: при TETHER_TTL_STRICT=1 это REJECT
        # всей раздачи с чужим TTL до перезагрузки
        stealth_rules_off
        ttlfix_off
    fi
}

stealth_off() {
    stealth_rules_off
    ttlfix_off
    [ "$STEALTH_STATE" = "on" ] || return 0
    STEALTH_STATE=""
    # то же делает другой модуль — пока он включён, его настройки не трогаем
    stealth_find_rivals
    [ -n "$STEALTH_RIVALS" ] && return 0
    echo 64 > /proc/sys/net/ipv4/ip_default_ttl 2>/dev/null
    echo 64 > /proc/sys/net/ipv6/conf/all/hop_limit 2>/dev/null
    echo 64 > /proc/sys/net/ipv6/conf/default/hop_limit 2>/dev/null
    [ -n "$RESETPROP" ] && "$RESETPROP" --delete net.tethering.noprovisioning >/dev/null 2>&1
    settings delete global tether_dun_required >/dev/null 2>&1
}

# из цикла раз в ~30с: хук на месте (netd пересобирает FORWARD), чужой TTL — в лог
stealth_reconcile() {
    local n
    [ "$STEALTH_STATE" = "on" ] || return 0
    $iptables -C FORWARD -o rmnet+ -j "$CHAIN_TTL" 2>/dev/null || { log "WATCHDOG: скрытие раздачи: хук пропал, ставлю заново"; stealth_rules_on; }
    stealth_hook_ok || stealth_hook_top
    ttlfix_reconcile
    # модули стартуют параллельно с нами — чужие ищем ещё и раз в ~5 мин
    STEALTH_TICK=$((STEALTH_TICK + 1))
    if [ "$STEALTH_TICK" -ge 10 ]; then
        STEALTH_TICK=0
        n="$STEALTH_RIVALS|$STEALTH_RIVAL_RULES"
        stealth_find_rivals
        [ "$n" != "$STEALTH_RIVALS|$STEALTH_RIVAL_RULES" ] && phone_status_refresh
    fi
    n=$(stealth_foreign)
    if [ "$n" -gt $((STEALTH_FOREIGN_LOGGED + 100)) ]; then
        [ "$STEALTH_FOREIGN_LOGGED" = 0 ] && \
            log "WARNING: раздача: устройство выходит в мобильную сеть с TTL не $STEALTH_TTL (Windows?) — оператор может заметить раздачу. $([ "$TTLFIX_ON" = 1 ] && echo 'TTL переписывается, но часть пакетов прошла с чужим (nfqws2 для TTL не успел или упал?)' || echo "Включите «Исправлять TTL раздачи» или на нём: Set-NetIPv4Protocol -DefaultHopLimit $((STEALTH_TTL + 1))")$([ "$TETHER_TTL_STRICT" = 1 ] && echo ' (сейчас такие пакеты отбиваются)')"
        STEALTH_FOREIGN_LOGGED=$n
        phone_status_refresh
    fi
}

